"""QQ 音乐后端（给小手机用）。

每个访问密钥对应一份独立的 QQ 登录态：一个人用就设一个密钥，想给朋友用就多设几个，
每个人各自扫码、各自一份歌单，互不影响。

环境变量：
  ACCESS_KEY       访问密钥，必填。多个密钥用英文逗号隔开，例如 key1,key2
  ALLOWED_ORIGINS  允许的网页来源，逗号分隔，例如 https://你的名字.github.io。不设置则允许所有来源
  DATA_DIR         登录凭证目录，默认 private-data（里面是登录状态，不要公开）

启动：
  ACCESS_KEY=你的密钥 uvicorn main:app --host 127.0.0.1 --port 8788
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from qqmusic_api import Client, Credential
from qqmusic_api.models.login import QRLoginType
from qqmusic_api.modules.login_utils import QRCodeLoginSession
from qqmusic_api.modules.search import SearchType
from qqmusic_api.modules.song import SongFileInfo, SongFileType

DATA = Path(os.environ.get("DATA_DIR", "private-data"))
DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]

KEYS = []
for _k in os.environ.get("ACCESS_KEY", os.environ.get("MUSIC_API_PASSWORD", "")).split(","):
    _k = _k.strip()
    if _k and _k not in KEYS:
        KEYS.append(_k)
if not KEYS or any(len(k)<24 for k in KEYS):
    raise SystemExit("请先设置环境变量 ACCESS_KEY")

# 用来给播放地址签名的服务器密钥（只由你的 ACCESS_KEY 派生，不对外暴露）
SECRET = hashlib.sha256("\n".join(KEYS).encode()).digest()

QUALITIES = (SongFileType.MP3_320, SongFileType.MP3_128, SongFileType.ACC_96)


def khash(key):
    return hashlib.sha256(key.encode()).hexdigest()


class User:
    """一个访问密钥 = 一个用户 = 一份独立的 QQ 登录态。服务器只存密钥的哈希。"""

    def __init__(self, kh, folder):
        self.kh = kh
        self.uid = kh[:16]
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cred_file = folder / "credential.json"
        self.device = str(folder / "device.json")
        self.client = None
        self.cred = None
        self.last_check = 0.0
        self.login_task = None
        self.login_state = "idle"  # idle / starting / waiting / connected / error
        self.login_qr = ""
        self.login_err = ""


USERS = []
BY_ID = {}


def add_user(kh):
    if any(u.kh == kh for u in USERS):
        return None
    u = User(kh, DATA / "users" / kh[:16])
    USERS.append(u)
    BY_ID[u.uid] = u
    return u


for _k in KEYS:
    add_user(khash(_k))

URL_CACHE = {}  # token -> (url, expire_ts)


# ---------------------------------------------------------------- 凭证 / 客户端
def load_cred(u):
    if not u.cred_file.exists():
        return None
    try:
        return Credential.model_validate(json.loads(u.cred_file.read_text(encoding="utf-8")))
    except Exception:
        return None


def save_cred(u, value):
    fd = os.open(u.cred_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value.model_dump(), handle)


async def close_client(u):
    if u.client is not None:
        try:
            await u.client.__aexit__(None, None, None)
        except Exception:
            pass
    u.client = None


async def open_client(u, cred):
    await close_client(u)
    cli = Client(credential=cred, device_path=u.device)
    await cli.__aenter__()
    u.client, u.cred = cli, cred


async def ensure_fresh(u):
    """登录态过期就自动刷新，最多每 30 分钟检查一次。"""
    if not u.client or time.time() - u.last_check < 1800:
        return
    u.last_check = time.time()
    try:
        if await u.client.login.check_expired():
            fresh = await u.client.login.refresh_credential()
            save_cred(u, fresh)
            await open_client(u, fresh)
    except Exception as e:
        print("refresh failed:", u.uid, type(e).__name__)


@asynccontextmanager
async def lifespan(app):
    for u in USERS:
        cred = load_cred(u)
        if cred:
            try:
                await open_client(u, cred)
                await ensure_fresh(u)
                u.login_state = "connected"
            except Exception as e:
                print("open client failed:", u.uid, type(e).__name__, e)
    yield
    for u in USERS:
        await close_client(u)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGINS or ["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    max_age=600,
)


HITS = {}


def throttle(ident, bucket, limit, window):
    now = time.time()
    k = bucket + ":" + ident
    arr = [t for t in HITS.get(k, []) if now - t < window]
    if len(arr) >= limit:
        HITS[k] = arr
        raise HTTPException(429, "操作太频繁，请稍后再试")
    arr.append(now)
    HITS[k] = arr


def auth(x_access_key: str = Header(default="")):
    """校验密钥并返回对应的用户；每个请求只会碰到自己那份登录态。"""
    given = khash(x_access_key)
    found = None
    for u in USERS:
        if hmac.compare_digest(given, u.kh):
            found = u
    if found is None:
        raise HTTPException(401, "bad access key")
    throttle(found.uid, "api", 240, 60)
    return found


async def need(u):
    if u.client is None:
        raise HTTPException(401, "not_logged_in")
    await ensure_fresh(u)
    return u.client


# ---------------------------------------------------------------- 数据整理
def dump(obj):
    try:
        return obj.model_dump()
    except Exception:
        return obj


def norm_song(s):
    singer = s.get("singer") or []
    album = s.get("album") or {}
    f = s.get("file") or {}
    pay = s.get("pay") or {}
    am = album.get("mid") or str(album.get("pmid", "")).split("_")[0]
    return {
        "mid": s.get("mid", ""),
        "id": s.get("id", 0),
        "title": s.get("title") or s.get("name", ""),
        "artist": "、".join((x.get("name") or x.get("title") or "") for x in singer),
        "album": album.get("title") or album.get("name", ""),
        "art": f"https://y.gtimg.cn/music/photo_new/T002R300x300M000{am}.jpg" if am else "",
        "duration": s.get("interval", 0),
        "type": s.get("type", 0),
        "mediaMid": f.get("media_mid", ""),
        "vip": bool(pay.get("pay_play") or pay.get("pay_month")),
    }


def find_songs(obj):
    """在任意结构里找出像歌曲的字典（搜索结果的层级不固定，所以递归找）。"""
    out = []

    def walk(x):
        if isinstance(x, dict):
            if x.get("mid") and (x.get("title") or x.get("name")) and "singer" in x:
                out.append(x)
                return
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(obj)
    return out


# ---------------------------------------------------------------- 基础接口
@app.get("/api/music/health")
async def health():
    return {"ok": True}


@app.get("/api/music/status")
async def status(u: User = Depends(auth)):
    return {"connected": u.client is not None, "musicid": str(getattr(u.cred, "musicid", "")) if u.cred else ""}


# ---------------------------------------------------------------- 扫码登录
async def login_job(u):
    stage = "初始化客户端"
    try:
        async with Client(device_path=u.device) as c:
            sess = QRCodeLoginSession(c.login, QRLoginType.MOBILE, timeout_seconds=180)
            stage = "获取二维码"
            qr = await sess.get_qrcode()
            u.login_qr = "data:image/png;base64," + base64.b64encode(qr.data).decode()
            u.login_state = "waiting"
            stage = "等待扫码及换取凭证"
            cred = await sess.wait_qrcode_login()
            stage = "保存凭证"
            save_cred(u, cred)
        stage = "打开已登录客户端"
        await open_client(u, cred)
        u.login_state = "connected"
        u.login_qr = ""
    except asyncio.CancelledError:
        u.login_state = "idle"
        raise
    except Exception as e:
        u.login_state = "error"
        status = getattr(getattr(e, "response", None), "status_code", None)
        code = getattr(e, "code", None)
        u.login_err = stage + " · " + type(e).__name__
        if isinstance(status, int):
            u.login_err += " · HTTP " + str(status)
        if isinstance(code, int):
            u.login_err += " · QQ code " + str(code)
        print("QR login failed:", u.login_err, flush=True)
        u.login_qr = ""


@app.post("/api/music/login/start")
async def login_start(u: User = Depends(auth)):
    throttle(u.uid, "ls", 5, 600)
    if u.login_task and not u.login_task.done():
        u.login_task.cancel()
        await asyncio.gather(u.login_task, return_exceptions=True)
    u.login_state, u.login_qr, u.login_err = "starting", "", ""
    u.login_task = asyncio.create_task(login_job(u))
    for _ in range(60):
        if u.login_qr or u.login_state == "error":
            break
        await asyncio.sleep(0.25)
    if not u.login_qr:
        raise HTTPException(502, "获取二维码失败：" + (u.login_err or "超时"))
    return {"qr": u.login_qr}


@app.get("/api/music/login/status")
async def login_status(u: User = Depends(auth)):
    state = u.login_state
    return {"state": state, "error": u.login_err}


@app.post("/api/music/logout")
async def logout(u: User = Depends(auth)):
    if u.login_task and not u.login_task.done():
        u.login_task.cancel()
        await asyncio.gather(u.login_task, return_exceptions=True)
    await close_client(u)
    u.cred = None
    u.login_state = "idle"
    try:
        u.cred_file.unlink()
    except FileNotFoundError:
        pass
    return {"ok": True}


# ---------------------------------------------------------------- 歌单 / 搜索 / 歌词
@app.get("/api/music/playlists")
async def playlists(u: User = Depends(auth)):
    cli = await need(u)
    res = await cli.user.get_created_songlist(int(u.cred.musicid))
    out = []
    for p in res.playlists:
        d = dump(p)
        out.append({
            "id": d.get("id"),
            "title": d.get("title") or d.get("name") or "",
            "songnum": d.get("songnum", 0),
            "cover": d.get("picurl") or d.get("cover") or "",
        })
    return {"playlists": out}


@app.get("/api/music/playlist")
async def playlist(id: int, page: int = 1, num: int = 30, u: User = Depends(auth)):
    cli = await need(u)
    res = await cli.songlist.get_detail(id, num=num, page=page)
    d = dump(res)
    info = d.get("info") or {}
    songs = [norm_song(s) for s in (d.get("songs") or [])]
    total = int(info.get("songnum", 0) or 0)
    return {
        "title": info.get("title", ""),
        "cover": info.get("picurl", ""),
        "total": total,
        "page": page,
        "songs": songs,
        "hasMore": bool(songs) and page * num < total,
    }


@app.get("/api/music/search")
async def search(q: str, page: int = 1, num: int = 20, u: User = Depends(auth)):
    cli = await need(u)
    res = await cli.search.search_by_type(q, SearchType.SONG, num=num, page=page)
    seen, songs = set(), []
    for s in find_songs(dump(res)):
        n = norm_song(s)
        if n["mid"] and n["mid"] not in seen:
            seen.add(n["mid"])
            songs.append(n)
    return {"songs": songs, "page": page}


@app.get("/api/music/lyric")
async def lyric(mid: str, u: User = Depends(auth)):
    cli = await need(u)
    res = await cli.lyric.get_lyric(mid, trans=True)
    d = dump(res)
    return {"lrc": d.get("lyric", ""), "trans": d.get("trans", "")}


# ---------------------------------------------------------------- 播放
async def upstream_url(u, mid, media_mid=None, song_type=0):
    cli = await need(u)
    if not media_mid:
        detail = await cli.song.get_detail(mid)
        track = getattr(detail, "track", None)
        if track is None:
            many = getattr(detail, "tracks", None)
            track = many[0] if many else None
        if track is None:
            raise HTTPException(404, "song not found")
        media_mid = getattr(getattr(track, "file", None), "media_mid", "") or None
        song_type = getattr(track, "type", 0)
    info = SongFileInfo(mid=mid, media_mid=media_mid or None, song_type=song_type or 0)
    for quality in QUALITIES:
        res = await cli.song.get_song_urls(file_info=[info], file_type=quality, credential=u.cred)
        for row in getattr(res, "data", []):
            purl = getattr(row, "purl", "")
            if purl and getattr(row, "result", 0) == 0:
                if purl.startswith("http"):
                    url = purl
                else:
                    sip = getattr(res, "sip", None) or []
                    base = str(sip[0]) if sip else "https://isure.stream.qqmusic.qq.com/"
                    url = base.rstrip("/") + "/" + purl.lstrip("/")
                return url, quality.name
    raise HTTPException(403, "没有可播放的地址（可能需要会员，或该歌曲不可用）")


def make_token(u, mid, media_mid, typ, ttl=6 * 3600):
    payload = json.dumps(
        {"u": u.uid, "m": mid, "mm": media_mid, "t": typ, "e": int(time.time()) + ttl},
        separators=(",", ":"),
    )
    b = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    sig = hmac.new(SECRET, b.encode(), hashlib.sha256).hexdigest()[:32]
    return b + "." + sig


def read_token(token):
    try:
        b, sig = token.split(".", 1)
        good = hmac.new(SECRET, b.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, good):
            raise ValueError
        data = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
        if data["e"] < time.time() or data["u"] not in BY_ID:
            raise ValueError
        return data
    except Exception:
        raise HTTPException(403, "bad or expired token")


class SongReq(BaseModel):
    mid: str
    mediaMid: str = ""
    type: int = 0


@app.post("/api/music/song")
async def song(req: SongReq, u: User = Depends(auth)):
    url, quality = await upstream_url(u, req.mid, req.mediaMid or None, req.type)
    token = make_token(u, req.mid, req.mediaMid, req.type)
    # direct：让手机直接向 QQ 的音源服务器取音频（手机在国内，不受海外 IP 限制）；url：经本服务器转发（备用）
    return {"url": f"/api/music/stream/{token}", "direct": variants(url)[0], "quality": quality}


UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
      "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")


def fetch_headers(range_header=None):
    h = {"User-Agent": UA, "Referer": "https://y.qq.com/", "Origin": "https://y.qq.com"}
    if range_header:
        h["Range"] = range_header
    return h


def variants(url):
    base = url.split("://", 1)[1] if "://" in url else url
    return ["https://" + base, "http://" + base]


@app.get("/api/music/stream/{token}")
async def stream(token: str, request: Request):
    data = read_token(token)
    u = BY_ID[data["u"]]  # 播放地址只用签发它的那个用户的登录态去取
    now = time.time()
    hit = URL_CACHE.get(token)
    if hit and hit[1] > now:
        url = hit[0]
    else:
        url, _ = await upstream_url(u, data["m"], data.get("mm") or None, data.get("t", 0))
        URL_CACHE[token] = (url, now + 600)
        for k in [k for k, v in URL_CACHE.items() if v[1] < now]:
            URL_CACHE.pop(k, None)
    rng = request.headers.get("range")
    last = "no upstream"
    for v in variants(url):
        http = httpx.AsyncClient(timeout=httpx.Timeout(30, connect=10), follow_redirects=True)
        try:
            r = await http.send(http.build_request("GET", v, headers=fetch_headers(rng)), stream=True)
        except Exception as e:
            last = type(e).__name__
            print("stream connect fail", v.split("?")[0], last)
            await http.aclose()
            continue
        if r.status_code >= 400:
            last = f"upstream {r.status_code}"
            print("stream upstream status", r.status_code, v.split("?")[0])
            await r.aclose()
            await http.aclose()
            continue
        out = {k: r.headers[k] for k in ("content-length", "content-range", "accept-ranges") if k in r.headers}
        out.setdefault("accept-ranges", "bytes")
        ct = r.headers.get("content-type", "")
        if not ct or ct.startswith("application/") or "octet" in ct:
            ct = "audio/mp4" if ".m4a" in v.split("?")[0] else "audio/mpeg"
        out["content-type"] = ct

        async def gen(r=r, http=http):
            try:
                async for chunk in r.aiter_raw():
                    yield chunk
            finally:
                await r.aclose()
                await http.aclose()

        return StreamingResponse(gen(), status_code=r.status_code, headers=out, media_type=ct)
    URL_CACHE.pop(token, None)
    raise HTTPException(502, last)

# Rabbit Float compatibility and private test console.
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from urllib.parse import urlsplit

basic = HTTPBasic()
def rabbit_auth(credentials: HTTPBasicCredentials = Depends(basic)):
    if credentials.username != "music":
        raise HTTPException(401, "bad access key", headers={"WWW-Authenticate": "Basic"})
    return auth(credentials.password)

def ok(data=None):
    return {"code": 200, "msg": "success", "data": data}

def go_track(s):
    return {"source":"qq","id":s["mid"],"name":s["title"],"artist":s["artist"],"album":s["album"],"cover":s["art"],"duration":s["duration"],"extra":{"media_mid":s["mediaMid"],"song_type":str(s["type"]),"song_id":str(s["id"])}}

@app.get("/api/v1/system/qq/status")
async def rabbit_status(u: User = Depends(rabbit_auth)):
    return ok({"configured":u.client is not None})

@app.post("/api/v1/system/qq/logout")
async def rabbit_logout(u: User = Depends(rabbit_auth)):
    await logout(u)
    return ok()

@app.post("/api/v1/system/qr_login/qq")
async def rabbit_login(u: User = Depends(rabbit_auth)):
    result=await login_start(u)
    return ok({"key":u.uid,"image_url":result["qr"],"expires_at":int(time.time())+180})

@app.get("/api/v1/system/qr_login/qq")
async def rabbit_poll(key: str, u: User = Depends(rabbit_auth)):
    if not hmac.compare_digest(key,u.uid):
        raise HTTPException(400,"invalid login key")
    state=await login_status(u)
    return ok({"status":{"connected":"success","error":"failed"}.get(state["state"],"waiting"),"error":state["error"],"extra":{"cookie_saved":"true" if state["state"]=="connected" else "false"}})

@app.get("/api/v1/music/search")
async def rabbit_search(q: str, type: str="song", sources: str="qq", u: User = Depends(rabbit_auth)):
    if type!="song" or sources!="qq":
        raise HTTPException(400,"only QQ song search supported")
    result=await search(q[:120],1,20,u)
    return ok({"type":"song","songs":[go_track(s) for s in result["songs"]]})

@app.get("/api/v1/playlist/user")
async def rabbit_lists(source: str="qq", page: int=1, limit: int=30, u: User = Depends(rabbit_auth)):
    result=await playlists(u)
    rows=result["playlists"]
    return ok({"source":"qq","page":page,"limit":limit,"playlists":[{"id":str(p["id"]),"name":p["title"],"cover":p["cover"],"track_count":p["songnum"]} for p in rows[max(0,page-1)*limit: max(0,page)*limit]]})

@app.get("/api/v1/playlist/detail")
async def rabbit_playlist(id: str, source: str="qq", u: User = Depends(rabbit_auth)):
    # The original backend exposes numeric created playlist IDs; do not invent favorites.
    if not id.isdecimal():
        raise HTTPException(404,"此版本暂不支持该歌单类型")
    rows=[]
    for page in range(1,51):
        result=await playlist(int(id),page,100,u)
        rows.extend(go_track(s) for s in result["songs"])
        if not result["hasMore"]: break
    return ok(rows)

@app.get("/api/v1/music/url")
async def rabbit_url(id: str, source: str="qq", quality: str="standard", extra: str="{}", u: User = Depends(rabbit_auth)):
    try:
        meta=json.loads(extra)
        if not isinstance(meta,dict): meta={}
        typ=int(meta.get("song_type",0))
    except (ValueError,TypeError):
        meta={}; typ=0
    url, actual=await upstream_url(u,id,meta.get("media_mid") or None,typ)
    direct=variants(url)[0]
    parsed=urlsplit(direct)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(502,"invalid audio URL")
    return ok({"url":direct,"quality":"standard","ext":"mp3" if "MP3" in actual else "m4a"})

@app.get("/api/v1/music/lyric")
async def rabbit_lyric(id: str, source: str="qq", u: User = Depends(rabbit_auth)):
    result=await lyric(id,u)
    return ok({"lyric":result["lrc"],"translated_lyric":result["trans"]})

@app.exception_handler(Exception)
async def safe_error(request: Request, exc: Exception):
    # Expose the stage and exception class, never account credentials or signed URLs.
    status=getattr(getattr(exc,"response",None),"status_code",None)
    return JSONResponse(status_code=502,content={"code":502,"msg":request.url.path+" · "+type(exc).__name__+(" · upstream HTTP "+str(status) if isinstance(status,int) else "")})

@app.post("/api/v1/music/relay-test")
async def rabbit_relay_test(req: SongReq, u: User = Depends(rabbit_auth)):
    await need(u)
    token=make_token(u,req.mid,req.mediaMid,req.type,ttl=600)
    return {"url":f"/api/music/stream/{token}"}

@app.get("/play-test",response_class=HTMLResponse)
async def rabbit_test(u: User = Depends(rabbit_auth)):
    return """<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Rabbit QQ Python 测试台</title><style>body{font:16px system-ui;max-width:720px;margin:auto;padding:20px}section{border:1px solid #ccc;border-radius:12px;padding:15px;margin:12px 0}button,input{font:inherit;padding:9px;margin:4px}button{background:#169b62;color:white;border:0;border-radius:6px}img{width:220px}audio{width:100%}li{margin:6px 0}pre{white-space:pre-wrap}</style><h1>QQ 音乐 · Python 实验版</h1><section><button id="login">扫码登录</button><button id="status">检查登录</button><img id="qr" hidden><pre id="info"></pre></section><section><input id="q" value="RIIZE Insomnia"><button id="search">搜索</button><button id="lists">读取歌单</button><pre id="msg"></pre><ul id="rows"></ul></section><section><p id="selected">请选择一首歌</p><button id="direct" disabled>直链播放</button><button id="relay" disabled>后端转发播放</button><audio id="audio" controls></audio><pre id="playmsg"></pre><pre id="directResult">直链：未测试</pre><pre id="relayResult">转发：未测试</pre></section><script>
const $=id=>document.getElementById(id);let seq=0, selected=null, generation=0, activeMode='direct';
async function req(path,method='GET'){const r=await fetch('/api/v1'+path,{method,cache:'no-store',credentials:'same-origin'});const d=await r.json().catch(()=>({}));if(!r.ok||d.code!==200)throw Error('HTTP '+r.status+' · '+(d.msg||d.detail||'unknown'));return d.data;}
$('status').onclick=async()=>{try{$('info').textContent=(await req('/system/qq/status')).configured?'凭证已加载':'尚未登录';}catch(e){$('info').textContent=e.message;}};
$('login').onclick=async()=>{const n=++seq;try{const d=await req('/system/qr_login/qq','POST');$('qr').src=d.image_url;$('qr').hidden=false;for(let i=0;i<90&&n===seq;i++){await new Promise(r=>setTimeout(r,2000));const v=await req('/system/qr_login/qq?'+new URLSearchParams({key:d.key}));$('info').textContent=v.status+(v.error?' · '+v.error:'');if(v.status==='success'||v.status==='failed')break;}}catch(e){$('info').textContent=e.message;}finally{$('qr').hidden=true;$('qr').removeAttribute('src');}};
function rows(items,fn){$('rows').replaceChildren();for(const s of items||[]){const li=document.createElement('li'),b=document.createElement('button');b.textContent=(s.name||s.id)+(s.artist?' · '+s.artist:'');b.onclick=()=>fn(s);li.append(b);$('rows').append(li);}$('msg').textContent='返回 '+(items||[]).length+' 项';}
function report(mode,msg){$(mode+'Result').textContent=(mode==='direct'?'直链：':'转发：')+msg;$('playmsg').textContent=msg;}
async function play(s){selected=s;$('selected').textContent=s.name+' · '+(s.artist||'');$('direct').disabled=false;$('relay').disabled=false;$('directResult').textContent='直链：未测试';$('relayResult').textContent='转发：未测试';await runPlay('direct');}
async function runPlay(mode){if(!selected)return;const n=++generation,a=$('audio'),s=selected;activeMode=mode;a.onplaying=null;a.onerror=null;a.pause();a.removeAttribute('src');a.load();$('direct').disabled=true;$('relay').disabled=true;report(mode,'正在获取音源…');try{let url;if(mode==='direct'){const d=await req('/music/url?'+new URLSearchParams({id:s.id,source:'qq',extra:JSON.stringify(s.extra||{})}));url=d.url;}else{const r=await fetch('/api/v1/music/relay-test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mid:s.id,mediaMid:s.extra?.media_mid||'',type:Number(s.extra?.song_type)||0}),cache:'no-store',credentials:'same-origin'});const d=await r.json().catch(()=>({}));if(!r.ok||!d.url)throw Error('HTTP '+r.status+' · '+(d.detail||d.msg||'未返回转发地址'));url=d.url;const u=new URL(url,location.origin);if(u.origin!==location.origin)throw Error('转发地址不属于本服务');const probe=await fetch(u.href,{headers:{Range:'bytes=0-1'},cache:'no-store',credentials:'same-origin'});const status=probe.status,ct=probe.headers.get('content-type')||'未知';if(!probe.ok){const body=await probe.json().catch(()=>({}));throw Error('转发 HTTP '+status+' · '+(body.detail||body.msg||ct));}if(probe.body)await probe.body.cancel();if(n!==generation)return;report(mode,'转发 Range 检测 HTTP '+status+' · '+ct+'；正在加载');}if(n!==generation)return;a.onplaying=()=>{if(n===generation)report(mode,'实际播放成功');};a.onerror=()=>{if(n===generation)report(mode,'播放器错误 '+(a.error?.code||'未知')+' · '+(a.error?.message||'音源加载失败'));};a.src=url;if(mode==='direct')report(mode,'已获取直链，正在加载');try{await a.play();}catch(e){if(n===generation&&!a.error)report(mode,e.message);}}catch(e){if(n===generation)report(mode,e.message);}finally{if(n===generation){$('direct').disabled=false;$('relay').disabled=false;}}}
$('direct').onclick=()=>runPlay('direct');$('relay').onclick=()=>runPlay('relay');
$('search').onclick=async()=>{try{rows((await req('/music/search?'+new URLSearchParams({q:$('q').value,sources:'qq',type:'song'}))).songs,play);}catch(e){$('msg').textContent=e.message;}};
$('lists').onclick=async()=>{try{rows((await req('/playlist/user')).playlists,async p=>{try{rows(await req('/playlist/detail?'+new URLSearchParams({id:p.id})),play);}catch(e){$('msg').textContent=e.message;}});}catch(e){$('msg').textContent=e.message;}};
</script></html>"""

@app.middleware("http")
async def private_headers(request: Request, call_next):
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["Referrer-Policy"]="no-referrer"
    return response
