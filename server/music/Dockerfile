FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .
ENV PYTHONUNBUFFERED=1 DATA_DIR=/app/private-data PORT=8080
EXPOSE 8080
CMD ["sh","-c","exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080}"]
