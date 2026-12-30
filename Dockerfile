FROM python:3.12-slim
WORKDIR /app
COPY exposure-monitor exposure-monitor
COPY exposure-monitor.html exposure-monitor.html
COPY server.py server.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EXPOSURE_HOST=0.0.0.0 EXPOSURE_PORT=8899
EXPOSE 8899
CMD ["python","server.py"]
