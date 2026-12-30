FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EXPOSURE_HOST=0.0.0.0 EXPOSURE_PORT=8899 EXPOSURE_DATA_DIR=/data
RUN useradd --system --uid 10001 --create-home monitor
WORKDIR /app
COPY --chown=root:root exposure-monitor exposure-monitor
COPY --chown=root:root exposure-monitor.html exposure-monitor.html
COPY --chown=root:root server.py server.py
COPY --chown=root:root watchlist_store.py watchlist_store.py
COPY --chown=root:root scripts/ scripts/
RUN chmod 0555 exposure-monitor && mkdir /data && chown monitor:monitor /data
USER monitor
EXPOSE 8899
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8899/readyz', timeout=3).read()" || exit 1
CMD ["python","server.py"]
