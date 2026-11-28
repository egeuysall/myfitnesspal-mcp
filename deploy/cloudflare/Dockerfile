FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --uid 10001 app && mkdir /data && chown app /data
COPY deploy/cloudflare/state_sync.py ./
ENV XDG_CONFIG_HOME=/data/config MFP_MCP_DATA_DIR=/data/db TZ=America/Chicago PYTHONUNBUFFERED=1
USER app
EXPOSE 8484
CMD ["python", "state_sync.py"]
