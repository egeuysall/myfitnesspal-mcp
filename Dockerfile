FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --uid 10001 app && mkdir /data && chown app /data
ENV XDG_CONFIG_HOME=/data/config MFP_MCP_DATA_DIR=/data/db TZ=America/Chicago
USER app
VOLUME /data
EXPOSE 8484
CMD ["mfp-mcp", "--http", "--host", "0.0.0.0", "--port", "8484"]
