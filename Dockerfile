FROM python:3.11-slim
WORKDIR /app
COPY mcp/ ./mcp/
COPY bundled/ ./bundled/
COPY agent-rules/ ./agent-rules/
ENTRYPOINT ["python3", "mcp/ledgerwell_mcp.py"]
