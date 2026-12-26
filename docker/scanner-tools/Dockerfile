# PARASIITE scanner tools — Nuclei + SQLMap behind an internal HTTP API
FROM python:3.13-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NUCLEI_VERSION=3.11.1

RUN apt-get update -y \
  && apt-get install -y --no-install-recommends ca-certificates curl unzip git \
  && rm -rf /var/lib/apt/lists/*

# Nuclei binary
RUN curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
      -o /tmp/nuclei.zip \
  && unzip -o /tmp/nuclei.zip -d /usr/local/bin \
  && chmod +x /usr/local/bin/nuclei \
  && rm -f /tmp/nuclei.zip \
  && nuclei -version

# SQLMap
RUN pip install --no-cache-dir sqlmap fastapi uvicorn[standard] pydantic \
  && sqlmap --version | head -1

WORKDIR /app
COPY server.py /app/server.py
COPY entrypoint.sh /app/entrypoint.sh
RUN sed -i 's/\r$//' /app/entrypoint.sh && chmod +x /app/entrypoint.sh

# Pre-warm nuclei templates (best-effort; entrypoint also updates)
RUN nuclei -update-templates || true

EXPOSE 8090
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]
