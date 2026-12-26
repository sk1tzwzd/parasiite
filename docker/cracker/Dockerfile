# PARASIITE cracker — bounded hashcat jobs (CPU/OpenCL) behind an internal HTTP API.
# Same shape as docker/scanner-tools (FastAPI + async job ids) so scans never block.
FROM python:3.13-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# hashcat + pocl gives a CPU OpenCL device; no GPU required.
RUN apt-get update -y \
  && apt-get install -y --no-install-recommends ca-certificates curl hashcat pocl-opencl-icd ocl-icd-libopencl1 \
  && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic

# Optional larger wordlist at build time (best-effort; the bundled list is the fallback).
RUN mkdir -p /app/wordlists \
  && (curl -fsSL --max-time 60 "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt" \
        -o /app/wordlists/top-100k.txt || rm -f /app/wordlists/top-100k.txt)

WORKDIR /app
COPY server.py /app/server.py
COPY wordlist.txt /app/wordlist.txt

# Verify the CPU OpenCL runtime and hashcat both answer (best-effort during build).
RUN (hashcat -I >/dev/null 2>&1 || hashcat --version >/dev/null 2>&1 || true)

EXPOSE 8091
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8091", "--workers", "1"]
