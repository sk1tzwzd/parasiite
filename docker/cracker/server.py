#!/usr/bin/env python3
"""
PARASIITE cracker sidecar — bounded hashcat jobs over HTTP (internal network only).

Mirrors docker/scanner-tools: jobs are started instantly and polled by id, so no
client HTTP timeout gates a long crack. One job runs at a time (CPU budget).
"""

from __future__ import annotations

import hmac
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="PARASIITE Cracker", docs_url=None, redoc_url=None)


@app.middleware("http")
async def require_service_auth(request: Request, call_next):
    # Network placement is not authorization: require the shared service token.
    if request.url.path == "/health":
        return await call_next(request)
    expected = os.environ.get("SCANNER_TOOLS_TOKEN", "")
    supplied = request.headers.get("authorization", "")
    if not expected or not hmac.compare_digest(supplied, f"Bearer {expected}"):
        return JSONResponse(
            status_code=503 if not expected else 403,
            content={"detail": "Cracker service authentication failed."},
        )
    return await call_next(request)


HASHCAT_BIN = os.environ.get("HASHCAT_BIN", "hashcat")
MAX_BUDGET = int(os.environ.get("CRACK_MAX_BUDGET_SEC", "1800"))
MAX_HASHES = int(os.environ.get("CRACK_MAX_HASHES", "500"))
WORDLIST_DIR = Path(os.environ.get("CRACK_WORDLIST_DIR", "/app/wordlists"))
BUNDLED_WORDLIST = Path(os.environ.get("CRACK_BUNDLED_WORDLIST", "/app/wordlist.txt"))
RULES_DIR = Path(os.environ.get("CRACK_RULES_DIR", "/usr/share/hashcat/rules"))
JOB_TTL_SEC = 3600
MAX_CONCURRENCY = 1

# hashcat 6.2.x modes deliberately supported by this sidecar.
ALLOWED_MODES = {400, 3200, 300, 500, 7400, 1800, 10000, 7900, 16500}
ALLOWED_RULES = {"best64", "dive", "toggles1", "rockyou-30000"}
MASK_RE = re.compile(r"^[?a-zA-Z0-9_,.\-]{1,64}$")
WORDLIST_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_jobs: dict[str, dict[str, Any]] = {}
_procs: dict[str, subprocess.Popen[str]] = {}
_lock = threading.Lock()
_sem = threading.Semaphore(MAX_CONCURRENCY)


class HashItem(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    hash: str = Field(min_length=1, max_length=4096)


class CrackRequest(BaseModel):
    mode: int
    attack: str = "DICT_RULES"
    hashes: list[HashItem] = Field(min_length=1)
    rule: str | None = None
    mask: str | None = None
    wordlist: str | None = None
    budget_seconds: int = 120


def _reap() -> None:
    now = time.time()
    with _lock:
        stale = [k for k, v in _jobs.items() if now - v.get("updated", now) > JOB_TTL_SEC]
        for k in stale:
            _jobs.pop(k, None)


def _set_job(job_id: str, **fields: Any) -> None:
    with _lock:
        job = _jobs.setdefault(job_id, {})
        job.update(fields)
        job["updated"] = time.time()


def _set_active_job(job_id: str, **fields: Any) -> None:
    """Complete a job without overwriting a concurrent cancellation."""
    with _lock:
        job = _jobs.setdefault(job_id, {})
        if job.get("status") == "cancelled":
            return
        job.update(fields)
        job["updated"] = time.time()


def _resolve_wordlist(name: str | None) -> Path:
    if name:
        if not WORDLIST_NAME_RE.match(name):
            raise HTTPException(status_code=400, detail="Invalid wordlist name.")
        named = WORDLIST_DIR / name
        if named.is_file():
            return named
        raise HTTPException(status_code=400, detail="Unknown wordlist.")
    for candidate in (WORDLIST_DIR / "top-100k.txt", WORDLIST_DIR / "rockyou.txt", BUNDLED_WORDLIST):
        if candidate.is_file():
            return candidate
    raise HTTPException(status_code=503, detail="No wordlist installed in the cracker container.")


def _resolve_rule(name: str | None) -> Path | None:
    rule_name = name or "best64"
    if rule_name not in ALLOWED_RULES:
        raise HTTPException(status_code=400, detail="Unsupported rule set.")
    path = RULES_DIR / f"{rule_name}.rule"
    return path if path.is_file() else None


def _build_command(req: CrackRequest, hashfile: Path, outfile: Path, potfile: Path) -> list[str]:
    attack = req.attack.upper()
    budget = max(5, min(int(req.budget_seconds), MAX_BUDGET))
    cmd = [
        HASHCAT_BIN,
        "-m", str(req.mode),
        "--quiet",
        "--force",
        "-D", "1",              # CPU OpenCL device (pocl)
        "-w", "2",
        "--potfile-path", str(potfile),
        "--outfile", str(outfile),
        "--outfile-format", "1,2",  # hash:plain
        "--runtime", str(budget),
    ]
    if attack == "DICT":
        cmd += ["-a", "0", str(hashfile), str(_resolve_wordlist(req.wordlist))]
    elif attack == "DICT_RULES":
        rule = _resolve_rule(req.rule)
        cmd += ["-a", "0"]
        if rule:
            cmd += ["-r", str(rule)]
        cmd += [str(hashfile), str(_resolve_wordlist(req.wordlist))]
    elif attack == "MASK":
        mask = (req.mask or "?l?l?l?l?l?l?d?d").strip()
        if not MASK_RE.match(mask):
            raise HTTPException(status_code=400, detail="Invalid mask.")
        cmd += ["-a", "3", str(hashfile), mask]
    elif attack == "HYBRID":
        mask = (req.mask or "?d?d").strip()
        if not MASK_RE.match(mask):
            raise HTTPException(status_code=400, detail="Invalid mask.")
        cmd += ["-a", "6", str(hashfile), str(_resolve_wordlist(req.wordlist)), mask]
    else:
        raise HTTPException(status_code=400, detail="Unsupported attack mode.")
    return cmd


def _parse_outfile(outfile: Path, items: list[HashItem]) -> list[dict[str, str]]:
    id_by_hash: dict[str, str] = {}
    for item in items:
        id_by_hash.setdefault(item.hash.strip(), item.id)
    cracked: list[dict[str, str]] = []
    if not outfile.is_file():
        return cracked
    for line in outfile.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line:
            continue
        # --outfile-format 1,2 => "<hash>:<plain>"; none of our hash formats contain ':'.
        hash_val, sep, plain = line.partition(":")
        if not sep:
            continue
        item_id = id_by_hash.get(hash_val.strip())
        if item_id is None:
            continue
        cracked.append({"id": item_id, "plaintext": plain})
    return cracked


def _do_crack(job_id: str, req: CrackRequest) -> dict[str, Any]:
    workdir = Path(tempfile.mkdtemp(prefix=f"vsck_{job_id[:8]}_"))
    hashfile = workdir / "hashes.txt"
    outfile = workdir / "cracked.txt"
    potfile = workdir / "potfile"
    hashfile.write_text("".join(item.hash.strip() + "\n" for item in req.hashes), encoding="utf-8")
    cmd = _build_command(req, hashfile, outfile, potfile)
    with _lock:
        if _jobs.get(job_id, {}).get("status") == "cancelled":
            shutil.rmtree(workdir, ignore_errors=True)
            return {"cracked": [], "exitCode": None, "note": "cancelled"}
        _jobs[job_id]["status"] = "running"
        _jobs[job_id]["updated"] = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with _lock:
        _procs[job_id] = proc
    out = ""
    try:
        try:
            out, _ = proc.communicate(timeout=max(10, int(req.budget_seconds)) + 45)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    finally:
        with _lock:
            _procs.pop(job_id, None)
    exit_code = proc.returncode
    cracked = _parse_outfile(outfile, req.hashes)
    shutil.rmtree(workdir, ignore_errors=True)
    note = ""
    if exit_code not in (0, 1) and not cracked:
        note = (out or "").strip()[-400:]
    return {"cracked": cracked, "exitCode": exit_code, "note": note}


def _run_crack_job(job_id: str, req: CrackRequest) -> None:
    if not _sem.acquire(timeout=300):
        _set_active_job(job_id, status="error", detail="Cracker busy — no slot within 300s.")
        return
    try:
        result = _do_crack(job_id, req)
        with _lock:
            cancelled = _jobs.get(job_id, {}).get("status") == "cancelled"
        if cancelled:
            return
        _set_active_job(job_id, status="done", result=result)
    except HTTPException as e:
        _set_active_job(job_id, status="error", detail=str(e.detail))
    except Exception as e:  # noqa: BLE001 - report any worker failure to caller
        _set_active_job(job_id, status="error", detail=str(e)[:500])
    finally:
        _sem.release()


@app.get("/health")
def health() -> dict[str, Any]:
    return {"ok": True, "hashcat": shutil.which(HASHCAT_BIN) is not None}


@app.post("/crack/start")
def crack_start(req: CrackRequest) -> dict[str, Any]:
    _reap()
    if req.mode not in ALLOWED_MODES:
        raise HTTPException(status_code=400, detail="Unsupported hash mode.")
    if len(req.hashes) > MAX_HASHES:
        raise HTTPException(status_code=400, detail=f"At most {MAX_HASHES} hashes per job.")
    seen: set[str] = set()
    unique: list[HashItem] = []
    for item in req.hashes:
        value = item.hash.strip()
        if not value or "\n" in value or "\r" in value:
            raise HTTPException(status_code=400, detail="Invalid hash value.")
        if value in seen:
            continue
        seen.add(value)
        unique.append(item)
    req.hashes = unique
    job_id = uuid.uuid4().hex
    _set_job(job_id, status="queued", tool="hashcat", job_id=job_id)
    threading.Thread(target=_run_crack_job, args=(job_id, req), daemon=True).start()
    return {"ok": True, "job_id": job_id, "status": "queued", "tool": "hashcat"}


@app.get("/job/{job_id}")
def get_job(job_id: str) -> dict[str, Any]:
    _reap()
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Unknown job.")
        return dict(job)


@app.delete("/job/{job_id}")
def cancel_job(job_id: str) -> dict[str, Any]:
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Unknown job.")
        job["status"] = "cancelled"
        job["updated"] = time.time()
        proc = _procs.get(job_id)
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
    return {"ok": True, "status": "cancelled"}
