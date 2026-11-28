"""Single-process API with bounded admission, replayable SSE and retained exports."""
import asyncio
import hmac
import json
import logging
import os
import secrets
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from config import Config
from context import ScanContext
from scanner import run_scan
from output import OutputFormatter
from runtime import validate_domain

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
CFG = Config.load()
log = logging.getLogger(__name__)

@dataclass
class Job:
    ctx: ScanContext
    domain: str
    token: str
    created: float
    thread: threading.Thread | None = None
    readers: int = 0
    last_seen: float = 0

_scans: dict[str, Job] = {}


def cleanup():
    now = time.monotonic()
    for scan_id, job in list(_scans.items()):
        if job.ctx.status == 'running' and not job.readers and now - job.last_seen > CFG.disconnect_grace:
            job.ctx.cancel('No connected consumer')
        if job.ctx.status != 'running' and now - job.last_seen > CFG.retention_seconds and not job.thread.is_alive():
            _scans.pop(scan_id, None)


@asynccontextmanager
async def lifespan(app):
    if int(os.getenv('WEB_CONCURRENCY', '1')) != 1:
        raise RuntimeError('Use one API process: job state is local. Shared storage is required for multiple workers.')
    if CFG.require_api_key and not CFG.api_key:
        raise RuntimeError('REQUIRE_API_KEY is set but API_KEY is empty')
    log.info('Effective configuration: %s', CFG.public_dict())
    async def reap():
        while True:
            cleanup()
            await asyncio.sleep(0.5)
    task = asyncio.create_task(reap())
    try:
        yield
    finally:
        task.cancel()
        for job in _scans.values():
            job.ctx.cancel('Server stopping')
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title='Subdomain Scanner', lifespan=lifespan)
app.mount('/static', StaticFiles(directory=ROOT / 'static'), name='static')

@app.get('/', response_class=HTMLResponse)
async def index():
    return (ROOT / 'static/index.html').read_text(encoding='utf-8-sig')

@app.get('/healthz')
async def health():
    return {'status': 'ok'}

class ScanRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    profile: Literal['fast', 'balanced', 'deep'] | None = None


def authorize_start(request):
    if CFG.api_key and not hmac.compare_digest(request.headers.get('X-API-Key', ''), CFG.api_key):
        raise HTTPException(401, 'Valid API key required')


def get_job(scan_id, request):
    job = _scans.get(scan_id)
    if not job:
        raise HTTPException(404, 'Scan not found or expired')
    supplied = request.cookies.get('scan_' + scan_id, '')
    header = request.headers.get('X-API-Key', '')
    if not hmac.compare_digest(supplied, job.token) and not (CFG.api_key and hmac.compare_digest(header, CFG.api_key)):
        raise HTTPException(403, 'This scan belongs to another session')
    return job

@app.post('/api/scan')
async def start_scan(req: ScanRequest, request: Request, response: Response):
    authorize_start(request)
    try:
        domain = validate_domain(req.domain)
    except (ValueError, UnicodeError):
        raise HTTPException(400, 'Invalid domain') from None
    cleanup()
    if sum(j.ctx.status == 'running' or j.thread.is_alive() for j in _scans.values()) >= CFG.max_active_scans:
        raise HTTPException(429, 'Scanner is busy; try again after the current scan finishes', headers={'Retry-After': '5'})
    # Retention is bounded even if many tiny scans finish before their TTL expires.
    if len(_scans) >= 64:
        old = next((k for k, j in _scans.items() if j.ctx.status != 'running' and not j.thread.is_alive() and not j.readers), None)
        if old is None:
            raise HTTPException(429, 'Scan history is full; retry later')
        _scans.pop(old)
    cfg = CFG.with_profile(req.profile or CFG.profile)
    scan_id = str(uuid.uuid4())
    now = time.monotonic()
    ctx = ScanContext(history=cfg.event_history, timeout=cfg.scan_timeout)
    job = Job(ctx, domain, secrets.token_urlsafe(32), now, last_seen=now)
    job.thread = threading.Thread(target=run_scan, args=(domain,), kwargs={'cfg': cfg, 'ctx': ctx}, daemon=True, name='scan-' + scan_id)
    _scans[scan_id] = job
    job.thread.start()
    response.set_cookie('scan_' + scan_id, job.token, httponly=True, samesite='strict',
                        secure=request.url.scheme == 'https', path='/api', max_age=int(cfg.scan_timeout + cfg.retention_seconds))
    return {'scan_id': scan_id}

@app.post('/api/scan/{scan_id}/cancel')
async def cancel_scan(scan_id: str, request: Request):
    job = get_job(scan_id, request)
    job.ctx.cancel()
    return {'status': 'cancelling'}

@app.get('/api/scan/{scan_id}')
async def scan_snapshot(scan_id: str, request: Request):
    job = get_job(scan_id, request)
    return {'domain': job.domain, **job.ctx.snapshot()}

@app.get('/api/scan/{scan_id}/export')
async def export_scan(scan_id: str, request: Request, format: Literal['json', 'ndjson', 'csv', 'html', 'txt'] = 'json'):
    job = get_job(scan_id, request)
    payload = {'domain': job.domain, **job.ctx.snapshot()}
    text, mime = OutputFormatter.export(payload, format)
    return Response(text, media_type=mime, headers={'Content-Disposition': f'attachment; filename="{job.domain}_report.{format}"', 'Cache-Control': 'no-store'})

@app.get('/api/stream/{scan_id}')
async def stream_results(scan_id: str, request: Request):
    job = get_job(scan_id, request)
    try:
        sequence = max(0, int(request.headers.get('last-event-id', '0')))
    except ValueError:
        raise HTTPException(400, 'Invalid event cursor') from None
    if sequence > job.ctx.sequence:
        sequence = 0
    job.last_seen = time.monotonic()
    async def generate():
        nonlocal sequence
        heartbeat = time.monotonic()
        # Counted inside the generator: a response the client never reads is
        # never started, and an uncounted reader must not hold the scan open.
        job.readers += 1
        try:
            yield 'retry: 1000\n\n'
            while True:
                if await request.is_disconnected():
                    break
                job.last_seen = time.monotonic()
                events = job.ctx.since(sequence)
                for sequence, event in events:
                    yield f'id: {sequence}\ndata: {json.dumps(event)}\n\n'
                if job.ctx.status != 'running' and sequence >= job.ctx.sequence:
                    break
                if time.monotonic() - heartbeat >= 5:
                    yield ': heartbeat\n\n'
                    heartbeat = time.monotonic()
                await asyncio.sleep(0.1)
        finally:
            job.readers -= 1
            job.last_seen = time.monotonic()
    return StreamingResponse(generate(), media_type='text/event-stream', headers={
        'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'})

if __name__ == '__main__':
    import uvicorn
    uvicorn.run('main:app', host='127.0.0.1', port=8000)
