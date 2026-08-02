"""FastAPI dashboard for WRAITH.

A minimal, dependency-light web UI (Jinja2 templates + vanilla JS, no React,
no build step) that lets an operator:

  - launch scans from the browser,
  - watch live progress via Server-Sent Events (SSE),
  - browse findings filtered by severity / confidence,
  - export runs to Markdown / HTML / JSON.

Scans run in a background thread so the UI stays responsive. Results are kept
in an in-memory store keyed by job id (good enough for a single-operator tool;
swap in Redis/Postgres if you need multi-process persistence).
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sse_starlette.sse import EventSourceResponse

from ..core.config import ScanConfig, discover
from ..core.pipeline import run_scan
from ..reports.renderers import render_html, render_json, render_markdown

# --- paths ---
_WEB_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _WEB_DIR.parents[3]
_TEMPLATES_DIR = _REPO_ROOT / "web" / "app" / "templates"
_STATIC_DIR = _REPO_ROOT / "web" / "app" / "static"

app = FastAPI(title="WRAITH dashboard", version="0.1.0")
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
if _STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


# --- in-memory job store ---
class JobStore:
    """Thread-safe store of scan jobs and their live event streams."""

    def __init__(self, maxlen: int = 200) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._events: dict[str, deque[dict[str, Any]]] = {}
        self._maxlen = maxlen

    def create(self, target: str, modules: list[str]) -> str:
        job_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._jobs[job_id] = {
                "id": job_id,
                "target": target,
                "modules": modules,
                "status": "queued",
                "created_at": datetime.now(timezone.utc),
                "report": None,
                "error": None,
            }
            self._events[job_id] = deque(maxlen=self._maxlen)
        return job_id

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j["created_at"], reverse=True)

    def push_event(self, job_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            if job_id in self._events:
                self._events[job_id].append({**event, "_t": datetime.now(timezone.utc).isoformat()})

    def events(self, job_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events.get(job_id, []))

    def finish(self, job_id: str, report: Any, error: str | None = None) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["status"] = "error" if error else "done"
                self._jobs[job_id]["report"] = report
                self._jobs[job_id]["error"] = error
                self._jobs[job_id]["finished_at"] = datetime.now(timezone.utc)
                self._events[job_id].append(
                    {"type": "done", "message": error or "scan complete", "_t": datetime.now(timezone.utc).isoformat()}
                )


store = JobStore()


def _run_job_thread(job_id: str, cfg: ScanConfig) -> None:
    """Worker that runs the scan pipeline and streams progress to the store."""

    def progress(event: dict[str, Any]) -> None:
        store.push_event(job_id, event)

    try:
        report = run_scan(cfg, progress=progress)
        store.finish(job_id, report)
    except Exception as e:  # noqa: BLE001
        store.finish(job_id, None, error=str(e))


# --- routes ---


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    bins = discover()
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        context={
            "jobs": store.list()[:20],
            "toolchain": {
                "recon": bool(bins.recon),
                "fuzz": bool(bins.fuzz),
                "match": bool(bins.match),
                "integrations": bins.available_integrations(),
            },
        },
    )


@app.post("/scan")
async def start_scan(
    target: str = Form(...),
    modules: str = Form(""),
    confirm: str = Form(""),
    threshold: str = Form("LOW"),
    allow_private: str = Form(""),
) -> RedirectResponse:
    if not target.strip():
        raise HTTPException(status_code=400, detail="target is required")
    if confirm != "on":
        raise HTTPException(status_code=400, detail="you must confirm authorization")
    mods = [m.strip() for m in modules.split(",") if m.strip()] or [
        "subdomains", "dns", "ports", "fingerprint", "dirs", "vulns", "headers"
    ]
    cfg = ScanConfig(
        target=target.strip(),
        modules=mods,
        confirm_target=True,
        allow_private=(allow_private == "on"),
        threshold=threshold,
    )
    job_id = store.create(target.strip(), mods)
    # flip status to running
    store.push_event(job_id, {"type": "start", "message": f"scanning {target}"})
    store._jobs[job_id]["status"] = "running"  # type: ignore[index]
    t = threading.Thread(target=_run_job_thread, args=(job_id, cfg), daemon=True)
    t.start()
    return RedirectResponse(url=f"/jobs/{job_id}", status_code=303)


@app.get("/jobs", response_class=HTMLResponse)
async def jobs(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "jobs.html", context={"jobs": store.list()})


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
async def job_detail(request: Request, job_id: str) -> HTMLResponse:
    job = store.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    return templates.TemplateResponse(request, "job.html", context={"job": job})


@app.get("/jobs/{job_id}/events")
async def job_events(request: Request, job_id: str) -> EventSourceResponse:
    """SSE stream of progress events for a job.

    Replays buffered events then polls for new ones until the job is done.
    """
    if not store.get(job_id):
        raise HTTPException(status_code=404, detail="job not found")

    async def event_generator():
        idx = 0
        while True:
            if await request.is_disconnected():
                break
            events = store.events(job_id)
            while idx < len(events):
                yield {"event": "message", "data": _json_dumps(events[idx])}
                idx += 1
            job = store.get(job_id)
            if job and job["status"] in {"done", "error"}:
                # final flush already done above; close the stream
                break
            await asyncio.sleep(0.5)

    return EventSourceResponse(event_generator())


@app.get("/jobs/{job_id}/export/{fmt}", response_model=None)
async def export(job_id: str, fmt: str) -> JSONResponse | HTMLResponse:
    job = store.get(job_id)
    if not job or not job["report"]:
        raise HTTPException(status_code=404, detail="report not ready")
    report = job["report"]
    if fmt == "json":
        return JSONResponse(content=__import__("json").loads(render_json(report)))
    if fmt == "html":
        return HTMLResponse(content=render_html(report))
    if fmt == "markdown":
        return HTMLResponse(content=render_markdown(report), media_type="text/markdown")
    raise HTTPException(status_code=400, detail="unknown format")


@app.get("/healthz")
async def health() -> dict[str, str]:
    return {"status": "ok"}


def _json_dumps(obj: Any) -> str:
    import json

    return json.dumps(obj, default=str)
