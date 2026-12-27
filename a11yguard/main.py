import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from .audit import audit_html
from .db import init_db, read_connection, transaction
from .models import AuditRequest, RepairRequest, ReviewRequest, UrlRequest
from .repairs import CSP, _preview, generate_repair
from typing import Literal
from .security import SecurityError, resolve_public_url


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="A11yGuard", version="0.1.0", lifespan=lifespan)
_ALLOWED_ORIGINS = [
    "https://47.110.156.69",
    "http://localhost",
    "http://localhost:8000",
    "http://localhost:5173",
    "http://127.0.0.1",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:5173",
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Last-Event-ID"],
    allow_credentials=False,
    allow_private_network=True,
    expose_headers=["Content-Disposition", "Content-Length"],
)

_FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
_SNAPSHOTS = Path(__file__).resolve().parent.parent / "snapshots"
_MAX_FETCH_BYTES = 1_000_000


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "a11yguard"}


def _record_events(db, task_id: str, result: dict, include_reader: bool = True) -> None:
    timestamp = now()
    events = [
        ("parse", {"message": "解析 DOM"}),
        ("rules", {"message": "执行 WCAG 规则", "finding_count": len(result["findings"])}),
        ("score", {"message": "计算健康分", "scores": result["scores"]}),
    ]
    if include_reader and result.get("screen_reader_sequence"):
        events.append(("reader", {"message": "模拟读屏序列", "sequence": result["screen_reader_sequence"]}))
    events.append(("done", {"message": "审计完成", "summary": result["summary"]}))
    for event, payload in events:
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, event, json.dumps(payload, ensure_ascii=False), timestamp),
        )


def _save_audit(html: str, source: str, task_id: str | None = None):
    task_id = task_id or str(uuid.uuid4())
    timestamp = now()
    # Step 1: 先落 DRAFT，占位，占位期间前端若请求会拿到 404（因为 result_json 还没填）。
    with transaction() as db:
        db.execute(
            "INSERT INTO audit_tasks(id,source,status,html,result_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
            (task_id, source, "DRAFT", html, None, timestamp, timestamp),
        )
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, "start", json.dumps({"message": "开始审计", "source": source}, ensure_ascii=False), timestamp),
        )
    # Step 2: 进入运行态并记录状态跃迁；同步审计完成后再推进到 REVIEW_PENDING。
    with transaction() as db:
        db.execute("UPDATE audit_tasks SET status=?,updated_at=? WHERE id=?", ("RUNNING", now(), task_id))
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, "status", json.dumps({"from": "DRAFT", "to": "RUNNING"}, ensure_ascii=False), now()),
        )
    result = audit_html(html, task_id)
    result["task_id"] = task_id
    result["source"] = source
    result["html"] = html
    result["status"] = "REVIEW_PENDING"
    # Step 3: 计算完成 → 状态推进到 REVIEW_PENDING，写回 result_json 与 findings。
    timestamp = now()
    with transaction() as db:
        db.execute(
            "UPDATE audit_tasks SET status=?, result_json=?, updated_at=? WHERE id=?",
            ("REVIEW_PENDING", json.dumps(result, ensure_ascii=False), timestamp, task_id),
        )
        for finding in result["findings"]:
            db.execute(
                "INSERT INTO audit_findings(id,task_id,rule,severity,line,payload_json) VALUES(?,?,?,?,?,?)",
                (f"{task_id}:{finding['id']}", task_id, finding["rule"], finding["severity"], finding["line"], json.dumps(finding, ensure_ascii=False)),
            )
        _record_events(db, task_id, result)
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, "status", json.dumps({"from": "RUNNING", "to": "REVIEW_PENDING"}, ensure_ascii=False), timestamp),
        )
    result["status"] = "REVIEW_PENDING"
    return result


@app.post("/api/audits")
def create_audit(request: AuditRequest):
    return _save_audit(request.html, request.source)


def _parse_public_url(value: str):
    try:
        return resolve_public_url(value)
    except SecurityError as exc:
        raise HTTPException(403, str(exc)) from exc


@app.post("/api/audits/url")
async def audit_url(request: UrlRequest):
    original = str(request.url)
    scheme, host, port, ip = _parse_public_url(original)
    try:
        original_parts = urlsplit(original)
        # Connect to the already-vetted IP directly, but preserve the original
        # host for HTTP Host and verified TLS SNI/certificate hostname checks.
        pinned_netloc = f"[{ip}]" if ":" in ip else ip
        pinned_url = urlunsplit((scheme, f"{pinned_netloc}:{port}", original_parts.path or "/", original_parts.query, ""))
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(8.0, connect=4.0),
            trust_env=False,
            verify=True,
        ) as client:
            async with client.stream(
                "GET",
                pinned_url,
                headers={"Host": host if port == (443 if scheme == "https" else 80) else f"{host}:{port}", "User-Agent": "A11yGuard/1.0", "Accept": "text/html,application/xhtml+xml"},
                extensions={"sni_hostname": host.encode("idna").decode("ascii")},
                follow_redirects=False,
            ) as response:
                if response.is_redirect or 300 <= response.status_code < 400:
                    raise HTTPException(400, "不跟随公开 URL 重定向")
                if response.status_code >= 400:
                    raise HTTPException(400, "目标地址未直接返回页面")
                chunks = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > _MAX_FETCH_BYTES:
                        raise HTTPException(413, "页面超过 1 MB 限制")
                    chunks.append(chunk)
                raw = b"".join(chunks)
                encoding = response.encoding or "utf-8"
                try:
                    html = raw.decode(encoding, errors="replace")
                except LookupError:
                    html = raw.decode("utf-8", errors="replace")
    except HTTPException:
        raise
    except (httpx.HTTPError, OSError, UnicodeError) as exc:
        raise HTTPException(502, "公开 URL 抓取失败") from exc
    return _save_audit(html, f"url:{scheme}://{host}:{port}")


@app.get("/api/audits/{task_id}/stream")
async def audit_stream(task_id: str, last_event_header: str | None = Header(default=None, alias="Last-Event-ID")):
    with read_connection() as db:
        task = db.execute("SELECT id FROM audit_tasks WHERE id=?", (task_id,)).fetchone()
        if task is None:
            raise HTTPException(404, "审计任务不存在")
        try:
            last_event_id = int(last_event_header or 0)
        except ValueError as exc:
            raise HTTPException(400, "Last-Event-ID 必须为整数") from exc
        if last_event_id < 0:
            raise HTTPException(400, "Last-Event-ID 不能为负数")
        events = db.execute(
            "SELECT id,event,payload_json,created_at FROM event_logs WHERE task_id=? AND id>? AND event IN ('parse','rules','score','done') ORDER BY id",
            (task_id, last_event_id),
        ).fetchall()
    async def replay():
        for row in events:
            payload = json.loads(row["payload_json"])
            payload["task_id"] = task_id
            payload["created_at"] = row["created_at"]
            yield f"id: {row['id']}\nevent: {row['event']}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
            await asyncio.sleep(0)
    return StreamingResponse(replay(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/repairs")
def create_repair(request: RepairRequest):
    selected_task = None
    if request.task_id:
        with read_connection() as db:
            selected_task = db.execute("SELECT * FROM audit_tasks WHERE id=?", (request.task_id,)).fetchone()
        if selected_task is None:
            raise HTTPException(404, "审计任务不存在")
        if selected_task["html"] != request.html:
            raise HTTPException(422, "HTML 与指定审计任务不匹配")
        task_id = request.task_id
        with read_connection() as db:
            findings = [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM audit_findings WHERE task_id=? ORDER BY rowid", (task_id,)).fetchall()]
    else:
        result = _save_audit(request.html, "repair")
        task_id = result["task_id"]
        findings = result["findings"]
    if request.finding_ids:
        available = {finding["id"] for finding in findings}
        missing = set(request.finding_ids) - available
        if missing:
            raise HTTPException(422, "finding_ids 包含不属于该审计任务的问题")
        selected = [finding for finding in findings if finding["id"] in set(request.finding_ids)]
    else:
        selected = findings
    patch_id = str(uuid.uuid4())
    try:
        patch = generate_repair(request.html, selected, patch_id)
    except SecurityError as exc:
        raise HTTPException(403, str(exc)) from exc
    timestamp = now()
    with transaction() as db:
        db.execute(
            "INSERT INTO repair_patches(id,task_id,status,source,original_html,fixed_html,diff,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (patch_id, task_id, patch["status"], patch.get("source", "local_template"), request.html, patch["fixed_html"], patch["diff"], timestamp),
        )
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, "repair", json.dumps({"patch_id": patch_id, "status": patch["status"]}, ensure_ascii=False), timestamp),
        )
    patch["task_id"] = task_id
    return patch


@app.get("/api/repairs/{patch_id}/preview/{side}", response_class=Response,
         responses={200: {"content": {"text/html": {"schema": {"type": "string"}}}}})
def preview_repair(patch_id: str, side: Literal["before", "after"]):
    with read_connection() as db:
        patch = db.execute(
            "SELECT original_html,fixed_html FROM repair_patches WHERE id=?", (patch_id,)
        ).fetchone()
    if patch is None:
        raise HTTPException(404, "修复补丁不存在")
    html = patch["original_html" if side == "before" else "fixed_html"]
    return Response(
        content=_preview(html),
        media_type="text/html",
        headers={
            "Content-Security-Policy": CSP + "; sandbox; frame-ancestors 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/repairs/{patch_id}/review")
def review_repair(patch_id: str, request: ReviewRequest):
    timestamp = now()
    with transaction() as db:
        patch = db.execute("SELECT id,task_id,status FROM repair_patches WHERE id=?", (patch_id,)).fetchone()
        if patch is None:
            raise HTTPException(404, "修复补丁不存在")
        patch_state = patch["status"]
        # 非法跳转：DRAFT/RUNNING 状态的审计任务不能直接复核。
        audit = db.execute("SELECT status FROM audit_tasks WHERE id=?", (patch["task_id"],)).fetchone()
        if audit is None or audit["status"] in {"DRAFT", "RUNNING"}:
            raise HTTPException(409, "审计尚未完成，无法复核")
        if patch_state not in {"REVIEW_PENDING", "APPROVED"}:
            raise HTTPException(409, f"补丁当前状态 {patch_state} 不支持复核")
        target = "APPROVED" if request.approved else "REVIEW_PENDING"
        db.execute("UPDATE repair_patches SET status=? WHERE id=?", (target, patch_id))
        db.execute("UPDATE audit_tasks SET status=?,updated_at=? WHERE id=?", (target, timestamp, patch["task_id"]))
        db.execute(
            "INSERT INTO event_logs(task_id,event,payload_json,created_at) VALUES(?,?,?,?)",
            (patch["task_id"], "review", json.dumps({"patch_id": patch_id, "status": target}, ensure_ascii=False), timestamp),
        )
    return {"patch_id": patch_id, "task_id": patch["task_id"], "status": target, "reviewed_at": timestamp}


@app.post("/api/repairs/{patch_id}/export")
def export_repair(patch_id: str, request: ReviewRequest):
    with read_connection() as db:
        patch = db.execute("SELECT id,task_id,status,fixed_html FROM repair_patches WHERE id=?", (patch_id,)).fetchone()
    if patch is None:
        raise HTTPException(404, "修复补丁不存在")
    if patch["status"] != "APPROVED":
        raise HTTPException(422, "导出前必须完成人工复核")
    return Response(
        content=patch["fixed_html"],
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="a11yguard-{patch_id}.html"',
            "X-Patch-Id": patch_id,
            "X-Task-Id": patch["task_id"],
        },
    )


@app.get("/api/audits/{task_id}")
def get_audit(task_id: str):
    with read_connection() as db:
        row = db.execute("SELECT result_json,html,status FROM audit_tasks WHERE id=?", (task_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "审计任务不存在")
    payload = json.loads(row["result_json"]) if row["result_json"] else {"task_id": task_id}
    payload["html"] = row["html"]
    payload["status"] = row["status"]
    return JSONResponse(payload)


@app.get("/api/audits")
def list_audits(limit: int = Query(default=50, ge=1, le=200)):
    with read_connection() as db:
        rows = db.execute(
            "SELECT t.id,t.source,t.status,t.created_at,t.updated_at,COUNT(f.id) AS finding_count "
            "FROM audit_tasks AS t LEFT JOIN audit_findings AS f ON f.task_id=t.id "
            "GROUP BY t.id ORDER BY t.created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "task_id": row["id"],
            "source": row["source"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "finding_count": row["finding_count"],
        }
        for row in rows
    ]


@app.get("/")
def index():
    return FileResponse(_FRONTEND / "index.html", media_type="text/html")


@app.get("/app.js")
def app_js():
    return FileResponse(_FRONTEND / "app.js", media_type="text/javascript")


@app.get("/styles.css")
def styles_css():
    return FileResponse(_FRONTEND / "styles.css", media_type="text/css")


@app.get("/snapshots/{filename}")
def snapshot(filename: str):
    if Path(filename).name != filename or not filename.endswith(".html"):
        raise HTTPException(404, "快照不存在")
    target = _SNAPSHOTS / filename
    if not target.is_file():
        raise HTTPException(404, "快照不存在")
    return FileResponse(target, media_type="text/html")


@app.get("/api/snapshots")
def list_snapshots():
    if not _SNAPSHOTS.is_dir():
        return []
    return sorted(path.name for path in _SNAPSHOTS.glob("*.html") if path.is_file())
