import argparse
import base64
import fnmatch
import hashlib
import hmac
import inspect
import json
import mimetypes
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

from . import fleet, fleet_comfyui, fleet_execution, fleet_file_ops, fleet_security, fleet_transport, fleet_updates, gpu_scheduler
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response

try:
    from mcp.types import Icon
except ImportError:  # pragma: no cover
    Icon = None  # type: ignore[assignment]

try:
    import uvicorn
except ImportError:  # pragma: no cover
    uvicorn = None


SERVER_STARTED_AT = int(time.time())
SESSION_RESTART_GRACE_SEC = 15


def _load_dotenv(env_path: Path) -> None:
    """Load KEY=VALUE pairs from .env without overwriting existing OS env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


BASE_DIR = Path(os.environ.get("BUILDER_MCP_DIR", Path(__file__).resolve().parent)).resolve()
_load_dotenv(BASE_DIR / ".env")

HOST = (
    os.environ.get("BUILDER_MCP_HOST")
    or os.environ.get("MCP_HOST")
    or "127.0.0.1"
).strip() or "127.0.0.1"
PORT = int(
    os.environ.get("BUILDER_MCP_PORT")
    or os.environ.get("MCP_PORT")
    or "8000"
)

WORKSPACE_RAW = (
    os.environ.get("BUILDER_WORKSPACE_ROOT")
    or os.environ.get("MCP_WORKSPACE_ROOT")
    or str(BASE_DIR / "workspaces")
).strip()
WORKSPACE_PATH = Path(WORKSPACE_RAW)
WORKSPACE_ROOT = (WORKSPACE_PATH if WORKSPACE_PATH.is_absolute() else (BASE_DIR / WORKSPACE_PATH)).resolve()
WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)

EXTRA_ROOTS_RAW = os.environ.get("BUILDER_EXTRA_ALLOWED_ROOTS", "").strip()
STATIC_ALLOWED_ROOTS: list[Path] = [WORKSPACE_ROOT, BASE_DIR]
if EXTRA_ROOTS_RAW:
    for item in EXTRA_ROOTS_RAW.split(";"):
        p = item.strip()
        if p:
            resolved = Path(p).resolve()
            if resolved not in STATIC_ALLOWED_ROOTS:
                STATIC_ALLOWED_ROOTS.append(resolved)

AUDIT_LOG_RAW = os.environ.get("BUILDER_AUDIT_LOG_PATH", str(BASE_DIR / "logs" / "audit.jsonl")).strip()
AUDIT_LOG_PATH = (
    Path(AUDIT_LOG_RAW) if Path(AUDIT_LOG_RAW).is_absolute() else (BASE_DIR / AUDIT_LOG_RAW)
).resolve()

DB_RAW = os.environ.get("BUILDER_DB_PATH", str(BASE_DIR / "logs" / "builder_guard.db")).strip()
DB_PATH = (
    Path(DB_RAW) if Path(DB_RAW).is_absolute() else (BASE_DIR / DB_RAW)
).resolve()

APPROVALS_RAW = os.environ.get(
    "BUILDER_APPROVALS_PATH", str(BASE_DIR / "logs" / "approved_workspaces.json")
).strip()
APPROVALS_PATH = (
    Path(APPROVALS_RAW) if Path(APPROVALS_RAW).is_absolute() else (BASE_DIR / APPROVALS_RAW)
).resolve()

REQUIRE_WORKSPACE_APPROVAL = os.environ.get("BUILDER_REQUIRE_APPROVAL", "true").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
MAX_OUTPUT_BYTES = int(os.environ.get("BUILDER_MAX_OUTPUT_BYTES", "65536"))
COMMAND_TIMEOUT_SEC = int(os.environ.get("BUILDER_COMMAND_TIMEOUT_SEC", "180"))

SERVERS_CONFIG = BASE_DIR / "mcp-servers.json"

OAUTH_CLIENT_ID = os.environ.get("MCP_OAUTH_CLIENT_ID", "").strip()
OAUTH_CLIENT_SECRET = os.environ.get("MCP_OAUTH_CLIENT_SECRET", "").strip()
OAUTH_REDIRECT_URIS_ENV = os.environ.get("MCP_OAUTH_REDIRECT_URIS", "").strip()
SITE_URL = (
    os.environ.get("MCP_URL")
    or os.environ.get("MCP_PUBLIC_URL", "").replace("/mcp", "")
    or ""
).strip().rstrip("/")
ALLOWED_HOSTS_ENV = os.environ.get("MCP_ALLOWED_HOSTS", "").strip()

APP_NAME = os.environ.get("MCP_APP_NAME", "Robist-Remote-Builder").strip() or "Robist-Remote-Builder"
APP_SLUG = (
    os.environ.get("MCP_APP_SLUG", "").strip()
    or re.sub(r"[^a-z0-9-]+", "-", APP_NAME.lower()).strip("-")
    or "robist-remote-builder"
)
APP_DESCRIPTION = (
    os.environ.get(
        "MCP_APP_DESCRIPTION",
        "Sandboxed remote project builder, file, venv, and test runner MCP tools",
    ).strip()
)
APP_ICON_URL = os.environ.get("MCP_APP_ICON_URL", "").strip()
APP_ICON_PATH_RAW = os.environ.get("MCP_APP_ICON_PATH", "assets/robist-icon-256.png").strip()
APP_ICON_FILE = (
    Path(APP_ICON_PATH_RAW)
    if Path(APP_ICON_PATH_RAW).is_absolute()
    else (BASE_DIR / APP_ICON_PATH_RAW)
).resolve()

ICON_LINK_TAG = '<link rel="icon" type="image/png" sizes="128x128" href="/icon.png">'
OAUTH_ENABLED = bool(OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET)

DENY_PATTERNS = [
    r"\brm\s+-rf\s+/\b",
    r"\bformat\b",
    r"\bdiskpart\b",
    r"\bshutdown\b",
    r"\bInvoke-WebRequest\b.*\|.*\b(iex|Invoke-Expression)\b",
]

_STATE_LOCK = threading.Lock()
_DB_READY = False

# Ephemeral in-memory OAuth stores (for personal/local testing only)
_AUTH_CODES: dict[str, dict[str, Any]] = {}
_ACCESS_TOKENS: dict[str, dict[str, Any]] = {}
_REFRESH_TOKENS: dict[str, dict[str, Any]] = {}


def _connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _init_db_locked() -> None:
    global _DB_READY
    if _DB_READY and DB_PATH.exists():
        return
    with _connect_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS workspace_approvals (
                approval_id   TEXT PRIMARY KEY,
                rel_path      TEXT NOT NULL,
                resolved_path TEXT NOT NULL,
                session_id    TEXT NOT NULL DEFAULT '',
                allow_write   INTEGER NOT NULL DEFAULT 0,
                created_at    INTEGER NOT NULL,
                expires_at    INTEGER NOT NULL,
                revoked       INTEGER NOT NULL DEFAULT 0,
                revoked_at    INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_approvals_session
                ON workspace_approvals(session_id, revoked, expires_at);

            CREATE TABLE IF NOT EXISTS audit_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          INTEGER NOT NULL,
                tool        TEXT NOT NULL,
                decision    TEXT NOT NULL,
                target_path TEXT NOT NULL,
                approval_id TEXT NOT NULL DEFAULT '',
                session_id  TEXT NOT NULL DEFAULT '',
                detail      TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);

            CREATE TABLE IF NOT EXISTS guard_settings (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO guard_settings(key, value, updated_at)
            VALUES ('write_lock', '0', 0);

            CREATE TABLE IF NOT EXISTS oauth_tokens (
                token_hash  TEXT PRIMARY KEY,
                token_type  TEXT NOT NULL,
                client_id   TEXT NOT NULL,
                scope       TEXT NOT NULL DEFAULT 'mcp:access',
                expires_at  INTEGER NOT NULL,
                created_at  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_tokens_exp
                ON oauth_tokens(token_type, expires_at);

            CREATE TABLE IF NOT EXISTS mcp_session_registry (
                session_id        TEXT PRIMARY KEY,
                client_name       TEXT NOT NULL DEFAULT '',
                schema_hash       TEXT NOT NULL DEFAULT '',
                status            TEXT NOT NULL DEFAULT 'active',
                created_at        INTEGER NOT NULL,
                last_seen_at      INTEGER NOT NULL,
                invalidated_at    INTEGER,
                invalidate_reason TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_session_registry_seen
                ON mcp_session_registry(last_seen_at DESC);
            """
        )

        count = conn.execute("SELECT COUNT(*) AS c FROM workspace_approvals").fetchone()["c"]
        if count == 0 and APPROVALS_PATH.exists():
            try:
                legacy = json.loads(APPROVALS_PATH.read_text(encoding="utf-8"))
                if isinstance(legacy, dict):
                    conn.execute("BEGIN IMMEDIATE")
                    for aid, grant in legacy.items():
                        if not isinstance(grant, dict):
                            continue
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO workspace_approvals(
                                approval_id, rel_path, resolved_path, session_id,
                                allow_write, created_at, expires_at, revoked, revoked_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                str(grant.get("approval_id") or aid),
                                str(grant.get("rel_path") or ""),
                                str(grant.get("resolved_path") or grant.get("rel_path") or ""),
                                str(grant.get("session_id") or ""),
                                1 if grant.get("allow_write") else 0,
                                int(grant.get("created_at") or time.time()),
                                int(grant.get("expires_at") or time.time()),
                                1 if grant.get("revoked") else 0,
                                grant.get("revoked_at"),
                            ),
                        )
                    conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
    _DB_READY = True


def _ensure_db() -> None:
    with _STATE_LOCK:
        _init_db_locked()


def _is_write_locked() -> bool:
    _ensure_db()
    with _connect_db() as conn:
        row = conn.execute(
            "SELECT value FROM guard_settings WHERE key = 'write_lock'"
        ).fetchone()
        return bool(row and str(row["value"]).strip() in ("1", "true", "yes", "on"))


def _allowed_redirect_uris() -> set[str]:
    allowed = {
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-6e717bc0606ddad4bb72ae30",
    }
    if OAUTH_REDIRECT_URIS_ENV:
        for item in OAUTH_REDIRECT_URIS_ENV.split(","):
            uri = item.strip()
            if uri:
                allowed.add(uri)
    return allowed


@dataclass(frozen=True)
class _GitIgnoreRule:
    base_dir: Path
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool


class _GitIgnoreMatcher:
    """Evaluates .gitignore rules relative to their declaring directory."""

    def __init__(self, rules: list[_GitIgnoreRule] | None = None) -> None:
        self.rules: list[_GitIgnoreRule] = list(rules or [])

    def extend_from_dir(self, directory: Path) -> "_GitIgnoreMatcher":
        gitignore_file = directory / ".gitignore"
        if not gitignore_file.is_file():
            return self
        try:
            lines = gitignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return self

        new_rules = list(self.rules)
        for raw_line in lines:
            rule = self._parse_line(directory, raw_line)
            if rule is not None:
                new_rules.append(rule)
        return _GitIgnoreMatcher(new_rules)

    @staticmethod
    def _parse_line(base_dir: Path, raw_line: str) -> _GitIgnoreRule | None:
        line = raw_line.rstrip("\r\n")
        if not line or line.lstrip().startswith("#"):
            return None

        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        line = line.replace("\\ ", " ")
        if not line:
            return None

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        if not line:
            return None

        dir_only = line.endswith("/")
        if dir_only:
            line = line[:-1]
        if not line:
            return None

        anchored = line.startswith("/")
        if anchored:
            line = line[1:]
        if not line:
            return None

        return _GitIgnoreRule(
            base_dir=base_dir,
            pattern=line,
            negated=negated,
            dir_only=dir_only,
            anchored=anchored or ("/" in line),
        )

    @staticmethod
    def _match_pattern(pattern: str, candidate: str) -> bool:
        if "**" not in pattern:
            return fnmatch.fnmatchcase(candidate, pattern)
        parts = pattern.split("**")
        regex_parts: list[str] = ["^"]
        for i, part in enumerate(parts):
            escaped = fnmatch.translate(part)
            if escaped.endswith(r"\Z"):
                escaped = escaped[:-2]
            elif escaped.endswith("$"):
                escaped = escaped[:-1]
            regex_parts.append(escaped)
            if i < len(parts) - 1:
                regex_parts.append(".*")
        regex_parts.append("$")
        return re.match("".join(regex_parts), candidate) is not None

    def is_ignored(self, target: Path, is_dir: bool) -> bool:
        if target.name == ".git":
            return True

        ignored = False
        for rule in self.rules:
            try:
                rel = target.relative_to(rule.base_dir).as_posix()
            except ValueError:
                continue
            if not rel or rel == ".":
                continue

            if rule.dir_only and not is_dir:
                continue

            candidate = rel if rule.anchored else target.name
            if self._match_pattern(rule.pattern, candidate):
                ignored = not rule.negated
        return ignored


def _load_gitignore_matcher(start_dir: Path) -> _GitIgnoreMatcher:
    ancestors: list[Path] = []
    cur = start_dir
    stop_roots = set(STATIC_ALLOWED_ROOTS)
    while True:
        ancestors.append(cur)
        if cur in stop_roots or cur.parent == cur:
            break
        cur = cur.parent

    matcher = _GitIgnoreMatcher()
    for d in reversed(ancestors):
        matcher = matcher.extend_from_dir(d)
    return matcher


def _audit_log(
    tool: str,
    decision: str,
    target_path: str,
    approval_id: str = "",
    session_id: str = "",
    detail: str = "",
) -> None:
    ts = int(time.time())
    record = {
        "ts": ts,
        "tool": tool,
        "decision": decision,
        "target_path": target_path,
        "approval_id": approval_id,
        "session_id": session_id,
        "detail": detail,
    }
    try:
        _ensure_db()
        with _connect_db() as conn:
            conn.execute(
                """
                INSERT INTO audit_events(ts, tool, decision, target_path, approval_id, session_id, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, tool, decision, target_path, approval_id, session_id, detail),
            )
    except Exception:
        pass

    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _STATE_LOCK:
            with AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=True) + "\n")
    except OSError:
        pass


def _row_to_grant(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "approval_id": row["approval_id"],
        "rel_path": row["rel_path"],
        "resolved_path": row["resolved_path"],
        "session_id": row["session_id"],
        "allow_write": bool(row["allow_write"]),
        "created_at": int(row["created_at"]),
        "expires_at": int(row["expires_at"]),
        "revoked": bool(row["revoked"]),
        "revoked_at": row["revoked_at"],
    }


def _load_approvals() -> dict[str, dict[str, Any]]:
    _ensure_db()
    with _connect_db() as conn:
        rows = conn.execute("SELECT * FROM workspace_approvals ORDER BY created_at DESC").fetchall()
    return {r["approval_id"]: _row_to_grant(r) for r in rows}


def _get_session_approved_roots(approvals: dict[str, dict[str, Any]], session_id: str, now: int) -> list[Path]:
    sid = session_id.strip()
    if not sid:
        return []
    roots: list[Path] = []
    for grant in approvals.values():
        if grant.get("revoked") or int(grant.get("expires_at", 0)) <= now:
            continue
        if not hmac.compare_digest(str(grant.get("session_id", "")).strip(), sid):
            continue
        raw_root = str(grant.get("resolved_path") or grant.get("rel_path") or "").strip()
        if raw_root:
            p = Path(raw_root).resolve()
            if p not in roots:
                roots.append(p)
    return roots


def _resolve_candidate_path(path_input: str, session_roots: list[Path] | None = None) -> Path:
    clean = (path_input or "").strip()
    if not clean:
        raise ValueError("Path cannot be empty")
    candidate = Path(clean)
    if candidate.is_absolute():
        return candidate.resolve()

    base_candidate = (BASE_DIR / clean).resolve()
    if base_candidate.exists():
        return base_candidate

    if session_roots:
        for root in session_roots:
            if clean in (".", root.name):
                return root
            joined = (root / clean).resolve()
            if joined.exists():
                return joined

    ws_candidate = (WORKSPACE_ROOT / clean).resolve()
    return ws_candidate


def _is_under_roots(target: Path, roots: list[Path]) -> Path | None:
    for root in roots:
        if target == root or root in target.parents:
            return root
    return None


def _html_page(title: str, body_html: str) -> str:
    return (
        "<!doctype html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        f"<title>{title}</title>"
        f"{ICON_LINK_TAG}"
        "</head>"
        f"<body>{body_html}</body>"
        "</html>"
    )


def _inject_icon_link(html: str) -> str:
    if 'href="/icon.png"' in html:
        return html
    if re.search(r"<head[^>]*>", html, flags=re.IGNORECASE):
        return re.sub(
            r"(<head[^>]*>)",
            rf"\1{ICON_LINK_TAG}",
            html,
            count=1,
            flags=re.IGNORECASE,
        )
    return f"<head>{ICON_LINK_TAG}</head>{html}"


def _mime_from_target(target: str) -> str:
    clean = urlparse(target).path if "://" in target else target
    if clean.lower().endswith(".svg"):
        return "image/svg+xml"
    mime_type, _ = mimetypes.guess_type(clean)
    return mime_type or "image/png"


def _mcp_sdk_icons() -> list[Any]:
    if Icon is None or not APP_ICON_URL:
        return []
    mime_type = _mime_from_target(APP_ICON_URL)
    sizes = ["any"] if mime_type == "image/svg+xml" else ["256x256"]
    return [Icon(src=APP_ICON_URL, mimeType=mime_type, sizes=sizes)]


def _build_transport_security() -> TransportSecuritySettings:
    allowed_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    candidates: list[str] = []

    if SITE_URL:
        parsed = urlparse(SITE_URL)
        if parsed.hostname:
            candidates.append(parsed.hostname)
            if parsed.port:
                candidates.append(f"{parsed.hostname}:{parsed.port}")

    if ALLOWED_HOSTS_ENV:
        for item in ALLOWED_HOSTS_ENV.split(","):
            host = item.strip()
            if host:
                candidates.append(host)

    for host in candidates:
        if host not in allowed_hosts:
            allowed_hosts.append(host)

    allowed_origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    if SITE_URL and SITE_URL not in allowed_origins:
        allowed_origins.append(SITE_URL)

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _build_fastmcp() -> FastMCP:
    sdk_icons = _mcp_sdk_icons()
    kwargs: dict[str, Any] = {"transport_security": _build_transport_security()}
    sig = inspect.signature(FastMCP.__init__).parameters
    if "instructions" in sig and APP_DESCRIPTION:
        kwargs["instructions"] = APP_DESCRIPTION
    if "website_url" in sig and SITE_URL:
        kwargs["website_url"] = SITE_URL
    if "icons" in sig and sdk_icons:
        kwargs["icons"] = sdk_icons

    server = FastMCP(APP_NAME, **kwargs)
    low_level = getattr(server, "_mcp_server", None)
    if low_level is not None and sdk_icons and hasattr(low_level, "icons"):
        if not getattr(low_level, "icons", None):
            low_level.icons = sdk_icons
    return server


mcp = _build_fastmcp()


def _base_url(request: Request) -> str:
    if SITE_URL:
        return SITE_URL
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or str(request.base_url)
    )
    if host.startswith("http://") or host.startswith("https://"):
        return host.rstrip("/")
    return f"{proto}://{host}".rstrip("/")


def _icon_entries() -> list[dict[str, Any]]:
    if not APP_ICON_URL:
        return []
    mime_type = _mime_from_target(APP_ICON_URL)
    return [
        {
            "src": APP_ICON_URL,
            "type": mime_type,
            "mimeType": mime_type,
            "sizes": ["any"] if mime_type == "image/svg+xml" else ["256x256"],
        }
    ]


def _compute_tool_schema_hash() -> str:
    tool_manager = getattr(mcp, "_tool_manager", None)
    tools_obj = getattr(tool_manager, "_tools", None) if tool_manager is not None else None
    payload: list[dict[str, Any]] = []
    if isinstance(tools_obj, dict):
        for name in sorted(tools_obj.keys()):
            t = tools_obj[name]
            payload.append(
                {
                    "name": name,
                    "description": getattr(t, "description", "") or "",
                    "parameters": getattr(t, "parameters", None),
                }
            )
    serialized = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()[:16]


async def _emit_tools_list_changed() -> None:
    low_level = getattr(mcp, "_mcp_server", None)
    session_manager = getattr(mcp, "_session_manager", None)
    sessions = getattr(session_manager, "_sessions", None) if session_manager is not None else None
    if isinstance(sessions, dict):
        for sess in list(sessions.values()):
            send_notif = getattr(sess, "send_tool_list_changed", None)
            if callable(send_notif):
                try:
                    await send_notif()
                except Exception:
                    pass
    if low_level is not None and hasattr(low_level, "request_context"):
        try:
            ctx = low_level.request_context
            session = getattr(ctx, "session", None)
            if session is not None and hasattr(session, "send_tool_list_changed"):
                await session.send_tool_list_changed()
        except Exception:
            pass


def _schema_state_payload(base_url: str) -> dict[str, Any]:
    tool_manager = getattr(mcp, "_tool_manager", None)
    tools_obj = getattr(tool_manager, "_tools", None) if tool_manager is not None else {}
    tool_names = sorted(tools_obj.keys()) if isinstance(tools_obj, dict) else []
    schema_hash = _compute_tool_schema_hash()
    return {
        "schema_hash": schema_hash,
        "tool_count": len(tool_names),
        "tools": tool_names,
        "list_changed_notification": "notifications/tools/list_changed",
        "client_freeze_mitigation": "rebind_or_new_thread_required_when_client_locks_tools_list",
        "mcp_endpoint": f"{base_url}/mcp",
    }


def _mcp_card(base_url: str) -> dict[str, Any]:
    icons = _icon_entries()
    schema_hash = _compute_tool_schema_hash()
    card: dict[str, Any] = {
        "name": APP_SLUG,
        "title": APP_NAME,
        "description": APP_DESCRIPTION,
        "version": "1.6.0",
        "schema_hash": schema_hash,
        "capabilities": {
            "tools": {"listChanged": True},
        },
        "remotes": [{"type": "streamable-http", "url": f"{base_url}/mcp"}],
        "oauth": {
            "authorization_server": f"{base_url}/.well-known/oauth-authorization-server",
            "protected_resource": f"{base_url}/.well-known/oauth-protected-resource",
        },
    }
    if icons:
        card["icon"] = icons[0]["src"]
        card["icons"] = icons
    return card


def _verify_pkce(code_verifier: str, code_challenge: str, method: str) -> bool:
    if not code_challenge:
        return True
    if method in ("", "plain"):
        return hmac.compare_digest(code_verifier, code_challenge)
    if method == "S256":
        digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return hmac.compare_digest(computed, code_challenge)
    return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _prune_expired_oauth_locked(now: int) -> None:
    expired_codes = [k for k, v in _AUTH_CODES.items() if int(v.get("expires_at", 0)) <= now]
    for k in expired_codes:
        _AUTH_CODES.pop(k, None)
    expired_tokens = [k for k, v in _ACCESS_TOKENS.items() if int(v.get("expires_at", 0)) <= now]
    for k in expired_tokens:
        _ACCESS_TOKENS.pop(k, None)
    try:
        _init_db_locked()
        with _connect_db() as conn:
            conn.execute(
                "DELETE FROM oauth_tokens WHERE token_type = 'access' AND expires_at <= ?",
                (now,),
            )
    except Exception:
        pass


def _issue_token_pair(client_id: str, scope: str = "mcp:access") -> dict[str, Any]:
    now = int(time.time())
    access_token = secrets.token_urlsafe(32)
    refresh_token = secrets.token_urlsafe(32)
    expires_in = 3600
    access_expires_at = now + expires_in
    refresh_expires_at = now + 86400 * 30

    with _STATE_LOCK:
        _prune_expired_oauth_locked(now)
        _ACCESS_TOKENS[access_token] = {
            "client_id": client_id,
            "scope": scope,
            "expires_at": access_expires_at,
        }
        _REFRESH_TOKENS[refresh_token] = {
            "client_id": client_id,
            "scope": scope,
        }
        try:
            _init_db_locked()
            with _connect_db() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO oauth_tokens(
                        token_hash, token_type, client_id, scope, expires_at, created_at
                    ) VALUES (?, 'access', ?, ?, ?, ?)
                    """,
                    (_token_hash(access_token), client_id, scope, access_expires_at, now),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO oauth_tokens(
                        token_hash, token_type, client_id, scope, expires_at, created_at
                    ) VALUES (?, 'refresh', ?, ?, ?, ?)
                    """,
                    (_token_hash(refresh_token), client_id, scope, refresh_expires_at, now),
                )
        except Exception:
            pass
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": refresh_token,
        "scope": scope,
    }


def _is_valid_oauth_bearer(token: str) -> bool:
    now = int(time.time())
    with _STATE_LOCK:
        record = _ACCESS_TOKENS.get(token)
        if record:
            if int(record.get("expires_at", 0)) > now:
                return True
            _ACCESS_TOKENS.pop(token, None)
        try:
            _init_db_locked()
            with _connect_db() as conn:
                row = conn.execute(
                    """
                    SELECT client_id, scope, expires_at FROM oauth_tokens
                    WHERE token_hash = ? AND token_type = 'access' AND expires_at > ?
                    """,
                    (_token_hash(token), now),
                ).fetchone()
            if row:
                _ACCESS_TOKENS[token] = {
                    "client_id": row["client_id"],
                    "scope": row["scope"],
                    "expires_at": int(row["expires_at"]),
                }
                return True
        except Exception:
            pass
        return False


def _is_valid_refresh_token(refresh_token: str, client_id: str) -> dict[str, Any] | None:
    now = int(time.time())
    with _STATE_LOCK:
        record = _REFRESH_TOKENS.get(refresh_token)
        if record and record.get("client_id") == client_id:
            return record
        try:
            _init_db_locked()
            with _connect_db() as conn:
                row = conn.execute(
                    """
                    SELECT client_id, scope, expires_at FROM oauth_tokens
                    WHERE token_hash = ? AND token_type = 'refresh' AND expires_at > ?
                    """,
                    (_token_hash(refresh_token), now),
                ).fetchone()
            if row and row["client_id"] == client_id:
                rec = {"client_id": row["client_id"], "scope": row["scope"]}
                _REFRESH_TOKENS[refresh_token] = rec
                return rec
        except Exception:
            pass
        return None


def _record_mcp_session_seen(session_id: str, client_name: str = "") -> None:
    sid = (session_id or "").strip()
    if not sid:
        return
    now = int(time.time())
    schema_hash = _compute_tool_schema_hash()
    try:
        _ensure_db()
        with _connect_db() as conn:
            conn.execute(
                """
                INSERT INTO mcp_session_registry(
                    session_id, client_name, schema_hash, status, created_at, last_seen_at
                ) VALUES (?, ?, ?, 'active', ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    client_name = CASE WHEN excluded.client_name != '' THEN excluded.client_name ELSE mcp_session_registry.client_name END,
                    schema_hash = excluded.schema_hash,
                    status = 'active',
                    last_seen_at = excluded.last_seen_at
                """,
                (sid, client_name.strip(), schema_hash, now, now),
            )
    except Exception:
        pass


def _lookup_mcp_session(session_id: str) -> dict[str, Any] | None:
    sid = (session_id or "").strip()
    if not sid:
        return None
    try:
        _ensure_db()
        with _connect_db() as conn:
            row = conn.execute(
                "SELECT * FROM mcp_session_registry WHERE session_id = ?",
                (sid,),
            ).fetchone()
        if not row:
            return None
        return dict(row)
    except Exception:
        return None


def _mark_session_stale_on_restart(session_id: str, reason: str = "session_expired_server_restart") -> dict[str, Any] | None:
    sid = (session_id or "").strip()
    if not sid:
        return None
    now = int(time.time())
    prev = _lookup_mcp_session(sid)
    try:
        _ensure_db()
        with _connect_db() as conn:
            conn.execute(
                """
                UPDATE mcp_session_registry
                SET status = 'stale_restart',
                    invalidated_at = COALESCE(invalidated_at, ?),
                    invalidate_reason = ?
                WHERE session_id = ?
                """,
                (now, reason, sid),
            )
    except Exception:
        pass
    return prev


def _has_live_transport_session(session_id: str) -> bool:
    sid = (session_id or "").strip()
    if not sid:
        return False
    session_manager = getattr(mcp, "_session_manager", None)
    sessions = getattr(session_manager, "_sessions", None) if session_manager is not None else None
    if isinstance(sessions, dict):
        return sid in sessions
    return False


class HTMLIconHeadMiddleware(BaseHTTPMiddleware):
    """Ensures every text/html response includes the /icon.png link in <head>."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        content_type = response.headers.get("content-type", "")
        if "text/html" not in content_type.lower():
            return response

        body = b""
        async for chunk in response.body_iterator:
            body += chunk

        encoding = response.charset or "utf-8"
        updated_html = _inject_icon_link(body.decode(encoding, errors="replace"))
        headers = dict(response.headers)
        headers.pop("content-length", None)
        return Response(
            content=updated_html.encode(encoding),
            status_code=response.status_code,
            headers=headers,
            media_type="text/html",
        )


class MCPSessionRecoveryMiddleware(BaseHTTPMiddleware):
    """Tracks Mcp-Session-Id in SQLite and avoids false 409s during fresh handshakes."""

    async def dispatch(self, request: Request, call_next):
        if request.url.path != "/mcp":
            return await call_next(request)

        session_id = (request.headers.get("mcp-session-id") or "").strip()
        now = int(time.time())
        if session_id:
            if _has_live_transport_session(session_id):
                _record_mcp_session_seen(session_id)
            else:
                prev = _lookup_mcp_session(session_id)
                created_at = int(prev.get("created_at", 0)) if prev else 0
                within_grace = (now - created_at) < SESSION_RESTART_GRACE_SEC
                pre_restart = created_at > 0 and created_at < SERVER_STARTED_AT
                if prev is not None and request.method == "POST" and not within_grace and pre_restart:
                    _mark_session_stale_on_restart(session_id, "session_expired_server_restart")
                    _audit_log(
                        "mcp_session_recovery",
                        "session_expired",
                        "/mcp",
                        session_id=session_id,
                        detail=f"reauth_required prev_schema={prev.get('schema_hash', '')}",
                    )
                    base = _base_url(request)
                    return JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "error": {
                                "code": -32001,
                                "message": "MCP session expired due to server restart; user confirmation required to re-initialize.",
                                "data": {
                                    "code": "session_expired_restart",
                                    "session_id": session_id,
                                    "previous_session": {
                                        "client_name": prev.get("client_name", ""),
                                        "schema_hash": prev.get("schema_hash", ""),
                                        "last_seen_at": prev.get("last_seen_at"),
                                    },
                                    "current_schema_hash": _compute_tool_schema_hash(),
                                    "requires_user_permission": True,
                                    "recovery_steps": [
                                        "notify_user_session_expired_due_to_server_restart",
                                        "drop_cached_mcp_session_id",
                                        "run_initialize",
                                        "refresh_tools_list",
                                    ],
                                    "schema_endpoint": f"{base}/mcp/schema",
                                },
                            },
                        },
                        status_code=409,
                        headers={"X-MCP-Session-Recovery": "user_permission_required"},
                    )

        response = await call_next(request)
        resp_sid = (response.headers.get("mcp-session-id") or session_id).strip()
        if resp_sid:
            _record_mcp_session_seen(resp_sid)
        return response


class MCPAuthMiddleware(BaseHTTPMiddleware):
    """Allows discovery/health/favicon/OAuth routes and checks OAuth Bearer tokens on /mcp."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if (
            path == "/"
            or path == "/healthz"
            or path in ("/fleet/enroll", "/fleet/provision", "/fleet/relay/heartbeat")
            or path == "/favicon.ico"
            or path == "/icon.png"
            or path.startswith("/.well-known/")
            or path.startswith("/oauth/")
        ):
            return await call_next(request)

        if not OAUTH_ENABLED:
            return await call_next(request)

        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
            if _is_valid_oauth_bearer(token):
                return await call_next(request)

        base = _base_url(request)
        return JSONResponse(
            {"error": "Unauthorized"},
            status_code=401,
            headers={
                "WWW-Authenticate": (
                    f'Bearer realm="{APP_SLUG}", '
                    f'resource_metadata="{base}/.well-known/oauth-protected-resource"'
                )
            },
        )


def _require_approved_workspace(
    tool_name: str,
    path_input: str,
    approval_id: str = "",
    session_id: str = "",
    require_write: bool = False,
) -> tuple[Path, Path]:
    now = int(time.time())
    approvals = _load_approvals()

    if require_write and _is_write_locked():
        target = _resolve_candidate_path(path_input)
        _audit_log(tool_name, "denied_write_lock", str(target), approval_id, session_id, "write_lock=1")
        raise PermissionError("Write/execution operations are paused by the tray dashboard kill-switch.")

    if not REQUIRE_WORKSPACE_APPROVAL:
        target = _resolve_candidate_path(path_input)
        matched = _is_under_roots(target, STATIC_ALLOWED_ROOTS) or WORKSPACE_ROOT
        _audit_log(tool_name, "allowed_unrestricted", str(target), approval_id, session_id)
        return target, matched

    sid = session_id.strip()
    aid = approval_id.strip()
    session_roots = _get_session_approved_roots(approvals, sid, now)
    target = _resolve_candidate_path(path_input, session_roots=session_roots)

    if aid:
        grant = approvals.get(aid)
        if not grant:
            _audit_log(tool_name, "denied_unknown_approval", str(target), aid, sid)
            raise PermissionError(f"Unknown approval_id: {aid}")
        if grant.get("revoked"):
            _audit_log(tool_name, "denied_revoked", str(target), aid, sid)
            raise PermissionError(f"Approval has been revoked: {aid}")
        if int(grant.get("expires_at", 0)) <= now:
            _audit_log(tool_name, "denied_expired", str(target), aid, sid)
            raise PermissionError(f"Approval has expired: {aid}")
        expected_sid = str(grant.get("session_id", "")).strip()
        if expected_sid and sid and not hmac.compare_digest(expected_sid, sid):
            _audit_log(tool_name, "denied_session_mismatch", str(target), aid, sid)
            raise PermissionError("session_id does not match the approved workspace grant.")
        if require_write and not bool(grant.get("allow_write", False)):
            _audit_log(tool_name, "denied_read_only", str(target), aid, sid)
            raise PermissionError("This approval is read-only; re-approve with allow_write=True.")
        grant_root = Path(str(grant.get("resolved_path") or grant.get("rel_path") or "")).resolve()
        if target == grant_root or grant_root in target.parents:
            _audit_log(tool_name, "allowed_by_id", str(target), aid, sid)
            return target, grant_root
        _audit_log(tool_name, "denied_scope", str(target), aid, sid, f"root={grant_root}")
        raise PermissionError(f"Path '{path_input}' is outside approved workspace '{grant_root}'.")

    if sid:
        best_root: Path | None = None
        best_grant_id = ""
        for existing_id, grant in approvals.items():
            if grant.get("revoked") or int(grant.get("expires_at", 0)) <= now:
                continue
            if not hmac.compare_digest(str(grant.get("session_id", "")).strip(), sid):
                continue
            if require_write and not bool(grant.get("allow_write", False)):
                continue
            raw_root = str(grant.get("resolved_path") or grant.get("rel_path") or "").strip()
            if not raw_root:
                continue
            grant_root = Path(raw_root).resolve()
            if target == grant_root or grant_root in target.parents:
                if best_root is None or len(grant_root.parts) > len(best_root.parts):
                    best_root = grant_root
                    best_grant_id = existing_id
        if best_root is not None:
            _audit_log(tool_name, "allowed_session_reuse", str(target), best_grant_id, sid)
            return target, best_root

    _audit_log(tool_name, "denied_missing_approval", str(target), aid, sid)
    raise PermissionError(
        "Workspace not approved for this session. Call approve_workspace(rel_path=..., session_id=...) once."
    )


def _check_command(cmd: str) -> None:
    for pat in DENY_PATTERNS:
        if re.search(pat, cmd, flags=re.IGNORECASE):
            raise ValueError(f"Command blocked by denylist pattern: {pat}")


def _is_hidden(name: str) -> bool:
    return name.startswith(".")


def _is_safe_entry(entry: Path, allowed_roots: list[Path]) -> bool:
    if _is_hidden(entry.name):
        return False
    if entry.is_symlink():
        try:
            resolved = entry.resolve(strict=True)
        except OSError:
            return False
        if _is_under_roots(resolved, allowed_roots) is None:
            return False
    return True


def _cap_output(text: str) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= MAX_OUTPUT_BYTES:
        return text
    return encoded[-MAX_OUTPUT_BYTES:].decode("utf-8", errors="replace")


def _capture_windows_screenshot_ps(
    output_path: Path,
    capture_all_windows: bool,
    max_windows: int = 16,
) -> dict[str, Any]:
    if not sys.platform.startswith("win"):
        raise RuntimeError("Screenshot capture is only supported on Windows.")

    out_str = str(output_path).replace("'", "''")
    mode_flag = "$true" if capture_all_windows else "$false"
    max_win = max(1, min(int(max_windows), 64))

    ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public class WinCapture {{
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT {{
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }}

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int nIndex);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();

    public static bool TryGetExtendedFrameBounds(IntPtr hWnd, out RECT bounds) {{
        int hr = DwmGetWindowAttribute(hWnd, 9, out bounds, Marshal.SizeOf(typeof(RECT)));
        return hr == 0 && (bounds.Right - bounds.Left) > 20 && (bounds.Bottom - bounds.Top) > 20;
    }}

    public static List<IntPtr> GetVisibleWindows() {{
        var list = new List<IntPtr>();
        EnumWindows((hWnd, lParam) => {{
            if (IsWindowVisible(hWnd)) {{
                var sb = new StringBuilder(256);
                GetWindowText(hWnd, sb, sb.Capacity);
                if (sb.Length > 0) {{
                    RECT r;
                    if (GetWindowRect(hWnd, out r) && (r.Right - r.Left) > 20 && (r.Bottom - r.Top) > 20) {{
                        list.Add(hWnd);
                    }}
                }}
            }}
            return true;
        }}, IntPtr.Zero);
        return list;
    }}
}}
"@

$outPath = '{out_str}'
$captureAll = {mode_flag}
$maxWins = {max_win}
$outDir = Split-Path -Parent $outPath
if ($outDir -and -not (Test-Path $outDir)) {{
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}}

if (-not $captureAll) {{
    [void][WinCapture]::SetProcessDPIAware()
    $vx = [WinCapture]::GetSystemMetrics(76)
    $vy = [WinCapture]::GetSystemMetrics(77)
    $vw = [WinCapture]::GetSystemMetrics(78)
    $vh = [WinCapture]::GetSystemMetrics(79)
    if ($vw -gt 0 -and $vh -gt 0) {{
        $x = $vx; $y = $vy; $w = $vw; $h = $vh
    }} else {{
        $x = 0; $y = 0
        $w = [WinCapture]::GetSystemMetrics(0)
        $h = [WinCapture]::GetSystemMetrics(1)
    }}
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($x, $y, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    @{{ mode = 'desktop'; x = $x; y = $y; width = $w; height = $h; path = $outPath; window_count = 0; windows = @() }} | ConvertTo-Json -Compress
}} else {{
    $hwnds = [WinCapture]::GetVisibleWindows()
    $total = $hwnds.Count
    $take = [Math]::Min($total, $maxWins)
    $windowsMeta = @()
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($outPath)
    $dir = [System.IO.Path]::GetDirectoryName($outPath)
    $savedFiles = @()

    for ($i = 0; $i -lt $take; $i++) {{
        $hwnd = $hwnds[$i]
        $sb = New-Object System.Text.StringBuilder 256
        [void][WinCapture]::GetWindowText($hwnd, $sb, $sb.Capacity)
        $title = $sb.ToString()
        $rect = New-Object WinCapture+RECT
        $hasDwm = [WinCapture]::TryGetExtendedFrameBounds($hwnd, [ref]$rect)
        if (-not $hasDwm) {{ [void][WinCapture]::GetWindowRect($hwnd, [ref]$rect) }}
        $w = [Math]::Max(1, $rect.Right - $rect.Left)
        $h = [Math]::Max(1, $rect.Bottom - $rect.Top)
        $isMinimized = [WinCapture]::IsIconic($hwnd)
        $bmp = New-Object System.Drawing.Bitmap($w, $h)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $hdc = $g.GetHdc()
        $ok = $false
        if (-not $isMinimized) {{
            $ok = [WinCapture]::PrintWindow($hwnd, $hdc, 3)
            if (-not $ok) {{ $ok = [WinCapture]::PrintWindow($hwnd, $hdc, 2) }}
            if (-not $ok) {{ $ok = [WinCapture]::PrintWindow($hwnd, $hdc, 0) }}
        }}
        $g.ReleaseHdc($hdc)
        $g.Dispose()
        $winPath = Join-Path $dir ("{{0}}_win_{{1:D2}}.png" -f $stem, ($i + 1))
        $bmp.Save($winPath, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        $savedFiles += $winPath
        $windowsMeta += @{{ index = ($i + 1); title = $title; width = $w; height = $h; minimized = [bool]$isMinimized; bounds_source = ($(if ($hasDwm) {{ 'dwm' }} else {{ 'rect' }})); captured = [bool]$ok; path = $winPath }}
    }}
    @{{ mode = 'all_windows'; total_visible = $total; captured_count = $take; truncated = ($total -gt $take); files = $savedFiles; windows = $windowsMeta }} | ConvertTo-Json -Compress
}}
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SEC,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Screenshot capture failed: {_cap_output(proc.stderr or proc.stdout)}")
    raw_out = (proc.stdout or "").strip().splitlines()[-1] if (proc.stdout or "").strip() else "{}"
    return json.loads(raw_out, strict=False)


def _apply_unified_diff_to_lines(original_lines: list[str], diff_text: str) -> list[str]:
    lines = diff_text.splitlines()
    idx = 0
    while idx < len(lines) and (lines[idx].startswith("--- ") or lines[idx].startswith("+++ ")):
        idx += 1

    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    result: list[str] = []
    cursor = 0

    while idx < len(lines):
        header = lines[idx]
        match = hunk_re.match(header)
        if not match:
            idx += 1
            continue
        orig_start = max(0, int(match.group(1)) - 1)
        if orig_start < cursor:
            raise ValueError(f"Overlapping or unsorted hunk at line {match.group(1)}")
        result.extend(original_lines[cursor:orig_start])
        cursor = orig_start
        idx += 1

        while idx < len(lines) and not lines[idx].startswith("@@ "):
            dline = lines[idx]
            if dline.startswith("\\"):
                idx += 1
                continue
            if dline.startswith("-"):
                expected = dline[1:]
                if cursor >= len(original_lines) or original_lines[cursor] != expected:
                    raise ValueError(f"Diff context mismatch on removal at line {cursor + 1}")
                cursor += 1
            elif dline.startswith("+"):
                result.append(dline[1:])
            elif dline.startswith(" "):
                expected = dline[1:]
                if cursor >= len(original_lines) or original_lines[cursor] != expected:
                    raise ValueError(f"Diff context mismatch on context at line {cursor + 1}")
                result.append(original_lines[cursor])
                cursor += 1
            else:
                raise ValueError(f"Invalid unified diff line: {dline}")
            idx += 1

    result.extend(original_lines[cursor:])
    return result


@mcp.tool()
def list_nodes() -> list[dict[str, Any]]:
    """List registered fleet nodes. The main PC is always represented as a local worker."""
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    return fleet.list_nodes(DB_PATH)


@mcp.tool()
def get_node_info(node_id: str) -> dict[str, Any]:
    """Return identity, capabilities, hardware and policy metadata for one node."""
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    return fleet.get_node(DB_PATH, node_id)


@mcp.tool()
def request_fleet_device_key_rotation(node_id: str, confirmation: str) -> dict[str, Any]:
    """Start coordinated worker device-key rotation; requires confirmation='ROTATE'."""
    if confirmation != "ROTATE":
        raise ValueError("Device-key rotation requires confirmation='ROTATE'.")
    result = fleet_security.request_device_key_rotation(DB_PATH, node_id)
    _audit_log("request_fleet_device_key_rotation", "requested", node_id,
               detail=f"rotation_id={result['rotation_id']};expires_at={result['expires_at']}")
    return result


@mcp.tool()
def get_fleet_device_key_rotation_status(node_id: str) -> dict[str, Any]:
    """Return non-secret progress and recovery state for a worker key rotation."""
    return fleet_security.get_device_key_rotation_status(DB_PATH, node_id)


@mcp.tool()
def cancel_fleet_device_key_rotation(node_id: str, rotation_id: str, confirmation: str) -> dict[str, Any]:
    """Cancel an incomplete rotation while retaining the old active identity; requires confirmation='CANCEL'."""
    if confirmation != "CANCEL":
        raise ValueError("Cancelling device-key rotation requires confirmation='CANCEL'.")
    result = fleet_security.cancel_device_key_rotation(DB_PATH, node_id, rotation_id)
    _audit_log("cancel_fleet_device_key_rotation", "cancelled", node_id,
               detail=f"rotation_id={rotation_id}")
    return result


@mcp.tool()
def revoke_fleet_node(node_id: str, confirmation: str) -> dict[str, Any]:
    """Permanently revoke a secondary worker and cancel its grants, queued jobs and GPU reservations.

    Set confirmation to the exact string REVOKE to acknowledge this destructive action.
    The main coordinator cannot be revoked.
    """
    if confirmation != "REVOKE":
        raise ValueError("Node revocation requires confirmation='REVOKE'.")
    result = fleet_security.revoke_node(DB_PATH, node_id)
    _audit_log(
        "revoke_fleet_node", "revoked", node_id,
        detail=(
            f"file_jobs={result['cancelled_file_jobs']};"
            f"execution_jobs={result['cancelled_execution_jobs']};"
            f"comfyui_jobs={result['cancelled_comfyui_jobs']};"
            f"reservations={result['released_gpu_reservations']}"
        ),
    )
    return result


@mcp.tool()
def uninstall_fleet_node(node_id: str, confirmation: str) -> dict[str, Any]:
    """Revoke a worker and command it to uninstall on its next authenticated heartbeat.

    This permanently revokes the node before delivery. Set confirmation to the exact
    string UNINSTALL. Offline workers remain revoked and receive the command when they reconnect.
    """
    if confirmation != "UNINSTALL":
        raise ValueError("Remote uninstall requires confirmation='UNINSTALL'.")
    result = fleet_security.request_remote_uninstall(DB_PATH, node_id)
    _audit_log(
        "uninstall_fleet_node", "queued", node_id,
        detail=f"request_id={result['request_id']};delivery={result['delivery']}",
    )
    return result


@mcp.tool()
def publish_fleet_agent_update(
    version: str,
    package_url: str,
    package_sha256: str,
    package_size_bytes: int,
    target_node_ids: list[str],
    session_id: str,
    release_notes: str = "",
) -> dict[str, Any]:
    """Publish a coordinator-signed agent update manifest for an explicit staged set of worker nodes.

    The ZIP at package_url must contain exactly RobistNodeAgent.exe. The package is
    verified by signed SHA-256 and size on every worker before it is staged.
    """
    result = fleet_updates.publish_release(
        DB_PATH, BASE_DIR / "logs" / "fleet_identity",
        version=version, package_url=package_url, package_sha256=package_sha256,
        package_size_bytes=package_size_bytes, target_node_ids=target_node_ids,
        session_id=session_id, release_notes=release_notes,
    )
    _audit_log(
        "publish_fleet_agent_update", "published", result["release_id"],
        session_id=session_id,
        detail=f"version={version};targets={len(result['target_node_ids'])};sha256={package_sha256}",
    )
    return result


@mcp.tool()
def revoke_fleet_agent_update(release_id: str, session_id: str, confirmation: str) -> dict[str, Any]:
    """Revoke an agent update release; requires confirmation='REVOKE'."""
    if confirmation != "REVOKE":
        raise ValueError("Update release revocation requires confirmation='REVOKE'.")
    result = fleet_updates.revoke_release(DB_PATH, release_id)
    _audit_log("revoke_fleet_agent_update", "revoked", release_id, session_id=session_id)
    return result


@mcp.tool()
def get_fleet_telemetry(node_id: str = "") -> dict[str, Any]:
    """Read signed, coordinator-validated hardware and health telemetry for one node or the fleet."""
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    return fleet.get_fleet_telemetry(DB_PATH, node_id.strip() or None)


@mcp.tool()
def select_gpu_node(
    min_free_vram_mib: float = 0,
    gpu_name: str = "",
    node_id: str = "",
    max_utilization_percent: float = 95,
    max_temperature_c: float = 85,
) -> dict[str, Any]:
    """Select an online trusted GPU worker using fresh VRAM, utilization and temperature telemetry.

    This is a read-only scheduling recommendation. It does not submit a ComfyUI
    workflow or reserve GPU capacity.
    """
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    return gpu_scheduler.select_gpu_node(
        DB_PATH,
        min_free_vram_mib=min_free_vram_mib,
        gpu_name=gpu_name,
        node_id=node_id,
        max_utilization_percent=max_utilization_percent,
        max_temperature_c=max_temperature_c,
    )


@mcp.tool()
def reserve_gpu_node(
    session_id: str, requested_vram_mib: float,
    min_free_vram_mib: float = 0, gpu_name: str = "", node_id: str = "",
    max_utilization_percent: float = 95, max_temperature_c: float = 85,
    ttl_seconds: int = 900,
) -> dict[str, Any]:
    """Atomically reserve VRAM on a fresh, online, trusted GPU; reservation expires automatically."""
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    result = gpu_scheduler.reserve_gpu_node(
        DB_PATH, session_id=session_id, requested_vram_mib=requested_vram_mib,
        min_free_vram_mib=min_free_vram_mib, gpu_name=gpu_name, node_id=node_id,
        max_utilization_percent=max_utilization_percent,
        max_temperature_c=max_temperature_c, ttl_seconds=ttl_seconds,
    )
    _audit_log("reserve_gpu_node", "reserved", result["reservation_id"], session_id=session_id,
               detail=f"node_id={result['node_id']} gpu_index={result['gpu_index']} vram_mib={requested_vram_mib}")
    return result


@mcp.tool()
def release_gpu_reservation(reservation_id: str, session_id: str) -> dict[str, Any]:
    """Release a GPU VRAM reservation owned by this MCP session."""
    result = gpu_scheduler.release_gpu_reservation(DB_PATH, reservation_id, session_id)
    _audit_log("release_gpu_reservation", "released", reservation_id, session_id=session_id)
    return result


@mcp.tool()
def list_gpu_reservations(session_id: str) -> list[dict[str, Any]]:
    """List GPU capacity reservations owned by this MCP session."""
    if not session_id.strip():
        raise ValueError("session_id is required.")
    return gpu_scheduler.list_gpu_reservations(DB_PATH, session_id)


@mcp.tool()
def node_health_check(node_id: str) -> dict[str, Any]:
    """Check local health or report remote worker health from fresh signed telemetry."""
    fleet.ensure_local_node(DB_PATH, BASE_DIR)
    node = fleet.get_node(DB_PATH, node_id)
    if node["node_type"] != "main":
        snapshot = fleet.get_fleet_telemetry(DB_PATH, node_id)["nodes"][0]
        telemetry = snapshot["telemetry"]
        fresh = snapshot["fresh"]
        return {
            "ok": bool(node["status"] == "online" and fresh),
            "node_id": node_id,
            "nickname": node["nickname"],
            "hostname": node["hostname"],
            "status": node["status"],
            "connection_path": node["connection_path"],
            "telemetry_fresh": fresh,
            "telemetry_age_seconds": snapshot["telemetry_age_seconds"],
            "checks": {
                "authenticated_connection": node["status"] == "online",
                "telemetry_fresh": fresh,
                "cpu_reported": bool(telemetry.get("cpu")),
                "memory_reported": bool(telemetry.get("memory")),
                "gpu_detected": bool(telemetry.get("gpu")),
            },
            "telemetry": telemetry,
            "note": "Remote health is based on the latest worker-signed telemetry snapshot; no remote commands are executed.",
        }
    return fleet.local_health_check(DB_PATH, WORKSPACE_ROOT)


@mcp.tool()
def grant_remote_workspace(node_id: str, local_rel_path: str, remote_root: str,
                           approval_id: str, session_id: str, allow_write: bool = False,
                           ttl_seconds: int = 86400) -> dict[str, Any]:
    """Grant a worker a mapped remote folder, backed by a live local workspace approval."""
    if allow_write and _is_write_locked():
        raise PermissionError("The global write lock is enabled.")
    _target, approved_root = _require_approved_workspace(
        "grant_remote_workspace", local_rel_path, approval_id, session_id, require_write=allow_write
    )
    grant = fleet_file_ops.create_grant(
        DB_PATH, node_id=node_id, remote_root=remote_root, local_root=str(approved_root),
        local_approval_id=approval_id, session_id=session_id, allow_write=allow_write,
        ttl_seconds=ttl_seconds,
    )
    _audit_log("grant_remote_workspace", "granted", remote_root, approval_id, session_id)
    return grant


def _run_remote_file_operation(tool_name: str, node_id: str, grant_id: str, session_id: str,
                              operation: str, args: dict[str, Any], wait_seconds: int = 45) -> dict[str, Any]:
    grant = fleet_file_ops.get_grant(DB_PATH, grant_id, session_id)
    is_write = operation in fleet_file_ops.WRITE_OPERATIONS
    if is_write and _is_write_locked():
        raise PermissionError("Remote writes are paused by the global write-lock kill switch.")
    _require_approved_workspace(
        tool_name, str(grant["local_root"]), str(grant["local_approval_id"]),
        session_id, require_write=is_write,
    )
    job = fleet_file_ops.enqueue_job(
        DB_PATH, node_id=node_id, grant_id=grant_id, session_id=session_id,
        operation=operation, args=args, write_locked=_is_write_locked(),
    )
    _audit_log(tool_name, "queued", grant["remote_root"], grant["local_approval_id"], session_id,
               f"node_id={node_id} job_id={job['job_id']} operation={operation}")
    result = fleet_file_ops.wait_for_job(DB_PATH, job["job_id"], session_id, wait_seconds)
    _audit_log(tool_name, result["status"], grant["remote_root"], grant["local_approval_id"], session_id,
               f"node_id={node_id} job_id={job['job_id']}")
    return result


@mcp.tool()
def remote_file_tree(node_id: str, grant_id: str, session_id: str, rel_path: str = ".",
                     max_depth: int = 4, max_entries: int = 200, wait_seconds: int = 45) -> dict[str, Any]:
    """List a bounded tree beneath an explicitly granted worker workspace."""
    return _run_remote_file_operation(
        "remote_file_tree", node_id, grant_id, session_id, "tree",
        {"relative_path": rel_path, "max_depth": max_depth, "max_entries": max_entries}, wait_seconds
    )


@mcp.tool()
def remote_file_search(node_id: str, grant_id: str, session_id: str, rel_path: str, query: str,
                       mode: str = "content", max_results: int = 100, wait_seconds: int = 45) -> dict[str, Any]:
    """Search names or UTF-8 text beneath an explicitly granted worker workspace."""
    return _run_remote_file_operation(
        "remote_file_search", node_id, grant_id, session_id, "search",
        {"relative_path": rel_path, "query": query, "mode": mode, "max_results": max_results}, wait_seconds
    )


@mcp.tool()
def remote_file_read(node_id: str, grant_id: str, session_id: str, rel_path: str,
                     wait_seconds: int = 45) -> dict[str, Any]:
    """Read one bounded UTF-8 file from an explicitly granted worker workspace."""
    return _run_remote_file_operation(
        "remote_file_read", node_id, grant_id, session_id, "read", {"relative_path": rel_path}, wait_seconds
    )


@mcp.tool()
def remote_file_write(node_id: str, grant_id: str, session_id: str, rel_path: str, content: str,
                      wait_seconds: int = 45) -> dict[str, Any]:
    """Write one file under a write-enabled grant and unlocked main kill switch."""
    return _run_remote_file_operation(
        "remote_file_write", node_id, grant_id, session_id, "write",
        {"relative_path": rel_path, "content": content}, wait_seconds
    )


@mcp.tool()
def remote_file_edit(node_id: str, grant_id: str, session_id: str, rel_path: str,
                     old_text: str, new_text: str, wait_seconds: int = 45) -> dict[str, Any]:
    """Apply an exact text edit on an explicitly granted worker workspace."""
    return _run_remote_file_operation(
        "remote_file_edit", node_id, grant_id, session_id, "edit",
        {"relative_path": rel_path, "old_text": old_text, "new_text": new_text}, wait_seconds
    )


@mcp.tool()
def remote_file_diff(node_id: str, grant_id: str, session_id: str, rel_path: str,
                     proposed_content: str, wait_seconds: int = 45) -> dict[str, Any]:
    """Return a read-only unified diff for a worker file without applying it."""
    return _run_remote_file_operation(
        "remote_file_diff", node_id, grant_id, session_id, "diff",
        {"relative_path": rel_path, "proposed_content": proposed_content}, wait_seconds
    )


@mcp.tool()
def list_remote_workspace_grants(session_id: str) -> list[dict[str, Any]]:
    """List remote workspace grants owned by this MCP session."""
    if not session_id.strip():
        raise ValueError("session_id is required.")
    fleet_file_ops.ensure_schema(DB_PATH)
    with fleet_security._db(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT grant_id,node_id,remote_root,local_root,local_approval_id,allow_write,created_at,expires_at,revoked_at FROM fleet_remote_workspace_grants WHERE session_id=? ORDER BY created_at DESC",
            (session_id,),
        ).fetchall()
    return [dict(row) for row in rows]


@mcp.tool()
def revoke_remote_workspace(grant_id: str, session_id: str) -> dict[str, Any]:
    """Revoke a remote workspace grant and cancel outstanding jobs."""
    result = fleet_file_ops.revoke_grant(DB_PATH, grant_id, session_id)
    _audit_log("revoke_remote_workspace", "revoked", grant_id, session_id=session_id)
    return result


@mcp.tool()
def grant_remote_execution(
    node_id: str, local_rel_path: str, remote_root: str, approval_id: str,
    session_id: str, allowed_executables: list[str], allow_write: bool = False,
    max_timeout_seconds: int = 180, ttl_seconds: int = 3600,
) -> dict[str, Any]:
    """Create a separate execution grant with an exact worker executable allowlist."""
    if allow_write and _is_write_locked():
        raise PermissionError("The global write lock is enabled.")
    _target, approved_root = _require_approved_workspace(
        "grant_remote_execution", local_rel_path, approval_id, session_id, require_write=allow_write
    )
    grant = fleet_execution.create_grant(
        DB_PATH, node_id=node_id, remote_root=remote_root, local_root=str(approved_root),
        local_approval_id=approval_id, session_id=session_id,
        allowed_executables=allowed_executables, allow_write=allow_write,
        max_timeout_seconds=max_timeout_seconds, ttl_seconds=ttl_seconds,
    )
    _audit_log("grant_remote_execution", "granted", remote_root, approval_id, session_id,
               f"node_id={node_id} grant_id={grant['grant_id']} allow_write={int(allow_write)}")
    return grant


@mcp.tool()
def remote_execute(
    node_id: str, grant_id: str, session_id: str, executable: str,
    argv: list[str], timeout_seconds: int = 180, wait_seconds: int = 45,
) -> dict[str, Any]:
    """Run one allowlisted executable in a no-network AppContainer under an execution grant."""
    grant = fleet_execution.get_grant(DB_PATH, grant_id, session_id)
    if grant["node_id"] != node_id:
        raise PermissionError("Execution grant belongs to a different worker.")
    if grant["allow_write"] and _is_write_locked():
        raise PermissionError("Remote execution writes are paused by the global write-lock kill switch.")
    _require_approved_workspace(
        "remote_execute", str(grant["local_root"]), str(grant["local_approval_id"]),
        session_id, require_write=bool(grant["allow_write"]),
    )
    job = fleet_execution.enqueue_job(
        DB_PATH, node_id=node_id, grant_id=grant_id, session_id=session_id,
        executable=executable, argv=argv, timeout_seconds=timeout_seconds,
        write_locked=_is_write_locked(),
    )
    _audit_log("remote_execute", "queued", grant["remote_root"], grant["local_approval_id"], session_id,
               f"node_id={node_id} job_id={job['job_id']} executable={Path(executable).name}")
    result = fleet_execution.wait_for_job(DB_PATH, job["job_id"], session_id, wait_seconds)
    _audit_log("remote_execute", result["status"], grant["remote_root"], grant["local_approval_id"], session_id,
               f"node_id={node_id} job_id={job['job_id']}")
    return result


@mcp.tool()
def get_remote_execution_job(job_id: str, session_id: str) -> dict[str, Any]:
    """Get the status and bounded output of an execution job owned by this MCP session."""
    return fleet_execution.get_job(DB_PATH, job_id, session_id)


@mcp.tool()
def cancel_remote_execution(job_id: str, session_id: str) -> dict[str, Any]:
    """Cancel a queued or running execution job on its explicitly targeted worker."""
    result = fleet_execution.cancel_job(DB_PATH, job_id, session_id)
    _audit_log("cancel_remote_execution", result["status"], job_id, session_id=session_id)
    return result


@mcp.tool()
def list_remote_execution_grants(session_id: str) -> list[dict[str, Any]]:
    """List remote execution grants owned by this MCP session."""
    if not session_id.strip():
        raise ValueError("session_id is required.")
    fleet_execution.ensure_schema(DB_PATH)
    with fleet_security._db(DB_PATH) as conn:
        rows = conn.execute(
            """SELECT grant_id,node_id,remote_root,local_root,local_approval_id,
                      allowed_executables_json,allow_write,max_timeout_seconds,
                      created_at,expires_at,revoked_at
               FROM fleet_remote_execution_grants WHERE session_id=? ORDER BY created_at DESC""",
            (session_id,),
        ).fetchall()
    return [
        {**dict(row), "allowed_executables": json.loads(row["allowed_executables_json"])}
        for row in rows
    ]


@mcp.tool()
def revoke_remote_execution(grant_id: str, session_id: str) -> dict[str, Any]:
    """Revoke an execution grant and cancel its outstanding jobs."""
    result = fleet_execution.revoke_grant(DB_PATH, grant_id, session_id)
    _audit_log("revoke_remote_execution", "revoked", grant_id, session_id=session_id)
    return result


@mcp.tool()
def register_comfyui_workflow_template(
    name: str, workflow: dict[str, Any], bindings: dict[str, Any],
    approval_id: str, session_id: str,
) -> dict[str, Any]:
    """Register a reviewed ComfyUI API workflow using only the built-in safe node allowlist and declared parameter bindings."""
    result = fleet_comfyui.register_template(
        DB_PATH, session_id=session_id, approval_id=approval_id,
        name=name, workflow=workflow, bindings=bindings,
    )
    _audit_log("register_comfyui_workflow_template", "registered", result["template_id"],
               approval_id=approval_id, session_id=session_id)
    return result


@mcp.tool()
def list_comfyui_workflow_templates(session_id: str) -> list[dict[str, Any]]:
    """List approved ComfyUI workflow templates owned by this MCP session."""
    if not session_id.strip():
        raise ValueError("session_id is required.")
    return fleet_comfyui.list_templates(DB_PATH, session_id)


@mcp.tool()
def revoke_comfyui_workflow_template(template_id: str, session_id: str) -> dict[str, Any]:
    """Revoke a workflow template and prevent queued workloads from dispatching."""
    result = fleet_comfyui.revoke_template(DB_PATH, template_id, session_id)
    _audit_log("revoke_comfyui_workflow_template", "revoked", template_id, session_id=session_id)
    return result


@mcp.tool()
def submit_comfyui_workflow(
    node_id: str, template_id: str, reservation_id: str, session_id: str,
    parameters: dict[str, Any], timeout_seconds: int = 900, wait_seconds: int = 5,
) -> dict[str, Any]:
    """Queue a signed ComfyUI workflow on the reserved GPU node; only template-declared inputs can vary."""
    job = fleet_comfyui.enqueue_job(
        DB_PATH, node_id=node_id, template_id=template_id, session_id=session_id,
        reservation_id=reservation_id, parameters=parameters, timeout_seconds=timeout_seconds,
    )
    _audit_log("submit_comfyui_workflow", "queued", job["job_id"], session_id=session_id,
               detail=f"node_id={node_id} template_id={template_id} reservation_id={reservation_id}")
    wait = max(0, min(int(wait_seconds), 90))
    return fleet_comfyui.wait_for_job(DB_PATH, job["job_id"], session_id, wait) if wait else job


@mcp.tool()
def get_comfyui_job(job_id: str, session_id: str) -> dict[str, Any]:
    """Get ComfyUI job status, signed progress and bounded image artifacts for this MCP session."""
    return fleet_comfyui.get_job(DB_PATH, job_id, session_id)


@mcp.tool()
def cancel_comfyui_job(job_id: str, session_id: str) -> dict[str, Any]:
    """Cancel a queued or running ComfyUI job on its explicitly targeted GPU worker."""
    result = fleet_comfyui.cancel_job(DB_PATH, job_id, session_id)
    _audit_log("cancel_comfyui_job", result["status"], job_id, session_id=session_id)
    return result


@mcp.tool()
def session_info() -> dict[str, Any]:
    schema_info = _schema_state_payload(SITE_URL or f"http://{HOST}:{PORT}")
    return {
        "status": "ok",
        "service": "remote-builder-mcp",
        "app_name": APP_NAME,
        "version": "1.6.1",
        "schema_hash": schema_info["schema_hash"],
        "tool_count": schema_info["tool_count"],
        "write_lock": _is_write_locked(),
        "db_path": str(DB_PATH),
    }


@mcp.tool()
def approve_workspace(
    rel_path: str,
    session_id: str = "",
    allow_write: bool = False,
    ttl_seconds: int = 86400,
    create_if_missing: bool = False,
) -> dict[str, Any]:
    clean = (rel_path or "").strip()
    if not clean:
        raise ValueError("Provide a workspace directory path.")
    target = _resolve_candidate_path(clean)
    if target == WORKSPACE_ROOT:
        raise ValueError("Specify an explicit project folder rather than bare workspaces root.")
    existed = target.exists()
    if not existed and create_if_missing:
        target.mkdir(parents=True, exist_ok=True)
        existed = True
    sid = session_id.strip()
    ttl = max(60, min(int(ttl_seconds), 604800))
    now = int(time.time())
    resolved_str = str(target)
    write_flag = 1 if allow_write else 0

    _ensure_db()
    with _connect_db() as conn:
        row = conn.execute(
            """
            SELECT * FROM workspace_approvals
            WHERE revoked = 0 AND expires_at > ? AND resolved_path = ? AND session_id = ? AND allow_write = ?
            ORDER BY created_at DESC LIMIT 1
            """,
            (now, resolved_str, sid, write_flag),
        ).fetchone()
        if row:
            reused = _row_to_grant(row)
            reused["reused"] = True
            reused["exists"] = target.exists()
            _audit_log("approve_workspace", "reused", resolved_str, row["approval_id"], sid)
            return reused
        approval_id = f"apr_{secrets.token_urlsafe(12)}"
        expires_at = now + ttl
        conn.execute(
            """
            INSERT INTO workspace_approvals(
                approval_id, rel_path, resolved_path, session_id,
                allow_write, created_at, expires_at, revoked, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL)
            """,
            (approval_id, clean, resolved_str, sid, write_flag, now, expires_at),
        )
    grant = {
        "approval_id": approval_id,
        "rel_path": clean,
        "resolved_path": resolved_str,
        "session_id": sid,
        "allow_write": bool(allow_write),
        "created_at": now,
        "expires_at": expires_at,
        "revoked": False,
        "revoked_at": None,
        "reused": False,
        "exists": existed,
    }
    _audit_log("approve_workspace", "granted", resolved_str, approval_id, sid)
    return grant


@mcp.tool()
def list_workspace_approvals() -> list[dict[str, Any]]:
    now = int(time.time())
    approvals = _load_approvals()
    out: list[dict[str, Any]] = []
    for aid, grant in approvals.items():
        item = dict(grant)
        item["approval_id"] = aid
        item["expired"] = int(grant.get("expires_at", 0)) <= now
        out.append(item)
    return out


@mcp.tool()
def revoke_workspace_approval(approval_id: str) -> dict[str, Any]:
    aid = approval_id.strip()
    _ensure_db()
    now = int(time.time())
    with _connect_db() as conn:
        row = conn.execute("SELECT resolved_path FROM workspace_approvals WHERE approval_id = ?", (aid,)).fetchone()
        if not row:
            raise KeyError(f"Unknown approval_id: {aid}")
        conn.execute("UPDATE workspace_approvals SET revoked = 1, revoked_at = ? WHERE approval_id = ?", (now, aid))
        resolved_path = row["resolved_path"]
    _audit_log("revoke_workspace_approval", "revoked", resolved_path, aid)
    return {"approval_id": aid, "revoked": True}


@mcp.tool()
def make_tree(
    rel_path: str,
    approval_id: str = "",
    session_id: str = "",
    max_depth: int = 4,
    max_entries: int = 500,
) -> dict[str, Any]:
    if max_depth < 0:
        raise ValueError("max_depth must be >= 0")
    if max_entries < 1:
        raise ValueError("max_entries must be >= 1")
    root, approved_root = _require_approved_workspace("make_tree", rel_path, approval_id, session_id, require_write=False)
    rel_label = "." if root == approved_root else str(root.relative_to(approved_root))
    if not root.exists():
        return {"root": rel_label, "resolved_path": str(root), "approved_root": str(approved_root), "exists": False, "tree": "", "directories": 0, "files": 0, "truncated": False}
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {rel_path}")
    allowed_for_walk = STATIC_ALLOWED_ROOTS + [approved_root]
    root_matcher = _load_gitignore_matcher(root)
    lines: list[str] = [f"{root}/"]
    dir_count = 0
    file_count = 0
    truncated = False

    def _walk(current: Path, prefix: str, depth: int, matcher: _GitIgnoreMatcher) -> None:
        nonlocal dir_count, file_count, truncated
        if depth >= max_depth or truncated:
            return
        try:
            children = [p for p in current.iterdir() if _is_safe_entry(p, allowed_for_walk) and not matcher.is_ignored(p, is_dir=p.is_dir())]
        except OSError:
            return
        children.sort(key=lambda p: (not p.is_dir(), p.name.lower()))
        for idx, child in enumerate(children):
            if dir_count + file_count >= max_entries:
                truncated = True
                return
            is_last = idx == len(children) - 1
            connector = "└── " if is_last else "├── "
            next_prefix = prefix + ("    " if is_last else "│   ")
            if child.is_dir():
                dir_count += 1
                lines.append(f"{prefix}{connector}{child.name}/")
                _walk(child, next_prefix, depth + 1, matcher.extend_from_dir(child))
            else:
                file_count += 1
                lines.append(f"{prefix}{connector}{child.name}")

    _walk(root, "", 0, root_matcher)
    return {"root": rel_label, "resolved_path": str(root), "approved_root": str(approved_root), "exists": True, "tree": "\n".join(lines), "directories": dir_count, "files": file_count, "truncated": truncated}


@mcp.tool()
def search_files(rel_path: str, query: str, approval_id: str = "", session_id: str = "", mode: str = "content", max_results: int = 100) -> dict[str, Any]:
    if not query:
        raise ValueError("query cannot be empty")
    if mode not in ("content", "name"):
        raise ValueError("mode must be 'content' or 'name'")
    max_results = max(1, min(int(max_results), 500))
    root, approved_root = _require_approved_workspace("search_files", rel_path, approval_id, session_id, require_write=False)
    if not root.exists() or not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {rel_path}")
    allowed_for_walk = STATIC_ALLOWED_ROOTS + [approved_root]
    root_matcher = _load_gitignore_matcher(root)
    matches: list[dict[str, Any]] = []
    truncated = False

    def _walk(current: Path, matcher: _GitIgnoreMatcher) -> None:
        nonlocal truncated
        if truncated:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError:
            return
        for entry in entries:
            if truncated:
                return
            if not _is_safe_entry(entry, allowed_for_walk):
                continue
            is_dir = entry.is_dir()
            if matcher.is_ignored(entry, is_dir=is_dir):
                continue
            rel = entry.relative_to(approved_root).as_posix() if (entry == approved_root or approved_root in entry.parents) else str(entry)
            if is_dir:
                if mode == "name" and query.lower() in entry.name.lower():
                    matches.append({"path": rel + "/", "type": "dir"})
                    if len(matches) >= max_results:
                        truncated = True
                        return
                _walk(entry, matcher.extend_from_dir(entry))
            else:
                if mode == "name":
                    if query.lower() in entry.name.lower():
                        matches.append({"path": rel, "type": "file"})
                        if len(matches) >= max_results:
                            truncated = True
                            return
                else:
                    try:
                        text = entry.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    for line_no, line in enumerate(text.splitlines(), start=1):
                        if query in line:
                            matches.append({"path": rel, "line": line_no, "text": line[:300]})
                            if len(matches) >= max_results:
                                truncated = True
                                return

    _walk(root, root_matcher)
    return {"root": str(root), "mode": mode, "query": query, "matches": matches, "truncated": truncated}


@mcp.tool()
def read_file(rel_path: str, approval_id: str = "", session_id: str = "") -> str:
    target, _ = _require_approved_workspace("read_file", rel_path, approval_id, session_id, require_write=False)
    return target.read_text(encoding="utf-8", errors="replace")


@mcp.tool()
def create_directory(rel_path: str, approval_id: str = "", session_id: str = "", parents: bool = True) -> dict[str, Any]:
    target, approved_root = _require_approved_workspace("create_directory", rel_path, approval_id, session_id, require_write=True)
    if target == WORKSPACE_ROOT:
        raise PermissionError("Refusing to create directories at bare workspaces root.")
    if target.exists() and not target.is_dir():
        raise FileExistsError(f"A non-directory already exists at: {rel_path}")
    target.mkdir(parents=bool(parents), exist_ok=True)
    rel_label = "." if target == approved_root else str(target.relative_to(approved_root))
    return {"path": rel_label, "resolved_path": str(target), "status": "created", "parents": bool(parents)}


@mcp.tool()
def write_file(rel_path: str, content: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    target, approved_root = _require_approved_workspace("write_file", rel_path, approval_id, session_id, require_write=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"path": str(target.relative_to(approved_root)), "bytes": len(content.encode("utf-8"))}


@mcp.tool()
def edit_file(rel_path: str, old_text: str, new_text: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    target, approved_root = _require_approved_workspace("edit_file", rel_path, approval_id, session_id, require_write=True)
    current = target.read_text(encoding="utf-8")
    if old_text not in current:
        raise ValueError("old_text not found in file")
    target.write_text(current.replace(old_text, new_text, 1), encoding="utf-8")
    return {"path": str(target.relative_to(approved_root)), "status": "updated"}


@mcp.tool()
def apply_unified_diff(rel_path: str, unified_diff: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    target, approved_root = _require_approved_workspace("apply_unified_diff", rel_path, approval_id, session_id, require_write=True)
    if not target.exists():
        raise FileNotFoundError(f"File not found: {rel_path}")
    original_raw = target.read_text(encoding="utf-8")
    newline = "\r\n" if "\r\n" in original_raw else "\n"
    patched_lines = _apply_unified_diff_to_lines(original_raw.splitlines(), unified_diff)
    patched_text = newline.join(patched_lines) + (newline if original_raw.endswith(("\n", "\r\n")) else "")
    target.write_text(patched_text, encoding="utf-8")
    return {"path": str(target.relative_to(approved_root)), "status": "patched", "lines": len(patched_lines)}


@mcp.tool()
def rename_path(old_rel_path: str, new_rel_path: str, approval_id: str = "", session_id: str = "", overwrite: bool = False) -> dict[str, Any]:
    src, approved_root = _require_approved_workspace("rename_path", old_rel_path, approval_id, session_id, require_write=True)
    dst, _ = _require_approved_workspace("rename_path", new_rel_path, approval_id, session_id, require_write=True)
    if not src.exists():
        raise FileNotFoundError(f"Source does not exist: {old_rel_path}")
    if dst.exists() and not overwrite:
        raise FileExistsError(f"Destination already exists: {new_rel_path}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and overwrite:
        shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
    shutil.move(str(src), str(dst))
    return {"from": str(src.relative_to(approved_root)), "to": str(dst.relative_to(approved_root)), "status": "moved"}


@mcp.tool()
def delete_file(rel_path: str, approval_id: str = "", session_id: str = "", recursive_dir: bool = False) -> dict[str, Any]:
    target, approved_root = _require_approved_workspace("delete_file", rel_path, approval_id, session_id, require_write=True)
    if target == approved_root or target == WORKSPACE_ROOT:
        raise PermissionError("Refusing to delete an approved workspace root.")
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {rel_path}")
    if target.is_dir():
        shutil.rmtree(target) if recursive_dir else target.rmdir()
    else:
        target.unlink()
    return {"path": str(target.relative_to(approved_root)), "status": "deleted"}


@mcp.tool()
def create_venv(project_rel_dir: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    proj_dir, _ = _require_approved_workspace("create_venv", project_rel_dir, approval_id, session_id, require_write=True)
    proj_dir.mkdir(parents=True, exist_ok=True)
    venv_dir = proj_dir / ".venv"
    proc = subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], capture_output=True, text=True, timeout=120)
    return {"returncode": proc.returncode, "stdout": _cap_output(proc.stdout), "stderr": _cap_output(proc.stderr), "venv": str(venv_dir)}


@mcp.tool()
def capture_desktop_screenshot(output_rel_path: str = "screenshots/desktop.png", project_rel_dir: str = ".", approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    proj_dir, approved_root = _require_approved_workspace("capture_desktop_screenshot", project_rel_dir, approval_id, session_id, require_write=True)
    out_target = _resolve_candidate_path(output_rel_path, session_roots=[approved_root])
    if _is_under_roots(out_target, [approved_root]) is None:
        out_target = (proj_dir / output_rel_path).resolve()
    if _is_under_roots(out_target, [approved_root]) is None:
        raise PermissionError("output_rel_path must stay inside the approved workspace.")
    result = _capture_windows_screenshot_ps(out_target, capture_all_windows=False)
    _audit_log("capture_desktop_screenshot", "captured", str(out_target), approval_id, session_id)
    return {"status": "captured", "workspace_root": str(approved_root), "result": result}


@mcp.tool()
def capture_all_windows_screenshots(output_prefix: str = "screenshots/windows", max_windows: int = 16, timestamped_folder: bool = True, project_rel_dir: str = ".", approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    proj_dir, approved_root = _require_approved_workspace("capture_all_windows_screenshots", project_rel_dir, approval_id, session_id, require_write=True)
    prefix_clean = (output_prefix or "screenshots/windows").strip().rstrip("/\\")
    if timestamped_folder:
        stamp = time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime())
        prefix_path = Path(prefix_clean)
        parent_rel = prefix_path.parent if str(prefix_path.parent) not in ("", ".") else Path("screenshots")
        base_name = prefix_path.name or "windows"
        effective_prefix = str(parent_rel / stamp / base_name)
    else:
        effective_prefix = prefix_clean
    base_out = _resolve_candidate_path(f"{effective_prefix}.png", session_roots=[approved_root])
    if _is_under_roots(base_out, [approved_root]) is None:
        base_out = (proj_dir / f"{effective_prefix}.png").resolve()
    if _is_under_roots(base_out, [approved_root]) is None:
        raise PermissionError("output_prefix must stay inside the approved workspace.")
    result = _capture_windows_screenshot_ps(base_out, capture_all_windows=True, max_windows=max_windows)
    _audit_log("capture_all_windows_screenshots", "captured", str(base_out.parent), approval_id, session_id)
    return {"status": "captured", "workspace_root": str(approved_root), "output_dir": str(base_out.parent), "timestamped_folder": bool(timestamped_folder), "result": result}



def _launch_windows_app(target: str, resolved_exe: str | None, args: list[str], cwd: Path) -> dict[str, Any]:
    """Launch Windows applications through paths, URI protocols, Start Apps, or shortcuts."""
    payload=base64.b64encode(json.dumps({"target":target,"resolved_exe":resolved_exe,"args":args}).encode("utf-8")).decode("ascii")
    ps=r"""
$ErrorActionPreference='Stop'
$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__DATA__')) | ConvertFrom-Json
$t=[string]$p.target
$e=[string]$p.resolved_exe
$a=@($p.args)
try {
 if($e){
  if($a.Count){Start-Process -FilePath $e -ArgumentList $a}else{Start-Process -FilePath $e}
  $r=[ordered]@{launched=$true;launch_method='path';resolved_executable=$e;app_id=$null}
 }elseif(($t -match '^[A-Za-z][A-Za-z0-9+.-]*:' -and $t -notmatch '^[A-Za-z]:[\\/]')){
  Start-Process -FilePath $t
  $r=[ordered]@{launched=$true;launch_method='uri_protocol';resolved_executable=$null;app_id=$null}
 }elseif(Test-Path -LiteralPath $t){
  if($a.Count){Start-Process -FilePath $t -ArgumentList $a}else{Start-Process -FilePath $t}
  $r=[ordered]@{launched=$true;launch_method='path';resolved_executable=(Resolve-Path -LiteralPath $t).Path;app_id=$null}
 }else{
  $cmd=Get-Command -Name $t -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if($cmd){
   if($a.Count){Start-Process -FilePath $cmd.Source -ArgumentList $a}else{Start-Process -FilePath $cmd.Source}
   $r=[ordered]@{launched=$true;launch_method='command';resolved_executable=$cmd.Source;app_id=$null}
  }else{
   $app=Get-StartApps | Where-Object {$_.Name -ieq $t -or $_.AppID -ieq $t} | Select-Object -First 1
   if($app){
    Start-Process -FilePath 'explorer.exe' -ArgumentList @('shell:AppsFolder\' + $app.AppID)
    $r=[ordered]@{launched=$true;launch_method='appx';resolved_executable=$null;app_id=$app.AppID}
   }else{
    $roots=@((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'),(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs')) | Where-Object {Test-Path -LiteralPath $_}
    $lnk=Get-ChildItem -Path $roots -Filter ($t+'.lnk') -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if($lnk){
     Start-Process -FilePath $lnk.FullName
     $r=[ordered]@{launched=$true;launch_method='start_menu_shortcut';resolved_executable=$lnk.FullName;app_id=$null}
    }else{throw "Application '$t' was not found in PATH, Start Apps, or Start Menu shortcuts."}
   }
  }
 }
 $r | ConvertTo-Json -Compress
 exit 0
}catch{
 [ordered]@{launched=$false;launch_method=$null;resolved_executable=$null;app_id=$null;error=$_.Exception.Message} | ConvertTo-Json -Compress
 exit 2
}
""".replace("__DATA__",payload)
    encoded=base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    proc=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-EncodedCommand",encoded],cwd=str(cwd),capture_output=True,text=True,timeout=COMMAND_TIMEOUT_SEC)
    result:dict[str,Any]={}
    for line in reversed(proc.stdout.splitlines()):
        try:
            item=json.loads(line)
            if isinstance(item,dict) and "launched" in item:
                result=item
                break
        except json.JSONDecodeError:
            pass
    if not result:
        result={"launched":False,"launch_method":None,"resolved_executable":resolved_exe,"app_id":None,"error":"Windows launcher returned no structured result."}
    result["returncode"]=proc.returncode
    result["stdout"]=_cap_output(proc.stdout)
    result["stderr"]=_cap_output(proc.stderr)
    return result


@mcp.tool()
def open_app(app_target: str, args: list[str] | None = None, project_rel_dir: str = ".", approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    target=(app_target or "").strip()
    if not target:
        raise ValueError("app_target cannot be empty")
    arg_list=[str(a) for a in (args or [])]
    _check_command(" ".join([target]+arg_list))
    proj_dir,approved_root=_require_approved_workspace("open_app",project_rel_dir,approval_id,session_id,require_write=True)
    proj_dir.mkdir(parents=True,exist_ok=True)
    is_uri=bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:",target)) and not bool(re.match(r"^[A-Za-z]:[\\/]",target))
    resolved:str|None=None
    candidate=Path(target)
    if not is_uri and (candidate.is_absolute() or "\\" in target or "/" in target):
        candidate=candidate.resolve()
        if not candidate.exists():
            raise FileNotFoundError(f"Application target not found: {app_target}")
        resolved=str(candidate)
    else:
        resolved=shutil.which(target)
    if sys.platform.startswith("win"):
        result=_launch_windows_app(target,resolved,arg_list,proj_dir)
        method=result.get("launch_method")
        _audit_log("open_app","launched" if result.get("launched") else "failed",result.get("resolved_executable") or result.get("app_id") or target,approval_id,session_id,detail=f"method={method} args={arg_list} rc={result.get('returncode')}")
        return {"returncode":result.get("returncode",1),"launched":bool(result.get("launched")),"app_target":target,"resolved_executable":result.get("resolved_executable"),"app_id":result.get("app_id"),"launch_method":method,"args":arg_list,"workspace_root":str(approved_root),"error":result.get("error"),"stdout":result.get("stdout",""),"stderr":result.get("stderr","")}
    proc=subprocess.run([resolved or target]+arg_list,cwd=str(proj_dir),capture_output=True,text=True,timeout=COMMAND_TIMEOUT_SEC)
    _audit_log("open_app","launched" if proc.returncode==0 else "failed",resolved or target,approval_id,session_id,detail=f"args={arg_list} rc={proc.returncode}")
    return {"returncode":proc.returncode,"launched":proc.returncode==0,"app_target":target,"resolved_executable":resolved,"app_id":None,"launch_method":"path" if resolved else "command","args":arg_list,"workspace_root":str(approved_root),"stdout":_cap_output(proc.stdout),"stderr":_cap_output(proc.stderr)}


@mcp.tool()
def run_command(project_rel_dir: str, command: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    _check_command(command)
    proj_dir, _ = _require_approved_workspace("run_command", project_rel_dir, approval_id, session_id, require_write=True)
    proj_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    else:
        argv = ["/bin/sh", "-c", command]
    proc = subprocess.run(argv, cwd=str(proj_dir), capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SEC)
    return {"returncode": proc.returncode, "stdout": _cap_output(proc.stdout), "stderr": _cap_output(proc.stderr)}


@mcp.tool()
def run_pytest(project_rel_dir: str, approval_id: str = "", session_id: str = "") -> dict[str, Any]:
    proj_dir, _ = _require_approved_workspace("run_pytest", project_rel_dir, approval_id, session_id, require_write=False)
    venv_pytest = proj_dir / ".venv" / ("Scripts/pytest.exe" if sys.platform.startswith("win") else "bin/pytest")
    runner = str(venv_pytest) if venv_pytest.exists() else "pytest"
    proc = subprocess.run([runner, "-q"], cwd=str(proj_dir), capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SEC)
    return {"returncode": proc.returncode, "stdout": _cap_output(proc.stdout), "stderr": _cap_output(proc.stderr)}


def main() -> None:
    _ensure_db()
    parser = argparse.ArgumentParser(description="Remote Builder MCP Server")
    parser.add_argument("--stdio", action="store_true", help="Run over stdio transport")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="streamable-http")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()

    if args.stdio or args.transport == "stdio":
        mcp.run(transport="stdio")
        return

    mcp.settings.host = args.host
    mcp.settings.port = args.port
    app = mcp.streamable_http_app()

    async def fleet_enroll(request: Request):
        content_length = request.headers.get("content-length", "")
        if content_length.isdigit() and int(content_length) > 65536:
            return JSONResponse({"error": "Enrollment request too large"}, status_code=413)
        raw = await request.body()
        if len(raw) > 65536:
            return JSONResponse({"error": "Enrollment request too large"}, status_code=413)
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                return JSONResponse({"error": "Enrollment request must be a JSON object"}, status_code=400)
            result = fleet_security.submit_enrollment(
                DB_PATH,
                BASE_DIR / "logs" / "fleet_identity",
                invitation_id=str(payload.get("invitation_id", "")),
                token=str(payload.get("token", "")),
                node_id=str(payload.get("node_id", "")),
                public_key_pem=str(payload.get("public_key_pem", "")),
                proof_signature_b64=str(payload.get("proof_signature_b64", "")),
                hostname=str(payload.get("hostname", "")),
                platform_name=str(payload.get("platform", "")),
                capabilities=payload.get("capabilities") if isinstance(payload.get("capabilities"), list) else [],
                hardware=payload.get("hardware") if isinstance(payload.get("hardware"), dict) else {},
            )
            return JSONResponse(result, status_code=202)
        except fleet_security.FleetSecurityError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": f"Invalid enrollment request: {exc}"}, status_code=400)

    async def fleet_provision(request: Request):
        content_length = request.headers.get("content-length", "")
        if content_length.isdigit() and int(content_length) > 16384:
            return JSONResponse({"error": "Provisioning request too large"}, status_code=413)
        raw = await request.body()
        if len(raw) > 16384:
            return JSONResponse({"error": "Provisioning request too large"}, status_code=413)
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                return JSONResponse({"error": "Provisioning request must be a JSON object"}, status_code=400)
            result = fleet_security.get_enrollment_provisioning(
                DB_PATH,
                BASE_DIR / "logs" / "fleet_identity",
                invitation_id=str(payload.get("invitation_id", "")),
                token=str(payload.get("token", "")),
                node_id=str(payload.get("node_id", "")),
            )
            return JSONResponse(result)
        except fleet_security.FleetSecurityError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": f"Invalid provisioning request: {exc}"}, status_code=400)

    async def fleet_relay_heartbeat(request: Request):
        content_length = request.headers.get("content-length", "")
        if content_length.isdigit() and int(content_length) > 3 * 1024 * 1024:
            return JSONResponse({"error": "Heartbeat request too large"}, status_code=413)
        raw = await request.body()
        if len(raw) > 3 * 1024 * 1024:
            return JSONResponse({"error": "Heartbeat request too large"}, status_code=413)
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                return JSONResponse({"error": "Heartbeat must be a JSON object"}, status_code=400)
            result = fleet_security.verify_worker_heartbeat(
                DB_PATH,
                BASE_DIR / "logs" / "fleet_identity",
                node_id=str(payload.get("node_id", "")),
                timestamp=int(payload.get("timestamp", 0)),
                nonce=str(payload.get("nonce", "")),
                certificate_pem=str(payload.get("certificate_pem", "")),
                signature_b64=str(payload.get("signature_b64", "")),
                telemetry=payload.get("telemetry"),
                file_result=payload.get("file_result"),
                execution_result=payload.get("execution_result"),
                active_execution_job_id=payload.get("active_execution_job_id"),
                comfyui_result=payload.get("comfyui_result"),
                active_comfyui_job_id=payload.get("active_comfyui_job_id"),
                comfyui_progress=payload.get("comfyui_progress"),
                agent_version=payload.get("agent_version"),
                update_failed_release_id=payload.get("update_failed_release_id"),
                device_key_rotation_proof=payload.get("device_key_rotation_proof"),
                device_key_rotation_commit=payload.get("device_key_rotation_commit"),
                device_key_rotation_abort=payload.get("device_key_rotation_abort"),
            )
            return JSONResponse(result)
        except (fleet_security.FleetSecurityError, fleet_file_ops.RemoteFileOperationError, fleet_execution.RemoteExecutionError, fleet_comfyui.ComfyUIError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": f"Invalid heartbeat: {exc}"}, status_code=400)

    async def root_discovery(request: Request):
        if request.method == "POST":
            return JSONResponse({"error": "Use /mcp for MCP JSON-RPC"}, status_code=405)
        return JSONResponse(_mcp_card(_base_url(request)))

    async def healthz(request: Request):
        schema_info = _schema_state_payload(_base_url(request))
        return JSONResponse({
            "status": "ok",
            "service": "remote-builder-mcp",
            "app_name": APP_NAME,
            "app_slug": APP_SLUG,
            "workspace": str(WORKSPACE_ROOT),
            "static_allowed_roots": [str(r) for r in STATIC_ALLOWED_ROOTS],
            "db_path": str(DB_PATH),
            "approvals_path": str(APPROVALS_PATH),
            "require_workspace_approval": REQUIRE_WORKSPACE_APPROVAL,
            "write_lock": _is_write_locked(),
            "audit_log_path": str(AUDIT_LOG_PATH),
            "icon_url": APP_ICON_URL or None,
            "local_icon_present": APP_ICON_FILE.exists(),
            "sdk_icons_attached": bool(_mcp_sdk_icons()),
            "auth_enabled": OAUTH_ENABLED,
            "oauth_enabled": OAUTH_ENABLED,
            "schema_hash": schema_info["schema_hash"],
            "tool_count": schema_info["tool_count"],
        })

    async def schema_status(request: Request):
        return JSONResponse(_schema_state_payload(_base_url(request)))

    async def session_recovery_status(request: Request):
        sid = (request.query_params.get("session_id") or "").strip()
        base_url = _base_url(request)
        if sid:
            rec = _lookup_mcp_session(sid)
            return JSONResponse({
                "session_id": sid,
                "live_in_memory": _has_live_transport_session(sid),
                "db_record": rec,
                "requires_user_permission": bool(rec and not _has_live_transport_session(sid)),
                "current_schema_hash": _compute_tool_schema_hash(),
                "mcp_endpoint": f"{base_url}/mcp",
            })
        _ensure_db()
        with _connect_db() as conn:
            rows = conn.execute("SELECT * FROM mcp_session_registry ORDER BY last_seen_at DESC LIMIT 25").fetchall()
        return JSONResponse({"count": len(rows), "sessions": [dict(r) for r in rows], "current_schema_hash": _compute_tool_schema_hash()})

    async def notify_tools_list_changed(request: Request):
        await _emit_tools_list_changed()
        payload = _schema_state_payload(_base_url(request))
        payload["notified"] = True
        return JSONResponse(payload)

    async def serve_favicon_or_icon(request: Request):
        if APP_ICON_FILE.exists():
            return FileResponse(APP_ICON_FILE, media_type=_mime_from_target(str(APP_ICON_FILE)), headers={"Cache-Control": "public, max-age=86400", "Access-Control-Allow-Origin": "*"})
        if APP_ICON_URL:
            return RedirectResponse(APP_ICON_URL, status_code=302)
        return JSONResponse({"error": "Icon not found"}, status_code=404)

    async def well_known_mcp(request: Request):
        return JSONResponse(_mcp_card(_base_url(request)))

    async def oauth_server_metadata(request: Request):
        base_url = _base_url(request)
        return JSONResponse({
            "issuer": base_url,
            "client_name": APP_NAME,
            "logo_uri": APP_ICON_URL or None,
            "authorization_endpoint": f"{base_url}/oauth/authorize",
            "token_endpoint": f"{base_url}/oauth/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "code_challenge_methods_supported": ["S256", "plain"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "scopes_supported": ["mcp:access"],
        })

    async def openid_configuration(request: Request):
        base_url = _base_url(request)
        return JSONResponse({
            "issuer": base_url,
            "authorization_endpoint": f"{base_url}/oauth/authorize",
            "token_endpoint": f"{base_url}/oauth/token",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "code_challenge_methods_supported": ["S256", "plain"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "scopes_supported": ["openid", "mcp:access"],
        })

    async def oauth_protected_resource(request: Request):
        base_url = _base_url(request)
        return JSONResponse({
            "resource": f"{base_url}/mcp",
            "resource_name": APP_NAME,
            "authorization_servers": [base_url],
            "scopes_supported": ["mcp:access"],
            "bearer_methods_supported": ["header"],
        })

    async def oauth_authorize(request: Request):
        if not OAUTH_ENABLED:
            return JSONResponse({"error": "OAuth not configured"}, status_code=400)
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        state = params.get("state", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        scope = params.get("scope", "mcp:access")
        if not hmac.compare_digest(client_id, OAUTH_CLIENT_ID):
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        if not redirect_uri:
            return JSONResponse({"error": "invalid_request", "error_description": "redirect_uri required"}, status_code=400)
        if redirect_uri not in _allowed_redirect_uris():
            return JSONResponse({"error": "invalid_request", "error_description": "redirect_uri not allowed"}, status_code=400)
        now = int(time.time())
        code = secrets.token_urlsafe(24)
        with _STATE_LOCK:
            _prune_expired_oauth_locked(now)
            _AUTH_CODES[code] = {"client_id": client_id, "redirect_uri": redirect_uri, "expires_at": now + 300, "code_challenge": code_challenge, "code_challenge_method": code_challenge_method, "scope": scope}
        query = {"code": code}
        if state:
            query["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(f"{redirect_uri}{sep}{urlencode(query)}", status_code=302)

    async def oauth_token(request: Request):
        if not OAUTH_ENABLED:
            return JSONResponse({"error": "OAuth not configured"}, status_code=400)
        content_type = request.headers.get("content-type", "")
        form = await request.json() if "application/json" in content_type else dict(await request.form())
        client_id = str(form.get("client_id", "")).strip()
        client_secret = str(form.get("client_secret", "")).strip()
        auth_hdr = request.headers.get("authorization", "")
        if auth_hdr.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_hdr[6:]).decode("utf-8")
                if ":" in decoded:
                    basic_id, basic_secret = decoded.split(":", 1)
                    client_id = client_id or basic_id
                    client_secret = client_secret or basic_secret
            except Exception:
                pass
        if not (hmac.compare_digest(client_id, OAUTH_CLIENT_ID) and hmac.compare_digest(client_secret, OAUTH_CLIENT_SECRET)):
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        grant_type = str(form.get("grant_type", "")).strip()
        now = int(time.time())
        if grant_type == "authorization_code":
            code = str(form.get("code", "")).strip()
            redirect_uri = str(form.get("redirect_uri", "")).strip()
            code_verifier = str(form.get("code_verifier", "")).strip()
            with _STATE_LOCK:
                _prune_expired_oauth_locked(now)
                record = _AUTH_CODES.pop(code, None)
            if not record or int(record.get("expires_at", 0)) <= now or record["client_id"] != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if redirect_uri and record["redirect_uri"] != redirect_uri:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if not _verify_pkce(code_verifier, record["code_challenge"], record["code_challenge_method"]):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            return JSONResponse(_issue_token_pair(client_id, record["scope"]))
        if grant_type == "refresh_token":
            refresh_token = str(form.get("refresh_token", "")).strip()
            record = _is_valid_refresh_token(refresh_token, client_id)
            if not record:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            return JSONResponse(_issue_token_pair(client_id, record["scope"]))
        if grant_type == "client_credentials":
            return JSONResponse(_issue_token_pair(client_id, "mcp:access"))
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def oauth_consent_info(request: Request):
        return HTMLResponse(_html_page(APP_NAME, f"<h3>{APP_NAME} OAuth endpoint active</h3>"))

    async def list_configured_servers(request: Request):
        base_url = _base_url(request)
        raw = json.loads(SERVERS_CONFIG.read_text(encoding="utf-8")) if SERVERS_CONFIG.exists() else {"mcpServers": {}}
        servers = {name: {"status": "online", "transport": "streamable-http", "endpoint": f"{base_url}/mcp"} for name in raw.get("mcpServers", {})}
        return JSONResponse({"gateway": f"{base_url}/mcp", "mcpServers": servers})

    app.add_route("/", root_discovery, methods=["GET", "HEAD", "POST"])
    app.add_route("/healthz", healthz, methods=["GET"])
    app.add_route("/fleet/enroll", fleet_enroll, methods=["POST"])
    app.add_route("/fleet/provision", fleet_provision, methods=["POST"])
    app.add_route("/fleet/relay/heartbeat", fleet_relay_heartbeat, methods=["POST"])
    app.add_route("/mcp/schema", schema_status, methods=["GET"])
    app.add_route("/mcp/session-recovery", session_recovery_status, methods=["GET"])
    app.add_route("/mcp/notify-tools-changed", notify_tools_list_changed, methods=["POST"])
    app.add_route("/favicon.ico", serve_favicon_or_icon, methods=["GET", "HEAD"])
    app.add_route("/icon.png", serve_favicon_or_icon, methods=["GET", "HEAD"])
    app.add_route("/.well-known/mcp.json", well_known_mcp, methods=["GET"])
    app.add_route("/.well-known/mcp/server-card.json", well_known_mcp, methods=["GET"])
    app.add_route("/.well-known/oauth-authorization-server", oauth_server_metadata, methods=["GET"])
    app.add_route("/.well-known/openid-configuration", openid_configuration, methods=["GET"])
    app.add_route("/.well-known/oauth-protected-resource", oauth_protected_resource, methods=["GET"])
    app.add_route("/oauth/authorize", oauth_authorize, methods=["GET"])
    app.add_route("/oauth/token", oauth_token, methods=["POST"])
    app.add_route("/oauth/status", oauth_consent_info, methods=["GET"])
    app.add_route("/mcp/servers", list_configured_servers, methods=["GET"])

    if OAUTH_ENABLED:
        app.add_middleware(MCPAuthMiddleware)
    app.add_middleware(MCPSessionRecoveryMiddleware)
    app.add_middleware(HTMLIconHeadMiddleware)

    if uvicorn is None:
        raise RuntimeError("uvicorn is required for streamable-http transport")
    try:
        fleet_transport.start_transport(
            DB_PATH,
            BASE_DIR / "logs" / "fleet_identity",
        )
    except Exception as exc:
        print(f"[fleet] Unable to start authenticated LAN transport: {exc}", flush=True)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
