"""Persistent Project Workspace, Compressed Analysis Snapshots & Multi-Session AI Chat Store (v1.9).

Architecture:
  * ``<workspace_dir>/workspace.db`` (SQLite 3, WAL mode, ``foreign_keys=ON``):
    Stores Projects, Notes, Address Bookmarks, Explored-Functions Ledgers, AI Chat Sessions,
    and full Message histories (user prompts, assistant Markdown, thinking chains, tool call
    traces, metadata, errors).
  * ``<workspace_dir>/projects/<project_id>/snapshots/<kind>.json.gz``:
    Stores heavy analysis snapshots (mechanisms, triage, xrefs, vmt, diff, decompile,
    diagnostics, disasm_history, auto_docs) via atomic temp-file + ``os.replace`` so SQLite
    remains compact and sub-millisecond fast.

Security guarantees:
  * Strictly NO plaintext API keys are ever persisted in ``workspace.db``, snapshots, or
    portable exported project bundles.
  * All IDs and snapshot kinds are validated against strict allowlists/regexes to eliminate
    any path traversal risk.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import threading
import time
from typing import Any
import uuid


SCHEMA_VERSION = 2

VALID_SNAPSHOT_KINDS: frozenset[str] = frozenset({
    "mechanisms",
    "triage",
    "xrefs",
    "vmt",
    "diff",
    "correlate",
    "decompile",
    "diagnostics",
    "disasm_history",
    "auto_docs",
    "module_profile",
})

VALID_TARGET_ROLES: frozenset[str] = frozenset({
    "primary",
    "driver",
    "dll",
    "exe",
    "attachment",
})

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,64}$")


def default_workspace_dir() -> Path:
    env_override = (os.environ.get("VMPLENS_WORKSPACE_DIR") or "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / ".vmplens" / "workspace"


def _norm_path_key(raw_path: str | None) -> str:
    s = str(raw_path or "").strip()
    if not s:
        return ""
    try:
        resolved = str(Path(s).expanduser().resolve())
    except OSError:
        resolved = s
    return os.path.normcase(resolved)


def _validate_id(val: str, label: str = "id") -> str:
    s = str(val or "").strip()
    if not _SAFE_ID_RE.match(s):
        raise ValueError(f"Invalid {label}: {val!r}")
    return s


def _validate_snapshot_kind(kind: str) -> str:
    k = str(kind or "").strip().lower()
    if k not in VALID_SNAPSHOT_KINDS:
        raise ValueError(f"Unsupported snapshot kind: {kind!r}")
    return k


def _json_loads_safe(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        val = json.loads(raw)
        return val if isinstance(val, type(default)) else default
    except Exception:
        return default


def _auto_session_title_from_prompt(prompt: str) -> str:
    """Distill a clean, short Chinese/English session title from the first user prompt."""
    txt = str(prompt or "").strip()
    if not txt:
        return "新会话"
    # Recognize built-in quick chip prompts cleanly
    if "《目标程序核心业务逻辑汇总报告》" in txt:
        return "📊 核心业务逻辑汇总"
    if "授权鉴权、账号登录、硬件指纹" in txt:
        return "🔐 鉴权与联网校验流程"
    if "高价值的 VMProtect 虚拟化入口" in txt:
        return "🧩 关键 VM 函数与虚表"
    if "可落地的动态分析与 Hook 切入方案" in txt:
        return "🎯 动态 Hook 切入方案"
    if "WinDbg TTD 时间旅行溯源与硬件驱动审计" in txt or ("ttd" in txt.lower() and ("溯源" in txt or "回溯" in txt or ".run" in txt.lower())):
        return "⏪ TTD 动态溯源与硬件审计"
    if "评估当前逆向分析的完整度与盲区" in txt:
        return "🩺 分析盲区与排障建议"
    if "反混淆提取的原生函数" in txt:
        m = re.search(r"(0x[0-9a-fA-F]+)", txt)
        return f"📜 原生函数 {m.group(1)} 解读" if m else "📜 原生函数深度解读"
    if "反编译伪 C 代码" in txt:
        m = re.search(r"`([^`]{2,40})`", txt)
        return f"🧬 伪 C 解读: {m.group(1)}" if m else "🧬 虚拟化伪 C 解读"

    first_line = next((ln.strip() for ln in txt.splitlines() if ln.strip()), txt)
    first_line = re.sub(r"^[#>\-\*\s]+", "", first_line).strip()
    if len(first_line) > 36:
        return first_line[:35].rstrip() + "…"
    return first_line or "新会话"


def _clean_excerpt(text: str, limit: int = 96) -> str:
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(flat) <= limit:
        return flat
    return flat[: limit - 1].rstrip() + "…"


def _strip_sensitive_fields(obj: Any) -> Any:
    """Recursively strip any accidental secret-like keys before persisting or exporting."""
    if isinstance(obj, dict):
        return {
            k: _strip_sensitive_fields(v)
            for k, v in obj.items()
            if str(k).lower() not in ("api_key", "authorization", "x-goog-api-key", "secret", "password")
        }
    if isinstance(obj, list):
        return [_strip_sensitive_fields(x) for x in obj]
    return obj


class WorkspaceStore:
    """Thread-safe persistent Project Workspace + AI Session Manager backed by SQLite + gzip snapshots."""

    def __init__(self, workspace_dir: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._root = (
            Path(workspace_dir).expanduser().resolve()
            if workspace_dir is not None
            else default_workspace_dir().expanduser().resolve()
        )
        self._root.mkdir(parents=True, exist_ok=True)
        self._projects_dir = self._root / "projects"
        self._projects_dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._root / "workspace.db"
        self._conn = sqlite3.connect(
            str(self._db_path),
            timeout=15.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._init_schema_locked()

    def _commit_locked(self) -> None:
        """Commit immediately unless nested inside an explicit ``_tx()`` transaction."""
        if self._tx_depth == 0:
            self._conn.commit()

    @contextlib.contextmanager
    def _tx(self):
        """Re-entrant SQLite transaction guard: commits outermost on success, rolls back on error."""
        with self._lock:
            self._tx_depth += 1
            outermost = self._tx_depth == 1
            try:
                yield
            except BaseException:
                if outermost:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise
            else:
                if outermost:
                    self._conn.commit()
            finally:
                self._tx_depth -= 1

    @property
    def root_dir(self) -> Path:
        return self._root

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def _init_schema_locked(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=NORMAL;")
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id                      TEXT PRIMARY KEY,
                name                    TEXT NOT NULL,
                description             TEXT NOT NULL DEFAULT '',
                tags_json               TEXT NOT NULL DEFAULT '[]',
                pe_path                 TEXT NOT NULL DEFAULT '',
                pe_path_norm            TEXT NOT NULL DEFAULT '',
                image_path              TEXT NOT NULL DEFAULT '',
                lab_dir                 TEXT NOT NULL DEFAULT '',
                minidump_path           TEXT NOT NULL DEFAULT '',
                auto_out_dir            TEXT NOT NULL DEFAULT '',
                pe_sha256               TEXT NOT NULL DEFAULT '',
                arch                    TEXT NOT NULL DEFAULT '',
                vmp_summary             TEXT NOT NULL DEFAULT '',
                pinned                  INTEGER NOT NULL DEFAULT 0,
                active_tab              TEXT NOT NULL DEFAULT 'tab-overview',
                active_session_id       TEXT NOT NULL DEFAULT '',
                active_target_id        TEXT NOT NULL DEFAULT '',
                ai_settings_json        TEXT NOT NULL DEFAULT '{}',
                notes_markdown          TEXT NOT NULL DEFAULT '',
                bookmarks_json          TEXT NOT NULL DEFAULT '[]',
                explored_functions_json TEXT NOT NULL DEFAULT '[]',
                snapshots_meta_json     TEXT NOT NULL DEFAULT '{}',
                created_at              REAL NOT NULL,
                updated_at              REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_projects_pe_norm
                ON projects(pe_path_norm);
            CREATE INDEX IF NOT EXISTS idx_projects_order
                ON projects(pinned DESC, updated_at DESC);

            CREATE TABLE IF NOT EXISTS sessions (
                id                      TEXT PRIMARY KEY,
                project_id              TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                title                   TEXT NOT NULL DEFAULT '新会话',
                pinned                  INTEGER NOT NULL DEFAULT 0,
                archived                INTEGER NOT NULL DEFAULT 0,
                model_last              TEXT NOT NULL DEFAULT '',
                profile_id_last         TEXT NOT NULL DEFAULT '',
                message_count           INTEGER NOT NULL DEFAULT 0,
                tool_calls_total        INTEGER NOT NULL DEFAULT 0,
                explored_functions_json TEXT NOT NULL DEFAULT '[]',
                summary_excerpt         TEXT NOT NULL DEFAULT '',
                created_at              REAL NOT NULL,
                updated_at              REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_proj_order
                ON sessions(project_id, pinned DESC, updated_at DESC);

            CREATE TABLE IF NOT EXISTS messages (
                id          TEXT PRIMARY KEY,
                session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                seq         INTEGER NOT NULL,
                role        TEXT NOT NULL,
                content     TEXT NOT NULL DEFAULT '',
                thinking    TEXT NOT NULL DEFAULT '',
                tools_json  TEXT NOT NULL DEFAULT '[]',
                meta_json   TEXT NOT NULL DEFAULT '{}',
                error       TEXT NOT NULL DEFAULT '',
                created_at  REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_messages_sess_seq
                ON messages(session_id, seq ASC);
            CREATE INDEX IF NOT EXISTS idx_messages_proj_ts
                ON messages(project_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS project_targets (
                id                      TEXT PRIMARY KEY,
                project_id              TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                role                    TEXT NOT NULL DEFAULT 'dll',
                label                   TEXT NOT NULL DEFAULT '',
                file_path               TEXT NOT NULL DEFAULT '',
                file_path_norm          TEXT NOT NULL DEFAULT '',
                image_path              TEXT NOT NULL DEFAULT '',
                lab_dir                 TEXT NOT NULL DEFAULT '',
                minidump_path           TEXT NOT NULL DEFAULT '',
                auto_out_dir            TEXT NOT NULL DEFAULT '',
                pe_kind                 TEXT NOT NULL DEFAULT 'EXE',
                arch                    TEXT NOT NULL DEFAULT '',
                file_size               INTEGER NOT NULL DEFAULT 0,
                vmp_summary             TEXT NOT NULL DEFAULT '',
                driver_summary_json     TEXT NOT NULL DEFAULT '{}',
                notes                   TEXT NOT NULL DEFAULT '',
                snapshots_meta_json     TEXT NOT NULL DEFAULT '{}',
                is_primary              INTEGER NOT NULL DEFAULT 0,
                sort_order              INTEGER NOT NULL DEFAULT 100,
                created_at              REAL NOT NULL,
                updated_at              REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_targets_proj_order
                ON project_targets(project_id, is_primary DESC, sort_order ASC, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_targets_proj_norm
                ON project_targets(project_id, file_path_norm);
            """
        )
        # Safe in-place migration from schema v1 -> v2 (add active_target_id column + backfill primary targets)
        proj_cols = {str(r["name"]) for r in cur.execute("PRAGMA table_info(projects)").fetchall()}
        if "active_target_id" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN active_target_id TEXT NOT NULL DEFAULT ''")

        # Backfill primary targets for existing v1 projects
        existing_projs = cur.execute(
            "SELECT id, pe_path, image_path, lab_dir, minidump_path, auto_out_dir, arch, vmp_summary, snapshots_meta_json, created_at, updated_at FROM projects"
        ).fetchall()
        for pr in existing_projs:
            pid = str(pr["id"])
            pe_p = str(pr["pe_path"] or "").strip()
            has_prim = cur.execute(
                "SELECT id FROM project_targets WHERE project_id = ? AND is_primary = 1 LIMIT 1",
                (pid,),
            ).fetchone()
            if not has_prim and pe_p:
                tid = f"tgt_{uuid.uuid4().hex[:10]}"
                ext = Path(pe_p).suffix.lower()
                pkind = "SYS" if ext == ".sys" else ("DLL" if ext == ".dll" else "EXE")
                try:
                    fsz = int(Path(pe_p).stat().st_size) if Path(pe_p).is_file() else 0
                except OSError:
                    fsz = 0
                cur.execute(
                    """
                    INSERT INTO project_targets(
                        id, project_id, role, label, file_path, file_path_norm,
                        image_path, lab_dir, minidump_path, auto_out_dir,
                        pe_kind, arch, file_size, vmp_summary, driver_summary_json,
                        notes, snapshots_meta_json, is_primary, sort_order, created_at, updated_at
                    ) VALUES (?, ?, 'primary', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', '', ?, 1, 0, ?, ?)
                    """,
                    (
                        tid,
                        pid,
                        Path(pe_p).name,
                        pe_p,
                        _norm_path_key(pe_p),
                        str(pr["image_path"] or ""),
                        str(pr["lab_dir"] or ""),
                        str(pr["minidump_path"] or ""),
                        str(pr["auto_out_dir"] or ""),
                        pkind,
                        str(pr["arch"] or ""),
                        fsz,
                        str(pr["vmp_summary"] or ""),
                        str(pr["snapshots_meta_json"] or "{}"),
                        float(pr["created_at"]),
                        float(pr["updated_at"]),
                    ),
                )
                cur.execute(
                    "UPDATE projects SET active_target_id = ? WHERE id = ? AND active_target_id = ''",
                    (tid, pid),
                )

        cur.execute(
            "INSERT INTO meta(key, value) VALUES('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(SCHEMA_VERSION),),
        )
        self._commit_locked()

    # -------------------------------------------------------------------------
    # Meta helpers
    # -------------------------------------------------------------------------
    def _get_meta_locked(self, key: str, default: str = "") -> str:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def _set_meta_locked(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def get_active_project_id(self) -> str:
        with self._lock:
            aid = self._get_meta_locked("active_project_id", "")
            if aid:
                exists = self._conn.execute("SELECT 1 FROM projects WHERE id = ?", (aid,)).fetchone()
                if exists:
                    return aid
            row = self._conn.execute(
                "SELECT id FROM projects ORDER BY pinned DESC, updated_at DESC LIMIT 1"
            ).fetchone()
            return str(row["id"]) if row else ""

    # -------------------------------------------------------------------------
    # Row serializers
    # -------------------------------------------------------------------------
    def _project_row_to_dict(
        self,
        row: sqlite3.Row,
        *,
        session_count: int = 0,
        message_count: int = 0,
        target_count: int = 0,
        targets: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        pe_p = str(row["pe_path"] or "")
        img_p = str(row["image_path"] or "")
        snaps_meta = _json_loads_safe(row["snapshots_meta_json"], {})
        active_tid = str(row["active_target_id"] or "") if "active_target_id" in row.keys() else ""
        out: dict[str, Any] = {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "description": str(row["description"] or ""),
            "tags": _json_loads_safe(row["tags_json"], []),
            "pe_path": pe_p,
            "pe_exists": bool(pe_p and Path(pe_p).is_file()),
            "image_path": img_p,
            "image_exists": bool(img_p and Path(img_p).is_file()),
            "lab_dir": str(row["lab_dir"] or ""),
            "minidump_path": str(row["minidump_path"] or ""),
            "auto_out_dir": str(row["auto_out_dir"] or ""),
            "pe_sha256": str(row["pe_sha256"] or ""),
            "arch": str(row["arch"] or ""),
            "vmp_summary": str(row["vmp_summary"] or ""),
            "pinned": bool(row["pinned"]),
            "active_tab": str(row["active_tab"] or "tab-overview"),
            "active_session_id": str(row["active_session_id"] or ""),
            "active_target_id": active_tid,
            "ai_settings": _json_loads_safe(row["ai_settings_json"], {}),
            "notes_markdown": str(row["notes_markdown"] or ""),
            "bookmarks": _json_loads_safe(row["bookmarks_json"], []),
            "explored_functions": _json_loads_safe(row["explored_functions_json"], []),
            "snapshots_meta": snaps_meta,
            "snapshot_kinds": sorted(snaps_meta.keys()),
            "session_count": int(session_count),
            "message_count": int(message_count),
            "target_count": int(target_count if targets is None else len(targets)),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }
        if targets is not None:
            out["targets"] = targets
        return out

    def _target_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        fp = str(row["file_path"] or "")
        ip = str(row["image_path"] or "")
        snaps_meta = _json_loads_safe(row["snapshots_meta_json"], {})
        drv_sum = _json_loads_safe(row["driver_summary_json"], {})
        return {
            "id": str(row["id"]),
            "project_id": str(row["project_id"]),
            "role": str(row["role"] or "dll"),
            "label": str(row["label"] or (Path(fp).name if fp else "未命名模块")),
            "file_path": fp,
            "file_exists": bool(fp and Path(fp).is_file()),
            "image_path": ip,
            "image_exists": bool(ip and Path(ip).is_file()),
            "lab_dir": str(row["lab_dir"] or ""),
            "minidump_path": str(row["minidump_path"] or ""),
            "auto_out_dir": str(row["auto_out_dir"] or ""),
            "pe_kind": str(row["pe_kind"] or "EXE"),
            "arch": str(row["arch"] or ""),
            "file_size": int(row["file_size"] or 0),
            "vmp_summary": str(row["vmp_summary"] or ""),
            "driver_summary": drv_sum,
            "notes": str(row["notes"] or ""),
            "snapshots_meta": snaps_meta,
            "snapshot_kinds": sorted(snaps_meta.keys()),
            "is_primary": bool(row["is_primary"]),
            "sort_order": int(row["sort_order"] or 0),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def _session_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "project_id": str(row["project_id"]),
            "title": str(row["title"] or "新会话"),
            "pinned": bool(row["pinned"]),
            "archived": bool(row["archived"]),
            "model_last": str(row["model_last"] or ""),
            "profile_id_last": str(row["profile_id_last"] or ""),
            "message_count": int(row["message_count"] or 0),
            "tool_calls_total": int(row["tool_calls_total"] or 0),
            "explored_functions": _json_loads_safe(row["explored_functions_json"], []),
            "summary_excerpt": str(row["summary_excerpt"] or ""),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def _message_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "session_id": str(row["session_id"]),
            "project_id": str(row["project_id"]),
            "seq": int(row["seq"]),
            "role": str(row["role"]),
            "content": str(row["content"] or ""),
            "thinking": str(row["thinking"] or ""),
            "tools": _json_loads_safe(row["tools_json"], []),
            "meta": _json_loads_safe(row["meta_json"], {}),
            "error": str(row["error"] or ""),
            "created_at": float(row["created_at"]),
        }

    # -------------------------------------------------------------------------
    # Project CRUD & Target Matching
    # -------------------------------------------------------------------------
    def list_projects(
        self,
        *,
        query: str | None = None,
        pinned_only: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            sql = """
                SELECT p.*,
                       (SELECT COUNT(*) FROM sessions s WHERE s.project_id = p.id) AS _sess_cnt,
                       (SELECT COUNT(*) FROM messages m WHERE m.project_id = p.id) AS _msg_cnt,
                       (SELECT COUNT(*) FROM project_targets t WHERE t.project_id = p.id) AS _tgt_cnt
                FROM projects p
                WHERE 1=1
            """
            args: list[Any] = []
            if pinned_only:
                sql += " AND p.pinned = 1"
            sql += " ORDER BY p.pinned DESC, p.updated_at DESC"
            rows = self._conn.execute(sql, args).fetchall()
            q_low = str(query or "").strip().lower()
            items: list[dict[str, Any]] = []
            for r in rows:
                d = self._project_row_to_dict(
                    r,
                    session_count=int(r["_sess_cnt"] or 0),
                    message_count=int(r["_msg_cnt"] or 0),
                    target_count=int(r["_tgt_cnt"] or 0),
                )
                if q_low:
                    hay = " ".join([
                        d["name"],
                        d["description"],
                        d["pe_path"],
                        d["arch"],
                        d["vmp_summary"],
                        " ".join(str(t) for t in d["tags"]),
                    ]).lower()
                    if q_low not in hay:
                        continue
                items.append(d)
            active_id = self.get_active_project_id()
            return {
                "workspace_dir": str(self._root),
                "active_project_id": active_id,
                "projects": items,
            }

    def find_project_by_name_or_id(self, name_or_id: str) -> dict[str, Any] | None:
        key = str(name_or_id or "").strip()
        if not key:
            return None
        with self._lock:
            row = self._conn.execute("SELECT id FROM projects WHERE id = ?", (key,)).fetchone()
            if row:
                return self.get_project(str(row["id"]), include_snapshots=False)
            row2 = self._conn.execute(
                "SELECT id FROM projects WHERE lower(name) = lower(?) ORDER BY updated_at DESC LIMIT 1",
                (key,),
            ).fetchone()
            if row2:
                return self.get_project(str(row2["id"]), include_snapshots=False)
            row3 = self._conn.execute(
                "SELECT id FROM projects WHERE lower(name) LIKE lower(?) ORDER BY updated_at DESC LIMIT 1",
                (f"%{key}%",),
            ).fetchone()
            if row3:
                return self.get_project(str(row3["id"]), include_snapshots=False)
            return None

    def create_project(
        self,
        *,
        name: str | None = None,
        pe_path: str = "",
        image_path: str = "",
        lab_dir: str = "",
        minidump_path: str = "",
        auto_out_dir: str = "",
        description: str = "",
        tags: list[str] | None = None,
        arch: str = "",
        vmp_summary: str = "",
        pe_sha256: str = "",
        set_active: bool = True,
    ) -> dict[str, Any]:
        now = time.time()
        pid = f"proj_{uuid.uuid4().hex[:10]}"
        pe_s = str(pe_path or "").strip()
        clean_name = str(name or "").strip()[:100]
        if not clean_name:
            clean_name = Path(pe_s).name if pe_s else f"逆向项目 {time.strftime('%m-%d %H:%M')}"
        clean_tags = [str(t).strip()[:32] for t in (tags or []) if str(t).strip()][:16]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO projects(
                    id, name, description, tags_json, pe_path, pe_path_norm,
                    image_path, lab_dir, minidump_path, auto_out_dir,
                    pe_sha256, arch, vmp_summary, pinned, active_tab,
                    active_session_id, ai_settings_json, notes_markdown,
                    bookmarks_json, explored_functions_json, snapshots_meta_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'tab-overview', '', '{}', '', '[]', '[]', '{}', ?, ?)
                """,
                (
                    pid,
                    clean_name,
                    str(description or "").strip()[:2000],
                    json.dumps(clean_tags, ensure_ascii=False),
                    pe_s,
                    _norm_path_key(pe_s),
                    str(image_path or "").strip(),
                    str(lab_dir or "").strip(),
                    str(minidump_path or "").strip(),
                    str(auto_out_dir or "").strip(),
                    str(pe_sha256 or "").strip(),
                    str(arch or "").strip()[:32],
                    str(vmp_summary or "").strip()[:160],
                    now,
                    now,
                ),
            )
            if pe_s:
                self._sync_primary_target_from_project_locked(pid)
            if set_active:
                self._set_meta_locked("active_project_id", pid)
            self._commit_locked()
            return self.get_project(pid, include_snapshots=False) or {}

    def open_or_create_for_target(
        self,
        pe_path: str,
        *,
        image_path: str | None = None,
        lab_dir: str | None = None,
        minidump_path: str | None = None,
        auto_out_dir: str | None = None,
        inspect_data: dict[str, Any] | None = None,
        force_new: bool = False,
        name: str | None = None,
    ) -> dict[str, Any]:
        pe_s = str(pe_path or "").strip()
        if not pe_s:
            raise ValueError("pe_path is required")
        norm_k = _norm_path_key(pe_s)

        arch = ""
        vmp_sum = ""
        if isinstance(inspect_data, dict):
            pe_obj = inspect_data.get("pe") or {}
            fp = inspect_data.get("fingerprint") or {}
            prof = inspect_data.get("vmp_profile_preview") or fp.get("profile_preview") or {}
            arch = str(pe_obj.get("arch") or "")
            if fp.get("is_vmp"):
                vmp_sum = str(prof.get("display_name") or prof.get("generation") or "VMProtect")
            else:
                vmp_sum = "Native / Non-VMP"
            rt = inspect_data.get("runtime_image") or {}
            if rt.get("bound"):
                if not image_path and rt.get("path"):
                    image_path = str(rt["path"])
                if not lab_dir and rt.get("lab_dir"):
                    lab_dir = str(rt["lab_dir"])
                if not minidump_path and rt.get("minidump_path"):
                    minidump_path = str(rt["minidump_path"])

        with self._lock:
            existing_rows = self._conn.execute(
                "SELECT id FROM projects WHERE pe_path_norm = ? ORDER BY pinned DESC, updated_at DESC",
                (norm_k,),
            ).fetchall()

            if existing_rows and not force_new:
                pid = str(existing_rows[0]["id"])
                patch: dict[str, Any] = {"pe_path": pe_s}
                if image_path is not None and image_path != "":
                    patch["image_path"] = str(image_path)
                if lab_dir is not None and lab_dir != "":
                    patch["lab_dir"] = str(lab_dir)
                if minidump_path is not None and minidump_path != "":
                    patch["minidump_path"] = str(minidump_path)
                if auto_out_dir is not None and auto_out_dir != "":
                    patch["auto_out_dir"] = str(auto_out_dir)
                if arch:
                    patch["arch"] = arch
                if vmp_sum:
                    patch["vmp_summary"] = vmp_sum
                self.update_project(pid, patch)
                self._set_meta_locked("active_project_id", pid)
                self._commit_locked()
                proj = self.get_project(pid, include_snapshots=True)
                return {
                    "created": False,
                    "sibling_project_count": max(0, len(existing_rows) - 1),
                    "project": proj,
                }

            created = self.create_project(
                name=name or Path(pe_s).name,
                pe_path=pe_s,
                image_path=str(image_path or ""),
                lab_dir=str(lab_dir or ""),
                minidump_path=str(minidump_path or ""),
                auto_out_dir=str(auto_out_dir or ""),
                arch=arch,
                vmp_summary=vmp_sum,
                set_active=True,
            )
            created["snapshots"] = {}
            return {
                "created": True,
                "sibling_project_count": len(existing_rows),
                "project": created,
            }

    def get_project(
        self,
        project_id: str,
        *,
        include_snapshots: bool = False,
        target_id: str | None = None,
    ) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            row = self._conn.execute(
                """
                SELECT p.*,
                       (SELECT COUNT(*) FROM sessions s WHERE s.project_id = p.id) AS _sess_cnt,
                       (SELECT COUNT(*) FROM messages m WHERE m.project_id = p.id) AS _msg_cnt
                FROM projects p
                WHERE p.id = ?
                """,
                (pid,),
            ).fetchone()
            if row is None:
                return None
            if str(row["pe_path"] or "").strip():
                self._sync_primary_target_from_project_locked(pid, create_only=True)
                if self._conn.in_transaction:
                    self._commit_locked()
                row = self._conn.execute(
                    """
                    SELECT p.*,
                           (SELECT COUNT(*) FROM sessions s WHERE s.project_id = p.id) AS _sess_cnt,
                           (SELECT COUNT(*) FROM messages m WHERE m.project_id = p.id) AS _msg_cnt
                    FROM projects p
                    WHERE p.id = ?
                    """,
                    (pid,),
                ).fetchone()
            trows = self._conn.execute(
                """
                SELECT * FROM project_targets
                WHERE project_id = ?
                ORDER BY is_primary DESC, sort_order ASC, created_at ASC
                """,
                (pid,),
            ).fetchall()
            targets = [self._target_row_to_dict(tr) for tr in trows]
            out = self._project_row_to_dict(
                row,
                session_count=int(row["_sess_cnt"] or 0),
                message_count=int(row["_msg_cnt"] or 0),
                targets=targets,
            )
            eff_tid = target_id if target_id is not None else (out.get("active_target_id") or None)
            if eff_tid and not any(t["id"] == eff_tid for t in targets):
                eff_tid = targets[0]["id"] if targets else None
            out["active_target_id"] = eff_tid or ""
        if include_snapshots:
            out["snapshots"] = self.load_all_snapshots(pid, target_id=eff_tid)
        return out

    def update_project(self, project_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        if not isinstance(patch, dict):
            raise ValueError("patch must be an object")
        with self._lock:
            exists = self._conn.execute("SELECT 1 FROM projects WHERE id = ?", (pid,)).fetchone()
            if not exists:
                return None
            sets: list[str] = []
            vals: list[Any] = []

            str_fields = {
                "name": 100,
                "description": 2000,
                "image_path": 1024,
                "lab_dir": 1024,
                "minidump_path": 1024,
                "auto_out_dir": 1024,
                "pe_sha256": 128,
                "arch": 32,
                "vmp_summary": 160,
                "active_tab": 64,
                "active_session_id": 64,
                "notes_markdown": 200_000,
            }
            for k, max_len in str_fields.items():
                if k in patch and patch[k] is not None:
                    v = str(patch[k])
                    if k != "notes_markdown":
                        v = v.strip()
                    sets.append(f"{k} = ?")
                    vals.append(v[:max_len])

            if "pe_path" in patch and patch["pe_path"] is not None:
                pe_s = str(patch["pe_path"]).strip()[:1024]
                sets.append("pe_path = ?")
                vals.append(pe_s)
                sets.append("pe_path_norm = ?")
                vals.append(_norm_path_key(pe_s))

            if "pinned" in patch:
                sets.append("pinned = ?")
                vals.append(1 if patch["pinned"] else 0)

            if "tags" in patch and isinstance(patch["tags"], list):
                clean_tags = [str(t).strip()[:32] for t in patch["tags"] if str(t).strip()][:16]
                sets.append("tags_json = ?")
                vals.append(json.dumps(clean_tags, ensure_ascii=False))

            if "ai_settings" in patch and isinstance(patch["ai_settings"], dict):
                safe_settings = _strip_sensitive_fields(patch["ai_settings"])
                sets.append("ai_settings_json = ?")
                vals.append(json.dumps(safe_settings, ensure_ascii=False))

            if "bookmarks" in patch and isinstance(patch["bookmarks"], list):
                clean_bm = []
                for b in patch["bookmarks"][:120]:
                    if isinstance(b, dict) and str(b.get("rva") or "").strip():
                        clean_bm.append({
                            "rva": str(b["rva"]).strip()[:32],
                            "label": str(b.get("label") or "").strip()[:120],
                            "note": str(b.get("note") or "").strip()[:400],
                            "created_at": float(b.get("created_at") or time.time()),
                        })
                sets.append("bookmarks_json = ?")
                vals.append(json.dumps(clean_bm, ensure_ascii=False))

            if sets:
                sets.append("updated_at = ?")
                vals.append(time.time())
                vals.append(pid)
                self._conn.execute(f"UPDATE projects SET {', '.join(sets)} WHERE id = ?", vals)
                if any(
                    k in patch
                    for k in ("pe_path", "image_path", "lab_dir", "minidump_path", "auto_out_dir", "arch", "vmp_summary")
                ):
                    self._sync_primary_target_from_project_locked(pid)
                self._commit_locked()
            return self.get_project(pid, include_snapshots=False)

    def set_active_project(self, project_id: str) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM projects WHERE id = ?", (pid,)).fetchone()
            if not row:
                return None
            self._set_meta_locked("active_project_id", pid)
            self._conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (time.time(), pid))
            self._commit_locked()
            return self.get_project(pid, include_snapshots=False)

    def delete_project(self, project_id: str) -> bool:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            cur = self._conn.execute("DELETE FROM projects WHERE id = ?", (pid,))
            deleted = cur.rowcount > 0
            if deleted:
                if self._get_meta_locked("active_project_id", "") == pid:
                    nxt = self._conn.execute(
                        "SELECT id FROM projects ORDER BY pinned DESC, updated_at DESC LIMIT 1"
                    ).fetchone()
                    self._set_meta_locked("active_project_id", str(nxt["id"]) if nxt else "")
                self._commit_locked()
                snap_root = self._projects_dir / pid
                if snap_root.is_dir():
                    shutil.rmtree(snap_root, ignore_errors=True)
            return deleted

    def upsert_bookmark(
        self,
        project_id: str,
        *,
        rva: str,
        label: str = "",
        note: str = "",
    ) -> list[dict[str, Any]]:
        pid = _validate_id(project_id, "project_id")
        clean_rva = str(rva or "").strip()[:32]
        if not clean_rva:
            raise ValueError("rva is required")
        with self._lock:
            row = self._conn.execute("SELECT bookmarks_json FROM projects WHERE id = ?", (pid,)).fetchone()
            if not row:
                raise KeyError(f"Project not found: {pid}")
            bms: list[dict[str, Any]] = _json_loads_safe(row["bookmarks_json"], [])
            rva_low = clean_rva.lower()
            entry = {
                "rva": clean_rva,
                "label": str(label or "").strip()[:120] or f"addr_{clean_rva}",
                "note": str(note or "").strip()[:400],
                "created_at": time.time(),
            }
            updated = [b for b in bms if str(b.get("rva") or "").lower() != rva_low]
            updated.insert(0, entry)
            updated = updated[:120]
            self._conn.execute(
                "UPDATE projects SET bookmarks_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(updated, ensure_ascii=False), time.time(), pid),
            )
            self._commit_locked()
            return updated

    def delete_bookmark(self, project_id: str, rva: str) -> list[dict[str, Any]]:
        pid = _validate_id(project_id, "project_id")
        rva_low = str(rva or "").strip().lower()
        with self._lock:
            row = self._conn.execute("SELECT bookmarks_json FROM projects WHERE id = ?", (pid,)).fetchone()
            if not row:
                raise KeyError(f"Project not found: {pid}")
            bms: list[dict[str, Any]] = _json_loads_safe(row["bookmarks_json"], [])
            kept = [b for b in bms if str(b.get("rva") or "").lower() != rva_low]
            self._conn.execute(
                "UPDATE projects SET bookmarks_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(kept, ensure_ascii=False), time.time(), pid),
            )
            self._commit_locked()
            return kept

    def merge_explored_functions(
        self,
        project_id: str,
        funcs: list[dict[str, Any]],
        *,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not funcs:
            return []
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT explored_functions_json FROM projects WHERE id = ?", (pid,)
            ).fetchone()
            if not row:
                return []
            existing: list[dict[str, Any]] = _json_loads_safe(row["explored_functions_json"], [])
            by_rva: dict[str, dict[str, Any]] = {}
            for item in existing:
                if isinstance(item, dict) and item.get("function_rva"):
                    by_rva[str(item["function_rva"]).upper()] = item
            for item in funcs:
                if isinstance(item, dict) and item.get("function_rva"):
                    by_rva[str(item["function_rva"]).upper()] = {
                        "function_rva": str(item["function_rva"]),
                        "label": str(item.get("label") or ""),
                        "outline": list(item.get("outline") or [])[:6],
                        "strings": list(item.get("strings") or [])[:4],
                    }
            merged = list(by_rva.values())[-60:]
            now = time.time()
            self._conn.execute(
                "UPDATE projects SET explored_functions_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(merged, ensure_ascii=False), now, pid),
            )
            if session_id:
                sid = _validate_id(session_id, "session_id")
                srow = self._conn.execute(
                    "SELECT explored_functions_json FROM sessions WHERE id = ?", (sid,)
                ).fetchone()
                if srow:
                    s_ex: list[dict[str, Any]] = _json_loads_safe(srow["explored_functions_json"], [])
                    s_map = {str(x["function_rva"]).upper(): x for x in s_ex if isinstance(x, dict) and x.get("function_rva")}
                    for item in funcs:
                        if isinstance(item, dict) and item.get("function_rva"):
                            s_map[str(item["function_rva"]).upper()] = by_rva[str(item["function_rva"]).upper()]
                    s_merged = list(s_map.values())[-40:]
                    self._conn.execute(
                        "UPDATE sessions SET explored_functions_json = ?, updated_at = ? WHERE id = ?",
                        (json.dumps(s_merged, ensure_ascii=False), now, sid),
                    )
            self._commit_locked()
            return merged

    # -------------------------------------------------------------------------
    # Multi-Target Project Dependencies & Per-Target Snapshot Isolation (v1.13)
    # -------------------------------------------------------------------------
    def _sync_primary_target_from_project_locked(self, project_id: str, *, create_only: bool = False) -> str:
        prow = self._conn.execute(
            """
            SELECT pe_path, image_path, lab_dir, minidump_path, auto_out_dir,
                   arch, vmp_summary, snapshots_meta_json, active_target_id, created_at, updated_at
            FROM projects WHERE id = ?
            """,
            (project_id,),
        ).fetchone()
        if not prow:
            return ""
        pe_p = str(prow["pe_path"] or "").strip()
        if not pe_p:
            return ""
        prim = self._conn.execute(
            "SELECT id FROM project_targets WHERE project_id = ? AND is_primary = 1 LIMIT 1",
            (project_id,),
        ).fetchone()
        ext = Path(pe_p).suffix.lower()
        pkind = "SYS" if ext == ".sys" else ("DLL" if ext == ".dll" else "EXE")
        try:
            fsz = int(Path(pe_p).stat().st_size) if Path(pe_p).is_file() else 0
        except OSError:
            fsz = 0
        now = time.time()
        if prim:
            tid = str(prim["id"])
            if not create_only:
                self._conn.execute(
                    """
                    UPDATE project_targets
                    SET label = ?, file_path = ?, file_path_norm = ?,
                        image_path = ?, lab_dir = ?, minidump_path = ?, auto_out_dir = ?,
                        pe_kind = ?, arch = ?, file_size = ?, vmp_summary = ?,
                        snapshots_meta_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        Path(pe_p).name,
                        pe_p,
                        _norm_path_key(pe_p),
                        str(prow["image_path"] or ""),
                        str(prow["lab_dir"] or ""),
                        str(prow["minidump_path"] or ""),
                        str(prow["auto_out_dir"] or ""),
                        pkind,
                        str(prow["arch"] or ""),
                        fsz,
                        str(prow["vmp_summary"] or ""),
                        str(prow["snapshots_meta_json"] or "{}"),
                        now,
                        tid,
                    ),
                )
            if not str(prow["active_target_id"] or "").strip():
                self._conn.execute("UPDATE projects SET active_target_id = ? WHERE id = ?", (tid, project_id))
            return tid

        tid = f"tgt_{uuid.uuid4().hex[:10]}"
        self._conn.execute(
            """
            INSERT INTO project_targets(
                id, project_id, role, label, file_path, file_path_norm,
                image_path, lab_dir, minidump_path, auto_out_dir,
                pe_kind, arch, file_size, vmp_summary, driver_summary_json,
                notes, snapshots_meta_json, is_primary, sort_order, created_at, updated_at
            ) VALUES (?, ?, 'primary', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', '', ?, 1, 0, ?, ?)
            """,
            (
                tid,
                project_id,
                Path(pe_p).name,
                pe_p,
                _norm_path_key(pe_p),
                str(prow["image_path"] or ""),
                str(prow["lab_dir"] or ""),
                str(prow["minidump_path"] or ""),
                str(prow["auto_out_dir"] or ""),
                pkind,
                str(prow["arch"] or ""),
                fsz,
                str(prow["vmp_summary"] or ""),
                str(prow["snapshots_meta_json"] or "{}"),
                float(prow["created_at"] or now),
                now,
            ),
        )
        if not str(prow["active_target_id"] or "").strip():
            self._conn.execute("UPDATE projects SET active_target_id = ? WHERE id = ?", (tid, project_id))
        return tid

    def _is_primary_target_locked(self, project_id: str, target_id: str | None) -> tuple[bool, str]:
        """Return ``(is_primary, resolved_target_id)`` for snapshot routing."""
        if not target_id or str(target_id).strip().lower() == "primary":
            prim = self._conn.execute(
                "SELECT id FROM project_targets WHERE project_id = ? AND is_primary = 1 LIMIT 1",
                (project_id,),
            ).fetchone()
            return True, (str(prim["id"]) if prim else "")
        tid = _validate_id(str(target_id), "target_id")
        row = self._conn.execute(
            "SELECT id, is_primary FROM project_targets WHERE project_id = ? AND id = ?",
            (project_id, tid),
        ).fetchone()
        if not row:
            raise KeyError(f"Target not found: {tid}")
        return bool(row["is_primary"]), str(row["id"])

    def list_targets(self, project_id: str) -> list[dict[str, Any]]:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            self._sync_primary_target_from_project_locked(pid, create_only=True)
            if self._conn.in_transaction:
                self._commit_locked()
            rows = self._conn.execute(
                """
                SELECT * FROM project_targets
                WHERE project_id = ?
                ORDER BY is_primary DESC, sort_order ASC, created_at ASC
                """,
                (pid,),
            ).fetchall()
            return [self._target_row_to_dict(r) for r in rows]

    def get_target(self, project_id: str, target_id: str) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            if str(target_id or "").strip().lower() == "primary":
                self._sync_primary_target_from_project_locked(pid, create_only=True)
                if self._conn.in_transaction:
                    self._commit_locked()
                row = self._conn.execute(
                    "SELECT * FROM project_targets WHERE project_id = ? AND is_primary = 1 LIMIT 1",
                    (pid,),
                ).fetchone()
            else:
                tid = _validate_id(target_id, "target_id")
                row = self._conn.execute(
                    "SELECT * FROM project_targets WHERE project_id = ? AND id = ?",
                    (pid, tid),
                ).fetchone()
            return self._target_row_to_dict(row) if row else None

    def resolve_target(self, project_id: str, target_ref: str | None) -> dict[str, Any] | None:
        """Resolve a target by ID, ``'primary'``, exact filename, or case-insensitive label."""
        pid = _validate_id(project_id, "project_id")
        ref = str(target_ref or "").strip()
        targets = self.list_targets(pid)
        if not targets:
            return None
        if not ref or ref.lower() == "primary":
            return next((t for t in targets if t["is_primary"]), targets[0])
        for t in targets:
            if t["id"] == ref:
                return t
        ref_low = ref.lower()
        for t in targets:
            if t["label"].lower() == ref_low or Path(t["file_path"]).name.lower() == ref_low:
                return t
        for t in targets:
            if ref_low in t["label"].lower() or ref_low in Path(t["file_path"]).name.lower():
                return t
        return None

    def add_target(
        self,
        project_id: str,
        file_path: str,
        *,
        role: str | None = None,
        label: str | None = None,
        image_path: str = "",
        lab_dir: str = "",
        minidump_path: str = "",
        auto_out_dir: str = "",
        pe_kind: str = "",
        arch: str = "",
        file_size: int = 0,
        vmp_summary: str = "",
        driver_summary: dict[str, Any] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        fp = str(file_path or "").strip()[:1024]
        if not fp:
            raise ValueError("file_path is required")
        fnorm = _norm_path_key(fp)
        p_obj = Path(fp)
        ext = p_obj.suffix.lower()

        # Infer role & pe_kind cleanly
        pe_k = str(pe_kind or "").strip().upper()
        if not pe_k:
            if ext == ".sys":
                pe_k = "SYS"
            elif ext == ".dll":
                pe_k = "DLL"
            elif ext in (".exe", ".ocx", ".drv", ".cpl", ".scr"):
                pe_k = "EXE"
            else:
                pe_k = "FILE"

        eff_role = str(role or "").strip().lower()
        if eff_role not in VALID_TARGET_ROLES or eff_role == "primary":
            if pe_k == "SYS":
                eff_role = "driver"
            elif pe_k == "DLL":
                eff_role = "dll"
            elif pe_k == "EXE":
                eff_role = "exe"
            else:
                eff_role = "attachment"

        eff_label = str(label or "").strip()[:120] or p_obj.name
        if not file_size and p_obj.is_file():
            try:
                file_size = int(p_obj.stat().st_size)
            except OSError:
                file_size = 0
        sort_map = {"driver": 10, "dll": 20, "exe": 30, "attachment": 50}
        sort_ord = sort_map.get(eff_role, 40)

        with self._lock:
            exists_p = self._conn.execute("SELECT 1 FROM projects WHERE id = ?", (pid,)).fetchone()
            if not exists_p:
                raise KeyError(f"Project not found: {pid}")
            self._sync_primary_target_from_project_locked(pid, create_only=True)

            dup = self._conn.execute(
                "SELECT * FROM project_targets WHERE project_id = ? AND file_path_norm = ? LIMIT 1",
                (pid, fnorm),
            ).fetchone()
            now = time.time()
            if dup:
                tid = str(dup["id"])
                patch_upd: dict[str, Any] = {}
                if label:
                    patch_upd["label"] = eff_label
                if image_path:
                    patch_upd["image_path"] = image_path
                if lab_dir:
                    patch_upd["lab_dir"] = lab_dir
                if minidump_path:
                    patch_upd["minidump_path"] = minidump_path
                if auto_out_dir:
                    patch_upd["auto_out_dir"] = auto_out_dir
                if arch:
                    patch_upd["arch"] = arch
                if vmp_summary:
                    patch_upd["vmp_summary"] = vmp_summary
                if driver_summary:
                    patch_upd["driver_summary"] = driver_summary
                if notes:
                    patch_upd["notes"] = notes
                if patch_upd:
                    self.update_target(pid, tid, patch_upd)
                return {"created": False, "target": self.get_target(pid, tid)}

            tid = f"tgt_{uuid.uuid4().hex[:10]}"
            drv_json = json.dumps(_strip_sensitive_fields(driver_summary or {}), ensure_ascii=False)
            self._conn.execute(
                """
                INSERT INTO project_targets(
                    id, project_id, role, label, file_path, file_path_norm,
                    image_path, lab_dir, minidump_path, auto_out_dir,
                    pe_kind, arch, file_size, vmp_summary, driver_summary_json,
                    notes, snapshots_meta_json, is_primary, sort_order, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 0, ?, ?, ?)
                """,
                (
                    tid,
                    pid,
                    eff_role,
                    eff_label,
                    fp,
                    fnorm,
                    str(image_path or "").strip()[:1024],
                    str(lab_dir or "").strip()[:1024],
                    str(minidump_path or "").strip()[:1024],
                    str(auto_out_dir or "").strip()[:1024],
                    pe_k[:16],
                    str(arch or "").strip()[:32],
                    int(file_size or 0),
                    str(vmp_summary or "").strip()[:160],
                    drv_json,
                    str(notes or "").strip()[:1000],
                    sort_ord,
                    now,
                    now,
                ),
            )
            self._conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (now, pid))
            self._commit_locked()
            return {"created": True, "target": self.get_target(pid, tid)}

    def update_target(self, project_id: str, target_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        tid = _validate_id(target_id, "target_id")
        if not isinstance(patch, dict):
            raise ValueError("patch must be an object")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM project_targets WHERE project_id = ? AND id = ?",
                (pid, tid),
            ).fetchone()
            if not row:
                return None
            sets: list[str] = []
            vals: list[Any] = []
            str_fields = {
                "label": 120,
                "image_path": 1024,
                "lab_dir": 1024,
                "minidump_path": 1024,
                "auto_out_dir": 1024,
                "pe_kind": 16,
                "arch": 32,
                "vmp_summary": 160,
                "notes": 1000,
            }
            for k, max_len in str_fields.items():
                if k in patch and patch[k] is not None:
                    sets.append(f"{k} = ?")
                    vals.append(str(patch[k]).strip()[:max_len])
            if "role" in patch and patch["role"] is not None and not bool(row["is_primary"]):
                rl = str(patch["role"]).strip().lower()
                if rl in VALID_TARGET_ROLES and rl != "primary":
                    sets.append("role = ?")
                    vals.append(rl)
            if "file_size" in patch and patch["file_size"] is not None:
                sets.append("file_size = ?")
                vals.append(int(patch["file_size"]))
            if "driver_summary" in patch and isinstance(patch["driver_summary"], dict):
                sets.append("driver_summary_json = ?")
                vals.append(json.dumps(_strip_sensitive_fields(patch["driver_summary"]), ensure_ascii=False))

            now = time.time()
            if sets:
                sets.append("updated_at = ?")
                vals.append(now)
                vals.append(pid)
                vals.append(tid)
                self._conn.execute(
                    f"UPDATE project_targets SET {', '.join(sets)} WHERE project_id = ? AND id = ?",
                    vals,
                )
                # Keep projects row mirrored if editing primary target
                if bool(row["is_primary"]):
                    p_sets: list[str] = []
                    p_vals: list[Any] = []
                    for mk in ("image_path", "lab_dir", "minidump_path", "auto_out_dir", "arch", "vmp_summary"):
                        if mk in patch and patch[mk] is not None:
                            p_sets.append(f"{mk} = ?")
                            p_vals.append(str(patch[mk]).strip())
                    if p_sets:
                        p_sets.append("updated_at = ?")
                        p_vals.append(now)
                        p_vals.append(pid)
                        self._conn.execute(f"UPDATE projects SET {', '.join(p_sets)} WHERE id = ?", p_vals)
                else:
                    self._conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (now, pid))
                self._commit_locked()
            return self.get_target(pid, tid)

    def set_active_target(self, project_id: str, target_id: str) -> dict[str, Any] | None:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            tgt = self.get_target(pid, target_id)
            if not tgt:
                return None
            if tgt["role"] == "attachment" or tgt["pe_kind"] == "FILE":
                raise ValueError("非 PE 辅助资料不能设为分析主工作台目标，请直接在 AI 中引用读取。")
            now = time.time()
            self._conn.execute(
                "UPDATE projects SET active_target_id = ?, updated_at = ? WHERE id = ?",
                (tgt["id"], now, pid),
            )
            self._commit_locked()
            return tgt

    def delete_target(self, project_id: str, target_id: str) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        tid = _validate_id(target_id, "target_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT id, is_primary FROM project_targets WHERE project_id = ? AND id = ?",
                (pid, tid),
            ).fetchone()
            if not row:
                return {"deleted": False}
            if bool(row["is_primary"]):
                raise ValueError("不能删除工程主目标 PE（请在项目管理中删除或替换整个工程）。")
            self._conn.execute("DELETE FROM project_targets WHERE project_id = ? AND id = ?", (pid, tid))
            # If deleted target was active, fall back to primary target
            prow = self._conn.execute("SELECT active_target_id FROM projects WHERE id = ?", (pid,)).fetchone()
            next_tid = str(prow["active_target_id"] or "") if prow else ""
            if next_tid == tid:
                prim = self._conn.execute(
                    "SELECT id FROM project_targets WHERE project_id = ? AND is_primary = 1 LIMIT 1",
                    (pid,),
                ).fetchone()
                next_tid = str(prim["id"]) if prim else ""
                self._conn.execute(
                    "UPDATE projects SET active_target_id = ?, updated_at = ? WHERE id = ?",
                    (next_tid, time.time(), pid),
                )
            self._commit_locked()
            t_snap_dir = self._projects_dir / pid / "snapshots" / "targets" / tid
            if t_snap_dir.exists():
                shutil.rmtree(t_snap_dir, ignore_errors=True)
            return {"deleted": True, "active_target_id": next_tid}

    # -------------------------------------------------------------------------
    # Compressed Heavy Analysis Snapshots (Atomic .json.gz)
    # -------------------------------------------------------------------------
    def _snapshot_file(self, project_id: str, kind: str, *, target_id: str | None = None, is_primary: bool = True) -> Path:
        pid = _validate_id(project_id, "project_id")
        k = _validate_snapshot_kind(kind)
        if is_primary or not target_id:
            return self._projects_dir / pid / "snapshots" / f"{k}.json.gz"
        tid = _validate_id(target_id, "target_id")
        return self._projects_dir / pid / "snapshots" / "targets" / tid / f"{k}.json.gz"

    def save_snapshot(
        self,
        project_id: str,
        kind: str,
        data: Any,
        *,
        summary: str | None = None,
        target_id: str | None = None,
    ) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        k = _validate_snapshot_kind(kind)
        # Perform multi-MB JSON serialization and gzip compression OUTSIDE `self._lock`
        safe_data = _strip_sensitive_fields(data)
        raw_bytes = json.dumps(safe_data, ensure_ascii=False).encode("utf-8")
        gz_bytes = gzip.compress(raw_bytes, compresslevel=4)

        with self._lock:
            row = self._conn.execute(
                "SELECT snapshots_meta_json FROM projects WHERE id = ?", (pid,)
            ).fetchone()
            if not row:
                raise KeyError(f"Project not found: {pid}")
            is_prim, resolved_tid = self._is_primary_target_locked(pid, target_id)
            dst = self._snapshot_file(pid, k, target_id=resolved_tid, is_primary=is_prim)

        # Atomic file write OUTSIDE `self._lock`
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = dst.with_suffix(dst.suffix + f".{uuid.uuid4().hex[:6]}.tmp")
        tmp_p.write_bytes(gz_bytes)
        tmp_p.replace(dst)

        now = time.time()
        entry_meta = {
            "updated_at": now,
            "size_bytes": len(gz_bytes),
            "raw_bytes": len(raw_bytes),
            "summary": str(summary or "")[:160],
        }
        with self._tx():
            row = self._conn.execute(
                "SELECT snapshots_meta_json FROM projects WHERE id = ?", (pid,)
            ).fetchone()
            if not row:
                raise KeyError(f"Project not found: {pid}")
            if is_prim:
                meta = _json_loads_safe(row["snapshots_meta_json"], {})
                meta[k] = entry_meta
                meta_json = json.dumps(meta, ensure_ascii=False)
                self._conn.execute(
                    "UPDATE projects SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                    (meta_json, now, pid),
                )
                if resolved_tid:
                    self._conn.execute(
                        "UPDATE project_targets SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                        (meta_json, now, resolved_tid),
                    )
            else:
                trow = self._conn.execute(
                    "SELECT snapshots_meta_json FROM project_targets WHERE project_id = ? AND id = ?",
                    (pid, resolved_tid),
                ).fetchone()
                tmeta = _json_loads_safe(trow["snapshots_meta_json"] if trow else "{}", {})
                tmeta[k] = entry_meta
                self._conn.execute(
                    "UPDATE project_targets SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(tmeta, ensure_ascii=False), now, resolved_tid),
                )
                self._conn.execute("UPDATE projects SET updated_at = ? WHERE id = ?", (now, pid))
            return entry_meta

    def load_snapshot(self, project_id: str, kind: str, *, target_id: str | None = None) -> Any | None:
        pid = _validate_id(project_id, "project_id")
        k = _validate_snapshot_kind(kind)
        with self._lock:
            try:
                is_prim, resolved_tid = self._is_primary_target_locked(pid, target_id)
            except KeyError:
                return None
            dst = self._snapshot_file(pid, k, target_id=resolved_tid, is_primary=is_prim)
        # Perform disk I/O, gzip decompression, and JSON decode OUTSIDE `self._lock`
        if not dst.is_file():
            return None
        try:
            raw = gzip.decompress(dst.read_bytes()).decode("utf-8", errors="replace")
            return json.loads(raw)
        except Exception:
            return None

    def load_all_snapshots(self, project_id: str, *, target_id: str | None = None) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            try:
                is_prim, resolved_tid = self._is_primary_target_locked(pid, target_id)
            except KeyError:
                return {}
            paths = [
                (k, self._snapshot_file(pid, k, target_id=resolved_tid, is_primary=is_prim))
                for k in sorted(VALID_SNAPSHOT_KINDS)
            ]
        out: dict[str, Any] = {}
        for k, dst in paths:
            if not dst.is_file():
                continue
            try:
                raw = gzip.decompress(dst.read_bytes()).decode("utf-8", errors="replace")
                val = json.loads(raw)
                if val is not None:
                    out[k] = val
            except Exception:
                continue
        return out

    def delete_snapshot(self, project_id: str, kind: str, *, target_id: str | None = None) -> bool:
        pid = _validate_id(project_id, "project_id")
        k = _validate_snapshot_kind(kind)
        with self._lock:
            row = self._conn.execute(
                "SELECT snapshots_meta_json FROM projects WHERE id = ?", (pid,)
            ).fetchone()
            if not row:
                return False
            try:
                is_prim, resolved_tid = self._is_primary_target_locked(pid, target_id)
            except KeyError:
                return False
            dst = self._snapshot_file(pid, k, target_id=resolved_tid, is_primary=is_prim)
            existed = dst.is_file()
            if existed:
                try:
                    dst.unlink()
                except OSError:
                    pass
            now = time.time()
            if is_prim:
                meta = _json_loads_safe(row["snapshots_meta_json"], {})
                if k in meta:
                    meta.pop(k, None)
                    existed = True
                meta_json = json.dumps(meta, ensure_ascii=False)
                self._conn.execute(
                    "UPDATE projects SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                    (meta_json, now, pid),
                )
                if resolved_tid:
                    self._conn.execute(
                        "UPDATE project_targets SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                        (meta_json, now, resolved_tid),
                    )
            else:
                trow = self._conn.execute(
                    "SELECT snapshots_meta_json FROM project_targets WHERE project_id = ? AND id = ?",
                    (pid, resolved_tid),
                ).fetchone()
                tmeta = _json_loads_safe(trow["snapshots_meta_json"] if trow else "{}", {})
                if k in tmeta:
                    tmeta.pop(k, None)
                    existed = True
                self._conn.execute(
                    "UPDATE project_targets SET snapshots_meta_json = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(tmeta, ensure_ascii=False), now, resolved_tid),
                )
            self._commit_locked()
            return existed

    def append_disasm_snapshot(
        self,
        project_id: str,
        disasm_obj: dict[str, Any],
        *,
        max_keep: int = 20,
        target_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not isinstance(disasm_obj, dict) or not disasm_obj.get("function_rva"):
            return []
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            cur_list = self.load_snapshot(pid, "disasm_history", target_id=target_id)
            if not isinstance(cur_list, list):
                cur_list = []
            rva_u = str(disasm_obj["function_rva"]).upper()
            compact_item = {
                "function_rva": disasm_obj.get("function_rva"),
                "label": disasm_obj.get("label") or "",
                "blocks_recovered": disasm_obj.get("blocks_recovered", 0),
                "instructions_decoded": disasm_obj.get("instructions_decoded", 0),
                "stubs_penetrated": disasm_obj.get("stubs_penetrated", 0),
                "fake_trailers_skipped": disasm_obj.get("fake_trailers_skipped", 0),
                "prefix_splits_folded": disasm_obj.get("prefix_splits_folded", 0),
                "execution_outline": (disasm_obj.get("execution_outline") or [])[:32],
                "referenced_strings": (disasm_obj.get("referenced_strings") or [])[:25],
                "vmt_calls": (disasm_obj.get("vmt_calls") or [])[:16],
                "vm_calls": (disasm_obj.get("vm_calls") or [])[:16],
                "annotated_asm": str(disasm_obj.get("annotated_asm") or "")[:40_000],
            }
            updated = [compact_item] + [
                d for d in cur_list if isinstance(d, dict) and str(d.get("function_rva") or "").upper() != rva_u
            ]
            updated = updated[: max(1, min(int(max_keep), 40))]
            self.save_snapshot(
                pid,
                "disasm_history",
                updated,
                summary=f"{len(updated)} functions (latest {compact_item['function_rva']})",
                target_id=target_id,
            )
            return updated

    # -------------------------------------------------------------------------
    # Sessions & Durable Messages
    # -------------------------------------------------------------------------
    def list_sessions(
        self,
        project_id: str,
        *,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        pid = _validate_id(project_id, "project_id")
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sessions WHERE project_id = ? ORDER BY pinned DESC, updated_at DESC",
                (pid,),
            ).fetchall()
            q_low = str(query or "").strip().lower()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = self._session_row_to_dict(r)
                if q_low:
                    hay = f"{d['title']} {d['summary_excerpt']} {d['model_last']}".lower()
                    if q_low not in hay:
                        # Also check if any message in this session matches query
                        m_hit = self._conn.execute(
                            """
                            SELECT 1 FROM messages
                            WHERE session_id = ?
                              AND (lower(content) LIKE ? OR lower(thinking) LIKE ? OR lower(tools_json) LIKE ?)
                            LIMIT 1
                            """,
                            (d["id"], f"%{q_low}%", f"%{q_low}%", f"%{q_low}%"),
                        ).fetchone()
                        if not m_hit:
                            continue
                out.append(d)
            return out

    def create_session(
        self,
        project_id: str,
        *,
        title: str = "新会话",
        set_active: bool = True,
    ) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        now = time.time()
        sid = f"sess_{uuid.uuid4().hex[:10]}"
        clean_title = str(title or "新会话").strip()[:100] or "新会话"
        with self._lock:
            exists = self._conn.execute("SELECT 1 FROM projects WHERE id = ?", (pid,)).fetchone()
            if not exists:
                raise KeyError(f"Project not found: {pid}")
            self._conn.execute(
                """
                INSERT INTO sessions(
                    id, project_id, title, pinned, archived, model_last, profile_id_last,
                    message_count, tool_calls_total, explored_functions_json, summary_excerpt,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 0, 0, '', '', 0, 0, '[]', '', ?, ?)
                """,
                (sid, pid, clean_title, now, now),
            )
            if set_active:
                self._conn.execute(
                    "UPDATE projects SET active_session_id = ?, updated_at = ? WHERE id = ?",
                    (sid, now, pid),
                )
            self._commit_locked()
            return self.get_session(sid, include_messages=True) or {}

    def get_session(
        self,
        session_id: str,
        *,
        include_messages: bool = True,
    ) -> dict[str, Any] | None:
        sid = _validate_id(session_id, "session_id")
        with self._lock:
            row = self._conn.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not row:
                return None
            out = self._session_row_to_dict(row)
            if include_messages:
                mrows = self._conn.execute(
                    "SELECT * FROM messages WHERE session_id = ? ORDER BY seq ASC, created_at ASC",
                    (sid,),
                ).fetchall()
                out["messages"] = [self._message_row_to_dict(m) for m in mrows]
            return out

    def update_session(
        self,
        session_id: str,
        *,
        title: str | None = None,
        pinned: bool | None = None,
        archived: bool | None = None,
        set_active: bool = False,
    ) -> dict[str, Any] | None:
        sid = _validate_id(session_id, "session_id")
        with self._lock:
            row = self._conn.execute("SELECT project_id FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not row:
                return None
            pid = str(row["project_id"])
            sets: list[str] = []
            vals: list[Any] = []
            if title is not None:
                clean_t = str(title).strip()[:100]
                if clean_t:
                    sets.append("title = ?")
                    vals.append(clean_t)
            if pinned is not None:
                sets.append("pinned = ?")
                vals.append(1 if pinned else 0)
            if archived is not None:
                sets.append("archived = ?")
                vals.append(1 if archived else 0)
            now = time.time()
            if sets:
                sets.append("updated_at = ?")
                vals.append(now)
                vals.append(sid)
                self._conn.execute(f"UPDATE sessions SET {', '.join(sets)} WHERE id = ?", vals)
            if set_active:
                self._conn.execute(
                    "UPDATE projects SET active_session_id = ?, updated_at = ? WHERE id = ?",
                    (sid, now, pid),
                )
            self._commit_locked()
            return self.get_session(sid, include_messages=False)

    def append_message(
        self,
        session_id: str,
        *,
        role: str,
        content: str = "",
        thinking: str = "",
        tools: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
        error: str = "",
        explored_functions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        sid = _validate_id(session_id, "session_id")
        clean_role = str(role or "").strip().lower()
        if clean_role not in ("user", "assistant"):
            raise ValueError(f"Unsupported role: {role!r}")
        now = time.time()
        mid = f"msg_{uuid.uuid4().hex[:12]}"
        safe_tools = _strip_sensitive_fields(tools or [])
        safe_meta = _strip_sensitive_fields(meta or {})

        with self._lock:
            srow = self._conn.execute(
                "SELECT project_id, title, message_count, tool_calls_total FROM sessions WHERE id = ?",
                (sid,),
            ).fetchone()
            if not srow:
                raise KeyError(f"Session not found: {sid}")
            pid = str(srow["project_id"])
            seq_row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM messages WHERE session_id = ?",
                (sid,),
            ).fetchone()
            next_seq = int(seq_row["max_seq"] or 0) + 1

            self._conn.execute(
                """
                INSERT INTO messages(
                    id, session_id, project_id, seq, role, content, thinking,
                    tools_json, meta_json, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    sid,
                    pid,
                    next_seq,
                    clean_role,
                    str(content or ""),
                    str(thinking or ""),
                    json.dumps(safe_tools, ensure_ascii=False),
                    json.dumps(safe_meta, ensure_ascii=False),
                    str(error or ""),
                    now,
                ),
            )

            new_msg_cnt = int(srow["message_count"] or 0) + 1
            new_tool_cnt = int(srow["tool_calls_total"] or 0) + len(safe_tools)
            new_title = str(srow["title"] or "新会话")
            if clean_role == "user" and new_title in ("新会话", "New Session", ""):
                new_title = _auto_session_title_from_prompt(content)

            excerpt = _clean_excerpt(content or error or thinking)
            model_last = str(safe_meta.get("model") or "")
            prof_last = str(safe_meta.get("profile_id") or "")

            sess_sets = [
                "title = ?",
                "message_count = ?",
                "tool_calls_total = ?",
                "updated_at = ?",
            ]
            sess_vals: list[Any] = [new_title, new_msg_cnt, new_tool_cnt, now]
            if excerpt:
                sess_sets.append("summary_excerpt = ?")
                sess_vals.append(excerpt)
            if model_last:
                sess_sets.append("model_last = ?")
                sess_vals.append(model_last)
            if prof_last:
                sess_sets.append("profile_id_last = ?")
                sess_vals.append(prof_last)
            sess_vals.append(sid)
            self._conn.execute(f"UPDATE sessions SET {', '.join(sess_sets)} WHERE id = ?", sess_vals)
            self._conn.execute(
                "UPDATE projects SET active_session_id = ?, updated_at = ? WHERE id = ?",
                (sid, now, pid),
            )
            self._commit_locked()

            if explored_functions:
                self.merge_explored_functions(pid, explored_functions, session_id=sid)

            mrow = self._conn.execute("SELECT * FROM messages WHERE id = ?", (mid,)).fetchone()
            assert mrow is not None
            return {
                "message": self._message_row_to_dict(mrow),
                "session_title": new_title,
                "message_count": new_msg_cnt,
            }

    def delete_message(
        self,
        session_id: str,
        message_id: str,
        *,
        truncate_after: bool = False,
        include_paired_user: bool = False,
    ) -> dict[str, Any]:
        sid = _validate_id(session_id, "session_id")
        mid = _validate_id(message_id, "message_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, project_id, role, content FROM messages WHERE id = ? AND session_id = ?",
                (mid, sid),
            ).fetchone()
            if not row:
                return {"deleted_count": 0, "restored_prompt": ""}
            seq = int(row["seq"])
            role = str(row["role"] or "").strip().lower()
            cut_seq = seq
            paired_user_id: str | None = None
            restored_prompt = str(row["content"] or "") if role == "user" else ""

            if include_paired_user and role == "assistant":
                prev = self._conn.execute(
                    """
                    SELECT id, seq, role, content
                    FROM messages
                    WHERE session_id = ? AND seq < ?
                    ORDER BY seq DESC
                    LIMIT 1
                    """,
                    (sid, seq),
                ).fetchone()
                if prev and str(prev["role"] or "").strip().lower() == "user":
                    cut_seq = int(prev["seq"])
                    paired_user_id = str(prev["id"])
                    restored_prompt = str(prev["content"] or "")

            if truncate_after:
                cur = self._conn.execute(
                    "DELETE FROM messages WHERE session_id = ? AND seq >= ?",
                    (sid, cut_seq),
                )
            elif paired_user_id:
                cur = self._conn.execute(
                    "DELETE FROM messages WHERE session_id = ? AND id IN (?, ?)",
                    (sid, paired_user_id, mid),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM messages WHERE id = ? AND session_id = ?",
                    (mid, sid),
                )
            deleted_cnt = int(cur.rowcount or 0)
            self._recompute_session_stats_locked(sid)
            self._commit_locked()
            return {
                "deleted_count": deleted_cnt,
                "restored_prompt": restored_prompt,
                "session": self.get_session(sid, include_messages=True),
            }

    def _recompute_session_stats_locked(self, session_id: str) -> None:
        mrows = self._conn.execute(
            "SELECT content, error, tools_json, meta_json FROM messages WHERE session_id = ? ORDER BY seq ASC",
            (session_id,),
        ).fetchall()
        msg_cnt = len(mrows)
        tool_cnt = 0
        excerpt = ""
        model_last = ""
        for mr in mrows:
            tools = _json_loads_safe(mr["tools_json"], [])
            tool_cnt += len(tools)
            meta = _json_loads_safe(mr["meta_json"], {})
            if meta.get("model"):
                model_last = str(meta["model"])
            cand = _clean_excerpt(mr["content"] or mr["error"])
            if cand:
                excerpt = cand
        self._conn.execute(
            """
            UPDATE sessions
            SET message_count = ?, tool_calls_total = ?, summary_excerpt = ?, model_last = ?, updated_at = ?
            WHERE id = ?
            """,
            (msg_cnt, tool_cnt, excerpt, model_last, time.time(), session_id),
        )

    def fork_session(
        self,
        session_id: str,
        *,
        up_to_message_id: str | None = None,
        new_title: str | None = None,
    ) -> dict[str, Any]:
        sid = _validate_id(session_id, "session_id")
        with self._lock:
            src = self._conn.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not src:
                raise KeyError(f"Session not found: {sid}")
            pid = str(src["project_id"])
            max_seq: int | None = None
            if up_to_message_id:
                mid = _validate_id(up_to_message_id, "message_id")
                mrow = self._conn.execute(
                    "SELECT seq FROM messages WHERE id = ? AND session_id = ?", (mid, sid)
                ).fetchone()
                if mrow:
                    max_seq = int(mrow["seq"])

            if max_seq is not None:
                src_msgs = self._conn.execute(
                    "SELECT * FROM messages WHERE session_id = ? AND seq <= ? ORDER BY seq ASC",
                    (sid, max_seq),
                ).fetchall()
            else:
                src_msgs = self._conn.execute(
                    "SELECT * FROM messages WHERE session_id = ? ORDER BY seq ASC",
                    (sid,),
                ).fetchall()

            fork_title = str(new_title or "").strip()[:100] or f"🌿 {src['title']} (分支)"[:100]
            new_sid = f"sess_{uuid.uuid4().hex[:10]}"
            now = time.time()
            self._conn.execute(
                """
                INSERT INTO sessions(
                    id, project_id, title, pinned, archived, model_last, profile_id_last,
                    message_count, tool_calls_total, explored_functions_json, summary_excerpt,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 0, 0, ?, ?, 0, 0, ?, ?, ?, ?)
                """,
                (
                    new_sid,
                    pid,
                    fork_title,
                    str(src["model_last"] or ""),
                    str(src["profile_id_last"] or ""),
                    str(src["explored_functions_json"] or "[]"),
                    str(src["summary_excerpt"] or ""),
                    now,
                    now,
                ),
            )
            for idx_m, mr in enumerate(src_msgs, start=1):
                self._conn.execute(
                    """
                    INSERT INTO messages(
                        id, session_id, project_id, seq, role, content, thinking,
                        tools_json, meta_json, error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"msg_{uuid.uuid4().hex[:12]}",
                        new_sid,
                        pid,
                        idx_m,
                        str(mr["role"]),
                        str(mr["content"] or ""),
                        str(mr["thinking"] or ""),
                        str(mr["tools_json"] or "[]"),
                        str(mr["meta_json"] or "{}"),
                        str(mr["error"] or ""),
                        float(mr["created_at"]),
                    ),
                )
            self._recompute_session_stats_locked(new_sid)
            self._conn.execute(
                "UPDATE projects SET active_session_id = ?, updated_at = ? WHERE id = ?",
                (new_sid, now, pid),
            )
            self._commit_locked()
            return self.get_session(new_sid, include_messages=True) or {}

    def delete_session(self, session_id: str) -> dict[str, Any]:
        sid = _validate_id(session_id, "session_id")
        with self._lock:
            row = self._conn.execute("SELECT project_id FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not row:
                return {"deleted": False, "next_session_id": ""}
            pid = str(row["project_id"])
            self._conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            prow = self._conn.execute("SELECT active_session_id FROM projects WHERE id = ?", (pid,)).fetchone()
            next_sid = str(prow["active_session_id"] or "") if prow else ""
            if next_sid == sid:
                nxt = self._conn.execute(
                    "SELECT id FROM sessions WHERE project_id = ? ORDER BY pinned DESC, updated_at DESC LIMIT 1",
                    (pid,),
                ).fetchone()
                next_sid = str(nxt["id"]) if nxt else ""
                self._conn.execute(
                    "UPDATE projects SET active_session_id = ?, updated_at = ? WHERE id = ?",
                    (next_sid, time.time(), pid),
                )
            self._commit_locked()
            return {"deleted": True, "project_id": pid, "next_session_id": next_sid}

    def search_sessions(
        self,
        query: str,
        *,
        project_id: str | None = None,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        q = str(query or "").strip()
        if not q:
            return []
        q_low = q.lower()
        like_pat = f"%{q_low}%"
        cap = max(1, min(int(limit or 40), 100))

        def _make_snippet(text: str) -> str:
            low = text.lower()
            pos = low.find(q_low)
            if pos < 0:
                return _clean_excerpt(text, 120)
            start = max(0, pos - 38)
            end = min(len(text), pos + len(q) + 64)
            seg = re.sub(r"\s+", " ", text[start:end]).strip()
            return ("…" if start > 0 else "") + seg + ("…" if end < len(text) else "")

        with self._lock:
            proj_filter = ""
            args: list[Any] = [like_pat, like_pat, like_pat, like_pat]
            if project_id:
                pid = _validate_id(project_id, "project_id")
                proj_filter = " AND s.project_id = ?"
                args.append(pid)

            rows = self._conn.execute(
                f"""
                SELECT s.id AS session_id, s.project_id, s.title AS session_title,
                       s.updated_at AS session_updated_at, s.message_count, s.tool_calls_total,
                       p.name AS project_name, p.pe_path,
                       m.id AS message_id, m.role, m.content, m.thinking, m.tools_json
                FROM sessions s
                JOIN projects p ON p.id = s.project_id
                LEFT JOIN messages m ON m.session_id = s.id
                WHERE (
                    lower(s.title) LIKE ?
                    OR lower(COALESCE(m.content, '')) LIKE ?
                    OR lower(COALESCE(m.thinking, '')) LIKE ?
                    OR lower(COALESCE(m.tools_json, '')) LIKE ?
                ) {proj_filter}
                ORDER BY s.updated_at DESC, m.seq DESC
                LIMIT ?
                """,
                (*args, cap * 3),
            ).fetchall()

            seen_sess: set[str] = set()
            hits: list[dict[str, Any]] = []
            for r in rows:
                sid = str(r["session_id"])
                if sid in seen_sess:
                    continue
                seen_sess.add(sid)
                match_field = "title"
                snippet = str(r["session_title"] or "")
                content_s = str(r["content"] or "")
                think_s = str(r["thinking"] or "")
                tools_s = str(r["tools_json"] or "")
                if q_low in content_s.lower():
                    match_field = "content"
                    snippet = _make_snippet(content_s)
                elif q_low in tools_s.lower():
                    match_field = "tools"
                    snippet = _make_snippet(tools_s)
                elif q_low in think_s.lower():
                    match_field = "thinking"
                    snippet = _make_snippet(think_s)
                hits.append({
                    "session_id": sid,
                    "project_id": str(r["project_id"]),
                    "project_name": str(r["project_name"]),
                    "session_title": str(r["session_title"] or "新会话"),
                    "match_field": match_field,
                    "snippet": snippet,
                    "message_count": int(r["message_count"] or 0),
                    "tool_calls_total": int(r["tool_calls_total"] or 0),
                    "updated_at": float(r["session_updated_at"] or 0.0),
                })
                if len(hits) >= cap:
                    break
            return hits

    # -------------------------------------------------------------------------
    # Portable Zero-Secret Project Export & Import
    # -------------------------------------------------------------------------
    def export_project_bundle(
        self,
        project_id: str,
        *,
        include_snapshots: bool = False,
    ) -> dict[str, Any]:
        pid = _validate_id(project_id, "project_id")
        proj = self.get_project(pid, include_snapshots=False)
        if not proj:
            raise KeyError(f"Project not found: {pid}")
        with self._lock:
            sess_list = self.list_sessions(pid)
            full_sessions = [
                self.get_session(s["id"], include_messages=True)
                for s in sess_list
            ]
        target_snapshots: dict[str, dict[str, Any]] = {}
        if include_snapshots:
            proj["snapshots"] = self.load_all_snapshots(pid, target_id="primary")
            for t_obj in proj.get("targets") or []:
                tid = str(t_obj.get("id") or "")
                if not tid:
                    continue
                t_snaps = self.load_all_snapshots(pid, target_id=tid)
                if t_snaps:
                    target_snapshots[tid] = t_snaps
                    if not t_obj.get("is_primary"):
                        t_obj["snapshots"] = t_snaps
        bundle: dict[str, Any] = {
            "bundle_version": 2,
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime()),
            "project": _strip_sensitive_fields(proj),
            "sessions": _strip_sensitive_fields([s for s in full_sessions if s]),
        }
        if include_snapshots and target_snapshots:
            bundle["target_snapshots"] = _strip_sensitive_fields(target_snapshots)
        return bundle

    def import_project_bundle(
        self,
        bundle: dict[str, Any],
        *,
        set_active: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(bundle, dict) or not isinstance(bundle.get("project"), dict):
            raise ValueError("Invalid project bundle JSON (missing 'project' object)")
        src_p = _strip_sensitive_fields(bundle["project"])
        bundle_tgt_snaps = (
            _strip_sensitive_fields(bundle.get("target_snapshots"))
            if isinstance(bundle.get("target_snapshots"), dict)
            else {}
        )

        # Sanitize imported numeric/metadata structures to prevent Stored XSS or schema poisoning
        def _clean_tool_entry(t: Any) -> dict[str, Any]:
            if not isinstance(t, dict):
                return {}
            out_t = dict(t)
            try:
                out_t["elapsed_sec"] = round(float(t.get("elapsed_sec") or 0), 3)
            except (TypeError, ValueError):
                out_t["elapsed_sec"] = 0
            out_t["ok"] = bool(t.get("ok", True))
            out_t["done"] = bool(t.get("done", True))
            out_t["name"] = str(t.get("name") or "")[:120]
            out_t["summary"] = str(t.get("summary") or "")[:400]
            return out_t

        def _clean_meta_dict(m: Any) -> dict[str, Any]:
            if not isinstance(m, dict):
                return {}
            out_m = dict(m)
            for nk in ("rounds_used", "tool_calls_count", "context_chars"):
                if nk in out_m and out_m[nk] is not None:
                    try:
                        out_m[nk] = int(out_m[nk])
                    except (TypeError, ValueError):
                        out_m[nk] = 0
            if "elapsed_sec" in out_m and out_m["elapsed_sec"] is not None:
                try:
                    out_m["elapsed_sec"] = round(float(out_m["elapsed_sec"]), 3)
                except (TypeError, ValueError):
                    out_m["elapsed_sec"] = 0
            return out_m

        new_pid: str | None = None
        imported_sess_count = 0
        try:
            with self._tx():
                created = self.create_project(
                    name=str(src_p.get("name") or "导入的项目")[:100],
                    pe_path=str(src_p.get("pe_path") or ""),
                    image_path=str(src_p.get("image_path") or ""),
                    lab_dir=str(src_p.get("lab_dir") or ""),
                    minidump_path=str(src_p.get("minidump_path") or ""),
                    auto_out_dir=str(src_p.get("auto_out_dir") or ""),
                    description=str(src_p.get("description") or ""),
                    tags=src_p.get("tags") if isinstance(src_p.get("tags"), list) else [],
                    arch=str(src_p.get("arch") or ""),
                    vmp_summary=str(src_p.get("vmp_summary") or ""),
                    pe_sha256=str(src_p.get("pe_sha256") or ""),
                    set_active=set_active,
                )
                new_pid = created["id"]
                self.update_project(
                    new_pid,
                    {
                        "notes_markdown": str(src_p.get("notes_markdown") or ""),
                        "bookmarks": src_p.get("bookmarks") if isinstance(src_p.get("bookmarks"), list) else [],
                        "ai_settings": src_p.get("ai_settings") if isinstance(src_p.get("ai_settings"), dict) else {},
                        "active_tab": str(src_p.get("active_tab") or "tab-overview"),
                    },
                )
                if isinstance(src_p.get("explored_functions"), list):
                    self.merge_explored_functions(new_pid, src_p["explored_functions"])

                # Optional secondary targets (and their independent snapshots) inside v2 bundle
                src_targets = src_p.get("targets")
                if isinstance(src_targets, list):
                    for t_item in src_targets:
                        if not isinstance(t_item, dict) or t_item.get("is_primary"):
                            continue
                        fp_t = str(t_item.get("file_path") or "").strip()
                        if not fp_t:
                            continue
                        new_tgt_res = self.add_target(
                            new_pid,
                            fp_t,
                            role=str(t_item.get("role") or "") or None,
                            label=str(t_item.get("label") or "") or None,
                            image_path=str(t_item.get("image_path") or ""),
                            lab_dir=str(t_item.get("lab_dir") or ""),
                            minidump_path=str(t_item.get("minidump_path") or ""),
                            auto_out_dir=str(t_item.get("auto_out_dir") or ""),
                            pe_kind=str(t_item.get("pe_kind") or ""),
                            arch=str(t_item.get("arch") or ""),
                            file_size=int(t_item.get("file_size") or 0),
                            vmp_summary=str(t_item.get("vmp_summary") or ""),
                            driver_summary=t_item.get("driver_summary") if isinstance(t_item.get("driver_summary"), dict) else None,
                            notes=str(t_item.get("notes") or ""),
                        )
                        new_tgt = (
                            new_tgt_res.get("target")
                            if isinstance(new_tgt_res, dict) and isinstance(new_tgt_res.get("target"), dict)
                            else new_tgt_res
                        )
                        old_tid = str(t_item.get("id") or "")
                        sec_snaps = t_item.get("snapshots")
                        if not isinstance(sec_snaps, dict) and old_tid:
                            sec_snaps = bundle_tgt_snaps.get(old_tid)
                        if isinstance(sec_snaps, dict) and isinstance(new_tgt, dict) and new_tgt.get("id"):
                            for k, v in sec_snaps.items():
                                if k in VALID_SNAPSHOT_KINDS and v is not None:
                                    self.save_snapshot(
                                        new_pid, k, v, summary="imported", target_id=new_tgt["id"]
                                    )

                # Primary snapshots inside bundle (explicitly target_id="primary")
                snaps = src_p.get("snapshots")
                if isinstance(snaps, dict):
                    for k, v in snaps.items():
                        if k in VALID_SNAPSHOT_KINDS and v is not None:
                            self.save_snapshot(new_pid, k, v, summary="imported", target_id="primary")

                # Import sessions & messages with fresh IDs inside the same atomic transaction
                src_sessions = bundle.get("sessions") if isinstance(bundle.get("sessions"), list) else []
                for s_item in reversed(src_sessions):
                    if not isinstance(s_item, dict):
                        continue
                    new_s = self.create_session(
                        new_pid,
                        title=str(s_item.get("title") or "导入会话"),
                        set_active=True,
                    )
                    new_sid = new_s["id"]
                    if s_item.get("pinned"):
                        self.update_session(new_sid, pinned=True)
                    for m_item in s_item.get("messages") or []:
                        if not isinstance(m_item, dict):
                            continue
                        role = str(m_item.get("role") or "").lower()
                        if role not in ("user", "assistant"):
                            continue
                        raw_tools = m_item.get("tools") if isinstance(m_item.get("tools"), list) else []
                        self.append_message(
                            new_sid,
                            role=role,
                            content=str(m_item.get("content") or ""),
                            thinking=str(m_item.get("thinking") or ""),
                            tools=[_clean_tool_entry(t) for t in raw_tools if isinstance(t, dict)],
                            meta=_clean_meta_dict(m_item.get("meta")),
                            error=str(m_item.get("error") or ""),
                        )
                    imported_sess_count += 1
        except BaseException:
            if new_pid:
                shutil.rmtree(self._projects_dir / new_pid, ignore_errors=True)
            raise

        return {
            "project": self.get_project(new_pid, include_snapshots=False),
            "imported_sessions": imported_sess_count,
        }
