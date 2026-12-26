"""Hermetic WinDbg TTD + CDB runtime environment manager for ``vmplens.ttd``.

Provisions and manages a self-contained, version-locked portable TTD + CDB toolchain
under ``vmplens/ttd/_runtime/`` (gitignored, overridable via ``VMPLENS_TTD_RUNTIME_DIR``):

  1. **Zero WindowsApps Reparse-Point / Store Drift**: Resolves ``IO_REPARSE_TAG_APPEXECLINK``
     aliases from the host's Microsoft.WinDbg MSIX package (or downloads Microsoft's official
     ``https://aka.ms/windbg/download`` MSIX bundle when requested) and materialises a minimal
     ~86 MB portable ``amd64/`` runtime containing ``cdb.exe``, ``dbgeng.dll``, ``ttd/*``
     (including ``ttd/wow64/*`` for 32-bit WOW64 targets), ``JsProvider.dll``, and core extensions.
  2. **Hermetic Offline Execution**: Spawns ``cdb.exe`` with an isolated ``PATH`` (immune to
     legacy Windows Kits ``10.0.26100`` ``dbgeng.dll`` hijacking) and ``_NT_SYMBOL_PATH=""``
     (preventing ``srv*`` symbol-server stalls before ``.wds`` scripts even begin).
  3. **Structured ``.wds`` Batch Runner**: Wraps command blocks in deterministic markers and
     always prepends ``.sympath ""`` so ``$cursession.TTD.*`` queries never get mangled by shells.
"""

from __future__ import annotations

import ctypes
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from typing import Any


WINDBG_APPINSTALLER_URL = "https://aka.ms/windbg/download"

# Exact curated file sets (~86 MB total) required for x64 + x86 WOW64 TTD recording,
# indexing (`!index`), time travel (`!tt`, `ba w`, `g-`), and JS Data Model (`dx @$cursession.TTD.*`).
_AMD64_ROOT_FILES: tuple[str, ...] = (
    "cdb.exe",
    "dbgcore.dll",
    "dbgeng.dll",
    "dbghelp.dll",
    "dbgmodel.dll",
    "EngHost.exe",
    "msdia140.dll",
    "NOTICE.txt",
    "srcsrv.dll",
    "symsrv.dll",
    "systemregisters.xml",
)

_WINEXT_FILES: tuple[str, ...] = (
    "DbgEngCoreDMExt.dll",
    "DbgModelApiXtn.dll",
    "ext.dll",
    "icudtl.dat",
    "JsProvider.d.ts",
    "JsProvider.dll",
    "NTSnapshotComposition.dll",
    "PEBinComposition.dll",
    "systemregisters.xml",
    "uext.dll",
)

_WINXP_FILES: tuple[str, ...] = (
    "exts.dll",
    "ntsdexts.dll",
    "wow64exts.dll",
)


def default_runtime_dir() -> Path:
    """Return the subpackage-local isolated runtime directory (or ``VMPLENS_TTD_RUNTIME_DIR``)."""
    ov = (os.environ.get("VMPLENS_TTD_RUNTIME_DIR") or "").strip()
    if ov:
        return Path(ov).expanduser().resolve()
    return (Path(__file__).resolve().parent / "_runtime").resolve()


def _resolve_appexeclink_reparse(alias_path: Path) -> Path | None:
    """Resolve a Windows ``IO_REPARSE_TAG_APPEXECLINK`` (0x8000001B) zero-byte alias to its
    real ``C:\\Program Files\\WindowsApps\\...`` target without requiring elevation."""
    if sys.platform != "win32" or not alias_path.exists():
        return None

    # 1. Pure Win32 DeviceIoControl(FSCTL_GET_REPARSE_POINT) (< 0.5 ms, zero subprocess)
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        OPEN_EXISTING = 3
        FSCTL_GET_REPARSE_POINT = 0x000900A8
        IO_REPARSE_TAG_APPEXECLINK = 0x8000001B

        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.DeviceIoControl.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
        ]
        k32.DeviceIoControl.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        h = k32.CreateFileW(
            str(alias_path),
            0,  # 0 desired access reads reparse metadata even when file execution is blocked!
            7,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        invalid = ctypes.c_void_p(-1).value
        if h and int(h) != invalid:
            try:
                buf = ctypes.create_string_buffer(16384)
                ret_bytes = wintypes.DWORD(0)
                if k32.DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, None, 0, buf, 16384, ctypes.byref(ret_bytes), None):
                    raw = buf.raw[: int(ret_bytes.value)]
                    if len(raw) >= 12:
                        tag = struct.unpack_from("<I", raw, 0)[0]
                        if tag == IO_REPARSE_TAG_APPEXECLINK:
                            # Payload after 8-byte header + 4-byte version: 3 NUL-terminated UTF-16LE strings
                            # [0] PackageID, [1] AppUserModelID, [2] Target EXE Path!
                            wchars = raw[12:].decode("utf-16le", errors="ignore").split("\x00")
                            for s in wchars:
                                if ":\\" in s and s.lower().endswith(".exe") and os.path.isfile(s):
                                    return Path(s)
            finally:
                k32.CloseHandle(h)
    except Exception:
        pass

    # 2. Fallback: parse `fsutil reparsepoint query` stdout/hex
    try:
        proc = subprocess.run(
            ["fsutil", "reparsepoint", "query", str(alias_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5.0,
        )
        if proc.returncode == 0 and proc.stdout:
            # Extract UTF-16LE ASCII chars from hex dump if printed in hex rows
            m_path = re.search(r"([A-Za-z]:\\Program Files\\WindowsApps\\[^\r\n\x00]+?\.exe)", proc.stdout)
            if m_path and os.path.isfile(m_path.group(1)):
                return Path(m_path.group(1))
    except Exception:
        pass

    return None


def discover_host_windbg_amd64_dir() -> Path | None:
    """Locate an installed Microsoft.WinDbg MSIX ``amd64`` directory on the Windows host."""
    if sys.platform != "win32":
        return None

    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    wapps_alias_dir = Path(local_app) / "Microsoft" / "WindowsApps" / "Microsoft.WinDbg_8wekyb3d8bbwe"
    alias_candidates = [
        wapps_alias_dir / "amd64" / "TTD" / "TTD.exe",
        Path(local_app) / "Microsoft" / "WindowsApps" / "cdbX64.exe",
        Path(local_app) / "Microsoft" / "WindowsApps" / "WinDbgX.exe",
    ]
    for alias in alias_candidates:
        resolved = _resolve_appexeclink_reparse(alias)
        if resolved is not None:
            # Walk up to package root containing `amd64/cdb.exe` and `amd64/ttd/TTD.exe`
            for anc in [resolved.parent, *resolved.parents][:5]:
                cand_amd64 = anc if anc.name.lower() == "amd64" else (anc / "amd64")
                if (cand_amd64 / "cdb.exe").is_file() and (cand_amd64 / "ttd" / "TTD.exe").is_file():
                    return cand_amd64

    # Fallback: query AppxPackage InstallLocation via PowerShell
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if pwsh:
        try:
            proc = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-Command", "(Get-AppxPackage Microsoft.WinDbg | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=8.0,
            )
            loc = (proc.stdout or "").strip()
            if loc:
                cand_amd64 = Path(loc) / "amd64"
                if (cand_amd64 / "cdb.exe").is_file() and (cand_amd64 / "ttd" / "TTD.exe").is_file():
                    return cand_amd64
        except Exception:
            pass

    return None


def _copy_minimal_windbg_tree(src_amd64: Path, dst_amd64: Path) -> tuple[int, int]:
    """Copy the curated ~86 MB TTD + CDB file set from ``src_amd64`` to ``dst_amd64``."""
    files_copied = 0
    bytes_copied = 0

    def _cp(src_f: Path, dst_f: Path) -> None:
        nonlocal files_copied, bytes_copied
        if not src_f.is_file():
            return
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)
        files_copied += 1
        bytes_copied += dst_f.stat().st_size

    # 1. Root amd64 binaries & engine DLLs
    for fn in _AMD64_ROOT_FILES:
        _cp(src_amd64 / fn, dst_amd64 / fn)

    # 2. Full `ttd/` subtree (includes `ttd/wow64/*` and `ttd/Analyzers/*`)
    src_ttd = src_amd64 / "ttd"
    if src_ttd.is_dir():
        for f in src_ttd.rglob("*"):
            if f.is_file():
                rel = f.relative_to(src_ttd)
                _cp(f, dst_amd64 / "ttd" / rel)

    # 3. Essential `winext/` DLLs (JsProvider, DbgModelApiXtn, ext, uext, PEBinComposition)
    src_wext = src_amd64 / "winext"
    for fn in _WINEXT_FILES:
        _cp(src_wext / fn, dst_amd64 / "winext" / fn)

    # 4. Essential `winxp/` extensions (`exts.dll`, `ntsdexts.dll`, `wow64exts.dll`)
    src_wxp = src_amd64 / "winxp"
    for fn in _WINXP_FILES:
        _cp(src_wxp / fn, dst_amd64 / "winxp" / fn)

    # 5. Standard `Visualizers/*.natvis`
    src_vis = src_amd64 / "Visualizers"
    if src_vis.is_dir():
        for f in src_vis.glob("*.natvis"):
            _cp(f, dst_amd64 / "Visualizers" / f.name)

    return files_copied, bytes_copied


def _download_official_windbg_tree(dst_amd64: Path, timeout_sec: float = 180.0) -> tuple[int, int, str]:
    """Download Microsoft's official ``https://aka.ms/windbg/download`` MSIX bundle and
    extract only the minimal ~86 MB ``amd64/`` TTD + CDB subset."""
    req = urllib.request.Request(WINDBG_APPINSTALLER_URL, headers={"User-Agent": "VMPLens-TTD-Bootstrap/1.0"})
    with urllib.request.urlopen(req, timeout=20.0) as resp:
        xml_bytes = resp.read()
    root = ET.fromstring(xml_bytes)
    bundle_uri = ""
    for elem in root.iter():
        if elem.tag.endswith("MainBundle"):
            bundle_uri = (elem.attrib.get("Uri") or "").strip()
            if bundle_uri:
                break
    if not bundle_uri:
        raise RuntimeError("Could not locate MainBundle Uri in Microsoft WinDbg .appinstaller XML")
    import urllib.parse as _up
    parsed_uri = _up.urlparse(bundle_uri)
    if parsed_uri.scheme.lower() != "https" or not parsed_uri.netloc:
        raise RuntimeError(f"Refusing non-HTTPS MainBundle Uri in .appinstaller XML: {bundle_uri!r}")

    with tempfile.TemporaryDirectory(prefix="vmplens_msix_") as td:
        bundle_path = Path(td) / "windbg.msixbundle"
        with urllib.request.urlopen(bundle_uri, timeout=timeout_sec) as b_resp, bundle_path.open("wb") as out_f:
            shutil.copyfileobj(b_resp, out_f)

        with zipfile.ZipFile(bundle_path, "r") as zbundle:
            x64_msix_name = next(
                (n for n in zbundle.namelist() if n.lower().endswith(".msix") and ("x64" in n.lower() or "amd64" in n.lower())),
                "",
            )
            if not x64_msix_name:
                raise RuntimeError(f"No x64 .msix entry found inside {bundle_uri}")
            x64_msix_bytes = zbundle.read(x64_msix_name)

        allow_root = {x.lower() for x in _AMD64_ROOT_FILES}
        allow_wext = {x.lower() for x in _WINEXT_FILES}
        allow_wxp = {x.lower() for x in _WINXP_FILES}
        files_copied = 0
        bytes_copied = 0
        dst_root_resolved = dst_amd64.resolve()

        with zipfile.ZipFile(io.BytesIO(x64_msix_bytes), "r") as zmsix:
            for member in zmsix.infolist():
                if member.is_dir():
                    continue
                norm = member.filename.replace("\\", "/")
                if not norm.lower().startswith("amd64/"):
                    continue
                sub = norm[6:]  # strip "amd64/"
                parts = [pt for pt in sub.split("/") if pt]
                if not parts or any(pt in (".", "..") or ":" in pt for pt in parts):
                    continue
                keep = False
                if len(parts) == 1 and parts[0].lower() in allow_root:
                    keep = True
                elif parts[0].lower() == "ttd":
                    keep = True
                elif len(parts) == 2 and parts[0].lower() == "winext" and parts[1].lower() in allow_wext:
                    keep = True
                elif len(parts) == 2 and parts[0].lower() == "winxp" and parts[1].lower() in allow_wxp:
                    keep = True
                elif len(parts) == 2 and parts[0].lower() == "visualizers" and parts[1].lower().endswith(".natvis"):
                    keep = True

                if keep:
                    dst_f = (dst_amd64 / Path(*parts)).resolve()
                    if dst_root_resolved not in dst_f.parents:
                        raise RuntimeError(f"Zip Slip path traversal blocked in MSIX archive: {member.filename!r}")
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    data = zmsix.read(member)
                    dst_f.write_bytes(data)
                    files_copied += 1
                    bytes_copied += len(data)

    return files_copied, bytes_copied, bundle_uri


def build_hermetic_env(rt_dir: Path | None = None) -> dict[str, str]:
    """Construct a hermetic environment dictionary for spawning isolated ``cdb.exe`` / ``TTD.exe``."""
    rdir = (rt_dir or default_runtime_dir()).resolve()
    amd64_dir = rdir / "amd64"
    ttd_dir = amd64_dir / "ttd"
    sym_empty = rdir / "sym_empty"
    sym_empty.mkdir(parents=True, exist_ok=True)

    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    clean_path = os.pathsep.join([
        str(amd64_dir),
        str(ttd_dir),
        os.path.join(sys_root, "System32"),
        sys_root,
    ])

    env = dict(os.environ)
    env["PATH"] = clean_path
    # Block symbol server network lookups BEFORE cdb.exe even loads the dump/trace!
    env["_NT_SYMBOL_PATH"] = ""
    env["_NT_ALT_SYMBOL_PATH"] = ""
    env["DBGENG_NO_BUGCHECK_ANALYSIS"] = "1"
    return env


def _probe_cdb_version(cdb_exe: Path, rt_dir: Path) -> str:
    try:
        proc = subprocess.run(
            [str(cdb_exe), "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            env=build_hermetic_env(rt_dir),
            timeout=8.0,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        for ln in out.splitlines():
            if "version" in ln.lower():
                return ln.strip()
        return out.splitlines()[0].strip() if out else "ok"
    except Exception as exc:
        return f"error: {exc}"


def inspect_runtime_status(rt_dir: Path | None = None) -> dict[str, Any]:
    """Fast (<2ms) non-modifying inspection of the isolated ``vmplens/ttd/_runtime/`` directory."""
    rdir = (rt_dir or default_runtime_dir()).resolve()
    amd64_dir = rdir / "amd64"
    cdb_exe = amd64_dir / "cdb.exe"
    ttd_exe = amd64_dir / "ttd" / "TTD.exe"
    ttd_wow64 = amd64_dir / "ttd" / "wow64" / "TTDRecordCPU.dll"
    js_prov = amd64_dir / "winext" / "JsProvider.dll"
    helper_exe = rdir / "bin" / "vmplens_ttd_helper.exe"
    manifest_p = rdir / "manifest.json"

    ready = (
        cdb_exe.is_file()
        and ttd_exe.is_file()
        and ttd_wow64.is_file()
        and js_prov.is_file()
    )
    manifest: dict[str, Any] = {}
    if manifest_p.is_file():
        try:
            manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
        except Exception:
            manifest = {}

    return {
        "ready": ready,
        "runtime_dir": str(rdir),
        "cdb_exe": str(cdb_exe) if cdb_exe.is_file() else "",
        "ttd_exe": str(ttd_exe) if ttd_exe.is_file() else "",
        "wow64_ready": ttd_wow64.is_file(),
        "js_provider_ready": js_prov.is_file(),
        "helper_exe": str(helper_exe) if helper_exe.is_file() else "",
        "helper_ready": helper_exe.is_file(),
        "manifest": manifest,
    }


def bootstrap_ttd_runtime(
    *,
    rt_dir: Path | None = None,
    force: bool = False,
    allow_download: bool = False,
    compile_helper: bool = True,
) -> dict[str, Any]:
    """Provision ``vmplens/ttd/_runtime/`` from local WinDbg MSIX (or official Microsoft MSIX URL)
    and optionally compile the native two-pass ``vmplens_ttd_helper.exe``."""
    t0 = time.perf_counter()
    if sys.platform != "win32":
        return {"ok": False, "error": "WinDbg TTD runtime is only supported on Windows hosts."}

    rdir = (rt_dir or default_runtime_dir()).resolve()
    status = inspect_runtime_status(rdir)
    source_used = "cached"
    files_copied = 0
    bytes_copied = 0

    if not status["ready"] or force:
        dst_amd64 = rdir / "amd64"
        if force and dst_amd64.is_dir():
            shutil.rmtree(dst_amd64, ignore_errors=True)
        dst_amd64.mkdir(parents=True, exist_ok=True)
        (rdir / "sym_empty").mkdir(parents=True, exist_ok=True)

        host_src = discover_host_windbg_amd64_dir()
        if host_src is not None:
            files_copied, bytes_copied = _copy_minimal_windbg_tree(host_src, dst_amd64)
            source_used = f"local_msix:{host_src}"
        elif allow_download:
            files_copied, bytes_copied, dl_uri = _download_official_windbg_tree(dst_amd64)
            source_used = f"official_msix_download:{dl_uri}"
        else:
            return {
                "ok": False,
                "error": (
                    "Local Microsoft.WinDbg MSIX package not found. Install WinDbg (`winget install Microsoft.WinDbg`) "
                    "or call `bootstrap_ttd_runtime(allow_download=True)` to fetch the official MSIX bundle."
                ),
                "runtime_dir": str(rdir),
            }

    helper_build_res: dict[str, Any] = {}
    if compile_helper:
        from . import recorder as _rec_mod

        helper_build_res = _rec_mod.ensure_native_helper(rdir, force=force)

    status_after = inspect_runtime_status(rdir)
    if not status_after["ready"]:
        return {
            "ok": False,
            "error": "Runtime bootstrap copied files, but required binaries (cdb.exe / TTD.exe / JsProvider.dll) are incomplete.",
            "status": status_after,
        }

    cdb_ver = _probe_cdb_version(Path(status_after["cdb_exe"]), rdir)
    manifest = {
        "provisioned_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": source_used if source_used != "cached" else (status.get("manifest") or {}).get("source", "cached"),
        "cdb_version": cdb_ver,
        "files_copied": files_copied or (status.get("manifest") or {}).get("files_copied", 0),
        "bytes_copied": bytes_copied or (status.get("manifest") or {}).get("bytes_copied", 0),
        "size_mb": round((bytes_copied or (status.get("manifest") or {}).get("bytes_copied", 0)) / (1024 * 1024), 2),
        "helper_ready": status_after["helper_ready"],
    }
    (rdir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "ok": True,
        "runtime_dir": str(rdir),
        "source": manifest["source"],
        "cdb_exe": status_after["cdb_exe"],
        "ttd_exe": status_after["ttd_exe"],
        "helper_exe": status_after["helper_exe"],
        "cdb_version": cdb_ver,
        "size_mb": manifest["size_mb"],
        "helper_build": helper_build_res,
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }


def ensure_runtime_ready(rt_dir: Path | None = None) -> dict[str, Any]:
    """Ensure the isolated TTD runtime is ready, auto-bootstrapping from local MSIX if needed."""
    st = inspect_runtime_status(rt_dir)
    if st["ready"]:
        return {"ok": True, **st}
    boot = bootstrap_ttd_runtime(rt_dir=rt_dir, compile_helper=False)
    if not boot.get("ok"):
        return boot
    return {"ok": True, **inspect_runtime_status(rt_dir)}


def run_hermetic_wds(
    run_path: str | Path,
    commands: list[str],
    *,
    rt_dir: Path | None = None,
    timeout_sec: float = 45.0,
) -> dict[str, Any]:
    """Execute a list of WinDbg commands against ``run_path`` inside the isolated CDB environment.

    Automatically prepends ``.sympath ""`` and wraps each command in deterministic markers
    ``<<<VMPLENS_CMD_i_BEGIN>>>`` .. ``<<<VMPLENS_CMD_i_END>>>`` so callers receive clean
    per-command output slices without shell escaping issues or symbol-server hangs.
    """
    t0 = time.perf_counter()
    trace_p = Path(run_path).expanduser().resolve()
    if not trace_p.is_file():
        return {"ok": False, "error": f"TTD trace file not found: {trace_p}"}

    ready = ensure_runtime_ready(rt_dir)
    if not ready.get("ok"):
        return ready

    rdir = Path(ready["runtime_dir"])
    cdb_exe = Path(ready["cdb_exe"])

    import secrets as _secrets
    nonce = _secrets.token_hex(6)
    script_lines: list[str] = ['.sympath ""']
    for idx, cmd in enumerate(commands):
        c_clean = cmd.strip()
        if not c_clean:
            continue
        script_lines.append(f'.printf "\\n<<<VMPLENS_{nonce}_CMD_{idx}_BEGIN>>>\\n"')
        script_lines.append(c_clean)
        script_lines.append(f'.printf "\\n<<<VMPLENS_{nonce}_CMD_{idx}_END>>>\\n"')
    script_lines.append("q")

    with tempfile.TemporaryDirectory(prefix="vmplens_wds_") as td:
        wds_p = Path(td) / "query.wds"
        wds_p.write_text("\n".join(script_lines) + "\n", encoding="utf-8")
        try:
            proc = subprocess.run(
                [str(cdb_exe), "-z", str(trace_p), "-cf", str(wds_p)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=build_hermetic_env(rdir),
                timeout=max(5.0, float(timeout_sec)),
            )
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "error": f"Hermetic cdb.exe timed out after {timeout_sec}s on {trace_p.name}",
            }
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    full_out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    sections: list[str] = []
    # Match standalone emitted marker lines only (skip echoed `.printf "..."` prompt lines)
    for idx in range(len(commands)):
        b_tag = f"<<<VMPLENS_{nonce}_CMD_{idx}_BEGIN>>>"
        e_tag = f"<<<VMPLENS_{nonce}_CMD_{idx}_END>>>"
        bm = re.search(rf"(?m)^{re.escape(b_tag)}\r?$", full_out)
        if bm:
            em = re.search(rf"(?m)^{re.escape(e_tag)}\r?$", full_out[bm.end() :])
            if em:
                sections.append(full_out[bm.end() : bm.end() + em.start()].strip())
                continue
        sections.append("")

    # Extract module base map if `lm` ran or ModLoad headers were emitted
    mod_bases: dict[str, str] = {}
    for m in re.finditer(r"ModLoad:\s+([0-9a-fA-F`]+)\s+[0-9a-fA-F`]+\s+([^\r\n]+)", full_out):
        b_hex = "0x" + m.group(1).replace("`", "").lstrip("0") if m.group(1).replace("`", "").lstrip("0") else "0x0"
        m_path = m.group(2).strip()
        m_stem = Path(m_path).stem.lower()
        mod_bases.setdefault(m_stem, b_hex)

    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "trace_path": str(trace_p),
        "cdb_exe": str(cdb_exe),
        "sections": sections,
        "module_bases": mod_bases,
        "raw_tail": full_out[-6000:],
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
