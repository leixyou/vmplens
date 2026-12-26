"""Host toolchain probing, native C/C++ building, and bounded dynamic probing for VMPLens (v1.14).

Shared by ``vmplens.mcp_server`` (MCP tools ``vmp_probe_env``, ``vmp_build_native``,
``vmp_run_dynamic_probe``), ``vmplens.ttd``, and ``vmplens.ui`` (``copilot_tools``, ``server``).

Design goals:
  1. Zero placeholder hallucination: discover real MSVC ``vcvars32.bat``/``vcvars64.bat``,
     Python 32/64-bit runtimes, ``vcpkg``/library paths, Frida, PowerShell, and
     Windows Administrator elevation status.
  2. One-shot native compilation: compile x86/x64 DLLs or EXEs via MSVC or GCC/Clang (with
     optional ``inline_sources`` staged inside ``.vmplens_probes/``) and structured error extraction.
  3. Hang-proof dynamic probing: execute GUI targets, Frida scripts, or DLL injectors inside
     a bounded time window with Win32 Job Object process-tree cleanup, non-blocking pipe
     capture, incremental log tailing, and Win32 window/dialog text observation.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any


_ENV_CACHE_LOCK = threading.Lock()
_ENV_CACHE_TS: float = 0.0
_ENV_CACHE_BASE: dict[str, Any] | None = None
_ENV_CACHE_TTL_SEC = 60.0

_MSVC_ENV_LOCK = threading.Lock()
_MSVC_ENV_CACHE: dict[str, dict[str, str]] = {}


def _capture_msvc_env(vcvars_cmd: str, td_path: Path, timeout_sec: float = 45.0) -> tuple[dict[str, str] | None, str]:
    """Run trusted MSVC ``vcvars*.bat`` in isolation and return its environment dict.

    No user-supplied compiler flags or source paths ever touch ``cmd.exe`` or a batch file.
    """
    if not vcvars_cmd:
        return dict(os.environ), ""
    with _MSVC_ENV_LOCK:
        cached = _MSVC_ENV_CACHE.get(vcvars_cmd)
        if cached is not None:
            return dict(cached), ""

    sentinel = "__VMPLENS_MSVC_ENV_BEGIN__"
    bat_lines = [
        "@echo off",
        "chcp 65001 >nul 2>&1",
        vcvars_cmd,
        "if errorlevel 1 exit /b 91",
        f"echo {sentinel}",
        "set",
    ]
    bat_path = td_path / "vcvars_env.cmd"
    bat_path.write_text("\r\n".join(bat_lines) + "\r\n", encoding="utf-8")
    try:
        proc = subprocess.run(
            ["cmd.exe", "/d", "/c", str(bat_path)],
            capture_output=True,
            timeout=max(10.0, float(timeout_sec)),
        )
    except Exception as exc:
        return None, f"Failed to initialize MSVC environment: {type(exc).__name__}: {exc}"

    out_s = _decode_bytes(proc.stdout or b"")
    err_s = _decode_bytes(proc.stderr or b"")
    if proc.returncode != 0 or sentinel not in out_s:
        return None, f"vcvars setup failed (rc={proc.returncode}): {(err_s or out_s)[-600:]}"

    env_part = out_s.split(sentinel, 1)[1]
    env_dict: dict[str, str] = {}
    for ln in env_part.splitlines():
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        if not k or k.startswith("="):
            continue
        env_dict[k] = v

    if not env_dict:
        return None, "vcvars setup returned empty environment"

    with _MSVC_ENV_LOCK:
        _MSVC_ENV_CACHE[vcvars_cmd] = dict(env_dict)
    return env_dict, ""


# =============================================================================
# Privilege & PE Bitness Helpers
# =============================================================================
def is_admin() -> bool:
    """Return True when the current process holds Administrator / root privileges."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def can_elevate_windows() -> bool:
    """True on Windows when not yet running elevated and UAC ShellExecuteW is available."""
    return sys.platform == "win32" and not is_admin()


def relaunch_elevated_windows(args: list[str], *, cwd: str | None = None) -> tuple[bool, str]:
    """Relaunch ``sys.executable`` with Windows UAC elevation (``runas``).

    Returns ``(ok, detail)``. ``ShellExecuteW`` returns an integer > 32 on success;
    error 1223 (``ERROR_CANCELLED``) means the user dismissed the UAC prompt.
    """
    if sys.platform != "win32":
        return False, "Elevation via UAC is only supported on Windows"
    try:
        params = subprocess.list2cmdline(args)
        work_dir = cwd or str(Path.cwd())
        rc = int(
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                sys.executable,
                params,
                work_dir,
                1,  # SW_SHOWNORMAL
            )
        )
        if rc > 32:
            return True, f"Elevated process launched (ShellExecuteW rc={rc})"
        if rc == 5:
            return False, "Access denied by UAC (rc=5)"
        if rc == 1223:
            return False, "UAC elevation cancelled by user"
        return False, f"ShellExecuteW failed (rc={rc})"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def read_pe_bitness(exe_path: str | Path) -> int | None:
    """Fast (<1ms) PE header machine-type inspection returning 32, 64, or None."""
    try:
        p = Path(exe_path)
        if not p.is_file():
            return None
        with p.open("rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
            if e_lfanew > 16 * 1024 * 1024:
                return None
            f.seek(e_lfanew)
            pe_hdr = f.read(26)
            if len(pe_hdr) < 26 or pe_hdr[:4] != b"PE\x00\x00":
                return None
            machine = struct.unpack_from("<H", pe_hdr, 4)[0]
            if machine == 0x014C:  # IMAGE_FILE_MACHINE_I386
                return 32
            if machine in (0x8664, 0xAA64):  # AMD64 / ARM64
                return 64
            magic = struct.unpack_from("<H", pe_hdr, 24)[0]
            if magic == 0x10B:
                return 32
            if magic == 0x20B:
                return 64
    except OSError:
        return None
    return None


def _decode_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in ("mbcs", "gb18030", "cp1252"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


# =============================================================================
# Host Toolchain & Library Probing
# =============================================================================
def _discover_msvc() -> dict[str, Any]:
    info: dict[str, Any] = {
        "available": False,
        "install_path": "",
        "vcvars32_bat": "",
        "vcvars64_bat": "",
        "vcvarsall_bat": "",
        "vcvarsamd64_x86_bat": "",
        "cl_x86": "",
        "cl_x64": "",
    }
    if sys.platform != "win32":
        return info

    roots: list[Path] = []
    pf86 = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
    pf = os.environ.get("ProgramFiles") or r"C:\Program Files"

    vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.is_file():
        for extra_args in (
            ["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
            ["-latest", "-products", "*", "-property", "installationPath"],
        ):
            try:
                proc = subprocess.run(
                    [str(vswhere), *extra_args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5.0,
                )
                out = (proc.stdout or "").strip()
                if proc.returncode == 0 and out:
                    for ln in out.splitlines():
                        p = Path(ln.strip())
                        if p.is_dir():
                            roots.append(p)
                    if roots:
                        break
            except Exception:
                pass

    for base in (Path(pf) / "Microsoft Visual Studio", Path(pf86) / "Microsoft Visual Studio"):
        if not base.is_dir():
            continue
        for year in ("2022", "2019", "2017"):
            ydir = base / year
            if not ydir.is_dir():
                continue
            for ed in ("BuildTools", "Community", "Professional", "Enterprise"):
                cand = ydir / ed
                if cand.is_dir():
                    roots.append(cand)

    seen: set[str] = set()
    for root in roots:
        rk = str(root).lower()
        if rk in seen:
            continue
        seen.add(rk)
        aux = root / "VC" / "Auxiliary" / "Build"
        if not aux.is_dir():
            continue
        v32 = aux / "vcvars32.bat"
        v64 = aux / "vcvars64.bat"
        vall = aux / "vcvarsall.bat"
        vx86 = aux / "vcvarsamd64_x86.bat"
        if any(p.is_file() for p in (v32, v64, vall, vx86)):
            info["install_path"] = str(root)
            info["vcvars32_bat"] = str(v32) if v32.is_file() else ""
            info["vcvars64_bat"] = str(v64) if v64.is_file() else ""
            info["vcvarsall_bat"] = str(vall) if vall.is_file() else ""
            info["vcvarsamd64_x86_bat"] = str(vx86) if vx86.is_file() else ""
            # Probe newest cl.exe under VC\Tools\MSVC
            msvc_tools = root / "VC" / "Tools" / "MSVC"
            if msvc_tools.is_dir():
                vers = sorted([d for d in msvc_tools.iterdir() if d.is_dir()], reverse=True)
                for vd in vers[:2]:
                    for host in ("Hostx64", "Hostx86"):
                        c86 = vd / "bin" / host / "x86" / "cl.exe"
                        c64 = vd / "bin" / host / "x64" / "cl.exe"
                        if c86.is_file() and not info["cl_x86"]:
                            info["cl_x86"] = str(c86)
                        if c64.is_file() and not info["cl_x64"]:
                            info["cl_x64"] = str(c64)
                    if info["cl_x86"] or info["cl_x64"]:
                        break
            info["available"] = bool(info["cl_x86"] or info["cl_x64"] or info["vcvars32_bat"] or info["vcvars64_bat"])
            if info["available"]:
                break

    if not info["available"]:
        cl_path = shutil.which("cl")
        if cl_path:
            info["available"] = True
            bits = read_pe_bitness(cl_path)
            if bits == 32:
                info["cl_x86"] = cl_path
            else:
                info["cl_x64"] = cl_path
    return info


def _discover_python_runtimes() -> list[dict[str, Any]]:
    cands: list[tuple[str, str]] = []
    if sys.executable:
        cands.append((sys.executable, "active_venv"))

    if sys.platform == "win32":
        py_launcher = shutil.which("py")
        if py_launcher:
            try:
                proc = subprocess.run(
                    [py_launcher, "-0p"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5.0,
                )
                if proc.returncode == 0 and proc.stdout:
                    for raw_ln in proc.stdout.splitlines():
                        m = re.search(r"([A-Za-z]:\\[^\r\n]+?python(?:\d+(?:\.\d+)?)?\.exe)", raw_ln, re.IGNORECASE)
                        if m:
                            cands.append((m.group(1).strip(), "py_launcher"))
            except Exception:
                pass

    for nm in ("python", "python3", "python32"):
        w = shutil.which(nm)
        if w:
            cands.append((w, f"path:{nm}"))

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_p, src in cands:
        try:
            rp = str(Path(raw_p).resolve())
        except OSError:
            continue
        if not os.path.isfile(rp):
            continue
        nk = os.path.normcase(rp)
        if nk in seen:
            continue
        seen.add(nk)
        bits = read_pe_bitness(rp) if sys.platform == "win32" else (struct.calcsize("P") * 8 if rp == str(Path(sys.executable).resolve()) else None)
        out.append({"path": rp, "bits": bits, "source": src})
    return out


def _discover_vcpkg_root() -> str:
    candidates: list[str] = []
    env_r = (os.environ.get("VCPKG_ROOT") or "").strip()
    if env_r:
        candidates.append(env_r)
    w = shutil.which("vcpkg")
    if w:
        candidates.append(str(Path(w).resolve().parent))
    if sys.platform == "win32":
        candidates.extend([
            r"C:\vcpkg",
            r"D:\vcpkg",
            str(Path.home() / "vcpkg"),
            r"C:\dev\vcpkg",
            r"D:\dev\vcpkg",
        ])
    else:
        candidates.extend([str(Path.home() / "vcpkg"), "/opt/vcpkg"])

    for c in candidates:
        try:
            p = Path(c)
            if p.is_dir() and ((p / "installed").is_dir() or (p / "vcpkg.exe").is_file() or (p / "vcpkg").is_file()):
                return str(p.resolve())
        except OSError:
            continue
    return ""


def _search_native_libs(lib_names: list[str], vcpkg_root: str, working_dir: str | None) -> dict[str, Any]:
    results: dict[str, Any] = {}
    roots: list[Path] = []
    if vcpkg_root:
        inst = Path(vcpkg_root) / "installed"
        if inst.is_dir():
            for triplet in ("x86-windows", "x86-windows-static", "x64-windows", "x64-windows-static"):
                td = inst / triplet
                if td.is_dir():
                    roots.append(td)
    if working_dir:
        wd = Path(working_dir).expanduser()
        if wd.is_dir():
            roots.append(wd)
            if wd.parent.is_dir():
                roots.append(wd.parent)

    for raw_lib in lib_names:
        lib = str(raw_lib or "").strip()
        if not lib:
            continue
        low = lib.lower()
        found_inc: list[str] = []
        found_lib: list[str] = []
        for rt in roots:
            # Shallow scan (depth <= 2) to stay <20ms
            for sub in (rt, rt / "include", rt / "lib", rt / "deps", rt / "third_party"):
                if not sub.is_dir():
                    continue
                try:
                    for item in sub.iterdir():
                        nm = item.name.lower()
                        if low not in nm:
                            continue
                        if item.is_file():
                            if item.suffix.lower() in (".h", ".hpp"):
                                found_inc.append(str(item))
                            elif item.suffix.lower() in (".lib", ".a", ".dll"):
                                found_lib.append(str(item))
                        elif item.is_dir():
                            for child in item.iterdir():
                                if not child.is_file():
                                    continue
                                if child.suffix.lower() in (".h", ".hpp"):
                                    found_inc.append(str(child))
                                elif child.suffix.lower() in (".lib", ".a", ".dll"):
                                    found_lib.append(str(child))
                except OSError:
                    continue
        results[lib] = {
            "found": bool(found_inc or found_lib),
            "headers": sorted(set(found_inc))[:8],
            "libs": sorted(set(found_lib))[:8],
        }
    return results


def _probe_base_env() -> dict[str, Any]:
    extra_dirs: list[str] = []
    if sys.platform == "win32":
        for cand in (
            r"C:\Program Files\PowerShell\7",
            r"C:\msys64\ucrt64\bin",
            r"C:\msys64\mingw64\bin",
            r"C:\msys64\mingw32\bin",
            r"C:\mingw64\bin",
            r"C:\Program Files\LLVM\bin",
        ):
            if os.path.isdir(cand):
                extra_dirs.append(cand)
    if sys.executable:
        extra_dirs.insert(0, str(Path(sys.executable).resolve().parent))
    search_path = os.pathsep.join(extra_dirs + [os.environ.get("PATH", "")])

    compilers: dict[str, str] = {}
    for tool in ("gcc", "g++", "clang", "clang++", "cmake", "nmake", "ninja"):
        compilers[tool] = shutil.which(tool, path=search_path) or ""

    re_tools: dict[str, str] = {}
    for tool in ("frida", "frida-ps", "pwsh", "powershell", "node", "cdb", "windbg", "x64dbg", "x32dbg"):
        re_tools[tool] = shutil.which(tool, path=search_path) or ""

    pythons = _discover_python_runtimes()
    py32 = next((p["path"] for p in pythons if p.get("bits") == 32), "")
    py64 = next((p["path"] for p in pythons if p.get("bits") == 64), "")
    msvc = _discover_msvc()
    vcpkg_root = _discover_vcpkg_root()

    return {
        "platform": sys.platform,
        "is_admin": is_admin(),
        "can_elevate": can_elevate_windows(),
        "msvc": msvc,
        "compilers": compilers,
        "vcpkg_root": vcpkg_root,
        "python_runtimes": pythons,
        "has_python32": bool(py32),
        "has_python64": bool(py64),
        "preferred_python32": py32,
        "preferred_python64": py64,
        "re_tools": re_tools,
    }


def probe_local_env(
    *,
    search_libs: list[str] | None = None,
    working_dir: str | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Probe local host privileges, native C/C++ compilers, Python bitness, and RE tools."""
    global _ENV_CACHE_TS, _ENV_CACHE_BASE
    now = time.monotonic()
    with _ENV_CACHE_LOCK:
        if (not force_refresh) and _ENV_CACHE_BASE is not None and (now - _ENV_CACHE_TS) < _ENV_CACHE_TTL_SEC:
            base = dict(_ENV_CACHE_BASE)
        else:
            base = _probe_base_env()
            _ENV_CACHE_BASE = dict(base)
            _ENV_CACHE_TS = now

    # Always refresh live privilege state (fast <0.1ms)
    base["is_admin"] = is_admin()
    base["can_elevate"] = can_elevate_windows()

    libs_to_find = list(search_libs) if search_libs else ["minhook"]
    base["libraries"] = _search_native_libs(libs_to_find, base.get("vcpkg_root", ""), working_dir)

    wd_files: list[dict[str, Any]] = []
    if working_dir:
        wd = Path(working_dir).expanduser()
        base["working_dir"] = str(wd)
        base["working_dir_exists"] = wd.is_dir()
        if wd.is_dir():
            try:
                entries = sorted(wd.iterdir(), key=lambda x: (not x.is_file(), x.name.lower()))
                for item in entries[:50]:
                    try:
                        st = item.stat()
                        wd_files.append({
                            "name": item.name,
                            "is_dir": item.is_dir(),
                            "size": st.st_size if item.is_file() else 0,
                        })
                    except OSError:
                        continue
            except OSError:
                pass
    base["working_dir_entries"] = wd_files
    return base


def format_compact_env_summary(env_info: dict[str, Any] | None = None) -> str:
    """Format a compact (<600 chars) ground-truth host capability summary for LLM context."""
    info = env_info if isinstance(env_info, dict) else probe_local_env()
    lines: list[str] = []

    adm = bool(info.get("is_admin"))
    lines.append(
        "- 进程权限："
        + ("管理员（Elevated / Admin，可直接执行注入、注册表、驱动 IOCTL 等特权操作）" if adm
           else "标准权限（Non-Admin；若实测遇到 ACCESS_DENIED/ERROR_ELEVATION_REQUIRED，请汇报确切错误码并提示用户点顶部「提权重启」）")
    )

    msvc = info.get("msvc") or {}
    if msvc.get("available"):
        bits_avail = []
        if msvc.get("vcvars32_bat") or msvc.get("cl_x86"):
            bits_avail.append("x86")
        if msvc.get("vcvars64_bat") or msvc.get("cl_x64"):
            bits_avail.append("x64")
        lines.append(
            f"- C/C++ 编译器：已安装 MSVC（支持 {'/'.join(bits_avail) or 'native'}），可直接调用 `vmp_build_native` 自动加载 vcvars 编译 DLL/EXE。"
        )
    else:
        comps = info.get("compilers") or {}
        avail_c = [k for k in ("gcc", "g++", "clang", "clang++") if comps.get(k)]
        if avail_c:
            lines.append(f"- C/C++ 编译器：{', '.join(avail_c)}（可用 `vmp_build_native` 构建）。")
        else:
            lines.append("- C/C++ 编译器：未检测到 MSVC/GCC/Clang，请优先使用 Python/Frida 方案。")

    py32 = info.get("preferred_python32") or ""
    py64 = info.get("preferred_python64") or ""
    if py32 and py64:
        lines.append(f"- Python：64 位 (`{py64}`) 与 32 位 (`{py32}`) 均可用。")
    elif py64:
        lines.append(
            f"- Python：仅有 64 位 (`{py64}`)，**无 32 位 Python**（对 32 位目标若需冷启动/远程线程注入，请直接用 `vmp_build_native(arch=\"x86\", kind=\"exe\")` 编译原生 x86 C/C++ 注入器或使用 Frida，禁止写要求 32 位 Python 的脚本）。"
        )
    elif py32:
        lines.append(f"- Python：32 位 (`{py32}`)。")

    vcpkg = info.get("vcpkg_root") or ""
    mh = (info.get("libraries") or {}).get("minhook") or {}
    if vcpkg or mh.get("found"):
        lines.append(f"- 第三方库：vcpkg=`{vcpkg or 'N/A'}`，MinHook={'已找到' if mh.get('found') else '未找到'}。")
    else:
        lines.append(
            "- 第三方库：**未安装 vcpkg/MinHook**（写 Win32 Hook DLL 时请写零外部依赖的自包含 IAT/5字节 Trampoline/VEH Hook 代码，严禁编造 `<vcpkg>` 占位路径）。"
        )

    re_t = info.get("re_tools") or {}
    present_re = [k for k in ("frida", "pwsh", "node", "cdb", "windbg") if re_t.get(k)]
    if present_re:
        lines.append("- 动态工具：" + ", ".join(f"`{k}`" for k in present_re) + "。")

    return "\n".join(lines)


_SAFE_PROBE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_ALLOWED_SOURCE_EXTS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".def", ".rc"})
_ALLOWED_SCRIPT_EXTS = frozenset({".js", ".mjs", ".py", ".ps1", ".cmd", ".bat", ".txt", ".wds"})


def stage_probe_file(
    working_dir: Path,
    filename: str,
    content: str,
    *,
    allowed_exts: frozenset[str],
) -> Path:
    """Safely write an inline source or probe script inside ``<working_dir>/.vmplens_probes/``."""
    nm = str(filename or "").strip()
    if not nm or "/" in nm or "\\" in nm or ".." in nm or not _SAFE_PROBE_FILENAME_RE.match(nm):
        raise ValueError(f"Unsafe probe filename {filename!r} (must be a bare filename without path separators)")
    ext = Path(nm).suffix.lower()
    if ext not in allowed_exts:
        raise ValueError(f"Disallowed file extension {ext!r} for {filename!r} (allowed: {sorted(allowed_exts)})")
    if len(content) > 512_000:
        raise ValueError(f"Inline file {filename!r} exceeds 512 KB limit")
    probes_dir = (working_dir / ".vmplens_probes").resolve()
    probes_dir.mkdir(parents=True, exist_ok=True)
    dst = (probes_dir / nm).resolve()
    if dst.parent != probes_dir:
        raise ValueError(f"Refusing path escape for {filename!r}")
    dst.write_text(content, encoding="utf-8")
    return dst


# =============================================================================
# Native C/C++ Artifact Builder (MSVC vcvars / GCC / Clang)
# =============================================================================
def _extract_compiler_errors(stdout: str, stderr: str, max_lines: int = 30) -> list[str]:
    err_lines: list[str] = []
    pat = re.compile(r"(?:\berror\s+[A-Z]+\d+\b|\bfatal error\b|\berror:|\bundefined reference\b|\bLNK\d+\b)", re.IGNORECASE)
    for txt in (stderr, stdout):
        for ln in (txt or "").splitlines():
            s = ln.strip()
            if s and pat.search(s):
                err_lines.append(s[:300])
                if len(err_lines) >= max_lines:
                    return err_lines
    return err_lines


def build_native_artifact(
    sources: list[str] | None = None,
    output_path: str = "",
    *,
    arch: str = "x86",
    kind: str = "dll",
    compiler: str = "auto",
    include_dirs: list[str] | None = None,
    lib_dirs: list[str] | None = None,
    libs: list[str] | None = None,
    extra_flags: list[str] | None = None,
    working_dir: str | None = None,
    timeout_sec: int = 120,
    inline_sources: dict[str, str] | None = None,
    allow_outside_wd: bool = False,
) -> dict[str, Any]:
    """Compile C/C++ sources into an x86 or x64 DLL/EXE with automatic toolchain setup."""
    t0 = time.perf_counter()
    norm_arch = "x64" if str(arch or "x86").strip().lower() in ("x64", "amd64", "64", "x86_64") else "x86"
    norm_kind = "exe" if str(kind or "dll").strip().lower() == "exe" else "dll"
    norm_comp = str(compiler or "auto").strip().lower()
    timeout = max(10, min(600, int(timeout_sec or 120)))

    wd = Path(working_dir).expanduser().resolve() if working_dir else Path.cwd().resolve()
    if not str(output_path or "").strip():
        default_ext = ".exe" if norm_kind == "exe" else ".dll"
        output_path = str(wd / ".vmplens_probes" / f"probe_{norm_arch}{default_ext}")

    staged_files: list[Path] = []
    if inline_sources:
        if not isinstance(inline_sources, dict):
            return {"ok": False, "error": "inline_sources must be a {filename: content} object"}
        try:
            for fname, src_code in inline_sources.items():
                staged_files.append(
                    stage_probe_file(wd, str(fname), str(src_code or ""), allowed_exts=_ALLOWED_SOURCE_EXTS)
                )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    raw_src_list = list(sources or [])
    resolved_sources: list[Path] = [
        sf for sf in staged_files if sf.suffix.lower() in (".c", ".cc", ".cpp", ".cxx", ".rc")
    ]
    missing_sources: list[str] = []
    for raw_s in raw_src_list:
        p = Path(str(raw_s)).expanduser()
        if not p.is_absolute():
            cand_probe = wd / ".vmplens_probes" / p
            p = cand_probe if (not (wd / p).is_file() and cand_probe.is_file()) else (wd / p)
        p = p.resolve()
        if not p.is_file():
            missing_sources.append(str(p))
        elif p not in resolved_sources:
            resolved_sources.append(p)
    if missing_sources:
        return {"ok": False, "error": f"Source file(s) not found: {', '.join(missing_sources)}"}
    if not resolved_sources:
        return {"ok": False, "error": "sources list is empty (provide sources or inline_sources)"}

    out_raw = Path(str(output_path)).expanduser()
    if not out_raw.is_absolute():
        if inline_sources and len(out_raw.parts) == 1:
            out_p = (wd / ".vmplens_probes" / out_raw).resolve()
        else:
            out_p = (wd / out_raw).resolve()
    else:
        out_p = out_raw.resolve()

    if not allow_outside_wd:
        allowed_out_roots = [wd]
        if working_dir is None:
            for src_p in resolved_sources:
                if src_p.parent not in allowed_out_roots:
                    allowed_out_roots.append(src_p.parent)
        # Relative output_path must never traverse outside `wd`
        if not out_raw.is_absolute():
            if not (out_p == wd or wd in out_p.parents):
                return {"ok": False, "error": f"Refusing relative output_path escaping working_dir: {output_path!r}"}
        elif not any(out_p == rt or rt in out_p.parents for rt in allowed_out_roots):
            return {"ok": False, "error": f"Refusing output_path outside allowed working directory: {out_p}"}

    out_p.parent.mkdir(parents=True, exist_ok=True)
    if staged_files:
        include_dirs = list(include_dirs or []) + [str((wd / ".vmplens_probes").resolve())]

    env_info = probe_local_env()
    msvc = env_info.get("msvc") or {}
    other_c = env_info.get("compilers") or {}

    use_msvc = False
    use_gnu = ""
    if norm_comp in ("auto", "msvc") and msvc.get("available"):
        use_msvc = True
    elif norm_comp in ("auto", "gcc", "g++") and (other_c.get("g++") or other_c.get("gcc")):
        is_cpp = any(s.suffix.lower() in (".cpp", ".cxx", ".cc") for s in resolved_sources)
        use_gnu = other_c.get("g++") if (is_cpp and other_c.get("g++")) else (other_c.get("gcc") or other_c.get("g++") or "")
    elif norm_comp in ("auto", "clang", "clang++") and (other_c.get("clang++") or other_c.get("clang")):
        is_cpp = any(s.suffix.lower() in (".cpp", ".cxx", ".cc") for s in resolved_sources)
        use_gnu = other_c.get("clang++") if (is_cpp and other_c.get("clang++")) else (other_c.get("clang") or other_c.get("clang++") or "")

    if not use_msvc and not use_gnu:
        return {
            "ok": False,
            "error": f"No usable native compiler found for compiler={norm_comp!r} arch={norm_arch!r}",
            "env_summary": format_compact_env_summary(env_info),
        }

    inc_list = [str(Path(d).expanduser().resolve() if Path(d).is_absolute() else (wd / d).resolve()) for d in (include_dirs or []) if str(d).strip()]
    libd_list = [str(Path(d).expanduser().resolve() if Path(d).is_absolute() else (wd / d).resolve()) for d in (lib_dirs or []) if str(d).strip()]
    lib_list = [str(x).strip() for x in (libs or []) if str(x).strip()]
    flag_list = [str(x).strip() for x in (extra_flags or []) if str(x).strip()]

    for tok in (*lib_list, *flag_list, *inc_list, *libd_list):
        if any(c in tok for c in ("\x00", "\r", "\n")):
            return {"ok": False, "error": f"Invalid control character in compiler argument: {tok!r}"}

    is_cpp = any(s.suffix.lower() in (".cpp", ".cxx", ".cc") for s in resolved_sources)
    run_env: dict[str, str] | None = None

    with tempfile.TemporaryDirectory(prefix="vmplens_build_") as td:
        td_path = Path(td)
        if use_msvc:
            # Select matching vcvars batch script
            vcvars_cmd = ""
            if norm_arch == "x86":
                if msvc.get("vcvars32_bat"):
                    vcvars_cmd = f'call "{msvc["vcvars32_bat"]}" >nul 2>&1'
                elif msvc.get("vcvarsamd64_x86_bat"):
                    vcvars_cmd = f'call "{msvc["vcvarsamd64_x86_bat"]}" >nul 2>&1'
                elif msvc.get("vcvarsall_bat"):
                    vcvars_cmd = f'call "{msvc["vcvarsall_bat"]}" x86 >nul 2>&1'
            else:
                if msvc.get("vcvars64_bat"):
                    vcvars_cmd = f'call "{msvc["vcvars64_bat"]}" >nul 2>&1'
                elif msvc.get("vcvarsall_bat"):
                    vcvars_cmd = f'call "{msvc["vcvarsall_bat"]}" x64 >nul 2>&1'

            msvc_env, env_err = _capture_msvc_env(vcvars_cmd, td_path, timeout_sec=min(45.0, float(timeout)))
            if msvc_env is None:
                return {
                    "ok": False,
                    "compiler_used": f"msvc ({norm_arch})",
                    "error": env_err,
                    "elapsed_sec": round(time.perf_counter() - t0, 3),
                }

            path_val = msvc_env.get("PATH") or msvc_env.get("Path") or ""
            cl_exe = shutil.which("cl.exe", path=path_val) or "cl.exe"
            cl_args: list[str] = [cl_exe, "/nologo"]
            flags_upper = {f.upper() for f in flag_list}
            if "/UTF-8" not in flags_upper and not any(f.startswith("/SOURCE-CHARSET") for f in flags_upper):
                cl_args.append("/utf-8")
            if not any(f in flags_upper for f in ("/OD", "/O1", "/O2", "/OX")):
                cl_args.append("/O2")
            if not any(f in flags_upper for f in ("/MT", "/MTD", "/MD", "/MDD")):
                cl_args.append("/MT")
            if is_cpp and not any(f.startswith("/EH") for f in flags_upper):
                cl_args.append("/EHsc")
            if norm_kind == "dll" and "/LD" not in flags_upper and "/LDD" not in flags_upper:
                cl_args.append("/LD")
            cl_args.append(f"/Fo:{str(td_path)}\\")
            cl_args.append(f"/Fe:{str(out_p)}")
            for inc in inc_list:
                cl_args.append(f"/I{inc}")
            cl_args.extend(flag_list)
            cl_args.extend(str(s) for s in resolved_sources)

            link_args: list[str] = []
            for ld in libd_list:
                link_args.append(f"/LIBPATH:{ld}")
            for lb in lib_list:
                link_args.append(lb if lb.lower().endswith(".lib") else f"{lb}.lib")
            if link_args:
                cl_args.append("/link")
                cl_args.extend(link_args)

            # Direct CreateProcessW invocation (shell=False): immune to cmd.exe batch metacharacter injection!
            run_argv = cl_args
            run_env = msvc_env
            compiler_used = f"msvc ({norm_arch})"
        else:
            run_argv = [use_gnu]
            if norm_arch == "x86":
                run_argv.append("-m32")
            else:
                run_argv.append("-m64")
            if norm_kind == "dll":
                run_argv.append("-shared")
            run_argv.extend(["-O2", "-o", str(out_p)])
            for inc in inc_list:
                run_argv.extend(["-I", inc])
            run_argv.extend(flag_list)
            run_argv.extend(str(s) for s in resolved_sources)
            for ld in libd_list:
                run_argv.extend(["-L", ld])
            for lb in lib_list:
                if lb.lower().endswith((".lib", ".a")):
                    run_argv.append(lb)
                else:
                    run_argv.append(f"-l{lb}")
            compiler_used = f"{Path(use_gnu).name} ({norm_arch})"

        try:
            proc = subprocess.run(
                run_argv,
                cwd=str(wd),
                env=run_env,
                capture_output=True,
                timeout=timeout,
            )
            rc = int(proc.returncode)
            stdout_s = _decode_bytes(proc.stdout or b"")
            stderr_s = _decode_bytes(proc.stderr or b"")
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            rc = -1
            stdout_s = _decode_bytes(exc.stdout or b"") if isinstance(exc.stdout, (bytes, bytearray)) else str(exc.stdout or "")
            stderr_s = (_decode_bytes(exc.stderr or b"") if isinstance(exc.stderr, (bytes, bytearray)) else str(exc.stderr or "")) + f"\n[Timeout after {timeout}s]"
            timed_out = True
        except OSError as exc:
            return {
                "ok": False,
                "compiler_used": compiler_used,
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_sec": round(time.perf_counter() - t0, 3),
            }

    exists = out_p.is_file()
    out_size = out_p.stat().st_size if exists else 0
    pe_bits = read_pe_bitness(out_p) if exists else None
    ok = (rc == 0) and exists and (out_size > 0) and (not timed_out)
    errors = _extract_compiler_errors(stdout_s, stderr_s)

    return {
        "ok": ok,
        "compiler_used": compiler_used,
        "arch": norm_arch,
        "kind": norm_kind,
        "output_path": str(out_p),
        "output_exists": exists,
        "output_size": out_size,
        "pe_bitness": pe_bits,
        "exit_code": rc,
        "timed_out": timed_out,
        "errors_extracted": errors,
        "stdout": stdout_s[-12000:],
        "stderr": stderr_s[-12000:],
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }


# =============================================================================
# Windows Job Object & Window/Dialog Capture Helpers for Dynamic Probing
# =============================================================================
if sys.platform == "win32":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _u32 = ctypes.WinDLL("user32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    _CREATE_SUSPENDED = 0x00000004
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectExtendedLimitInformation = 9
    _TH32CS_SNAPPROCESS = 0x00000002

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = wintypes.BOOL
    _k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = wintypes.BOOL

    _WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    _u32.EnumWindows.argtypes = [_WNDENUMPROC, wintypes.LPARAM]
    _u32.EnumWindows.restype = wintypes.BOOL
    _u32.EnumChildWindows.argtypes = [wintypes.HWND, _WNDENUMPROC, wintypes.LPARAM]
    _u32.EnumChildWindows.restype = wintypes.BOOL
    _u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _u32.GetWindowThreadProcessId.restype = wintypes.DWORD
    _u32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    _u32.GetWindowTextLengthW.restype = ctypes.c_int
    _u32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _u32.GetWindowTextW.restype = ctypes.c_int
    _u32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _u32.GetClassNameW.restype = ctypes.c_int
    _u32.IsWindowVisible.argtypes = [wintypes.HWND]
    _u32.IsWindowVisible.restype = wintypes.BOOL


def _create_kill_on_close_job() -> Any:
    if sys.platform != "win32":
        return None
    try:
        hjob = _k32.CreateJobObjectW(None, None)
        if not hjob:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _k32.SetInformationJobObject(
            hjob,
            _JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _k32.CloseHandle(hjob)
            return None
        return hjob
    except Exception:
        return None


def _assign_proc_to_job(hjob: Any, proc_handle: Any) -> bool:
    if sys.platform != "win32" or not hjob or not proc_handle:
        return False
    try:
        return bool(_k32.AssignProcessToJobObject(hjob, int(proc_handle)))
    except Exception:
        return False


def _close_job(hjob: Any) -> None:
    if sys.platform == "win32" and hjob:
        try:
            _k32.CloseHandle(hjob)
        except Exception:
            pass


def _resume_process(proc_handle: Any) -> bool:
    if sys.platform != "win32" or not proc_handle:
        return True
    try:
        return int(_ntdll.NtResumeProcess(int(proc_handle))) == 0
    except Exception:
        return False


def _snapshot_windows_processes() -> list[tuple[int, int, str]]:
    """Return ``[(pid, ppid, exe_name_lower), ...]`` on Windows via Toolhelp32."""
    if sys.platform != "win32":
        return []
    out: list[tuple[int, int, str]] = []
    snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or int(snap) == ctypes.c_void_p(-1).value:
        return out
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if _k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                out.append((int(pe.th32ProcessID), int(pe.th32ParentProcessID), str(pe.szExeFile or "").lower()))
                if not _k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    except Exception:
        pass
    finally:
        _k32.CloseHandle(snap)
    return out


def _collect_descendant_pids(root_pid: int, target_proc_name: str | None, preexisting_target_pids: set[int]) -> set[int]:
    procs = _snapshot_windows_processes()
    children_by_parent: dict[int, list[int]] = {}
    target_low = (target_proc_name or "").strip().lower()
    if target_low and not target_low.endswith(".exe"):
        target_low_exe = target_low + ".exe"
    else:
        target_low_exe = target_low

    matched: set[int] = {root_pid}
    for pid, ppid, exe in procs:
        children_by_parent.setdefault(ppid, []).append(pid)
        if target_low and exe in (target_low, target_low_exe) and pid not in preexisting_target_pids:
            matched.add(pid)

    queue = list(matched)
    while queue:
        cur = queue.pop()
        for ch in children_by_parent.get(cur, ()):
            if ch not in matched:
                matched.add(ch)
                queue.append(ch)
    return matched


def _get_hwnd_text(hwnd: int) -> str:
    try:
        n = _u32.GetWindowTextLengthW(hwnd)
        if n <= 0 or n > 4096:
            return ""
        buf = ctypes.create_unicode_buffer(n + 1)
        _u32.GetWindowTextW(hwnd, buf, n + 1)
        return buf.value.strip()
    except Exception:
        return ""


def _get_hwnd_class(hwnd: int) -> str:
    try:
        buf = ctypes.create_unicode_buffer(128)
        _u32.GetClassNameW(hwnd, buf, 128)
        return buf.value.strip()
    except Exception:
        return ""


def _capture_windows_for_pids(pids: set[int]) -> list[dict[str, Any]]:
    if sys.platform != "win32" or not pids:
        return []
    found: list[dict[str, Any]] = []

    def _on_top(hwnd: int, _lparam: int) -> bool:
        try:
            pid_val = wintypes.DWORD(0)
            _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            pid = int(pid_val.value)
            if pid not in pids:
                return True
            if not _u32.IsWindowVisible(hwnd):
                return True
            title = _get_hwnd_text(hwnd)
            cls_nm = _get_hwnd_class(hwnd)
            dialog_texts: list[str] = []

            def _on_child(chwnd: int, _clparam: int) -> bool:
                ct = _get_hwnd_text(chwnd)
                if ct and ct != title and len(dialog_texts) < 12:
                    if ct not in dialog_texts:
                        dialog_texts.append(ct[:300])
                return True

            _u32.EnumChildWindows(hwnd, _WNDENUMPROC(_on_child), 0)
            if title or dialog_texts:
                found.append({
                    "pid": pid,
                    "class": cls_nm,
                    "title": title[:240],
                    "dialog_texts": dialog_texts,
                })
        except Exception:
            pass
        return True

    try:
        _u32.EnumWindows(_WNDENUMPROC(_on_top), 0)
    except Exception:
        pass
    return found


def _read_incremental_log(path_str: str, initial_offset: int, max_bytes: int = 16_384) -> str:
    try:
        p = Path(path_str).expanduser()
        if not p.is_file():
            return ""
        sz = p.stat().st_size
        start = 0 if sz < initial_offset else initial_offset
        if sz <= start:
            return ""
        read_start = max(start, sz - max_bytes)
        with p.open("rb") as f:
            f.seek(read_start)
            data = f.read(max_bytes)
        prefix = f"... ({read_start - start} bytes truncated)\n" if read_start > start else ""
        return prefix + _decode_bytes(data)
    except OSError:
        return ""


def _substitute_script_path(command: str | list[str], staged_script_str: str, shell: str) -> str | list[str]:
    if isinstance(command, list):
        return [str(x).replace("{script_path}", staged_script_str) for x in command]
    cmd = str(command)
    if "{script_path}" not in cmd:
        return cmd
    if any(ch in staged_script_str for ch in ("\r", "\n", "\x00")):
        raise ValueError("Refusing staged script path containing control characters")
    sh = str(shell or "pwsh").strip().lower()
    # Replace already-quoted placeholders first, then safely quote bare `{script_path}` occurrences
    if '"{script_path}"' in cmd:
        if '"' in staged_script_str:
            raise ValueError("Refusing staged script path containing double quotes")
        cmd = cmd.replace('"{script_path}"', f'"{staged_script_str}"')
    if "'{script_path}'" in cmd:
        if "'" in staged_script_str:
            raise ValueError("Refusing staged script path containing single quotes")
        cmd = cmd.replace("'{script_path}'", f"'{staged_script_str}'")
    if "{script_path}" in cmd:
        if sh in ("bash", "sh"):
            quoted = shlex.quote(staged_script_str)
        elif sh in ("pwsh", "powershell"):
            quoted = "'" + staged_script_str.replace("'", "''") + "'"
        else:
            if '"' in staged_script_str:
                raise ValueError("Refusing staged script path containing double quotes")
            quoted = f'"{staged_script_str}"'
        cmd = cmd.replace("{script_path}", quoted)
    return cmd


def _resolve_shell_argv(command: str | list[str], shell: str) -> str | list[str]:
    if isinstance(command, list):
        return [str(x) for x in command]

    cmd_str = str(command or "").strip()
    sh = str(shell or "pwsh").strip().lower()
    if sh == "direct":
        raw_toks = shlex.split(cmd_str, posix=(sys.platform != "win32"))
        if sys.platform == "win32":
            cleaned: list[str] = []
            for tok in raw_toks:
                if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
                    tok = tok[1:-1]
                cleaned.append(tok)
            return cleaned
        return raw_toks

    if sh in ("pwsh", "powershell"):
        pwsh_bin = ""
        if sys.platform == "win32":
            pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
            c7 = os.path.join(pf, "PowerShell", "7", "pwsh.exe")
            if os.path.isfile(c7):
                pwsh_bin = c7
        if not pwsh_bin:
            pwsh_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
        return [pwsh_bin, "-NoProfile", "-NonInteractive", "-Command", cmd_str]

    if sh in ("bash", "sh"):
        bash_bin = shutil.which("bash") or "bash"
        return [bash_bin, "-c", cmd_str]

    if sh == "cmd" and sys.platform == "win32":
        # Pass raw command line string to CreateProcessW so list2cmdline does not backslash-escape
        # embedded double quotes (cmd.exe /s /c strips only the single outer quote pair).
        return f'cmd.exe /d /s /c "{cmd_str}"'

    return [shutil.which("sh") or "sh", "-c", cmd_str]


def _drain_stream(stream: Any, chunks: list[bytes], limit_bytes: int = 65_536) -> None:
    total = 0
    try:
        while True:
            buf = stream.read(4096)
            if not buf:
                break
            if total < limit_bytes:
                take = buf[: limit_bytes - total]
                chunks.append(take)
                total += len(take)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def run_dynamic_probe(
    command: str | list[str],
    *,
    shell: str = "pwsh",
    working_dir: str | None = None,
    duration_sec: float = 12.0,
    watch_log_paths: list[str] | None = None,
    target_process_name: str | None = None,
    kill_on_timeout: bool = True,
    capture_windows: bool = True,
    env_extra: dict[str, str] | None = None,
    inline_script: str | None = None,
    script_filename: str | None = None,
) -> dict[str, Any]:
    """Run a command/Frida/injector/GUI probe with bounded timeout, log tailing,
    Win32 window/dialog capture, and automatic process-tree cleanup."""
    t0 = time.perf_counter()
    dur = max(0.5, min(120.0, float(duration_sec or 12.0)))
    wd = Path(working_dir).expanduser().resolve() if working_dir else Path.cwd().resolve()
    if not wd.is_dir():
        return {"ok": False, "error": f"working_dir does not exist: {wd}"}

    staged_script_str: str | None = None
    if inline_script is not None and str(inline_script).strip():
        sf_name = str(script_filename or "probe.py").strip() or "probe.py"
        try:
            staged_p = stage_probe_file(wd, sf_name, str(inline_script), allowed_exts=_ALLOWED_SCRIPT_EXTS)
            staged_script_str = str(staged_p)
            command = _substitute_script_path(command, staged_script_str, shell)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    argv = _resolve_shell_argv(command, shell)
    if not argv:
        return {"ok": False, "error": "Empty command"}

    # Record initial offsets for watched log files
    watch_paths: list[str] = []
    initial_offsets: dict[str, int] = {}
    for raw_lp in (watch_log_paths or []):
        s = str(raw_lp or "").strip()
        if not s:
            continue
        p = Path(s).expanduser()
        if not p.is_absolute():
            p = wd / p
        rp = str(p.resolve())
        watch_paths.append(rp)
        try:
            initial_offsets[rp] = p.stat().st_size if p.is_file() else 0
        except OSError:
            initial_offsets[rp] = 0

    # Snapshot preexisting target_process_name PIDs so we never kill unrelated instances
    preexisting_target_pids: set[int] = set()
    if sys.platform == "win32" and target_process_name:
        tlow = target_process_name.strip().lower()
        tlow_exe = tlow if tlow.endswith(".exe") else tlow + ".exe"
        for pid, _ppid, exe in _snapshot_windows_processes():
            if exe in (tlow, tlow_exe):
                preexisting_target_pids.add(pid)

    child_env = dict(os.environ)
    if sys.executable:
        venv_dir = str(Path(sys.executable).resolve().parent)
        cur_p = child_env.get("PATH", "")
        if venv_dir.lower() not in cur_p.lower():
            child_env["PATH"] = venv_dir + os.pathsep + cur_p
    if isinstance(env_extra, dict):
        for k, v in env_extra.items():
            if k:
                child_env[str(k)] = str(v)

    hjob = _create_kill_on_close_job() if (sys.platform == "win32" and kill_on_timeout) else None
    spawn_suspended = bool(sys.platform == "win32" and hjob)
    popen_kwargs: dict[str, Any] = {
        "cwd": str(wd),
        "env": child_env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if spawn_suspended:
        popen_kwargs["creationflags"] = _CREATE_SUSPENDED
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        _close_job(hjob)
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "argv": argv,
            "is_admin": is_admin(),
            "elapsed_sec": round(time.perf_counter() - t0, 3),
        }

    job_assigned = _assign_proc_to_job(hjob, getattr(proc, "_handle", None)) if hjob else False
    if hjob and not job_assigned:
        _close_job(hjob)
        hjob = None
    if spawn_suspended:
        if not _resume_process(getattr(proc, "_handle", None)):
            try:
                proc.kill()
            except Exception:
                pass
            _close_job(hjob)
            return {
                "ok": False,
                "error": "Failed to resume suspended probe process after Job Object assignment",
                "argv": argv,
                "is_admin": is_admin(),
                "elapsed_sec": round(time.perf_counter() - t0, 3),
            }

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    seen_windows: dict[tuple[int, str, tuple[str, ...]], dict[str, Any]] = {}
    observed_pids: set[int] = {proc.pid}
    deadline = time.monotonic() + dur
    last_win_poll = 0.0
    timed_out = False
    terminated = False

    try:
        while True:
            rc = proc.poll()
            now = time.monotonic()
            if capture_windows and sys.platform == "win32" and (now - last_win_poll) >= 0.35:
                last_win_poll = now
                cur_pids = _collect_descendant_pids(proc.pid, target_process_name, preexisting_target_pids)
                observed_pids.update(cur_pids)
                for win in _capture_windows_for_pids(cur_pids):
                    wkey = (win["pid"], win["title"], tuple(win["dialog_texts"]))
                    if wkey not in seen_windows:
                        seen_windows[wkey] = {**win, "seen_at_sec": round(time.perf_counter() - t0, 2)}
            if rc is not None:
                break
            if now >= deadline:
                timed_out = True
                break
            time.sleep(0.1)

        if timed_out and kill_on_timeout:
            if hjob and job_assigned:
                _close_job(hjob)
                hjob = None
                terminated = True
            if proc.poll() is None:
                try:
                    if sys.platform == "win32":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            capture_output=True,
                            timeout=5.0,
                        )
                    else:
                        proc.kill()
                    terminated = True
                except Exception:
                    try:
                        proc.kill()
                        terminated = True
                    except Exception:
                        pass
            # Also clean up any newly spawned target_process_name that broke out of the job
            if sys.platform == "win32" and target_process_name:
                extra_pids = _collect_descendant_pids(proc.pid, target_process_name, preexisting_target_pids)
                for ep in extra_pids:
                    if ep != proc.pid and ep not in preexisting_target_pids:
                        try:
                            subprocess.run(["taskkill", "/F", "/PID", str(ep)], capture_output=True, timeout=3.0)
                        except Exception:
                            pass
            try:
                proc.wait(timeout=3.0)
            except Exception:
                pass
    finally:
        if hjob and (kill_on_timeout or proc.poll() is not None or not job_assigned):
            _close_job(hjob)
            hjob = None

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    stdout_s = _decode_bytes(b"".join(out_chunks))
    stderr_s = _decode_bytes(b"".join(err_chunks))
    exit_code = proc.poll()

    new_logs: dict[str, str] = {}
    for rp in watch_paths:
        delta = _read_incremental_log(rp, initial_offsets.get(rp, 0))
        if delta:
            new_logs[rp] = delta

    ok = (exit_code == 0) if (not timed_out) else True
    res_out: dict[str, Any] = {
        "ok": ok,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "process_tree_terminated": terminated,
        "pid": proc.pid,
        "observed_pids": sorted(observed_pids)[:20],
        "is_admin": is_admin(),
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "stdout": stdout_s[-16000:],
        "stderr": stderr_s[-16000:],
        "new_log_outputs": new_logs,
        "captured_windows": list(seen_windows.values())[:25],
    }
    if staged_script_str:
        res_out["staged_script_path"] = staged_script_str
    return res_out
