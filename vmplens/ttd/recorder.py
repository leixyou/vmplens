"""Two-pass RDTSC- & BitBang-safe WinDbg TTD recorder for ``vmplens.ttd``.

Embeds a zero-dependency Win32 C++ recorder helper compiled once into
``vmplens/ttd/_runtime/bin/vmplens_ttd_helper.exe`` via ``exec_tools.build_native_artifact``:

  - **Mode ``launch``**: Direct ``TTD.exe -launch`` for ordinary targets.
  - **Mode ``milestone_attach``**:
      * **Pass 1 (Optional Pure-Native Calibration, 0 ``SuspendThread``, 0 TTD)**:
        Measures microsecond ``QueryPerformanceCounter`` timestamps for unpacking readiness,
        pointer-chain memory milestones (e.g. ``[base+0x143ACC] -> +0x1E0 != 0xFFFFFFFF``),
        and **real modal MessageBoxes** (ignoring empty ``#32770`` splash/owner dialogs).
      * **Pass 2 (Core-Pinned ``< 1 us`` Spin + ``TTD.exe -attach``)**:
        Runs packer ``RDTSC`` anti-debug and microsecond MMIO bit-banging natively at full CPU
        speed, suspends the main thread the microsecond the final hardware milestone lands,
        attaches isolated ``_runtime/amd64/ttd/TTD.exe``, auto-closes the modal popup after
        capture dwell, and grants ``Users:(F)`` read/write ACLs via ``icacls *S-1-5-32-545:(F)``
        so non-elevated ``cdb.exe`` can index and slice the ``.run`` trace immediately.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

from .. import exec_tools
from . import runtime_env


_HELPER_CPP_TEMPLATE = r'''// vmplens_ttd_helper.cpp — Parameterized Two-Pass Event-Driven TTD Recorder (v1.15)
#include <windows.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <wchar.h>
#include <string.h>
#include <string>

#pragma comment(lib, "winmm.lib")

struct HelperConfig {
    wchar_t exePath[MAX_PATH];
    wchar_t workDir[MAX_PATH];
    wchar_t ttdExe[MAX_PATH];
    wchar_t outRun[MAX_PATH];
    wchar_t logPath[MAX_PATH];
    wchar_t mode[32];               // L"launch" or L"milestone_attach"
    wchar_t windowTitleSubstr[128]; // optional substring filter for stopOnWindow
    wchar_t stopOnApi[160];         // optional e.g. L"advapi32.dll!RegQueryValueExW"
    DWORD   relocCheckRva;          // optional e.g. 0x110246 (0 = skip)
    DWORD   relocExpectedDelta;     // optional e.g. 0x12CA3E
    DWORD   ptrGlobalRva;           // optional e.g. 0x143ACC (0 = attach post-reloc+quietMs)
    DWORD   fieldOffset;            // optional e.g. 0x1E0
    DWORD   dumpStructBytes;        // optional e.g. 0x280
    DWORD   quietMsAfterReloc;      // default 85
    DWORD   preSpinSleepMs;         // default 180
    DWORD   postTriggerDwellMs;     // default 500
    DWORD   timeoutMs;              // default 120000
    BOOL    runCalibrationPass;     // 1 = two-pass
    BOOL    autoCloseDialog;        // 1 = auto-click non-empty #32770 MessageBox
    BOOL    stopOnWindow;           // 1 = stop recording once visible main GUI window appears
};

static volatile LONG     g_stopWatcher    = 0;
static volatile LONG     g_recordingPhase = 0;
static volatile LONG     g_dialogSeen     = 0;
static volatile LONG     g_dialogClosed   = 0;
static volatile LONG     g_mainWinSeen    = 0;
static volatile DWORD    g_targetPid      = 0;
static CRITICAL_SECTION  g_logCs;
static LARGE_INTEGER     g_qpcFreq{};
static HelperConfig      g_cfg{};
static char              g_lastDialogText[2048]{};
static char              g_lastMainWinText[512]{};

static double ElapsedMs(LONGLONG qpcStart) {
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    return (double)(now.QuadPart - qpcStart) * 1000.0 / (double)g_qpcFreq.QuadPart;
}

static void Logf(const char* fmt, ...) {
    EnterCriticalSection(&g_logCs);
    FILE* f = _wfopen(g_cfg.logPath, L"a");
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[4096]{};
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    printf("%02d:%02d:%02d.%03d %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
    fflush(stdout);
    if (f) {
        fprintf(f, "%02d:%02d:%02d.%03d %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
        fclose(f);
    }
    LeaveCriticalSection(&g_logCs);
}

static bool IsAdminToken() {
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

static bool EndsWithInsensitiveW(const wchar_t* s, const wchar_t* suffix) {
    if (!s || !suffix) return false;
    size_t sl = wcslen(s), sufl = wcslen(suffix);
    return sl >= sufl && _wcsicmp(s + sl - sufl, suffix) == 0;
}

static void GrantUsersReadAccess(const wchar_t* path) {
    if (!path || !path[0]) return;
    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (!n || n >= MAX_PATH - 16) return;
    wchar_t icaclsPath[MAX_PATH]{};
    swprintf_s(icaclsPath, L"%s\\icacls.exe", sysDir);
    wchar_t cmd[1024]{};
    swprintf_s(cmd, L"\"%s\" \"%s\" /grant *S-1-5-32-545:(R)", icaclsPath, path);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(icaclsPath, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static DWORD_PTR QueryModuleBaseByName(DWORD pid, const wchar_t* modName, BOOL preferWow64 = FALSE) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    wchar_t wantWithDll[160]{};
    wcsncpy_s(wantWithDll, modName, _TRUNCATE);
    if (!wcschr(wantWithDll, L'.')) wcscat_s(wantWithDll, L".dll");

    DWORD_PTR base = 0;
    DWORD_PTR fallback = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, modName) == 0 || _wcsicmp(me.szModule, wantWithDll) == 0) {
                DWORD_PTR cand = (DWORD_PTR)me.modBaseAddr;
                if (!fallback) fallback = cand;
                if (preferWow64) {
                    if (cand < 0x100000000ULL) {
                        base = cand;
                        break;
                    }
                } else {
                    base = cand;
                    break;
                }
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base ? base : fallback;
}

static bool WcsContainsInsensitive(const wchar_t* hay, const wchar_t* needle) {
    if (!needle || !needle[0]) return true;
    if (!hay || !hay[0]) return false;
    wchar_t hLow[512]{}, nLow[160]{};
    wcsncpy_s(hLow, hay, _TRUNCATE);
    wcsncpy_s(nLow, needle, _TRUNCATE);
    _wcslwr_s(hLow);
    _wcslwr_s(nLow);
    return wcsstr(hLow, nLow) != nullptr;
}

static BOOL CALLBACK EnumWinProc(HWND hwnd, LPARAM) {
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD target = g_targetPid;
    if (!target) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (!pid || pid != target) return TRUE;

    wchar_t cls[128]{};
    GetClassNameW(hwnd, cls, 127);

    // 1. Modal #32770 MessageBox detection (filters empty splash/owner #32770 windows)
    if (wcscmp(cls, L"#32770") == 0) {
        wchar_t title[256]{}, fullText[1024]{};
        GetWindowTextW(hwnd, title, 255);
        HWND hStatic = nullptr;
        while ((hStatic = FindWindowExW(hwnd, hStatic, L"Static", nullptr)) != nullptr) {
            wchar_t buf[512]{};
            GetWindowTextW(hStatic, buf, 511);
            if (buf[0]) {
                if (fullText[0]) wcscat_s(fullText, L" | ");
                wcscat_s(fullText, buf);
            }
        }
        HWND hBtn = FindWindowExW(hwnd, nullptr, L"Button", nullptr);
        if (fullText[0] != L'\0' && hBtn != nullptr) {
            InterlockedIncrement(&g_dialogSeen);
            char t8[512]{}, b8[2048]{};
            WideCharToMultiByte(CP_UTF8, 0, title, -1, t8, sizeof(t8), nullptr, nullptr);
            WideCharToMultiByte(CP_UTF8, 0, fullText, -1, b8, sizeof(b8), nullptr, nullptr);
            EnterCriticalSection(&g_logCs);
            strncpy_s(g_lastDialogText, b8, _TRUNCATE);
            LeaveCriticalSection(&g_logCs);
            Logf("[watcher] Real MessageBox detected! PID=%lu Title='%s' Text='%s'", pid, t8, b8);

            if (g_cfg.autoCloseDialog) {
                Sleep(450);
                if (IsWindow(hBtn)) { PostMessageW(hBtn, BM_CLICK, 0, 0); Sleep(200); }
                if (IsWindow(hwnd)) {
                    PostMessageW(hwnd, WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED), (LPARAM)hBtn);
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                InterlockedIncrement(&g_dialogClosed);
            }
            return FALSE;
        }
    }

    // 2. Main application window detection during active TTD recording (excludes IME / helper windows)
    if (g_cfg.stopOnWindow && InterlockedCompareExchange(&g_recordingPhase, 0, 0) == 1 &&
        InterlockedCompareExchange(&g_mainWinSeen, 0, 0) == 0) {
        if (_wcsicmp(cls, L"IME") == 0 || _wcsicmp(cls, L"MSCTFIME UI") == 0 ||
            _wcsicmp(cls, L"CiceroUIWndFrame") == 0 || _wcsicmp(cls, L"tooltips_class32") == 0) {
            return TRUE;
        }
        LONG exStyle = GetWindowLongW(hwnd, GWL_EXSTYLE);
        if (exStyle & WS_EX_TOOLWINDOW) return TRUE;
        RECT rc{};
        if (!GetWindowRect(hwnd, &rc) || (rc.right - rc.left) < 120 || (rc.bottom - rc.top) < 80) {
            return TRUE;
        }
        wchar_t title[256]{};
        GetWindowTextW(hwnd, title, 255);
        if (!WcsContainsInsensitive(title, g_cfg.windowTitleSubstr)) return TRUE;
        if (title[0] == L'\0' && FindWindowExW(hwnd, nullptr, nullptr, nullptr) == nullptr) return TRUE;

        char c8[256]{}, t8[512]{};
        WideCharToMultiByte(CP_UTF8, 0, cls, -1, c8, sizeof(c8), nullptr, nullptr);
        WideCharToMultiByte(CP_UTF8, 0, title, -1, t8, sizeof(t8), nullptr, nullptr);
        EnterCriticalSection(&g_logCs);
        snprintf(g_lastMainWinText, sizeof(g_lastMainWinText), "%s (%s)", t8, c8);
        LeaveCriticalSection(&g_logCs);
        InterlockedIncrement(&g_mainWinSeen);
        Logf("[watcher] Main window detected! PID=%lu Class='%s' Title='%s'", pid, c8, t8);
        return FALSE;
    }
    return TRUE;
}

static DWORD WINAPI WatcherThread(LPVOID) {
    while (!InterlockedCompareExchange(&g_stopWatcher, 0, 0)) {
        EnumWindows(EnumWinProc, 0);
        Sleep(40);
    }
    return 0;
}

static bool ReadRemoteBytes(HANDLE hProc, DWORD_PTR va, void* out, SIZE_T sz) {
    SIZE_T got = 0;
    return ReadProcessMemory(hProc, (LPCVOID)va, out, sz, &got) && got == sz;
}

static bool ReadTargetPtr32(HANDLE hProc, DWORD_PTR va, DWORD* out) {
    return ReadRemoteBytes(hProc, va, out, 4);
}

static bool ReadTargetPtr(HANDLE hProc, DWORD_PTR va, BOOL isWow, DWORD_PTR* out) {
    if (isWow) {
        DWORD v32 = 0;
        if (!ReadRemoteBytes(hProc, va, &v32, 4)) return false;
        *out = (DWORD_PTR)v32;
        return true;
    }
    UINT64 v64 = 0;
    if (!ReadRemoteBytes(hProc, va, &v64, 8)) return false;
    *out = (DWORD_PTR)v64;
    return true;
}

static void SuspendTargetMainThread(HANDLE hProc, HANDLE hThread) {
    BOOL isWow = FALSE;
    IsWow64Process(hProc, &isWow);
    if (isWow) Wow64SuspendThread(hThread);
    else SuspendThread(hThread);
}

static DWORD_PTR RemoteResolveExportVa(HANDLE hProc, DWORD pid, const wchar_t* dllName, const char* funcName, int depth = 0) {
    if (depth > 2) return 0;
    BOOL isWow = FALSE;
    IsWow64Process(hProc, &isWow);
    DWORD_PTR modBase = QueryModuleBaseByName(pid, dllName, isWow);
    if (!modBase) return 0;

    IMAGE_DOS_HEADER dos{};
    if (!ReadRemoteBytes(hProc, modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    DWORD peSig = 0;
    if (!ReadRemoteBytes(hProc, modBase + dos.e_lfanew, &peSig, 4) || peSig != IMAGE_NT_SIGNATURE) return 0;
    WORD magic = 0;
    if (!ReadRemoteBytes(hProc, modBase + dos.e_lfanew + 24, &magic, 2)) return 0;

    DWORD expRva = 0, expSize = 0;
    if (magic == 0x10B) {
        IMAGE_DATA_DIRECTORY dd{};
        if (!ReadRemoteBytes(hProc, modBase + dos.e_lfanew + 24 + 96, &dd, sizeof(dd))) return 0;
        expRva = dd.VirtualAddress; expSize = dd.Size;
    } else if (magic == 0x20B) {
        IMAGE_DATA_DIRECTORY dd{};
        if (!ReadRemoteBytes(hProc, modBase + dos.e_lfanew + 24 + 112, &dd, sizeof(dd))) return 0;
        expRva = dd.VirtualAddress; expSize = dd.Size;
    }
    if (!expRva || !expSize) return 0;

    IMAGE_EXPORT_DIRECTORY expDir{};
    if (!ReadRemoteBytes(hProc, modBase + expRva, &expDir, sizeof(expDir))) return 0;
    DWORD nNames = expDir.NumberOfNames < 16384 ? expDir.NumberOfNames : 16384;
    for (DWORD i = 0; i < nNames; ++i) {
        DWORD nameRva = 0;
        if (!ReadRemoteBytes(hProc, modBase + expDir.AddressOfNames + i * 4, &nameRva, 4)) break;
        char nameBuf[128]{};
        SIZE_T got = 0;
        ReadProcessMemory(hProc, (LPCVOID)(modBase + nameRva), nameBuf, sizeof(nameBuf) - 1, &got);
        nameBuf[sizeof(nameBuf) - 1] = 0;
        if (_stricmp(nameBuf, funcName) == 0) {
            WORD ordIdx = 0;
            DWORD fnRva = 0;
            if (!ReadRemoteBytes(hProc, modBase + expDir.AddressOfNameOrdinals + i * 2, &ordIdx, 2)) return 0;
            if (!ReadRemoteBytes(hProc, modBase + expDir.AddressOfFunctions + ordIdx * 4, &fnRva, 4)) return 0;
            if (fnRva >= expRva && fnRva < expRva + expSize) {
                // Export forwarder (e.g. ADVAPI32 -> KERNELBASE / api-ms-win-*)
                if (_wcsicmp(dllName, L"kernelbase.dll") != 0 && _wcsicmp(dllName, L"kernelbase") != 0) {
                    return RemoteResolveExportVa(hProc, pid, L"kernelbase.dll", funcName, depth + 1);
                }
                return 0;
            }
            return modBase + fnRva;
        }
    }
    return 0;
}

static int MeasureSafePrologue(const BYTE* p, BOOL isWow, bool* isAbsJmpOut) {
    *isAbsJmpOut = false;
    if (isWow) {
        // 8B FF 55 8B EC (`mov edi, edi; push ebp; mov ebp, esp`)
        if (p[0] == 0x8B && p[1] == 0xFF && p[2] == 0x55 && p[3] == 0x8B && p[4] == 0xEC) return 5;
        // 55 8B EC 83 EC xx
        if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x83 && p[4] == 0xEC) return 6;
        // 55 8B EC 81 EC xx xx xx xx
        if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && p[3] == 0x81 && p[4] == 0xEC) return 9;
        // 55 8B EC 5x 5y
        if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && (p[3] >= 0x50 && p[3] <= 0x57) && (p[4] >= 0x50 && p[4] <= 0x57)) return 5;
        // FF 25 <abs_va32> (`jmp dword ptr [imp]`)
        if (p[0] == 0xFF && p[1] == 0x25) { *isAbsJmpOut = true; return 6; }
        // 6A xx 68 xx xx xx xx
        if (p[0] == 0x6A && p[2] == 0x68) return 7;
        return 0;
    } else {
        // 48 89 5C 24 xx / 48 89 4C 24 xx / 48 89 54 24 xx (`mov [rsp+disp8], rbx/rcx/rdx`)
        if (p[0] == 0x48 && p[1] == 0x89 && (p[2] == 0x5C || p[2] == 0x4C || p[2] == 0x54) && p[3] == 0x24) return 5;
        // 40 5x 48 83 EC xx (`push r64; sub rsp, imm8`)
        if (p[0] == 0x40 && (p[1] >= 0x50 && p[1] <= 0x57) && p[2] == 0x48 && p[3] == 0x83 && p[4] == 0xEC) return 6;
        // 48 83 EC xx (4B) + 48 8B <ModRM> [SIB] [disp8/disp32]
        if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC && p[4] == 0x48 && p[5] == 0x8B) {
            BYTE modrm = p[6];
            BYTE mod = (modrm >> 6) & 3;
            BYTE rm  = modrm & 7;
            if (mod == 0 && rm == 5) return 0; // RIP-relative `[rip+disp32]`, not safely relocatable
            int ins2Len = 3; // 48 8B modrm
            if (mod != 3 && rm == 4) {
                BYTE sib = p[7];
                ins2Len += 1;
                if (mod == 0 && (sib & 7) == 5) ins2Len += 4;
            }
            if (mod == 1) ins2Len += 1;
            else if (mod == 2) ins2Len += 4;
            int total = 4 + ins2Len;
            return (total >= 5 && total <= 14) ? total : 0;
        }
        return 0;
    }
}

static DWORD_PTR InstallRemoteApiCounter(HANDLE hProc, DWORD pid, const wchar_t* spec, DWORD* hitThresholdOut) {
    if (hitThresholdOut) *hitThresholdOut = 1;
    if (!spec || !spec[0]) return 0;
    wchar_t dllW[128]{};
    char fnA[128]{};
    const wchar_t* bang = wcschr(spec, L'!');
    if (bang) {
        size_t dllLen = (size_t)(bang - spec);
        if (dllLen == 0 || dllLen >= 127) return 0;
        wcsncpy_s(dllW, spec, dllLen);
        WideCharToMultiByte(CP_ACP, 0, bang + 1, -1, fnA, sizeof(fnA), nullptr, nullptr);
    } else {
        wcscpy_s(dllW, L"kernelbase.dll");
        WideCharToMultiByte(CP_ACP, 0, spec, -1, fnA, sizeof(fnA), nullptr, nullptr);
    }
    // Parse optional `:N` hit-count suffix (e.g. `advapi32.dll!RegOpenKeyExW:3`)
    char* colon = strrchr(fnA, ':');
    if (colon && colon[1] != '\0') {
        long parsedN = strtol(colon + 1, nullptr, 10);
        if (parsedN > 0 && hitThresholdOut) *hitThresholdOut = (DWORD)parsedN;
        *colon = '\0';
    }

    DWORD_PTR fnVa = RemoteResolveExportVa(hProc, pid, dllW, fnA);
    if (!fnVa && _wcsicmp(dllW, L"advapi32.dll") == 0) {
        fnVa = RemoteResolveExportVa(hProc, pid, L"kernelbase.dll", fnA);
    }
    if (!fnVa) {
        Logf("[api-probe] Could not resolve export '%ls' in PID %lu", spec, pid);
        return 0;
    }

    BOOL isWow = FALSE;
    IsWow64Process(hProc, &isWow);
    BYTE orig[16]{};
    if (!ReadRemoteBytes(hProc, fnVa, orig, sizeof(orig))) return 0;

    bool isAbsJmp = false;
    int prologLen = MeasureSafePrologue(orig, isWow, &isAbsJmp);
    if (prologLen < 5) {
        Logf("[api-probe] Skipping inline counter on %ls @ 0x%llX (unrecognized prologue %02X %02X %02X %02X %02X)",
             spec, (unsigned long long)fnVa, orig[0], orig[1], orig[2], orig[3], orig[4]);
        return 0;
    }

    LPVOID stubMem = nullptr;
    if (isWow) {
        stubMem = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!stubMem || (DWORD_PTR)stubMem > 0x7FFF0000ULL) return 0;
    } else {
        // Allocate within +-1.5 GB of fnVa for 32-bit E9 rel32 reachability
        for (LONGLONG delta = -0x40000000LL; delta <= 0x40000000LL; delta += 0x01000000LL) {
            LONGLONG cand = (LONGLONG)fnVa + delta;
            if (cand <= 0x10000) continue;
            stubMem = VirtualAllocEx(hProc, (LPVOID)cand, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (stubMem) break;
        }
        if (!stubMem) return 0;
    }

    DWORD_PTR counterVa = (DWORD_PTR)stubMem;
    DWORD_PTR codeVa    = counterVa + 0x10;
    BYTE stubBuf[64]{};
    int cur = 0;

    if (isWow) {
        // F0 FF 05 <counterVa32>: `lock inc dword ptr [counterVa]`
        stubBuf[cur++] = 0xF0; stubBuf[cur++] = 0xFF; stubBuf[cur++] = 0x05;
        DWORD c32 = (DWORD)counterVa;
        memcpy(stubBuf + cur, &c32, 4); cur += 4;
        memcpy(stubBuf + cur, orig, prologLen); cur += prologLen;
        if (!isAbsJmp) {
            stubBuf[cur] = 0xE9;
            DWORD retTarget = (DWORD)(fnVa + prologLen);
            DWORD nextIp = (DWORD)(codeVa + cur + 5);
            INT32 relBack = (INT32)(retTarget - nextIp);
            memcpy(stubBuf + cur + 1, &relBack, 4);
            cur += 5;
        }
    } else {
        // F0 FF 05 E9 FF FF FF: `lock inc dword ptr [rip - 23]` (7-byte insn -> next RIP = codeVa + 7 = counterVa + 23)
        stubBuf[cur++] = 0xF0; stubBuf[cur++] = 0xFF; stubBuf[cur++] = 0x05;
        INT32 dispCounter = (INT32)((LONGLONG)counterVa - (LONGLONG)(codeVa + cur + 4)); // == -23
        memcpy(stubBuf + cur, &dispCounter, 4); cur += 4;
        memcpy(stubBuf + cur, orig, prologLen); cur += prologLen;
        // FF 25 00 00 00 00 <u64 retTarget>
        stubBuf[cur++] = 0xFF; stubBuf[cur++] = 0x25;
        DWORD zeroDisp = 0;
        memcpy(stubBuf + cur, &zeroDisp, 4); cur += 4;
        UINT64 ret64 = (UINT64)(fnVa + prologLen);
        memcpy(stubBuf + cur, &ret64, 8); cur += 8;
    }

    LONGLONG jmpDelta = (LONGLONG)codeVa - (LONGLONG)(fnVa + 5);
    if (jmpDelta < -0x7FFFFFFFLL || jmpDelta > 0x7FFFFFFFLL) return 0;

    SIZE_T wr = 0;
    DWORD zeroInit = 0;
    WriteProcessMemory(hProc, (LPVOID)counterVa, &zeroInit, 4, &wr);
    if (!WriteProcessMemory(hProc, (LPVOID)codeVa, stubBuf, cur, &wr) || wr != (SIZE_T)cur) return 0;
    FlushInstructionCache(hProc, (LPCVOID)codeVa, cur);

    BYTE patch[16];
    memset(patch, 0x90, sizeof(patch));
    patch[0] = 0xE9;
    INT32 relToStub = (INT32)jmpDelta;
    memcpy(patch + 1, &relToStub, 4);

    DWORD oldProt = 0;
    if (!VirtualProtectEx(hProc, (LPVOID)fnVa, prologLen, PAGE_EXECUTE_READWRITE, &oldProt)) return 0;
    BOOL okPatch = WriteProcessMemory(hProc, (LPVOID)fnVa, patch, prologLen, &wr);
    VirtualProtectEx(hProc, (LPVOID)fnVa, prologLen, oldProt, &oldProt);
    FlushInstructionCache(hProc, (LPCVOID)fnVa, prologLen);
    if (!okPatch) return 0;

    Logf("[api-probe] Installed atomic counter on %ls @ 0x%llX -> stub 0x%llX (prolog=%dB)",
         spec, (unsigned long long)fnVa, (unsigned long long)codeVa, prologLen);
    return counterVa;
}

static void TriggerGracefulTtdStop(DWORD targetPid) {
    if (!targetPid) return;
    wchar_t stopCmd[1024]{};
    swprintf_s(stopCmd, L"\"%s\" -acceptEula -stop %lu", g_cfg.ttdExe, targetPid);
    STARTUPINFOW ssi{}; ssi.cb = sizeof(ssi);
    PROCESS_INFORMATION spi{};
    if (CreateProcessW(g_cfg.ttdExe, stopCmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &ssi, &spi)) {
        WaitForSingleObject(spi.hProcess, 15000);
        CloseHandle(spi.hThread);
        CloseHandle(spi.hProcess);
    }
}

static void WaitOrStopRecording(
    HANDLE hTtdProc,
    HANDLE hTargetProc,
    DWORD targetPid,
    DWORD_PTR apiCounterVa,
    DWORD apiHitThreshold,
    const char** stopReasonOut,
    DWORD* apiHitsOut
) {
    *stopReasonOut = "timeout";
    *apiHitsOut = 0;
    if (apiHitThreshold == 0) apiHitThreshold = 1;
    LARGE_INTEGER q0{};
    QueryPerformanceCounter(&q0);
    bool needExplicitStop = true;

    while (ElapsedMs(q0.QuadPart) < (double)g_cfg.timeoutMs) {
        if (WaitForSingleObject(hTtdProc, 0) == WAIT_OBJECT_0) {
            *stopReasonOut = "process_exit";
            needExplicitStop = false;
            break;
        }
        if (hTargetProc && WaitForSingleObject(hTargetProc, 0) == WAIT_OBJECT_0) {
            *stopReasonOut = "process_exit";
            needExplicitStop = false;
            break;
        }
        if (apiCounterVa && hTargetProc) {
            DWORD cnt = 0;
            if (ReadTargetPtr32(hTargetProc, apiCounterVa, &cnt) && cnt >= apiHitThreshold) {
                *apiHitsOut = cnt;
                *stopReasonOut = "api_hit";
                Logf("[trigger] API stop condition hit (%lu/%lu calls) at +%.1f ms!", cnt, apiHitThreshold, ElapsedMs(q0.QuadPart));
                break;
            }
        }
        if (g_cfg.stopOnWindow && InterlockedCompareExchange(&g_mainWinSeen, 0, 0) > 0) {
            *stopReasonOut = "main_window";
            Logf("[trigger] Main window stop condition hit at +%.1f ms!", ElapsedMs(q0.QuadPart));
            break;
        }
        if (InterlockedCompareExchange(&g_dialogSeen, 0, 0) > 0) {
            *stopReasonOut = "dialog_box";
            Logf("[trigger] Modal dialog stop condition hit at +%.1f ms!", ElapsedMs(q0.QuadPart));
            break;
        }
        Sleep(25);
    }

    if (needExplicitStop) {
        if (strcmp(*stopReasonOut, "timeout") != 0 && g_cfg.postTriggerDwellMs > 0) {
            Sleep(g_cfg.postTriggerDwellMs);
            if (apiCounterVa && hTargetProc) {
                DWORD finalCnt = 0;
                if (ReadTargetPtr32(hTargetProc, apiCounterVa, &finalCnt) && finalCnt > *apiHitsOut) {
                    *apiHitsOut = finalCnt;
                }
            }
        }
        if (targetPid) {
            TriggerGracefulTtdStop(targetPid);
        }
    }
    WaitForSingleObject(hTtdProc, 20000);
}

static bool ParseIniConfig(const wchar_t* cfgPath) {
    g_cfg.quietMsAfterReloc   = GetPrivateProfileIntW(L"ttd", L"quietMsAfterReloc", 85, cfgPath);
    g_cfg.preSpinSleepMs      = GetPrivateProfileIntW(L"ttd", L"preSpinSleepMs", 180, cfgPath);
    g_cfg.postTriggerDwellMs  = GetPrivateProfileIntW(L"ttd", L"postTriggerDwellMs", 500, cfgPath);
    g_cfg.timeoutMs           = GetPrivateProfileIntW(L"ttd", L"timeoutMs", 120000, cfgPath);
    g_cfg.runCalibrationPass  = GetPrivateProfileIntW(L"ttd", L"runCalibrationPass", 1, cfgPath);
    g_cfg.autoCloseDialog     = GetPrivateProfileIntW(L"ttd", L"autoCloseDialog", 1, cfgPath);
    g_cfg.stopOnWindow        = GetPrivateProfileIntW(L"ttd", L"stopOnWindow", 0, cfgPath);
    g_cfg.relocCheckRva       = GetPrivateProfileIntW(L"ttd", L"relocCheckRva", 0, cfgPath);
    g_cfg.relocExpectedDelta  = GetPrivateProfileIntW(L"ttd", L"relocExpectedDelta", 0, cfgPath);
    g_cfg.ptrGlobalRva        = GetPrivateProfileIntW(L"ttd", L"ptrGlobalRva", 0, cfgPath);
    g_cfg.fieldOffset         = GetPrivateProfileIntW(L"ttd", L"fieldOffset", 0, cfgPath);
    g_cfg.dumpStructBytes     = GetPrivateProfileIntW(L"ttd", L"dumpStructBytes", 0, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"exePath", L"", g_cfg.exePath, MAX_PATH, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"workDir", L"", g_cfg.workDir, MAX_PATH, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"ttdExe",  L"", g_cfg.ttdExe,  MAX_PATH, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"outRun",  L"", g_cfg.outRun,  MAX_PATH, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"logPath", L"", g_cfg.logPath, MAX_PATH, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"mode", L"milestone_attach", g_cfg.mode, 32, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"windowTitleSubstr", L"", g_cfg.windowTitleSubstr, 128, cfgPath);
    GetPrivateProfileStringW(L"ttd", L"stopOnApi", L"", g_cfg.stopOnApi, 160, cfgPath);
    if (!EndsWithInsensitiveW(g_cfg.outRun, L".run")) return false;
    return g_cfg.exePath[0] != 0 && g_cfg.ttdExe[0] != 0 && g_cfg.outRun[0] != 0;
}

static DWORD FindChildPidByExeName(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    DWORD found = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) found = pe.th32ProcessID;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static int RunElevatedCore() {
    QueryPerformanceFrequency(&g_qpcFreq);
    timeBeginPeriod(1);
    DeleteFileW(g_cfg.outRun);

    const wchar_t* baseName = wcsrchr(g_cfg.exePath, L'\\');
    baseName = baseName ? (baseName + 1) : g_cfg.exePath;

    HANDLE hWatcher = CreateThread(nullptr, 0, WatcherThread, nullptr, 0, nullptr);
    const char* stopReason = "unknown";
    DWORD apiHits = 0;

    if (_wcsicmp(g_cfg.mode, L"launch") == 0) {
        wchar_t cmd[2048]{};
        swprintf_s(cmd, L"\"%s\" -acceptEula -noUI -out \"%s\" -launch \"%s\"",
                   g_cfg.ttdExe, g_cfg.outRun, g_cfg.exePath);
        Logf("[launch] Starting direct TTD launch: %ls", cmd);
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(g_cfg.ttdExe, cmd, nullptr, nullptr, FALSE, 0, nullptr,
                            g_cfg.workDir[0] ? g_cfg.workDir : nullptr, &si, &pi)) {
            Logf("[launch] CreateProcessW failed: %lu", GetLastError());
            InterlockedExchange(&g_stopWatcher, 1);
            if (hWatcher) { WaitForSingleObject(hWatcher, 2000); CloseHandle(hWatcher); }
            timeEndPeriod(1);
            return 4;
        }
        // Discover spawned target PID for window/stop monitoring in launch mode
        for (int i = 0; i < 40 && !g_targetPid; ++i) {
            Sleep(50);
            g_targetPid = FindChildPidByExeName(baseName);
        }
        InterlockedExchange(&g_recordingPhase, 1);
        HANDLE hTarget = g_targetPid ? OpenProcess(SYNCHRONIZE | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, g_targetPid) : nullptr;
        DWORD hitThreshold = 1;
        DWORD_PTR counterVa = (hTarget && g_cfg.stopOnApi[0]) ? InstallRemoteApiCounter(hTarget, g_targetPid, g_cfg.stopOnApi, &hitThreshold) : 0;
        WaitOrStopRecording(pi.hProcess, hTarget, g_targetPid, counterVa, hitThreshold, &stopReason, &apiHits);
        InterlockedExchange(&g_recordingPhase, 0);
        if (hTarget) CloseHandle(hTarget);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else {
        // Optional Pass 1: Pure native calibration (0 SuspendThread, 0 TTD)
        if (g_cfg.runCalibrationPass) {
            InterlockedExchange(&g_recordingPhase, 0);
            Logf("[pass1] Running pure-native calibration pass...");
            STARTUPINFOW si1{}; si1.cb = sizeof(si1);
            PROCESS_INFORMATION pi1{};
            wchar_t cmd1[1024]{}; swprintf_s(cmd1, L"\"%s\"", g_cfg.exePath);
            LARGE_INTEGER q0{}; QueryPerformanceCounter(&q0);
            if (CreateProcessW(g_cfg.exePath, cmd1, nullptr, nullptr, FALSE, 0, nullptr,
                               g_cfg.workDir[0] ? g_cfg.workDir : nullptr, &si1, &pi1)) {
                g_targetPid = pi1.dwProcessId;
                WaitForSingleObject(pi1.hProcess, 12000);
                if (WaitForSingleObject(pi1.hProcess, 0) != WAIT_OBJECT_0) TerminateProcess(pi1.hProcess, 0);
                CloseHandle(pi1.hThread); CloseHandle(pi1.hProcess);
                g_targetPid = 0;
                Logf("[pass1] Completed (+%.2f ms), dialogText='%s'", ElapsedMs(q0.QuadPart), g_lastDialogText);
            }
            Sleep(350);
        }

        // Pass 2: Sub-microsecond milestone attach + event-driven stop triggers
        InterlockedExchange(&g_dialogSeen, 0);
        InterlockedExchange(&g_dialogClosed, 0);
        InterlockedExchange(&g_mainWinSeen, 0);
        InterlockedExchange(&g_recordingPhase, 0);
        g_lastDialogText[0] = 0;
        g_lastMainWinText[0] = 0;
        HANDLE hReady = CreateEventW(nullptr, TRUE, FALSE, L"VmplensTtdReadyEvt");

        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        wchar_t cmd[1024]{}; swprintf_s(cmd, L"\"%s\"", g_cfg.exePath);
        LARGE_INTEGER q0{}; QueryPerformanceCounter(&q0);
        if (!CreateProcessW(g_cfg.exePath, cmd, nullptr, nullptr, FALSE, 0, nullptr,
                            g_cfg.workDir[0] ? g_cfg.workDir : nullptr, &si, &pi)) {
            Logf("[pass2] CreateProcessW failed: %lu", GetLastError());
            if (hReady) CloseHandle(hReady);
            InterlockedExchange(&g_stopWatcher, 1);
            if (hWatcher) { WaitForSingleObject(hWatcher, 2000); CloseHandle(hWatcher); }
            timeEndPeriod(1);
            return 5;
        }
        g_targetPid = pi.dwProcessId;
        BOOL isTargetWow = FALSE;
        IsWow64Process(pi.hProcess, &isTargetWow);
        DWORD_PTR modBase = 0;
        while (ElapsedMs(q0.QuadPart) < 5000.0 && !(modBase = QueryModuleBaseByName(pi.dwProcessId, baseName, isTargetWow))) Sleep(2);

        if (modBase && g_cfg.relocCheckRva) {
            DWORD_PTR expected = modBase + g_cfg.relocExpectedDelta;
            while (ElapsedMs(q0.QuadPart) < 6000.0) {
                DWORD_PTR cur = 0;
                if (ReadTargetPtr(pi.hProcess, modBase + g_cfg.relocCheckRva, isTargetWow, &cur) && cur == expected) break;
                Sleep(2);
            }
            Logf("[pass2] Unpack relocation ready at +%.2f ms", ElapsedMs(q0.QuadPart));
        }

        if (modBase && g_cfg.ptrGlobalRva) {
            DWORD_PTR objPtr = 0;
            while (ElapsedMs(q0.QuadPart) < 6000.0) {
                if (ReadTargetPtr(pi.hProcess, modBase + g_cfg.ptrGlobalRva, isTargetWow, &objPtr) && objPtr != 0) break;
                Sleep(1);
            }
            if (g_cfg.preSpinSleepMs) Sleep(g_cfg.preSpinSleepMs);
            DWORD_PTR oldMask = SetThreadAffinityMask(GetCurrentThread(), 1);
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            while (ElapsedMs(q0.QuadPart) < 9000.0) {
                DWORD val = 0xFFFFFFFF;
                if (objPtr && ReadTargetPtr32(pi.hProcess, objPtr + g_cfg.fieldOffset, &val) && val != 0xFFFFFFFF && val != 0) {
                    SuspendTargetMainThread(pi.hProcess, pi.hThread);
                    break;
                }
                _mm_pause();
            }
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
            if (oldMask) SetThreadAffinityMask(GetCurrentThread(), oldMask);
            Logf("[pass2] Milestone hit & suspended at +%.3f ms (obj=0x%llX)", ElapsedMs(q0.QuadPart), (unsigned long long)objPtr);
        } else {
            Sleep(g_cfg.quietMsAfterReloc);
            SuspendTargetMainThread(pi.hProcess, pi.hThread);
            Logf("[pass2] Post-quiet-window suspended at +%.2f ms", ElapsedMs(q0.QuadPart));
        }

        DWORD hitThreshold = 1;
        DWORD_PTR apiCounterVa = g_cfg.stopOnApi[0]
            ? InstallRemoteApiCounter(pi.hProcess, pi.dwProcessId, g_cfg.stopOnApi, &hitThreshold)
            : 0;

        wchar_t ttdCmd[2048]{};
        swprintf_s(ttdCmd, L"\"%s\" -acceptEula -noUI -onInitCompleteEvent VmplensTtdReadyEvt -out \"%s\" -attach %lu",
                   g_cfg.ttdExe, g_cfg.outRun, pi.dwProcessId);
        STARTUPINFOW tsi{}; tsi.cb = sizeof(tsi);
        PROCESS_INFORMATION tpi{};
        if (CreateProcessW(g_cfg.ttdExe, ttdCmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &tsi, &tpi)) {
            WaitForSingleObject(hReady, 15000);
            Sleep(80);
            InterlockedExchange(&g_mainWinSeen, 0);
            InterlockedExchange(&g_recordingPhase, 1);
            ResumeThread(pi.hThread);
            Logf("[pass2] TTD attached & main thread resumed.");
            WaitOrStopRecording(tpi.hProcess, pi.hProcess, pi.dwProcessId, apiCounterVa, hitThreshold, &stopReason, &apiHits);
            InterlockedExchange(&g_recordingPhase, 0);
            CloseHandle(tpi.hThread); CloseHandle(tpi.hProcess);
        }
        if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 0);
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (hReady) CloseHandle(hReady);
    }

    InterlockedExchange(&g_stopWatcher, 1);
    if (hWatcher) { WaitForSingleObject(hWatcher, 2000); CloseHandle(hWatcher); }

    GrantUsersReadAccess(g_cfg.outRun);
    GrantUsersReadAccess(g_cfg.logPath);
    {
        std::wstring outErr(g_cfg.outRun);
        size_t slashPos = outErr.find_last_of(L"\\/");
        size_t dotPos = outErr.rfind(L'.');
        if (dotPos != std::wstring::npos && (slashPos == std::wstring::npos || dotPos > slashPos)) {
            outErr.replace(dotPos, std::wstring::npos, L".out");
            GrantUsersReadAccess(outErr.c_str());
        }
    }

    timeEndPeriod(1);
    Logf("[summary] stop_reason=%s api_hits=%lu main_win='%s'", stopReason, apiHits, g_lastMainWinText);
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(g_cfg.outRun, GetFileExInfoStandard, &fad)) {
        ULONGLONG sz = ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
        Logf("[done] Trace saved: %ls (%llu bytes), dialog='%s'", g_cfg.outRun, sz, g_lastDialogText);
        return 0;
    }
    Logf("[error] Trace file was not generated!");
    return 6;
}

struct ScopedCriticalSectionInit {
    CRITICAL_SECTION* cs;
    explicit ScopedCriticalSectionInit(CRITICAL_SECTION* c) : cs(c) { InitializeCriticalSection(cs); }
    ~ScopedCriticalSectionInit() { DeleteCriticalSection(cs); }
};

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    ScopedCriticalSectionInit logCsGuard(&g_logCs);
    if (argc < 2) return 1;
    const wchar_t* cfgPath = (wcscmp(argv[1], L"--elevated") == 0 && argc >= 3) ? argv[2] : argv[1];
    if (!ParseIniConfig(cfgPath)) return 2;

    if (IsAdminToken()) {
        return RunElevatedCore();
    }
    if (wcscmp(argv[1], L"--elevated") == 0) return 3;

    wchar_t selfPath[MAX_PATH]{}, params[MAX_PATH + 32]{};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    swprintf_s(params, L"--elevated \"%s\"", cfgPath);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = selfPath;
    sei.lpParameters = params;
    sei.nShow = SW_SHOWMINNOACTIVE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) return 5;
    DWORD outerWaitMs = g_cfg.timeoutMs * (g_cfg.runCalibrationPass ? 2 : 1) + 90000;
    WaitForSingleObject(sei.hProcess, outerWaitMs);
    DWORD exitCode = 0;
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);
    return (int)exitCode;
}
'''


def ensure_native_helper(rt_dir: Path | None = None, *, force: bool = False) -> dict[str, Any]:
    """Compile and cache ``_runtime/bin/vmplens_ttd_helper.exe`` with SHA-256 template tracking."""
    rdir = (rt_dir or runtime_env.default_runtime_dir()).resolve()
    bin_dir = rdir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    out_exe = bin_dir / "vmplens_ttd_helper.exe"
    src_cpp = bin_dir / "vmplens_ttd_helper.cpp"
    sha_file = bin_dir / "vmplens_ttd_helper.sha256"
    tpl_sha = hashlib.sha256(_HELPER_CPP_TEMPLATE.encode("utf-8")).hexdigest()

    prev_sha = sha_file.read_text(encoding="utf-8").strip() if sha_file.is_file() else ""
    if out_exe.is_file() and not force and prev_sha == tpl_sha:
        return {"ok": True, "cached": True, "helper_exe": str(out_exe), "template_sha256": tpl_sha[:16]}

    src_cpp.write_text(_HELPER_CPP_TEMPLATE, encoding="utf-8")
    res = exec_tools.build_native_artifact(
        sources=[str(src_cpp)],
        output_path=str(out_exe),
        arch="x64",
        kind="exe",
        libs=["user32", "shell32", "advapi32", "winmm"],
        working_dir=str(bin_dir),
    )
    if res.get("ok"):
        sha_file.write_text(tpl_sha + "\n", encoding="utf-8")
    return {
        "ok": bool(res.get("ok")),
        "cached": False,
        "helper_exe": str(out_exe) if res.get("ok") else "",
        "template_sha256": tpl_sha[:16],
        "compiler_used": res.get("compiler_used"),
        "errors": res.get("errors_extracted") or [],
    }


def _sanitize_ini_value(val: str, *, field: str) -> str:
    s = str(val or "").strip()
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid newline/control character in TTD recorder field {field!r}")
    return s


def record_ttd_trace(
    exe_path: str | Path,
    out_run_path: str | Path,
    *,
    mode: str = "milestone_attach",
    working_dir: str | Path | None = None,
    reloc_check_rva: int = 0,
    reloc_expected_delta: int = 0,
    ptr_global_rva: int = 0,
    field_offset: int = 0,
    run_calibration_pass: bool = True,
    auto_close_dialog: bool = True,
    stop_on_window: bool = False,
    window_title_substr: str = "",
    stop_on_api: str | None = None,
    post_trigger_dwell_ms: int = 500,
    quiet_ms_after_reloc: int = 85,
    pre_spin_sleep_ms: int = 180,
    timeout_sec: int = 120,
    allow_uac_prompt: bool = True,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Record a non-invasive WinDbg TTD ``.run`` trace using the isolated ``_runtime`` environment."""
    t0 = time.perf_counter()
    if sys.platform != "win32":
        return {"ok": False, "error": "WinDbg TTD recording requires a Windows host."}

    target_p = Path(exe_path).expanduser().resolve()
    if not target_p.is_file():
        return {"ok": False, "error": f"Target executable not found: {target_p}"}

    if not exec_tools.is_admin() and not allow_uac_prompt:
        return {
            "ok": False,
            "error": "TTD recording requires Administrator privileges and allow_uac_prompt=False.",
        }

    boot = runtime_env.bootstrap_ttd_runtime(rt_dir=rt_dir, compile_helper=True)
    if not boot.get("ok"):
        return boot

    norm_mode = str(mode or "milestone_attach").strip().lower()
    if norm_mode not in ("milestone_attach", "launch"):
        return {"ok": False, "error": f"Unsupported TTD record mode {mode!r} (expected 'milestone_attach' or 'launch')"}
    safe_timeout_sec = max(5, min(3600, int(timeout_sec or 120)))

    try:
        clean_win_substr = _sanitize_ini_value(window_title_substr or "", field="window_title_substr")
        clean_stop_api = _sanitize_ini_value(stop_on_api or "", field="stop_on_api")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    out_p = Path(out_run_path).expanduser().resolve()
    if out_p.suffix.lower() != ".run":
        return {"ok": False, "error": f"out_run_path must end with '.run': {out_p}"}
    out_p.parent.mkdir(parents=True, exist_ok=True)
    log_p = out_p.with_suffix(".ttd_helper.log")
    if log_p.is_file():
        log_p.unlink(missing_ok=True)

    wd = str(Path(working_dir).expanduser().resolve()) if working_dir else str(target_p.parent)

    try:
        ini_lines = [
            "[ttd]",
            f"exePath={_sanitize_ini_value(str(target_p), field='exe_path')}",
            f"workDir={_sanitize_ini_value(wd, field='working_dir')}",
            f"ttdExe={_sanitize_ini_value(str(boot['ttd_exe']), field='ttd_exe')}",
            f"outRun={_sanitize_ini_value(str(out_p), field='out_run_path')}",
            f"logPath={_sanitize_ini_value(str(log_p), field='log_path')}",
            f"mode={norm_mode}",
            f"relocCheckRva={int(reloc_check_rva)}",
            f"relocExpectedDelta={int(reloc_expected_delta)}",
            f"ptrGlobalRva={int(ptr_global_rva)}",
            f"fieldOffset={int(field_offset)}",
            f"quietMsAfterReloc={max(0, int(quiet_ms_after_reloc))}",
            f"preSpinSleepMs={max(0, int(pre_spin_sleep_ms))}",
            f"postTriggerDwellMs={max(0, int(post_trigger_dwell_ms))}",
            f"timeoutMs={safe_timeout_sec * 1000}",
            f"runCalibrationPass={1 if run_calibration_pass else 0}",
            f"autoCloseDialog={1 if auto_close_dialog else 0}",
            f"stopOnWindow={1 if stop_on_window else 0}",
            f"windowTitleSubstr={clean_win_substr}",
            f"stopOnApi={clean_stop_api}",
        ]
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    outer_py_timeout = max(45.0, float(safe_timeout_sec) * (2.0 if run_calibration_pass else 1.0) + 105.0)
    with tempfile.TemporaryDirectory(prefix="vmplens_ttd_rec_") as td:
        ini_p = Path(td) / "record.ini"
        # Write UTF-16LE BOM so Win32 GetPrivateProfileStringW handles any Unicode path natively!
        ini_p.write_bytes(b"\xff\xfe" + ("\r\n".join(ini_lines) + "\r\n").encode("utf-16le"))

        proc = subprocess.run(
            [boot["helper_exe"], str(ini_p)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=runtime_env.build_hermetic_env(Path(boot["runtime_dir"])),
            timeout=outer_py_timeout,
        )

    log_txt = log_p.read_text(encoding="utf-8", errors="replace") if log_p.is_file() else ""
    stop_reason = "unknown"
    api_hit_count = 0
    m_sum = re.search(r"\[summary\]\s+stop_reason=(\S+)\s+api_hits=(\d+)", log_txt)
    if m_sum:
        stop_reason = m_sum.group(1)
        api_hit_count = int(m_sum.group(2))
    exists = out_p.is_file() and out_p.stat().st_size > 0
    return {
        "ok": proc.returncode == 0 and exists,
        "exit_code": proc.returncode,
        "stop_reason": stop_reason,
        "api_hit_count": api_hit_count,
        "trace_path": str(out_p) if exists else "",
        "trace_size_bytes": out_p.stat().st_size if exists else 0,
        "helper_log": log_txt[-8000:],
        "stdout": (proc.stdout or "")[-4000:],
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
