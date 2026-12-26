/* VMPLens v1.8 Non-Blocking Reverse-Engineering Workbench & AI Assistant Frontend
 * Zero external dependencies — communicates exclusively with loopback server via X-VMPLens-Token.
 */
(function () {
  "use strict";

  const BOOT = window.__VMPLENS_BOOT__ || {};
  const TOKEN = (() => {
    let tok = String(BOOT.token || "").trim();
    try {
      if (tok) {
        window.sessionStorage.setItem("vmplens_ui_token", tok);
      } else {
        tok = window.sessionStorage.getItem("vmplens_ui_token") || "";
      }
      if (window.location && window.location.search && window.location.search.includes("token=")) {
        const u = new URL(window.location.href);
        u.searchParams.delete("token");
        window.history.replaceState(null, "", u.pathname + u.search + u.hash);
      }
    } catch (_e) {}
    return tok;
  })();
  const PAGE_SIZE = 50;

  const state = {
    pePath: "",
    imagePath: "",
    labDir: "",
    minidumpPath: "",
    inspectData: null,
    mechanismsData: null,
    sha256: null,
    activeJobId: null,
    activeEvtSource: null,
    cfgController: null,
    lastAutoOutDir: "",
    lastAiContextMarkdown: "",
    lastSummaryMarkdown: "",
    lastNativeDisasmText: "",
    lastNativeDisasmObj: null,
    disasmHistory: [],
    lastDevirtPePath: "",
    // Cached tab datasets for instant search & pagination without re-running jobs
    procsAll: [],
    triageData: null,
    triageFnPage: 1,
    xrefsData: null,
    xrefsPage: 1,
    diffData: null,
    diffPage: 1,
    decompData: null,
    decompSelectedIdx: 0,
    diagData: null,
    historyEntries: [],
    logLines: 0,
    // v1.8 LLM Config & AI Analysis Assistant state
    llmConfig: null,
    llmEditingId: null,
    llmClearKeyPending: false,
    aiContextData: null,
    aiMessages: [],
    aiExploredFuncs: [],
    aiStreaming: false,
    activeChatId: null,
    aiAbortCtrl: null,
    aiUserPinnedBottom: true,
    aiStreamTimer: null,
    aiStreamStartMs: 0,
    aiCurrentRound: 0,
    aiMaxRounds: 40,
    aiToolCallsCurrent: 0,
    aiStreamStatusBase: "就绪",
    // v1.9 Project Workspace & Persistent Session Manager state
    projects: [],
    activeProjectId: null,
    activeProject: null,
    projEditingId: null,
    projModalSessions: [],
    sessions: [],
    activeSessionId: null,
    activeSessionTitle: "新会话",
    aiSideTab: "sessions",
    aiContextMode: "reference",
    aiSourceModes: {},
    aiExecutionMode: "read_only",
    isAdmin: Boolean(BOOT.is_admin),
    canElevate: Boolean(BOOT.can_elevate),
    projectNotes: "",
    projectBookmarks: [],
    vmtData: null,
    correlateData: null,
    // v1.13 Multi-Target Project & Kernel Driver state
    targets: [],
    activeTargetId: "",
    // Monotonic epoch counters preventing stale async replies from overwriting active views
    projectEpoch: 0,
    targetEpoch: 0,
    streamEpoch: 0,
    moduleProfile: null,
    discoveredTargets: [],
    selectedTargetIds: new Set(),
    workspaceDir: BOOT.workspace_dir || "~/.vmplens/workspace",
  };

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function num(val, fallback = 0) {
    const n = Number(val);
    return Number.isFinite(n) ? n : fallback;
  }

  function fmtBytes(n) {
    const b = Number(n || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(2) + " MB";
  }

  function appendLog(line) {
    const box = $("log-drawer-body");
    if (!box) return;
    state.logLines += 1;
    const div = document.createElement("div");
    const ts = new Date().toLocaleTimeString("en-GB", { hour12: false });
    div.textContent = `[${ts}] ${line}`;
    box.appendChild(div);
    while (box.childNodes.length > 250) {
      box.removeChild(box.firstChild);
    }
    box.scrollTop = box.scrollHeight;
    const open = !box.classList.contains("hidden");
    $("lbl-log-count").textContent = `${state.logLines} lines ${open ? "▼" : "▲"}`;
  }

  function setCliPreview(cmd) {
    $("cli-preview-text").textContent = cmd;
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign(
      {
        "X-VMPLens-Token": TOKEN,
        "Content-Type": "application/json",
      },
      opts.headers || {}
    );
    const resp = await fetch(path, Object.assign({}, opts, { headers }));
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function switchTab(tabId) {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      if (btn.getAttribute("data-tab") === tabId) {
        btn.classList.add("active");
      } else {
        btn.classList.remove("active");
      }
    });
    document.querySelectorAll(".tab-panel").forEach((sec) => {
      if (sec.id === tabId) {
        sec.classList.add("active");
      } else {
        sec.classList.remove("active");
      }
    });
    if (tabId === "tab-cfg" && state.cfgController) {
      setTimeout(() => state.cfgController.fit(), 40);
    }
    if (tabId === "tab-diagnostics") {
      refreshJobHistory();
    }
    if (tabId === "tab-ai-chat") {
      refreshAiContext();
      if (state.activeProjectId) {
        loadProjectSessions(state.activeProjectId);
      }
    }
    if (state.activeProjectId && !state._hydratingProject) {
      scheduleProjectPatch({ active_tab: tabId });
    }
  }

  /* ---------------- Syntax Highlighting (Lightweight Tokenized C & IR) ---------------- */
  function highlightPseudoC(src) {
    const escaped = esc(src || "");
    const re =
      /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|(&quot;.*?&quot;)|\b(if|else|while|for|do|return|goto|switch|case|break|continue)\b|\b(uint8_t|uint16_t|uint32_t|uint64_t|int32_t|int64_t|uintptr_t|void|bool|size_t)\b|\b(0x[0-9a-fA-F]+|\d+)\b|\b([A-Za-z_][A-Za-z0-9_]*)(?=\s*\()/g;
    return escaped.replace(re, (m, cmt, str, kw, ty, num, fn) => {
      if (cmt) return `<span class="tok-cmt">${cmt}</span>`;
      if (str) return `<span class="tok-str">${str}</span>`;
      if (kw) return `<span class="tok-kw">${kw}</span>`;
      if (ty) return `<span class="tok-ty">${ty}</span>`;
      if (num) return `<span class="tok-num">${num}</span>`;
      if (fn) return `<span class="tok-fn">${fn}</span>`;
      return m;
    });
  }

  /* ---------------- Worker Health Polling ---------------- */
  function syncAdminBadge(isAdminFlag, canElevateFlag) {
    state.isAdmin = Boolean(isAdminFlag);
    state.canElevate = Boolean(canElevateFlag);
    const btn = $("btn-admin-status");
    if (!btn) return;
    if (state.isAdmin) {
      btn.classList.remove("hidden", "standard");
      btn.classList.add("admin");
      btn.textContent = "🛡️ 管理员";
      btn.title = "当前以 Windows 管理员权限运行，AI 可直接执行动态注入、注册表读写与驱动探测";
    } else if (state.canElevate) {
      btn.classList.remove("hidden", "admin");
      btn.classList.add("standard");
      btn.textContent = "🔓 标准权限 · 提权重启";
      btn.title = "当前为标准权限。点击以 Windows 管理员身份（UAC）重启 VMPLens，让 AI 无阻执行动态注入与特权探测";
    } else {
      btn.classList.add("hidden");
    }
  }

  async function handleRelaunchElevated() {
    if (state.isAdmin) {
      appendLog("🛡️ 当前 VMPLens 已在管理员权限下运行。");
      return;
    }
    if (!state.canElevate) return;
    if (
      !confirm(
        "将以 Windows 管理员身份（触发系统 UAC 弹窗）重新打开 VMPLens Workbench，并自动恢复当前项目与目标。\n\n确认现在提权重启吗？"
      )
    ) {
      return;
    }
    const btn = $("btn-admin-status");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "⏳ 正在请求 UAC...";
    }
    try {
      const res = await apiFetch("/api/system/relaunch-elevated", {
        method: "POST",
        body: JSON.stringify({
          project_id: state.activeProjectId || "",
          pe_path: state.pePath || "",
          image_path: state.imagePath || "",
        }),
      });
      if (res.ok && res.elevating) {
        appendLog("🛡️ 已通过 UAC 启动管理员权限 VMPLens，请切换到新打开的管理员窗口。");
        if (btn) btn.textContent = "🛡️ 已启动管理员窗口";
      } else if (res.ok && res.already_admin) {
        syncAdminBadge(true, false);
      } else {
        alert(`提权重启未完成: ${res.error || "未知原因"}`);
        if (btn) btn.disabled = false;
        syncAdminBadge(state.isAdmin, state.canElevate);
      }
    } catch (err) {
      alert(`提权重启失败: ${err.message}`);
      if (btn) btn.disabled = false;
      syncAdminBadge(state.isAdmin, state.canElevate);
    }
  }

  function normalizeExecMode(val) {
    const m = String(val || "").trim().toLowerCase();
    return m === "exec" || m === "auto" ? "exec" : "read_only";
  }

  function syncExecModeUi() {
    const sel = $("sel-ai-exec-mode");
    if (!sel) return;
    const norm = normalizeExecMode(state.aiExecutionMode);
    state.aiExecutionMode = norm;
    sel.value = norm;
    sel.classList.toggle("read-only", norm === "read_only");
  }

  async function refreshWorkerPing() {
    try {
      const d = await apiFetch("/api/ping");
      $("hdr-version").textContent = "v" + (d.version || "1.5");
      if (typeof d.is_admin === "boolean") {
        syncAdminBadge(d.is_admin, d.can_elevate);
      }
      const sup = d.supervisor || {};
      const pidTxt = sup.worker_alive ? `PID ${sup.worker_pid}` : "Standby";
      $("pill-worker").textContent = `Worker: ${pidTxt} (${d.ping_ms}ms)`;
      const caps = sup.capabilities || {};
      const parts = [];
      parts.push(caps.unicorn ? "Unicorn✓" : "Unicorn-");
      parts.push(caps.z3 ? "Z3✓" : "Z3-");
      parts.push(caps.keystone ? "Keystone✓" : "Keystone-");
      $("pill-caps").textContent = parts.join(" · ");
    } catch (_e) {
      $("pill-worker").textContent = "Worker: Disconnected";
    }
  }

  /* ---------------- Non-Blocking Job Runner + SSE + Hard Cancel ---------------- */
  function showJobStrip(action, pct, msg, elapsedSec) {
    const strip = $("job-strip");
    strip.classList.remove("hidden");
    $("job-action-lbl").textContent = String(action || "JOB").toUpperCase();
    $("job-progress-fill").style.width = `${Math.max(2, Math.min(100, pct || 0))}%`;
    $("job-pct-lbl").textContent = `${Math.round(pct || 0)}%`;
    $("job-msg-lbl").textContent = msg || "";
    $("job-elapsed-lbl").textContent = `${Number(elapsedSec || 0).toFixed(1)}s`;
  }

  function hideJobStrip() {
    $("job-strip").classList.add("hidden");
    if (state.activeEvtSource) {
      state.activeEvtSource.close();
      state.activeEvtSource = null;
    }
    state.activeJobId = null;
  }

  function runWorkerJob(action, params, cliCmd) {
    if (cliCmd) setCliPreview(cliCmd);
    const mergedParams = Object.assign(
      {
        pe_path: state.pePath || undefined,
        image_path: state.imagePath || undefined,
        lab_dir: state.labDir || undefined,
        minidump_path: state.minidumpPath || undefined,
        target_id: state.activeTargetId || undefined,
      },
      params || {}
    );

    return new Promise(async (resolve, reject) => {
      try {
        if (state.activeEvtSource) {
          state.activeEvtSource.close();
          state.activeEvtSource = null;
        }
        showJobStrip(action, 3, `Submitting '${action}' to background worker...`, 0);
        appendLog(`▶ Submitted job '${action}'`);

        const sub = await apiFetch("/api/jobs", {
          method: "POST",
          body: JSON.stringify({
            action,
            params: mergedParams,
            project_id: state.activeProjectId || null,
          }),
        });
        const jobId = sub.job.job_id;
        state.activeJobId = jobId;

        let settled = false;
        const finishJob = (jobObj) => {
          if (settled) return;
          settled = true;
          hideJobStrip();
          refreshWorkerPing();
          if (jobObj.status === "completed") {
            appendLog(`✔ Job '${action}' completed in ${jobObj.elapsed_sec}s`);
            if (state.activeProjectId) {
              setTimeout(() => refreshActiveProjectMetaQuiet(), 180);
            }
            resolve(jobObj.result);
          } else if (jobObj.status === "cancelled") {
            appendLog(`⏹ Job '${action}' hard-cancelled by user.`);
            reject(new Error("任务已被强制终止"));
          } else {
            appendLog(`✖ Job '${action}' failed: ${jobObj.error || "unknown error"}`);
            reject(new Error(jobObj.error || "Worker job failed"));
          }
        };

        const esUrl = `/api/jobs/${encodeURIComponent(jobId)}/events?token=${encodeURIComponent(TOKEN)}`;
        const es = new EventSource(esUrl);
        state.activeEvtSource = es;

        es.addEventListener("progress", (ev) => {
          const d = JSON.parse(ev.data);
          showJobStrip(action, d.pct, d.message, d.elapsed_sec);
          if (d.message) appendLog(`  [${d.pct}%] ${d.message}`);
        });

        es.addEventListener("log", (ev) => {
          const d = JSON.parse(ev.data);
          if (d.line) appendLog(`  ${d.line}`);
        });

        es.addEventListener("ping", (ev) => {
          const d = JSON.parse(ev.data);
          if (d.elapsed_sec != null) {
            $("job-elapsed-lbl").textContent = `${Number(d.elapsed_sec).toFixed(1)}s`;
          }
        });

        es.addEventListener("done", async (ev) => {
          es.close();
          const d = JSON.parse(ev.data);
          if (d.result !== undefined || d.status !== "completed") {
            finishJob(d);
          } else {
            const full = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}`);
            finishJob(full.job);
          }
        });

        es.onerror = async () => {
          es.close();
          if (settled) return;
          // Fallback polling if SSE connection drops
          while (!settled && state.activeJobId === jobId) {
            try {
              const st = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}`);
              const j = st.job;
              showJobStrip(action, j.pct, j.message, j.elapsed_sec);
              if (j.status === "completed" || j.status === "failed" || j.status === "cancelled") {
                finishJob(j);
                return;
              }
            } catch (err) {
              settled = true;
              hideJobStrip();
              reject(err);
              return;
            }
            await new Promise((r) => setTimeout(r, 250));
          }
        };
      } catch (err) {
        hideJobStrip();
        appendLog(`✖ Error starting '${action}': ${err.message}`);
        reject(err);
      }
    });
  }

  async function cancelActiveJob() {
    const jid = state.activeJobId || "active";
    try {
      const res = await apiFetch(`/api/jobs/${encodeURIComponent(jid)}/cancel`, {
        method: "POST",
        body: "{}",
      });
      appendLog(
        `⏹ Hard-cancel sent (job=${res.job_id || jid}, killed_pid=${res.killed_worker_pid || "none"})`
      );
      hideJobStrip();
      setTimeout(refreshWorkerPing, 120);
    } catch (err) {
      appendLog(`Cancel error: ${err.message}`);
    }
  }

  /* ---------------- Instant <10ms PE Inspection & Overview ---------------- */
  async function inspectPe(pePath, imgPath, opts) {
    const options = opts || {};
    const cleanPe = (pePath || "").trim();
    if (!cleanPe) {
      if (!options.silentError) alert("请先选择或输入本地 PE 文件路径 (.exe / .dll / .sys)");
      return false;
    }
    try {
      const t0 = performance.now();
      const data = await apiFetch("/api/inspect", {
        method: "POST",
        body: JSON.stringify({
          pe_path: cleanPe,
          image_path: imgPath !== undefined ? imgPath : state.imagePath,
        }),
      });
      const rttMs = (performance.now() - t0).toFixed(1);

      const prevPe = state.pePath;
      state.pePath = data.pe.path;
      if (prevPe && prevPe !== state.pePath && !options.skipProjectSync) {
        state.aiExploredFuncs = [];
      }
      state.sha256 = null;
      $("inp-pe-path").value = state.pePath;
      $("missing-pe-banner").classList.add("hidden");

      if (data.runtime_image && data.runtime_image.bound) {
        state.imagePath = data.runtime_image.path;
        state.labDir = data.runtime_image.lab_dir || "";
        state.minidumpPath = data.runtime_image.minidump_path || "";
      } else {
        state.imagePath = "";
        state.labDir = "";
        state.minidumpPath = "";
      }

      state.inspectData = data;
      $("lbl-fast-sla").textContent = `秒开耗时: 服务端 ${data.inspect_ms}ms / 往返 ${rttMs}ms`;
      setCliPreview(data.equivalent_cli || `vmplens detect "${state.pePath}"`);
      appendLog(
        `⚡ Fast-inspected ${data.pe.name} (${fmtBytes(data.pe.file_size_bytes)}) in ${data.inspect_ms}ms (sampled ${fmtBytes(data.bytes_sampled)})`
      );

      renderRuntimeBadge(data);
      renderCompanionBanner(data);
      renderOverview(data);

      if (!options.skipProjectSync) {
        const curProjPe = (state.activeProject && state.activeProject.pe_path) || "";
        if (state.activeProjectId && curProjPe && curProjPe.toLowerCase() === state.pePath.toLowerCase()) {
          // Same target PE: sync image_path / lab_dir / arch updates to active project
          scheduleProjectPatch({
            image_path: state.imagePath || "",
            lab_dir: state.labDir || "",
            minidump_path: state.minidumpPath || "",
            arch: (data.pe && data.pe.arch) || "",
          });
        } else {
          await openProjectForTarget(state.pePath, state.imagePath, data);
        }
      }

      refreshAiContext();
      return true;
    } catch (err) {
      appendLog(`✖ Inspect failed: ${err.message}`);
      if (!options.silentError) alert(`载入 PE 失败: ${err.message}`);
      return false;
    }
  }

  function renderRuntimeBadge(data) {
    const rt = data.runtime_image || {};
    const badge = $("badge-runtime-img");
    const clearBtn = $("btn-clear-img");
    if (rt.bound) {
      badge.className = "pill pill-emerald mono";
      badge.textContent = `🟢 已绑定 Dump (${rt.effective_image_base})`;
      badge.title = rt.path;
      clearBtn.classList.remove("hidden");
    } else if (data.fingerprint && data.fingerprint.needs_runtime_dump) {
      badge.className = "pill pill-amber";
      badge.textContent = "🟠 零落盘加壳态 (需绑定 Dump 或零入侵脱壳)";
      clearBtn.classList.add("hidden");
    } else {
      badge.className = "pill pill-cyan";
      badge.textContent = "🔵 盘上已物化 (可直接静态分析)";
      clearBtn.classList.add("hidden");
    }
  }

  function renderCompanionBanner(data) {
    const banner = $("companion-banner");
    const cands = data.companion_candidates || [];
    if ((data.runtime_image && data.runtime_image.bound) || cands.length === 0) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    const actBox = $("companion-actions");
    actBox.innerHTML = "";
    cands.forEach((c) => {
      const btn = document.createElement("button");
      btn.className = "btn btn-emerald btn-xs";
      const extra = [];
      if (c.modules_json_path) extra.push("modules.json");
      if (c.minidump_path) extra.push("context.dmp");
      const extraTxt = extra.length ? ` + ${extra.join("+")}` : "";
      btn.textContent = `⚡ 一键挂载 ${c.dir_label}/image.bin (${fmtBytes(c.size_bytes)}${extraTxt})`;
      btn.addEventListener("click", () => inspectPe(state.pePath, c.image_path));
      actBox.appendChild(btn);
    });
  }

  function renderOverview(data) {
    $("overview-empty").classList.add("hidden");
    $("overview-content").classList.remove("hidden");
    const pe = data.pe;
    const fp = data.fingerprint;
    const prof = data.vmp_profile_preview || {};
    const rt = data.runtime_image || {};

    $("badge-overview").textContent = pe.arch.toUpperCase();

    const vmpBadge = fp.is_vmp
      ? `<span class="pill pill-violet">VMProtect (${Math.round(fp.confidence * 100)}%)</span>`
      : `<span class="pill">未检出强 VMP 指纹 (${Math.round(fp.confidence * 100)}%)</span>`;

    $("overview-kpis").innerHTML = `
      <div class="kpi-box">
        <div class="kpi-label">目标文件 (${esc(pe.pe_kind)})</div>
        <div class="kpi-value" style="font-size:14px;">${esc(pe.name)}</div>
        <div class="kpi-sub">体积 ${fmtBytes(pe.file_size_bytes)} · 秒开 ${data.inspect_ms} ms</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">指令架构 &amp; 入口 RVA</div>
        <div class="kpi-value">${esc(pe.arch.toUpperCase())} · ${esc(pe.entry_point_rva)}</div>
        <div class="kpi-sub">${esc(pe.subsystem)} · ASLR=${pe.aslr_dynamic_base ? "On" : "Off"}</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">有效基址 / 镜像跨度</div>
        <div class="kpi-value">${esc(rt.bound ? rt.effective_image_base : pe.disk_image_base)}</div>
        <div class="kpi-sub">SizeOfImage ${esc(pe.size_of_image)} (${pe.section_count} 节)</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">保护器识别</div>
        <div class="kpi-value" style="font-family:var(--font-sans);">${vmpBadge}</div>
        <div class="kpi-sub">${esc(prof.display_name || prof.generation || "-")}</div>
      </div>
    `;

    const sigEntries = Object.entries(fp.signals || {});
    const sigHtml = sigEntries.length
      ? sigEntries
          .map(
            ([k, v]) =>
              `<div style="margin-bottom:3px;"><code style="color:#7dd3fc;">${esc(k)}</code>: <span class="mono">${esc(v)}</span></div>`
          )
          .join("")
      : `<div style="color:var(--text-muted);">无异常节表指纹信号</div>`;

    const shaLine = state.sha256
      ? `<div style="margin-top:8px; font-size:11.5px;"><b>SHA-256:</b> <code class="mono" style="color:#6ee7b7;">${esc(state.sha256)}</code></div>`
      : `<div id="sha256-slot" style="margin-top:8px; font-size:11.5px; color:var(--text-muted);">SHA-256: 延迟按需计算（避免大文件阻塞打开）</div>`;

    const rtNote = rt.bound
      ? `<div style="margin-top:8px; padding:7px 9px; border-radius:5px; background:rgba(16,185,129,0.12); border:1px solid rgba(16,185,129,0.3); font-size:11.5px;">
           <b>已挂载运行态镜像：</b><span class="mono">${esc(rt.path)}</span><br/>
           尾部非零解压率: <b>${Math.round((rt.tail_non_zero_ratio || 0) * 100)}%</b> ·
           符号模块表: <b>${rt.modules_json_path ? "已就绪" : "未附带"}</b> ·
           Minidump: <b>${rt.minidump_path ? "已就绪" : "未附带"}</b>
         </div>`
      : fp.needs_runtime_dump
      ? `<div style="margin-top:8px; padding:7px 9px; border-radius:5px; background:rgba(245,158,11,0.12); border:1px solid rgba(245,158,11,0.32); font-size:11.5px; color:#fde68a;">
           检测到 <code>.text</code> 或虚拟机区段在磁盘上 <code>SizeOfRawData == 0</code>（加壳压缩态）。请点击上方绿色横幅挂载已有 <code>image.bin</code>，或前往“② 脱壳 &amp; 一键 Auto”执行零入侵运行态提取。
         </div>`
      : "";

    $("overview-fp-detail").innerHTML = `
      <div style="margin-bottom:6px;">
        <span class="pill pill-violet mono">策略档位: ${esc(prof.generation || "generic")}</span>
        <span class="pill mono">调度形态: ${esc(prof.dispatch_mode || "auto")}</span>
        <span class="pill mono">滚动字节码解密: ${prof.uses_rolling_cryptor ? "Yes" : "No"}</span>
      </div>
      <div style="font-size:12px; margin-top:6px;">${sigHtml}</div>
      ${shaLine}
      ${rtNote}
    `;

    $("lbl-sec-summary").textContent = `${data.sections.length} sections · sampled ${fmtBytes(data.bytes_sampled)}`;
    const tbody = $("tbody-sections");
    tbody.innerHTML = data.sections
      .map((s) => {
        const entPct = Math.min(100, Math.round((s.sampled_entropy / 8.0) * 100));
        const entColor =
          s.sampled_entropy >= 7.2
            ? "#ef4444"
            : s.sampled_entropy >= 6.2
            ? "#f59e0b"
            : "#10b981";
        const ratioPct = Math.min(100, Math.round(s.raw_ratio * 100));
        const badges = [];
        if (s.contains_entry) badges.push('<span class="pill pill-cyan">EP</span>');
        if (s.is_zero_raw) badges.push('<span class="pill pill-amber">Zero-Raw</span>');
        if (s.is_anomalous) badges.push('<span class="pill pill-violet">VM/Anomalous</span>');

        return `
          <tr>
            <td class="mono">${s.index}</td>
            <td class="mono" style="font-weight:700; color:#f8fafc;">${esc(s.name)}</td>
            <td class="mono">${esc(s.rva)}</td>
            <td class="mono">${esc(s.vsize)}</td>
            <td class="mono">${esc(s.rawsize)}</td>
            <td>
              <div class="mini-bar-wrap"><div class="mini-bar-fill" style="width:${ratioPct}%; background:#38bdf8;"></div></div>
              <span class="mono">${ratioPct}%</span>
            </td>
            <td>
              <div class="mini-bar-wrap"><div class="mini-bar-fill" style="width:${entPct}%; background:${entColor};"></div></div>
              <span class="mono">${s.sampled_entropy.toFixed(2)}</span>
            </td>
            <td class="mono">${esc(s.permissions)}</td>
            <td>${badges.join(" ") || '<span style="color:var(--text-muted);">Standard</span>'}</td>
          </tr>`;
      })
      .join("");
  }

  /* ---------------- Mechanisms & Census ---------------- */
  function renderMechanismsResult(res) {
    if (!res) return;
    const m = res.mechanisms || res || {};
    state.mechanismsData = m;
    const c = res.census || {};
    const m2 = m.M2_vm_architecture || {};
    const m3 = m.M3_bytecode_direction || {};
    const m7 = m.M7_context_frames || {};
    const m8 = m.M8_crc32_integrity || {};
    const m9 = m.M9_syscall_and_heavens_gate || {};
    const vp = m.vmp_profile || {};
    const cov = c.coverage || {};

    const hubsHtml = (m7.vm_instances || [])
      .slice(0, 6)
      .map(
        (vi) =>
          `<span class="pill pill-cyan mono" style="margin:2px;">Hub ${esc(vi.enter_rva)} (callers=${num(vi.caller_count)}, vip=${esc(vi.pcode_reg || "?")})</span>`
      )
      .join("");

    $("mechanisms-result-box").innerHTML = `
      <div style="display:flex; flex-wrap:wrap; gap:6px; margin-bottom:8px;">
        <span class="pill pill-violet">精确代际: ${esc(vp.display_name || vp.generation || "-")}</span>
        <span class="pill pill-emerald">M2 架构: ${esc(m2.dominant_type)} (Classic=${num(m2.vtClassic_count)}, Adv=${num(m2.vtAdvanced_count)}, TableRel=${num(m2.vtTableRel_count)})</span>
        <span class="pill mono">${res.cache_hit ? "⚡ 命中热缓存" : "💾 已保存快照"}</span>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px; font-size:12px;">
        <div><b>M3 VIP 步进方向:</b> bwd=${num(m3.backward_pre_decrement_count)} / fwd=${num(m3.forward_post_increment_count)}</div>
        <div><b>M7 虚拟机入口数:</b> Hubs=${num(m7.vm_enter_count)} (调用点=${num(m7.total_virtualized_callsites)})</div>
        <div><b>M8 完整性/反调试:</b> CRC32=${num(m8.count)} · AntiDbg=${num(m8.anti_debug_count)}</div>
        <div><b>M9 内联 Syscall/0x33:</b> syscall=${num(m9.syscall_count)} · 0x33=${num(m9.heavens_gate_0x33_count)}</div>
        <div><b>静态链覆盖率:</b> ${num(cov.dispatch_blocks_reached_by_walk)}/${num(cov.dispatch_primitives_in_body)} (${cov.coverage_ratio != null ? (num(cov.coverage_ratio) * 100).toFixed(1) + "%" : "-"})</div>
        <div><b>Handler 聚类簇:</b> ${num(c.cluster_count)} 簇 (${num(c.entry_count)} 入口)</div>
      </div>
      ${hubsHtml ? `<div style="margin-top:8px;">${hubsHtml}</div>` : ""}
    `;
  }

  async function handleRunMechanisms() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    try {
      const res = await runWorkerJob(
        "mechanisms_census",
        {},
        `vmplens mechanisms "${state.pePath}"${imgArg}`
      );
      renderMechanismsResult(res);
    } catch (_e) {}
  }

  /* ---------------- Tab 2: Live Process List, Dump & Auto ---------------- */
  async function refreshProcesses() {
    try {
      const prefer = state.inspectData ? state.inspectData.pe.name : "";
      const q = ($("inp-proc-filter").value || "").trim();
      const d = await apiFetch(
        `/api/processes?prefer=${encodeURIComponent(prefer)}&q=${encodeURIComponent(q)}&limit=200`
      );
      state.procsAll = d.processes || [];
      renderProcessTable();
    } catch (err) {
      appendLog(`枚举进程失败: ${err.message}`);
    }
  }

  function renderProcessTable() {
    const q = ($("inp-proc-filter").value || "").trim().toLowerCase();
    const rows = state.procsAll.filter(
      (p) => !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q)
    );
    const tbody = $("tbody-procs");
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="4" style="color:var(--text-muted);">无匹配运行中进程</td></tr>';
      return;
    }
    tbody.innerHTML = rows
      .slice(0, 80)
      .map(
        (p) => `
        <tr class="${p.matches_target ? "row-highlight" : ""}">
          <td class="mono">${p.pid}</td>
          <td class="mono" style="font-weight:${p.matches_target ? "700" : "400"};">
            ${esc(p.name)} ${p.matches_target ? '<span class="pill pill-emerald">同名匹配</span>' : ""}
          </td>
          <td class="mono">${p.threads}</td>
          <td>
            <button class="btn btn-emerald btn-xs btn-attach-pid" data-pid="${p.pid}">附加提取</button>
          </td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll(".btn-attach-pid").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("inp-dump-pid").value = btn.getAttribute("data-pid");
        handleRunDump();
      });
    });
  }

  async function handleRunDump() {
    const pidVal = ($("inp-dump-pid").value || "").trim();
    const spawn = $("chk-dump-spawn").checked;
    const withMdmp = $("chk-dump-minidump").checked;
    const fullMdmp = $("chk-dump-full").checked;
    const keepAlive = $("chk-keep-alive").checked;
    const timeoutSec = Number($("inp-spawn-timeout").value || 15);

    if (!pidVal && !spawn) {
      alert("请在进程列表中选择要只读附加的 PID，或显式勾选 --spawn 授权启动脱壳。");
      return;
    }
    if (spawn && !state.pePath) {
      alert("--spawn 模式需要先载入目标 PE 文件。");
      return;
    }

    let cli = `vmplens dump`;
    if (state.pePath) cli += ` "${state.pePath}"`;
    if (pidVal) cli += ` --pid ${pidVal}`;
    else if (spawn) cli += ` --spawn --timeout ${timeoutSec}`;
    if (withMdmp) cli += ` --with-minidump`;

    try {
      const res = await runWorkerJob(
        "dump",
        {
          pid: pidVal ? Number(pidVal) : null,
          spawn,
          timeout_sec: timeoutSec,
          keep_alive: keepAlive,
          with_minidump: withMdmp,
          full_minidump: fullMdmp,
        },
        cli
      );
      const d = res.dump || {};
      if (res.inspect) {
        state.inspectData = res.inspect;
        state.imagePath = d.image_path || state.imagePath;
        state.labDir = res.inspect.runtime_image.lab_dir || "";
        state.minidumpPath = res.inspect.runtime_image.minidump_path || "";
        renderRuntimeBadge(res.inspect);
        renderCompanionBanner(res.inspect);
        renderOverview(res.inspect);
      }
      $("dump-result-box").innerHTML = `
        <div style="padding:8px 10px; border-radius:6px; background:rgba(16,185,129,0.14); border:1px solid rgba(16,185,129,0.35); font-size:12px;">
          <b>✔ 提取成功并已自动绑定到当前会话！</b><br/>
          镜像路径: <code class="mono">${esc(d.image_path)}</code><br/>
          拷贝页数: <b>${(d.memory_stats || {}).copied_pages || 0}</b> ·
          保护跳过 GUARD 页: <b>${(d.memory_stats || {}).skipped_guard_pages || 0}</b> ·
          模块数: <b>${d.module_count || 0}</b>
        </div>`;
    } catch (err) {
      $("dump-result-box").innerHTML = `<div class="pill pill-red">${esc(err.message)}</div>`;
    }
  }

  async function handleRunAuto() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const topTriage = Number($("inp-auto-triage-k").value || 20);
    const topDecomp = Number($("inp-auto-decomp-k").value || 3);
    const mode = $("sel-auto-mode").value;
    const outDir = ($("inp-auto-outdir").value || "").trim();
    const spawn = !state.imagePath && $("chk-auto-spawn").checked;

    let cli = `vmplens auto "${state.pePath}"`;
    if (state.imagePath) cli += ` --image "${state.imagePath}"`;
    else if (spawn) cli += ` --spawn --with-minidump`;
    cli += ` --top-triage ${topTriage} --top-decompile ${topDecomp} --mode ${mode}`;
    if (outDir) cli += ` --out "${outDir}"`;

    try {
      const res = await runWorkerJob(
        "auto",
        {
          top_triage: topTriage,
          top_decompile: topDecomp,
          mode,
          out_dir: outDir || null,
          spawn,
          with_minidump: true,
        },
        cli
      );
      const rep = res.report || {};
      state.lastAutoOutDir = rep.out_dir || "";
      state.lastAiContextMarkdown = res.ai_context_markdown || "";
      state.lastSummaryMarkdown = res.summary_markdown || "";
      if (state.lastAutoOutDir) {
        $("btn-reveal-auto-out").classList.remove("hidden");
      }
      if (state.lastAiContextMarkdown) {
        $("btn-copy-ai-context").classList.remove("hidden");
      } else {
        $("btn-copy-ai-context").classList.add("hidden");
      }
      if (res.inspect) {
        state.inspectData = res.inspect;
        if (res.inspect.runtime_image && res.inspect.runtime_image.bound) {
          state.imagePath = res.inspect.runtime_image.path;
          state.labDir = res.inspect.runtime_image.lab_dir || "";
          state.minidumpPath = res.inspect.runtime_image.minidump_path || "";
        }
        renderRuntimeBadge(res.inspect);
        renderOverview(res.inspect);
      }

      if (res.pseudo_c) {
        $("pre-pseudo-c").innerHTML = highlightPseudoC(res.pseudo_c);
      }
      if (res.diagnostics) {
        state.diagData = res.diagnostics;
        renderDiagnosticsView();
      }

      const statusBadge =
        rep.status === "needs_runtime_image"
          ? `<span class="pill pill-amber">需要运行态镜像 (未勾选 --spawn)</span>`
          : `<span class="pill pill-emerald">${esc(rep.status)} (${rep.elapsed_sec}s)</span>`;

      $("auto-result-box").innerHTML = `
        <div style="margin-bottom:8px; display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
          ${statusBadge}
          <span class="pill mono">新解密字符串: ${rep.new_runtime_strings_count || 0}</span>
          <span class="pill mono">反编译函数: ${rep.decompiled_count || 0}</span>
          ${rep.devirt_pe_path ? `<span class="pill pill-cyan mono">.devirt PE 已生成</span>` : ""}
          ${state.lastAiContextMarkdown ? `<span class="pill pill-emerald mono">AI_CONTEXT.md (${fmtBytes(state.lastAiContextMarkdown.length)})</span>` : ""}
        </div>
        <pre class="code-view" style="max-height:280px; border:1px solid var(--border-subtle); border-radius:6px;">${esc(res.summary_markdown || "")}</pre>
      `;
    } catch (err) {
      $("auto-result-box").innerHTML = `<div class="pill pill-red">${esc(err.message)}</div>`;
    }
  }

  /* ---------------- Tab 3: Core Triage ---------------- */
  async function handleRunTriage() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const topK = Number($("inp-triage-topk").value || 40);
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    try {
      const rep = await runWorkerJob(
        "triage",
        { top_k: topK },
        `vmplens triage "${state.pePath}"${imgArg} --top ${topK}`
      );
      state.triageData = rep;
      state.triageFnPage = 1;
      $("badge-triage").textContent = String((rep.ranked_vm_entries || []).length);
      renderTriage();
    } catch (_e) {}
  }

  function renderTriage() {
    const rep = state.triageData;
    if (!rep) return;
    const s = rep.summary || {};
    $("badge-triage").textContent = String(
      (rep.ranked_vm_entries || []).length || (rep.ranked_functions || []).length || 0
    );
      $("triage-kpis").innerHTML = `
      <div class="kpi-box">
        <div class="kpi-label">评分业务函数</div>
        <div class="kpi-value">${num(s.scored_business_functions)} / ${num(s.discovered_functions)}</div>
        <div class="kpi-sub">${rep.cache_hit ? "命中 AnalysisContext 热缓存" : "已完成索引构建"}</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">VM_SANDWICH 守卫</div>
        <div class="kpi-value">${num(s.vm_sandwich_gates)}</div>
        <div class="kpi-sub">Return Gates: ${num(s.vm_return_gates)}</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">条件虚表门 (VMT Gates)</div>
        <div class="kpi-value">${num(s.conditional_vmt_gates)}</div>
        <div class="kpi-sub">有效基址 ${esc(rep.effective_image_base)}</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-label">高优虚拟化入口</div>
        <div class="kpi-value">${(rep.ranked_vm_entries || []).length}</div>
        <div class="kpi-sub">点击下方按钮一键反编译</div>
      </div>
    `;

    const vmEntries = rep.ranked_vm_entries || [];
    const vmTbody = $("tbody-triage-vm");
    if (!vmEntries.length) {
      vmTbody.innerHTML =
        '<tr><td colspan="6" style="color:var(--text-muted);">未发现虚拟化调用点（若样本加壳，请先绑定运行态 image.bin）</td></tr>';
    } else {
      vmTbody.innerHTML = vmEntries
        .slice(0, 30)
        .map(
          (vc) => `
          <tr>
            <td class="mono" style="color:#38bdf8; font-weight:700;">${esc(vc.callsite_rva)}</td>
            <td class="mono">${esc(vc.vm_enter_rva)}</td>
            <td class="mono">${esc(vc.pushed_key)}</td>
            <td class="mono">${esc(vc.caller_function || "-")} ${vc.caller_label ? `(${esc(vc.caller_label)})` : ""}</td>
            <td class="mono"><b>${Number(vc.triage_score || 0).toFixed(2)}</b></td>
            <td style="display:flex; gap:5px; flex-wrap:wrap;">
              <button class="btn btn-xs btn-jump-cfg" data-at="${esc(vc.callsite_rva)}" data-key="${esc(vc.pushed_key)}">🕸️ 虚拟 CFG</button>
              <button class="btn btn-primary btn-xs btn-jump-dec" data-at="${esc(vc.callsite_rva)}" data-key="${esc(vc.pushed_key)}">🧬 反编译</button>
              <button class="btn btn-xs btn-jump-hook" data-at="${esc(vc.callsite_rva)}">🎯 Hook</button>
            </td>
          </tr>`
        )
        .join("");

      vmTbody.querySelectorAll(".btn-jump-cfg").forEach((b) => {
        b.addEventListener("click", () => {
          $("inp-cfg-at").value = b.getAttribute("data-at");
          $("inp-cfg-key").value = "";
          switchTab("tab-cfg");
          handleRunCfg();
        });
      });
      vmTbody.querySelectorAll(".btn-jump-dec").forEach((b) => {
        b.addEventListener("click", () => {
          $("inp-dec-at").value = b.getAttribute("data-at");
          $("inp-dec-key").value = "";
          switchTab("tab-decompile");
          handleRunDecompile();
        });
      });
      vmTbody.querySelectorAll(".btn-jump-hook").forEach((b) => {
        b.addEventListener("click", () => {
          $("inp-dec-at").value = b.getAttribute("data-at");
          switchTab("tab-decompile");
          handleGenSnapshot("frida");
        });
      });
    }

    renderTriageFunctionsPage();
  }

  function highlightNativeAsm(asmText) {
    return String(asmText || "")
      .split("\n")
      .map((line) => {
        if (line.startsWith(";")) {
          return `<span style="color:#64748b;">${esc(line)}</span>`;
        }
        if (/^loc_0x[0-9A-Fa-f]+:/.test(line)) {
          return `<span style="color:#fbbf24; font-weight:700;">${esc(line)}</span>`;
        }
        const semiIdx = line.indexOf(" ; ");
        const codePart = semiIdx >= 0 ? line.slice(0, semiIdx) : line;
        const cmtPart = semiIdx >= 0 ? line.slice(semiIdx) : "";
        let html = esc(codePart).replace(
          /^(0x[0-9A-Fa-f]+)(\s+)([a-zA-Z0-9_]+)/,
          '<span style="color:#94a3b8;">$1</span>$2<span style="color:#38bdf8; font-weight:600;">$3</span>'
        );
        if (cmtPart) {
          const isStr = cmtPart.includes("str=");
          const isVm = cmtPart.includes("VM_ENTER") || cmtPart.includes("vmt_slot");
          const cmtColor = isVm ? "#c084fc" : isStr ? "#fde68a" : "#6ee7b7";
          html += `<span style="color:${cmtColor};">${esc(cmtPart)}</span>`;
        }
        return html;
      })
      .join("\n");
  }

  async function handleDisasmNative(fnRva) {
    if (!state.pePath || !fnRva) return;
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    try {
      const rep = await runWorkerJob(
        "disasm_native",
        { at_rva: fnRva, max_insns: 220 },
        `vmplens disasm "${state.pePath}"${imgArg} --at ${fnRva}`
      );
      state.lastNativeDisasmText = rep.annotated_asm || "";
      state.lastNativeDisasmObj = rep;
      if (rep.function_rva) {
        state.disasmHistory = [
          rep,
          ...state.disasmHistory.filter((d) => d.function_rva !== rep.function_rva),
        ].slice(0, 8);
      }
      $("triage-disasm-title").textContent = `📜 反混淆原生汇编: ${rep.function_rva} (${rep.label || ""})`;
      $("triage-disasm-stats").textContent =
        `Blocks=${rep.blocks_recovered || 0} · Insns=${rep.instructions_decoded || 0} · ` +
        `穿透桩=${rep.stubs_penetrated || 0} · 跳过假尾字节=${rep.fake_trailers_skipped || 0} · 折叠6B桩=${rep.prefix_splits_folded || 0}`;
      const outline = rep.execution_outline || [];
      $("triage-disasm-outline").innerHTML = outline.length
        ? `<b>执行流摘要：</b>${outline.slice(0, 12).map((x) => `<code class="mono">${esc(x)}</code>`).join(" → ")}`
        : "";
      $("pre-native-disasm").innerHTML = highlightNativeAsm(state.lastNativeDisasmText);
      const panel = $("triage-disasm-panel");
      panel.classList.remove("hidden");
      panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (_e) {}
  }

  function renderTriageFunctionsPage() {
    if (!state.triageData) return;
    const q = ($("inp-triage-search").value || "").trim().toLowerCase();
    const allFns = (state.triageData.ranked_functions || []).filter((fn) => {
      if (!q) return true;
      const hay = [
        fn.function_rva,
        fn.label,
        ...(fn.domains || []),
        ...(fn.patterns || []),
        ...(fn.top_apis || []).map((a) => a.api),
        ...(fn.matched_strings || []),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    const totalPages = Math.max(1, Math.ceil(allFns.length / PAGE_SIZE));
    state.triageFnPage = Math.min(state.triageFnPage, totalPages);
    const slice = allFns.slice((state.triageFnPage - 1) * PAGE_SIZE, state.triageFnPage * PAGE_SIZE);

    const tbody = $("tbody-triage-fns");
    tbody.innerHTML = slice.length
      ? slice
          .map((fn) => {
            const doms = (fn.domains || [])
              .map((d) => `<span class="pill pill-cyan">${esc(d)}</span>`)
              .join(" ");
            const pats = (fn.patterns || [])
              .slice(0, 3)
              .map((p) => `<span class="pill pill-violet">${esc(p)}</span>`)
              .join(" ");
            const apis = (fn.top_apis || [])
              .slice(0, 3)
              .map((a) => `<code class="mono">${esc(a.api)}</code>`)
              .join(", ");
            const strs = (fn.matched_strings || [])
              .slice(0, 2)
              .map((s) => `<span style="color:#fde68a;">"${esc(String(s).slice(0, 28))}"</span>`)
              .join(" ");
            const apiAndStr = [apis, strs].filter(Boolean).join("<br/>") || "-";
            const vmCnt = (fn.vm_calls || []).length;
            return `
              <tr>
                <td class="mono" style="font-weight:700; color:#f8fafc;">${esc(fn.function_rva)}</td>
                <td class="mono">${esc(fn.label)}</td>
                <td class="mono"><b>${Number(fn.triage_score || 0).toFixed(2)}</b></td>
                <td>${doms || "-"}</td>
                <td>${pats || "-"}</td>
                <td style="max-width:340px; overflow:hidden; text-overflow:ellipsis;">${apiAndStr}</td>
                <td class="mono">${vmCnt}</td>
                <td>
                  <button class="btn btn-xs btn-disasm-native" data-fn="${esc(fn.function_rva)}" title="穿透 VMP 内联导入桩、跳过假 ret 尾字节并内联 API/字符串/虚表注释">📜 反混淆汇编</button>
                </td>
              </tr>`;
          })
          .join("")
      : '<tr><td colspan="8" style="color:var(--text-muted);">无匹配业务函数</td></tr>';

    tbody.querySelectorAll(".btn-disasm-native").forEach((b) => {
      b.addEventListener("click", () => {
        handleDisasmNative(b.getAttribute("data-fn"));
      });
    });

    renderPager("pager-triage-fns", state.triageFnPage, totalPages, allFns.length, (nextP) => {
      state.triageFnPage = nextP;
      renderTriageFunctionsPage();
    });
  }

  /* ---------------- Tab 4: Xrefs & VMT ---------------- */
  async function handleRunXrefs() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const q = ($("inp-xrefs-query").value || "").trim();
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const qArg = q ? ` --query "${q}"` : "";
    try {
      const rep = await runWorkerJob(
        "xrefs",
        { query: q || null, limit: 400 },
        `vmplens xrefs "${state.pePath}"${imgArg}${qArg}`
      );
      state.xrefsData = rep;
      state.xrefsPage = 1;
      $("badge-xrefs").textContent = String((rep.api_xrefs || []).length);
      renderXrefs();
      refreshAiContext(false);
    } catch (_e) {}
  }

  function renderXrefs() {
    const rep = state.xrefsData;
    if (!rep) return;
    const s = rep.summary || {};
    $("xrefs-summary").innerHTML = `
      <div class="kpi-box"><div class="kpi-label">识别代码函数</div><div class="kpi-value">${num(s.discovered_code_functions)}</div></div>
      <div class="kpi-box"><div class="kpi-label">解析外部 API</div><div class="kpi-value">${num(s.matched_apis)} / ${num(s.total_unique_apis)}</div></div>
      <div class="kpi-box"><div class="kpi-label">API 调用点总数</div><div class="kpi-value">${num(s.total_api_callsites)}</div></div>
      <div class="kpi-box"><div class="kpi-label">字符串 / IOCTL 引用</div><div class="kpi-value">${num(s.total_string_xrefs)} / ${num(s.total_ioctl_constants)}</div></div>
    `;

    const apis = rep.api_xrefs || [];
    const totalPages = Math.max(1, Math.ceil(apis.length / PAGE_SIZE));
    state.xrefsPage = Math.min(state.xrefsPage, totalPages);
    const slice = apis.slice((state.xrefsPage - 1) * PAGE_SIZE, state.xrefsPage * PAGE_SIZE);

    $("tbody-xrefs-apis").innerHTML = slice.length
      ? slice
          .map((a) => {
            const sampleSites = (a.callsites || [])
              .slice(0, 3)
              .map((c) => `${c.callsite_rva} (${c.function_label || c.enclosing_function || "?"})`)
              .join(", ");
            return `
              <tr>
                <td class="mono" style="color:#7dd3fc;">${esc(a.api)}${a.demangled ? `<br/><span style="color:#94a3b8;font-size:11px;">${esc(a.demangled)}</span>` : ""}</td>
                <td class="mono">${esc(a.module || "-")}</td>
                <td class="mono">${esc((a.stub_types || []).join(", "))}</td>
                <td class="mono"><b>${num(a.callsite_count)}</b></td>
                <td class="mono" style="font-size:11px;">${esc(sampleSites)}</td>
              </tr>`;
          })
          .join("")
      : '<tr><td colspan="5" style="color:var(--text-muted);">未匹配到外部 API 引用</td></tr>';

    renderPager("pager-xrefs", state.xrefsPage, totalPages, apis.length, (p) => {
      state.xrefsPage = p;
      renderXrefs();
    });
  }

  async function handleRunVmt() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const tbl = ($("inp-vmt-table").value || "").trim();
    const cmpTbl = (($("inp-vmt-compare") && $("inp-vmt-compare").value) || "").trim();
    const slot = ($("inp-vmt-slot").value || "").trim();
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    try {
      const res = await runWorkerJob(
        "vmt_resolve",
        {
          table_rva: tbl || null,
          compare_table_rva: cmpTbl || null,
          slot_offset: slot || null,
          max_entries: 128,
          include_mfc_msgmaps: true,
          limit: 100,
        },
        `vmplens vmt "${state.pePath}"${imgArg}${tbl ? ` --table ${tbl}` : ""}${cmpTbl ? ` --compare-table ${cmpTbl}` : ""}${slot ? ` --slot ${slot}` : ""}`
      );
      state.vmtData = res;
      renderVmt();
      refreshAiContext(false);
    } catch (_e) {}
  }

  function renderVmt() {
    const res = state.vmtData;
    const box = $("vmt-result-box");
    if (!box) return;
    if (!res) {
      box.innerHTML =
        '<div style="color:var(--text-muted); font-size:12px;">支持最高 256 槽 C++ 虚表扫描、基类/派生类重写槽对比、MFC <code>AFX_MSGMAP</code>（<code>WM_COMMAND</code>/<code>BN_CLICKED</code> 控件 ID 路由）提取，以及 <code>VM_BRIDGE</code> 识别。</div>';
      return;
    }
    const vr = res.vmt || res || {};
    const sr = res.stubs || {};
    const methodsHtml = (vr.methods || [])
      .slice(0, 40)
      .map(
        (m) => `
        <tr>
          <td class="mono">[${num(m.index)}] ${esc(m.slot_offset)}</td>
          <td class="mono">${esc(m.va)}</td>
          <td><span class="pill ${String(m.archetype || "").includes("VM") ? "pill-violet" : "pill-cyan"}">${esc(m.archetype)}</span></td>
          <td class="mono">${esc(m.summary)}</td>
        </tr>`
      )
      .join("");

    const stubsHtml = (sr.results || [])
      .slice(0, 20)
      .map((r) => {
        const sym = r.symbol ? `${r.symbol.module || ""}!${r.symbol.symbol || ""}` : "-";
        return `
          <tr>
            <td class="mono">${esc(r.entry_rva)}</td>
            <td class="mono">${esc(r.stub_type)}</td>
            <td class="mono">${esc(r.target_va || "-")}</td>
            <td class="mono" style="color:#6ee7b7;">${esc(sym)}</td>
          </tr>`;
      })
      .join("");

    const td = vr.table_diff || null;
    let diffSectionHtml = "";
    if (td && td.ok) {
      const ovRows = (td.overridden_slots || [])
        .slice(0, 24)
        .map(
          (ov) => `
          <tr>
            <td class="mono">[${num(ov.index)}] ${esc(ov.slot_offset)}</td>
            <td class="mono" style="color:#94a3b8;">${esc(ov.base_rva)}</td>
            <td class="mono" style="color:#fcd34d; font-weight:700;">${esc(ov.derived_rva)}</td>
            <td><button type="button" class="btn btn-xs btn-vmt-jump-disasm" data-rva="${esc(ov.derived_rva)}">📜 反汇编</button></td>
          </tr>`
        )
        .join("");
      diffSectionHtml = `
        <div style="margin-bottom:12px; padding:8px 10px; border-radius:6px; border:1px solid rgba(251,191,36,0.35); background:rgba(15,23,42,0.55);">
          <div style="font-weight:700; color:#fcd34d; margin-bottom:6px;">
            🔀 基类 vs 派生类 VMT 对比：<code>${esc(td.base_table_rva)}</code> (${num(td.base_entry_count)} 槽) → <code>${esc(td.derived_table_rva)}</code> (${num(td.derived_entry_count)} 槽)
            · 继承重合 <b>${num(td.shared_slot_count)}</b> 槽 · 子类重写 <b>${num(td.overridden_count)}</b> 槽 · 新增 <b>${num(td.extended_count)}</b> 槽
          </div>
          <div class="table-wrap" style="max-height:190px;">
            <table class="data-table">
              <thead><tr><th>槽位</th><th>基类函数 RVA</th><th>派生类重写 RVA</th><th>操作</th></tr></thead>
              <tbody>${ovRows || '<tr><td colspan="4">无子类重写槽差异</td></tr>'}</tbody>
            </table>
          </div>
        </div>`;
    } else if (Array.isArray(vr.inheritance_candidates) && vr.inheritance_candidates.length) {
      const candChips = vr.inheritance_candidates
        .slice(0, 4)
        .map(
          (c) =>
            `<button type="button" class="btn btn-xs btn-vmt-pair" data-base="${esc(c.base_table_rva)}" data-derived="${esc(c.derived_table_rva)}">` +
            `🔀 对比 ${esc(c.base_table_rva)} → ${esc(c.derived_table_rva)} (继承${num(c.shared_slots)}槽/重写${num(c.overridden_slots)}槽)</button>`
        )
        .join(" ");
      diffSectionHtml = `<div style="margin-bottom:10px; display:flex; gap:6px; align-items:center; flex-wrap:wrap;"><span style="font-size:11.5px; color:#93c5fd;">检出 C++ 继承候选对：</span>${candChips}</div>`;
    }

    const mfcMaps = Array.isArray(vr.mfc_message_maps) ? vr.mfc_message_maps : [];
    let mfcHtml = "";
    if (mfcMaps.length) {
      const mfcRows = [];
      mfcMaps.slice(0, 8).forEach((mp) => {
        (mp.entries || []).slice(0, 20).forEach((ent) => {
          const isVm = String(ent.handler_kind || "").includes("VM");
          const actBtn = isVm
            ? `<button type="button" class="btn btn-xs btn-emerald btn-vmt-jump-decomp" data-rva="${esc(ent.vm_target_rva || ent.handler_rva)}" data-key="${esc(ent.pushed_key || "")}">🧬 反编译</button>`
            : `<button type="button" class="btn btn-xs btn-vmt-jump-disasm" data-rva="${esc(ent.handler_rva)}">📜 反汇编</button>`;
          mfcRows.push(`
            <tr>
              <td class="mono">${esc(mp.msgmap_rva)}${mp.associated_vmt_rva ? `<br/><span style="font-size:10.5px;color:#93c5fd;">vmt=${esc(mp.associated_vmt_rva)}</span>` : ""}</td>
              <td class="mono" style="color:#7dd3fc;">${esc(ent.message_name)}</td>
              <td class="mono">${esc(ent.notify_code)}</td>
              <td class="mono" style="color:#fcd34d;">${esc(ent.control_id_display)}</td>
              <td class="mono">${esc(ent.handler_rva)}${ent.vm_target_rva ? ` → ${esc(ent.vm_target_rva)}` : ""}</td>
              <td><span class="pill ${isVm ? "pill-violet" : "pill-emerald"}">${esc(ent.handler_kind)}</span></td>
              <td>${actBtn}</td>
            </tr>`);
        });
      });
      mfcHtml = `
        <div style="margin-bottom:12px;">
          <div style="margin-bottom:6px; font-weight:600; color:#93c5fd;">🪟 MFC <code>AFX_MSGMAP</code> 窗口消息与控件事件路由表（检出 ${mfcMaps.length} 张映射表）</div>
          <div class="table-wrap" style="max-height:220px;">
            <table class="data-table">
              <thead><tr><th>MsgMap / 关联 VMT</th><th>消息</th><th>通知码</th><th>控件 ID</th><th>处理函数 RVA</th><th>类型</th><th>联动</th></tr></thead>
              <tbody>${mfcRows.join("") || '<tr><td colspan="7">无消息条目</td></tr>'}</tbody>
            </table>
          </div>
        </div>`;
    }

    box.innerHTML = `
      ${diffSectionHtml}
      ${mfcHtml}
      <div class="two-col">
        <div>
          <div style="margin-bottom:6px; font-weight:600;">C++ 虚表槽位分析 (${num(vr.method_count)} 槽)</div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>槽位</th><th>目标 VA</th><th>原型</th><th>摘要</th></tr></thead>
              <tbody>${methodsHtml || '<tr><td colspan="4">未指定或未检出多槽虚表</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <div>
          <div style="margin-bottom:6px; font-weight:600;">M1/M4 混淆导入桩还原 (${num(sr.resolved_count)}/${num(sr.total_entries_checked)})</div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>入口 RVA</th><th>桩形态</th><th>解出 VA</th><th>符号</th></tr></thead>
              <tbody>${stubsHtml || '<tr><td colspan="4">无混淆桩记录</td></tr>'}</tbody>
            </table>
          </div>
        </div>
      </div>`;

    box.querySelectorAll(".btn-vmt-pair").forEach((b) => {
      b.addEventListener("click", () => {
        if ($("inp-vmt-table")) $("inp-vmt-table").value = b.getAttribute("data-base") || "";
        if ($("inp-vmt-compare")) $("inp-vmt-compare").value = b.getAttribute("data-derived") || "";
        handleRunVmt();
      });
    });
    box.querySelectorAll(".btn-vmt-jump-disasm").forEach((b) => {
      b.addEventListener("click", () => {
        const rva = b.getAttribute("data-rva");
        if (rva) {
          switchTab("tab-triage");
          handleDisasmNative(rva);
        }
      });
    });
    box.querySelectorAll(".btn-vmt-jump-decomp").forEach((b) => {
      b.addEventListener("click", () => {
        const rva = b.getAttribute("data-rva");
        const key = b.getAttribute("data-key") || "";
        if (rva) {
          $("inp-dec-at").value = rva;
          $("inp-dec-key").value = key;
          switchTab("tab-decompile");
          handleRunDecompile();
        }
      });
    });
  }

  async function handleRunSweepCallsites() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const rawTargets = (($("inp-sweep-targets") && $("inp-sweep-targets").value) || "").trim();
    const rawSlots = (($("inp-sweep-slots") && $("inp-sweep-slots").value) || "").trim();
    if (!rawTargets && !rawSlots) {
      return alert("请至少输入一个目标函数 RVA（如 0x1213D0）或虚表槽偏移（如 0x40）");
    }
    const tList = rawTargets ? rawTargets.split(",").map((s) => s.trim()).filter(Boolean) : null;
    const sList = rawSlots ? rawSlots.split(",").map((s) => s.trim()).filter(Boolean) : null;
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const cli = `vmplens sweep-callsites "${state.pePath}"${imgArg}${rawTargets ? ` --targets "${rawTargets}"` : ""}${rawSlots ? ` --vmt-slots "${rawSlots}"` : ""}`;
    try {
      const rep = await runWorkerJob(
        "sweep_callsites",
        {
          target_rvas: tList,
          vmt_slots: sList,
          include_vm_sections: true,
          max_callsites_per_target: 80,
        },
        cli
      );
      state.sweepData = rep;
      renderSweepCallsites();
    } catch (_e) {}
  }

  function renderSweepCallsites() {
    const box = $("sweep-result-box");
    if (!box) return;
    const rep = state.sweepData;
    if (!rep || rep.error) {
      box.innerHTML = rep && rep.error
        ? `<div style="color:#fca5a5; font-size:12px;">${esc(rep.error)}</div>`
        : '<div style="color:var(--text-muted); font-size:12px;">输入协议收发/状态汇点 RVA 或虚表槽偏移，一次性穷举全模块（含混淆内联跳板与 <code>.vmp*</code> 外调）调用点并折叠栈/寄存器实参频率总表。</div>';
      return;
    }
    const matMap = rep.argument_matrix || {};
    const matHtml = Object.entries(matMap)
      .map(([tgt, argDict]) => {
        const rows = Object.entries(argDict || {})
          .map(([argName, vals]) => {
            const pills = (vals || [])
              .slice(0, 10)
              .map((v) => `<span class="pill pill-cyan mono" style="margin:1px 3px;">${esc(v.value)} (×${num(v.count)})</span>`)
              .join("");
            return `<div style="margin:2px 0;"><code class="mono" style="color:#fcd34d;">${esc(argName)}</code>: ${pills}</div>`;
          })
          .join("");
        return rows
          ? `<div style="margin-bottom:8px; padding:7px 10px; border-radius:6px; background:rgba(15,23,42,0.55); border:1px solid var(--border-subtle);">
               <div style="font-weight:700; color:#7dd3fc; margin-bottom:3px;">目标 <code>${esc(tgt)}</code> 实参/命令码聚合分布：</div>
               ${rows}
             </div>`
          : "";
      })
      .join("");

    const siteRows = [];
    Object.entries(rep.callsites_by_target || {}).forEach(([tgt, list]) => {
      (list || []).slice(0, 50).forEach((cs) => {
        const regPairs = Object.entries(cs.register_args || {}).map(
          ([k, v]) => `<span class="mono"><b style="color:#93c5fd;">${esc(k)}</b>=${esc(v)}</span>`
        );
        const stkPairs = (cs.stack_args || []).map(
          (v, idx) => `<span class="mono"><b style="color:#fcd34d;">arg${idx}</b>=${esc(v)}</span>`
        );
        const argPairs = regPairs.concat(stkPairs).join(" · ");
        const jumpBtn = cs.enclosing_function && !cs.is_vm_section
          ? `<button type="button" class="btn btn-xs btn-sweep-disasm" data-fn="${esc(cs.enclosing_function)}">📜 所属函数</button>`
          : "";
        siteRows.push(`
          <tr>
            <td class="mono" style="color:#fcd34d;">${esc(tgt)}</td>
            <td class="mono">${esc(cs.callsite_rva)}</td>
            <td><span class="pill ${cs.is_vm_section ? "pill-violet" : "pill-cyan"} mono">${esc(cs.section)}</span></td>
            <td class="mono">${esc(cs.enclosing_function || "-")}</td>
            <td class="mono" style="font-size:11px;">${esc(cs.call_kind)}</td>
            <td style="font-size:11.5px;">${argPairs || "-"}</td>
            <td>${jumpBtn}</td>
          </tr>`);
      });
    });

    box.innerHTML = `
      <div style="margin-bottom:6px; font-size:12px; color:#cbd5e1;">共命中 <b>${num(rep.total_callsites)}</b> 处跨节调用点（架构: <code>${esc(rep.arch || "-")}</code>）</div>
      ${matHtml}
      <div class="table-wrap" style="max-height:260px;">
        <table class="data-table">
          <thead><tr><th>目标</th><th>调用点 RVA</th><th>节区</th><th>所属函数</th><th>调用形态</th><th>折叠实参快照</th><th>操作</th></tr></thead>
          <tbody>${siteRows.join("") || '<tr><td colspan="7">未命中调用点</td></tr>'}</tbody>
        </table>
      </div>`;

    box.querySelectorAll(".btn-sweep-disasm").forEach((b) => {
      b.addEventListener("click", () => {
        const fn = b.getAttribute("data-fn");
        if (fn) {
          switchTab("tab-triage");
          handleDisasmNative(fn);
        }
      });
    });
  }

  /* ---------------- Tab 5: Runtime Diff & Callstack LCA ---------------- */
  async function handleRunDiff() {
    if (!state.pePath || !state.imagePath) {
      return alert("运行态差异对比需要先载入 PE 并绑定脱壳后的 image.bin！");
    }
    const minLen = Number($("inp-diff-minlen").value || 5);
    try {
      const rep = await runWorkerJob(
        "diff",
        { min_len: minLen },
        `vmplens diff "${state.pePath}" --image "${state.imagePath}" --min-len ${minLen}`
      );
      state.diffData = rep;
      state.diffPage = 1;
      $("badge-diff").textContent = String(rep.total_new_strings_count || 0);
      renderDiff();
      refreshAiContext(false);
    } catch (_e) {}
  }

  function renderDiff() {
    const rep = state.diffData;
    if (!rep) return;
    const guids = (rep.new_runtime_guids || [])
      .slice(0, 12)
      .map((g) => `<span class="pill pill-violet mono" style="margin:2px;">${esc(g.section)} ${esc(g.rva)}: ${esc(g.guid)}</span>`)
      .join("");

    $("diff-summary-box").innerHTML = `
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:6px;">
        <span class="pill pill-emerald">新解密字符串: ${num(rep.total_new_strings_count)}</span>
        <span class="pill pill-violet">新物化 GUID: ${(rep.new_runtime_guids || []).length}</span>
      </div>
      ${guids ? `<div>${guids}</div>` : ""}
    `;
    renderDiffStringsPage();
  }

  function renderDiffStringsPage() {
    if (!state.diffData) return;
    const q = ($("inp-diff-filter").value || "").trim().toLowerCase();
    const all = (state.diffData.new_runtime_strings || []).filter(
      (s) =>
        !q ||
        String(s.value || "").toLowerCase().includes(q) ||
        String(s.section || "").toLowerCase().includes(q)
    );
    const totalPages = Math.max(1, Math.ceil(all.length / PAGE_SIZE));
    state.diffPage = Math.min(state.diffPage, totalPages);
    const slice = all.slice((state.diffPage - 1) * PAGE_SIZE, state.diffPage * PAGE_SIZE);

    $("tbody-diff-strings").innerHTML = slice.length
      ? slice
          .map(
            (s) => `
          <tr>
            <td class="mono">${esc(s.section)}</td>
            <td class="mono">${esc(s.rva)}</td>
            <td class="mono">${esc(s.encoding)}</td>
            <td class="mono" style="color:#fde68a; word-break:break-all;">${esc(s.value)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="4" style="color:var(--text-muted);">无匹配字符串</td></tr>';

    renderPager("pager-diff", state.diffPage, totalPages, all.length, (p) => {
      state.diffPage = p;
      renderDiffStringsPage();
    });
  }

  async function handleRunCorrelate() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const tr = ($("inp-trace-path").value || "").trim();
    const cmp = ($("inp-cmp-trace-path").value || "").trim();
    if (!tr) return alert("请选择或输入运行态调用栈日志文件 (--trace)");

    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const cmpArg = cmp ? ` --compare-trace "${cmp}"` : "";
    try {
      const rep = await runWorkerJob(
        "correlate",
        { trace_input: tr, compare_trace_input: cmp || null },
        `vmplens correlate "${state.pePath}"${imgArg} --trace "${tr}"${cmpArg}`
      );
      state.correlateData = rep;
      renderCorrelate();
      refreshAiContext(false);
    } catch (_e) {}
  }

  function renderCorrelate() {
    const rep = state.correlateData;
    const box = $("correlate-result-box");
    if (!box) return;
    if (!rep) {
      box.innerHTML =
        '<div style="color:var(--text-muted); font-size:12px;">将动态捕获的外部 API 调用回溯栈映射回模块 RVA，自动计算最近公共祖先（LCA）函数及授权成功/失败首次分叉位置。</div>';
      return;
    }
    const lcas = (rep.lca_decision_gates || [])
      .slice(0, 10)
      .map((g) => {
        const apiList = Array.isArray(g.distinct_apis_reached) ? g.distinct_apis_reached : [];
        const apiCount = g.distinct_api_count != null ? g.distinct_api_count : apiList.length;
        const apiPreview = apiList.length
          ? ` <span style="color:var(--text-muted); font-size:11px;">[${esc(apiList.slice(0, 4).join(", "))}${apiList.length > 4 ? "…" : ""}]</span>`
          : "";
        return `<li><code class="mono" style="color:#38bdf8;">${esc(g.function_rva)}</code> (${esc(g.label || "")}) — 覆盖外部 API 数: <b>${esc(apiCount)}</b>, 平均栈深: ${esc(g.avg_callstack_depth)}${apiPreview}</li>`;
      })
      .join("");
    let diffHtml = "";
    if (rep.differential) {
      const df = rep.differential;
      const pOnly = (df.only_in_primary_functions || []).slice(0, 6).map((x) => `<code class="mono">${esc(x)}</code>`).join(", ");
      const cOnly = (df.only_in_compare_functions || []).slice(0, 6).map((x) => `<code class="mono">${esc(x)}</code>`).join(", ");
      diffHtml = `
        <div style="margin-top:8px;">
          <div><b>Pass-vs-Fail 最后公共函数:</b> <code class="mono" style="color:#6ee7b7;">${esc(df.last_shared_function || "-")}</code></div>
          ${pOnly ? `<div style="font-size:11.5px; margin-top:3px; color:var(--text-secondary);">仅主栈函数: ${pOnly}</div>` : ""}
          ${cOnly ? `<div style="font-size:11.5px; margin-top:2px; color:var(--text-secondary);">仅对照栈函数: ${cOnly}</div>` : ""}
        </div>`;
    }
    box.innerHTML = `
      <div>解析栈事件: <b>${num(rep.events_parsed)}</b> · 会话基址: <code class="mono">${esc(rep.trace_session_base || "-")}</code></div>
      <ul style="margin:6px 0 0 18px; padding:0;">${lcas || "<li>未检出收敛门</li>"}</ul>
      ${diffHtml}
    `;
  }

  /* ---------------- Tab 6: Interactive Virtual CFG & Emulate ---------------- */
  async function handleRunCfg() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const atRva = ($("inp-cfg-at").value || "").trim();
    const keyVal = ($("inp-cfg-key").value || "").trim();
    const engine = $("sel-cfg-engine").value;
    const lim = Number($("inp-cfg-limit").value || 40);
    if (!atRva) return alert("请输入目标调用点或 VM_ENTER 地址 (--at)");

    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const keyArg = keyVal ? ` --key ${keyVal}` : "";
    const cli =
      engine === "devirt_cfg"
        ? `vmplens devirt "${state.pePath}"${imgArg} --at ${atRva}${keyArg} --cfg --solve --max-blocks ${lim}`
        : engine === "cfg_auto"
          ? `vmplens devirt/emulate (auto) "${state.pePath}"${imgArg} --at ${atRva}${keyArg} --max-blocks ${lim}`
          : `vmplens emulate "${state.pePath}"${imgArg} --at ${atRva}${keyArg} --max-paths ${lim}`;

    try {
      const rep = await runWorkerJob(
        engine,
        {
          at_rva: atRva,
          pushed_key: keyVal || null,
          max_blocks: lim,
          max_paths: lim,
          solve: true,
        },
        cli
      );
      const bCount = (rep.virtual_blocks || []).length;
      $("badge-cfg").textContent = `${bCount}B`;
      if (state.cfgController && typeof state.cfgController.destroy === "function") {
        state.cfgController.destroy();
        state.cfgController = null;
      }
      state.cfgController = window.VmpCfgRenderer.mountCfgGraph(
        $("cfg-svg-host"),
        rep,
        (blk) => renderCfgBlockInspector(blk, rep)
      );
    } catch (err) {
      const inspEl = $("cfg-blk-badge") || $("cfg-svg-host");
      if (inspEl) {
        inspEl.textContent = `CFG 失败: ${(err && err.message) || String(err)}`;
      }
      appendLog(`[CFG] 构建失败: ${(err && err.message) || String(err)}`);
    }
  }

  function renderCfgBlockInspector(blk, cfgRep) {
    $("cfg-blk-badge").textContent = `${blk.block_id} · ${blk.stop_reason || ""}`;
    const bcond = (cfgRep.branch_conditions || []).find((c) => c.block_id === blk.block_id);
    let condHtml = "";
    if (bcond) {
      condHtml = `
        <div style="padding:7px 9px; border-radius:6px; background:rgba(56,189,248,0.1); border:1px solid rgba(56,189,248,0.3); margin-bottom:8px;">
          <div style="font-weight:700; color:#7dd3fc;">二路分支符号条件 (VJCC):</div>
          <div class="mono" style="word-break:break-all; font-size:11px; margin-top:3px;">${esc(bcond.condition_expr)}</div>
          <div style="margin-top:4px; font-size:11px;">
            <code>== 0</code> → <b>${esc(bcond.branch_0_block)}</b> ·
            <code>!= 0</code> → <b>${esc(bcond.branch_1_block)}</b>
          </div>
        </div>`;
    }

    const folded = (blk.folded_statements || [])
      .map((s) => `<div class="mono" style="color:#a7f3d0;">${esc(s)}</div>`)
      .join("");

    const insns = (blk.instructions || []).slice(0, 60);
    const insnRows = insns
      .map(
        (ins) => `
        <tr>
          <td class="mono">${ins.step}</td>
          <td class="mono">
            <a href="#" class="link-lift-handler" data-rva="${esc(ins.handler_rva)}" style="color:#38bdf8;">${esc(ins.handler_rva)}</a>
          </td>
          <td class="mono">${esc(ins.archetype)}</td>
          <td class="mono" style="font-size:11px;">${esc(ins.folded_ir || (ins.immediates || []).join(",") || "")}</td>
        </tr>`
      )
      .join("");

    $("cfg-blk-detail").innerHTML = `
      <div style="margin-bottom:6px;" class="mono">
        Handler: <b>${esc(blk.start_handler_rva)}</b> · VIP: <b>${esc(blk.start_vip_rva || "-")}</b> → <b>${esc(blk.end_vip_rva || "-")}</b>
      </div>
      ${condHtml}
      ${folded ? `<div style="margin-bottom:8px; padding:6px 8px; background:#090d16; border-radius:5px;">${folded}</div>` : ""}
      <div id="handler-lift-inline"></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>#</th><th>Handler</th><th>语义原型</th><th>折叠表达式</th></tr></thead>
          <tbody>${insnRows || '<tr><td colspan="4">（微仿真聚合块，点击右侧反编译查看优化 SSA）</td></tr>'}</tbody>
        </table>
      </div>
    `;

    $("cfg-blk-detail").querySelectorAll(".link-lift-handler").forEach((a) => {
      a.addEventListener("click", async (ev) => {
        ev.preventDefault();
        const hRva = a.getAttribute("data-rva");
        try {
          const lRes = await runWorkerJob(
            "lift",
            { at_rva: hRva, hops: 8 },
            `vmplens lift "${state.pePath}"${state.imagePath ? ` --image "${state.imagePath}"` : ""} --at ${hRva}`
          );
          const liv = lRes.liveness || {};
          $("handler-lift-inline").innerHTML = `
            <div style="margin-bottom:8px; padding:7px 9px; border-radius:5px; background:#0b1120; border:1px solid var(--border-strong);">
              <div><b>Handler ${esc(lRes.rva)}:</b> <span class="pill pill-violet">${esc(lRes.archetype)}</span> 垃圾指令剔除率: <b>${Math.round((liv.junk_ratio || 0) * 100)}%</b></div>
              <div class="mono" style="color:#fcd34d; margin-top:3px;">${esc(lRes.formula)}</div>
            </div>`;
        } catch (_e) {}
      });
    });
  }

  /* ---------------- Tab 7: Split-Pane Decompiler & Snapshot Scripts ---------------- */
  async function handleRunDecompile() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const atRvas = ($("inp-dec-at").value || "").trim();
    const keyVal = ($("inp-dec-key").value || "").trim();
    const topK = Number($("inp-dec-topk").value || 2);
    const mode = $("sel-dec-mode").value;
    const exportPe = $("chk-dec-export-pe").checked;

    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const targetArg = atRvas ? ` --at ${atRvas}${keyVal ? ` --key ${keyVal}` : ""}` : ` --top-triage ${topK}`;
    const cli = `vmplens decompile "${state.pePath}"${imgArg}${targetArg} --mode ${mode}`;

    try {
      const rep = await runWorkerJob(
        "decompile",
        {
          at_rvas: atRvas || null,
          pushed_key: keyVal || null,
          top_triage_k: atRvas ? 0 : topK,
          mode,
          export_devirt_pe: exportPe,
        },
        cli
      );
      state.decompData = rep;
      state.decompSelectedIdx = 0;
      $("badge-decomp").textContent = String(rep.decompiled_count || 0);
      renderDecompileView();
    } catch (_e) {}
  }

  function renderDecompileView() {
    const rep = state.decompData;
    if (!rep || !(rep.functions || []).length) return;
    $("decomp-meta-bar").classList.remove("hidden");

    const dp = rep.devirt_pe;
    const revBtn = $("btn-reveal-devirt-pe");
    if (dp && dp.out_pe_path) {
      state.lastDevirtPePath = dp.out_pe_path;
      revBtn.classList.remove("hidden");
      revBtn.title = dp.out_pe_path;
    } else {
      revBtn.classList.add("hidden");
    }

    const tabsBox = $("decomp-fn-tabs");
    tabsBox.innerHTML = "";
    rep.functions.forEach((item, idx) => {
      const f = item.function || {};
      const btn = document.createElement("button");
      btn.className = idx === state.decompSelectedIdx ? "btn btn-primary btn-xs" : "btn btn-xs";
      btn.textContent = `${f.name || "fn_" + idx} (${f.callsite_rva || f.vm_enter_rva})`;
      btn.addEventListener("click", () => {
        state.decompSelectedIdx = idx;
        renderDecompileView();
      });
      tabsBox.appendChild(btn);
    });

    const cur = rep.functions[state.decompSelectedIdx];
    const fnMeta = cur.function || {};
    const redPct = ((fnMeta.ir_reduction_ratio || 0) * 100).toFixed(1);
    $("decomp-stats-pill").textContent =
      `保真度: ${fnMeta.fidelity} · 膨胀消除率: ${redPct}% (${fnMeta.initial_ir_insns} → ${fnMeta.optimized_ir_insns} SSA insns)`;

    const irLines = [];
    irLines.push(
      `/* Function ${fnMeta.name} | enter=${fnMeta.vm_enter_rva} | callsite=${fnMeta.callsite_rva || "-"} | key=${fnMeta.pushed_key || "-"} */`
    );
    (fnMeta.blocks || []).forEach((b) => {
      irLines.push(`\n${b.block_id}:  /* preds=[${(b.preds || []).join(",")}] succs=[${(b.succs || []).join(",")}] */`);
      (b.insns || []).forEach((ln) => irLines.push(`    ${ln}`));
    });
    $("pre-vir-ir").innerHTML = highlightPseudoC(irLines.join("\n"));
    $("hdr-pseudo-c-title").textContent = `结构化伪代码 — ${fnMeta.name} (${cur.frontend_mode || "hybrid"})`;
    $("pre-pseudo-c").innerHTML = highlightPseudoC(cur.pseudo_c || "");
  }

  async function handleGenSnapshot(backend) {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const atRva = ($("inp-dec-at").value || "").split(",")[0].trim() || null;
    const topK = Number($("inp-dec-topk").value || 3);
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const cli = `vmplens snapshot-script "${state.pePath}"${imgArg} --backend ${backend}${atRva ? ` --at ${atRva}` : ` --top-triage ${topK}`}`;
    try {
      const rep = await runWorkerJob(
        "snapshot_script",
        { at_rva: atRva, top_triage_k: topK, backend },
        cli
      );
      $("hdr-pseudo-c-title").textContent = `${backend.toUpperCase()} 上下文采集脚本 (targets: ${(rep.target_rvas || []).join(", ")})`;
      $("pre-pseudo-c").textContent = rep.script || "";
    } catch (_e) {}
  }

  /* ---------------- Tab 8: Engine Defect Diagnostics & Persistent Job History ---------------- */
  async function handleRunDiagnostics() {
    if (!state.pePath) return alert("请先载入目标 PE 文件");
    const withDecomp = $("chk-diag-with-decomp").checked;
    const imgArg = state.imagePath ? ` --image "${state.imagePath}"` : "";
    const decArg = withDecomp ? " --with-decompile" : "";
    const cli = `vmplens diagnostics "${state.pePath}"${imgArg}${decArg}`;

    const customOutDir = state.lastAutoOutDir || (($("inp-auto-outdir") && $("inp-auto-outdir").value) || "").trim() || null;
    try {
      const rep = await runWorkerJob(
        "diagnostics",
        {
          with_decompile: withDecomp,
          out_dir: customOutDir,
        },
        cli
      );
      state.diagData = rep;
      renderDiagnosticsView();
      refreshJobHistory();
    } catch (_e) {}
  }

  function renderDiagnosticsView() {
    const rep = state.diagData;
    if (!rep) return;

    const tags = rep.defect_tags || [];
    $("badge-diag").textContent = tags.includes("CLEAN_PASS") ? "OK" : String(tags.length);

    const tagPills = tags
      .map((t) => {
        const cls =
          t === "CLEAN_PASS"
            ? "pill-emerald"
            : t.includes("SMELL") || t.includes("UNPATCHED")
            ? "pill-red"
            : t.includes("PARTIAL") || t.includes("UNRESOLVED")
            ? "pill-amber"
            : "pill-violet";
        return `<span class="pill ${cls} mono">${esc(t)}</span>`;
      })
      .join(" ");

    const timings = rep.stage_timings_sec || {};
    const timingEntries = Object.entries(timings).filter(([k]) => k !== "total_sec");
    const maxSec = Math.max(0.001, ...timingEntries.map(([, v]) => Number(v || 0)));
    const timingHtml = timingEntries.length
      ? timingEntries
          .map(([k, v]) => {
            const pct = Math.min(100, Math.round((Number(v || 0) / maxSec) * 100));
            return `
              <div style="display:flex; align-items:center; gap:8px; font-size:11.5px; margin-bottom:3px;">
                <span class="mono" style="width:140px; color:#cbd5e1;">${esc(k)}</span>
                <div class="mini-bar-wrap" style="width:150px;"><div class="mini-bar-fill" style="width:${pct}%; background:#38bdf8;"></div></div>
                <span class="mono">${Number(v || 0).toFixed(3)}s</span>
              </div>`;
          })
          .join("")
      : `<div style="color:var(--text-muted); font-size:11.5px;">暂无流水线阶段计时数据</div>`;

    const recsHtml = (rep.recommendations || [])
      .map((r) => `<li style="margin-bottom:4px;">${esc(r)}</li>`)
      .join("");

    const bs = rep.blindspots || {};
    const unresStubs = bs.unresolved_import_stubs || [];
    const stubRows = unresStubs.length
      ? unresStubs
          .map(
            (s) => `
            <tr>
              <td class="mono" style="color:#fcd34d; font-weight:700;">${esc(s.entry_rva)}</td>
              <td class="mono">${esc(s.stub_type)}</td>
              <td class="mono" style="font-size:11px; color:#93c5fd;">${esc((s.insns || []).slice(0, 4).join(" ; "))}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="3" style="color:#6ee7b7;">✔ 所有抽样 M1/M4 混淆桩均已成功解析 (${num(bs.stub_resolution_resolved)}/${num(bs.stub_resolution_checked)})</td></tr>`;

    const incHubs = bs.incomplete_vm_hubs || [];
    const hubRows = incHubs.length
      ? incHubs
          .map(
            (h) => `
            <tr>
              <td class="mono" style="color:#fcd34d; font-weight:700;">${esc(h.enter_rva)}</td>
              <td class="mono">callers=${num(h.caller_count)} · vip=${esc(h.pcode_reg || "?")} · vsp=${esc(h.vsp_reg || "?")}</td>
              <td class="mono" style="font-size:11px; color:#93c5fd;">${esc((h.insns || []).slice(0, 4).join(" ; "))}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="3" style="color:#6ee7b7;">✔ 所有 VM_ENTER Hub 均已完成寄存器角色静态推断</td></tr>`;

    const fnAudits = rep.decompilation_audit || [];
    const fnRows = fnAudits.length
      ? fnAudits
          .map((f) => {
            const sm = f.smells || {};
            const runs = (f.path_runs || [])
              .slice(0, 4)
              .map((r) => {
                const stCnt = r.handlers_visited != null ? r.handlers_visited : r.steps != null ? r.steps : 0;
                return `#${r.path_id}:${r.stop_reason}(${stCnt}st@${r.last_handler_rva || "-"})`;
              })
              .join(", ");
            const smellBadges = [];
            if (num(sm.flags_pollution_count) > 0) smellBadges.push(`<span class="pill pill-red mono">flags=${num(sm.flags_pollution_count)}</span>`);
            if (num(sm.raw_stack_var_count) > 0) smellBadges.push(`<span class="pill pill-amber mono">stack_var=${num(sm.raw_stack_var_count)}</span>`);
            if (num(sm.nested_complement_count) > 0) smellBadges.push(`<span class="pill pill-red mono">~(-)=${num(sm.nested_complement_count)}</span>`);
            if (sm.empty_after_optimization) smellBadges.push(`<span class="pill pill-red mono">EMPTY_ADCE</span>`);
            if (!smellBadges.length) smellBadges.push(`<span class="pill pill-emerald mono">Clean</span>`);

            return `
              <tr>
                <td class="mono" style="font-weight:700; color:#38bdf8;">${esc(f.name)}<br/><span style="font-size:11px; color:#94a3b8;">${esc(f.callsite_rva || f.vm_enter_rva)}</span></td>
                <td><span class="pill ${String(f.fidelity || "").includes("complete") ? "pill-emerald" : "pill-amber"} mono">${esc(f.fidelity)}</span></td>
                <td class="mono">${num(f.initial_ir_insns)} → <b>${num(f.optimized_ir_insns)}</b> (${Math.round(num(f.ir_reduction_ratio) * 100)}%)</td>
                <td class="mono" style="font-size:11px;">${esc(runs || f.frontend_mode || "-")}</td>
                <td>${smellBadges.join(" ")}</td>
              </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" style="color:var(--text-muted);">尚未包含反编译审计记录（可勾选上方“附带实时抽样反编译审计”或先运行一键 Auto）</td></tr>`;

    const peAudit = rep.devirt_pe_audit || {};
    const peSummary = peAudit.generated
      ? `<span class="pill pill-emerald mono">.devirt 已修补 ${num(peAudit.patched_count)} 处调用点</span>
         ${num(peAudit.unpatched_count) > 0 ? `<span class="pill pill-amber mono">未直接覆盖 ${num(peAudit.unpatched_count)} 处</span>` : ""}
         <span class="pill mono">物化节: ${esc((peAudit.materialized_sections || []).join(", ") || "on-disk")}</span>`
      : `<span class="pill mono">尚未生成 .devirt PE 补丁审计</span>`;

    $("diag-report-box").innerHTML = `
      <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center; margin-bottom:10px;">
        ${tagPills}
        ${peSummary}
        ${rep.diagnostics_json_path ? `<span class="pill mono" title="${esc(rep.diagnostics_json_path)}">已落盘 diagnostics.json</span>` : ""}
      </div>

      <div class="two-col" style="margin-bottom:12px;">
        <div style="padding:9px 11px; border-radius:6px; background:var(--bg-elevated); border:1px solid var(--border-subtle);">
          <div style="font-weight:700; margin-bottom:6px; color:#93c5fd;">⏱️ 分阶段耗时剖析</div>
          ${timingHtml}
        </div>
        <div style="padding:9px 11px; border-radius:6px; background:var(--bg-elevated); border:1px solid var(--border-subtle);">
          <div style="font-weight:700; margin-bottom:6px; color:#93c5fd;">🧭 自动排障建议与优化指引</div>
          <ul style="margin:0; padding-left:18px; font-size:12px; color:#e2e8f0;">${recsHtml}</ul>
        </div>
      </div>

      <div class="two-col" style="margin-bottom:12px;">
        <div>
          <div style="font-weight:600; margin-bottom:5px;">未解出 M1/M4 导入桩指令切片 (${num(bs.stub_resolution_resolved)}/${num(bs.stub_resolution_checked)} 已解)</div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>入口 RVA</th><th>分类</th><th>前序反汇编切片</th></tr></thead>
              <tbody>${stubRows}</tbody>
            </table>
          </div>
        </div>
        <div>
          <div style="font-weight:600; margin-bottom:5px;">未完整推断寄存器的 VM_ENTER Hub (${incHubs.length} 个)</div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Hub RVA</th><th>已推断状态</th><th>入口指令切片</th></tr></thead>
              <tbody>${hubRows}</tbody>
            </table>
          </div>
        </div>
      </div>

      <div>
        <div style="font-weight:600; margin-bottom:5px;">反编译路径中断原因 (<code>path_runs</code>) 与残留 IR 异味审计</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>函数 / 调用点</th>
                <th>保真度</th>
                <th>SSA 化简前后</th>
                <th>各路径中断原因 &amp; 末尾 Handler</th>
                <th>IR 异味检测</th>
              </tr>
            </thead>
            <tbody>${fnRows}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  async function refreshJobHistory() {
    try {
      const res = await apiFetch("/api/logs/history?limit=60");
      state.historyEntries = res.entries || [];
      $("lbl-audit-log-path").textContent = `${res.log_path || "ui_jobs.jsonl"} (${fmtBytes(res.size_bytes || 0)})`;
      renderJobHistoryTable();
    } catch (err) {
      appendLog(`读取历史任务审计日志失败: ${err.message}`);
    }
  }

  function renderJobHistoryTable() {
    const rows = state.historyEntries || [];
    const tbody = $("tbody-job-history");
    if (!rows.length) {
      tbody.innerHTML =
        '<tr><td colspan="6" style="color:var(--text-muted);">尚无已结束的历史任务记录（执行任意 Dump / Auto / 分诊 / 反编译后自动持久化写入）</td></tr>';
      return;
    }

    tbody.innerHTML = rows
      .map((e, idx) => {
        const stCls =
          e.status === "completed"
            ? "pill-emerald"
            : e.status === "cancelled"
            ? "pill-amber"
            : "pill-red";
        const p = e.params || {};
        const targetTxt = p.pe_path || p.process_name || (p.pid ? `PID ${p.pid}` : "-");
        const sumTxt = e.error ? e.error : e.message || "";
        return `
          <tr>
            <td class="mono" style="font-size:11px;">${esc(e.timestamp || "-")}</td>
            <td class="mono" style="font-weight:700; color:#7dd3fc;">${esc(e.action)}</td>
            <td><span class="pill ${stCls} mono">${esc(e.status)}</span></td>
            <td class="mono">${Number(e.elapsed_sec || 0).toFixed(2)}s</td>
            <td class="mono" style="max-width:420px; overflow:hidden; text-overflow:ellipsis;" title="${esc(targetTxt)}">
              ${esc(targetTxt)}<br/><span style="font-size:11px; color:var(--text-secondary);">${esc(sumTxt)}</span>
            </td>
            <td>
              <button class="btn btn-xs btn-view-hist" data-idx="${idx}">🔎 展开日志/堆栈</button>
            </td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".btn-view-hist").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.getAttribute("data-idx"));
        const item = state.historyEntries[idx];
        if (!item) return;
        $("history-detail-wrap").classList.remove("hidden");
        $("lbl-history-detail-title").textContent = `Job ${item.job_id} [${item.action}] — ${item.status} (${item.timestamp})`;
        const lines = [];
        lines.push(`Params: ${JSON.stringify(item.params || {}, null, 2)}`);
        if (item.result_summary && Object.keys(item.result_summary).length) {
          lines.push(`Result Summary: ${JSON.stringify(item.result_summary, null, 2)}`);
        }
        if (item.error) lines.push(`\nError: ${item.error}`);
        if (item.traceback) lines.push(`\nTraceback:\n${item.traceback}`);
        if ((item.logs_tail || []).length) {
          lines.push(`\nLogs (${item.logs_tail.length} lines):\n` + item.logs_tail.join("\n"));
        }
        $("pre-history-detail").textContent = lines.join("\n");
      });
    });
  }

  /* ---------------- Reusable Pagination Bar ---------------- */
  function renderPager(containerId, page, totalPages, totalItems, onPage) {
    const el = $(containerId);
    if (!el) return;
    el.innerHTML = `
      <span>共 <b>${totalItems}</b> 条记录 · 第 <b>${page}</b> / ${totalPages} 页（每页 ${PAGE_SIZE} 条防卡顿分页）</span>
      <div style="display:flex; gap:6px;">
        <button class="btn btn-xs pg-prev" ${page <= 1 ? "disabled" : ""}>上一页</button>
        <button class="btn btn-xs pg-next" ${page >= totalPages ? "disabled" : ""}>下一页</button>
      </div>
    `;
    const prev = el.querySelector(".pg-prev");
    const next = el.querySelector(".pg-next");
    if (prev) prev.addEventListener("click", () => onPage(page - 1));
    if (next) next.addEventListener("click", () => onPage(page + 1));
  }

  /* ---------------- Native File Picker Helper ---------------- */
  async function pickNativeFile(kind) {
    try {
      const res = await apiFetch("/api/dialog/open-file", {
        method: "POST",
        body: JSON.stringify({ kind, initial_dir: state.pePath || "" }),
      });
      if (!res.supported) {
        alert(res.reason || "当前平台不支持原生对话框，请直接在输入框粘贴路径");
        return null;
      }
      return res.cancelled ? null : res.path;
    } catch (err) {
      appendLog(`File dialog error: ${err.message}`);
      return null;
    }
  }

  function debounce(fn, ms) {
    let t = null;
    return function (...args) {
      clearTimeout(t);
      t = setTimeout(() => fn.apply(this, args), ms);
    };
  }

  /* ---------------- Wire Event Listeners ---------------- */
  function initEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    $("btn-pick-pe").addEventListener("click", async () => {
      const p = await pickNativeFile("pe");
      if (p) inspectPe(p, "");
    });

    $("btn-load-pe").addEventListener("click", () => {
      inspectPe($("inp-pe-path").value, state.imagePath);
    });

    $("inp-pe-path").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") inspectPe($("inp-pe-path").value, "");
    });

    $("btn-pick-img").addEventListener("click", async () => {
      if (!state.pePath) return alert("请先载入目标 PE 文件");
      const p = await pickNativeFile("image");
      if (p) inspectPe(state.pePath, p);
    });

    $("btn-clear-img").addEventListener("click", () => {
      if (state.pePath) inspectPe(state.pePath, "");
    });

    $("btn-cancel-job").addEventListener("click", cancelActiveJob);

    $("btn-copy-cli").addEventListener("click", () => {
      navigator.clipboard.writeText($("cli-preview-text").textContent || "");
      $("btn-copy-cli").textContent = "✔ 已复制";
      setTimeout(() => ($("btn-copy-cli").textContent = "📋 复制命令"), 1200);
    });

    $("btn-calc-sha256").addEventListener("click", async () => {
      if (!state.pePath) return;
      try {
        const r = await runWorkerJob("sha256", {}, `certutil -hashfile "${state.pePath}" SHA256`);
        state.sha256 = r.sha256;
        if (state.inspectData) renderOverview(state.inspectData);
      } catch (_e) {}
    });

    $("btn-go-dump").addEventListener("click", () => {
      switchTab("tab-dump-auto");
      refreshProcesses();
    });

    $("btn-run-mechanisms").addEventListener("click", handleRunMechanisms);

    $("btn-refresh-procs").addEventListener("click", refreshProcesses);
    $("inp-proc-filter").addEventListener("input", debounce(renderProcessTable, 120));
    $("btn-run-dump").addEventListener("click", handleRunDump);
    $("btn-run-auto").addEventListener("click", handleRunAuto);
    $("btn-reveal-auto-out").addEventListener("click", () => {
      if (state.lastAutoOutDir) {
        apiFetch("/api/dialog/reveal", {
          method: "POST",
          body: JSON.stringify({ path: state.lastAutoOutDir }),
        }).catch((err) => appendLog(`打开目录失败: ${(err && err.message) || err}`));
      }
    });

    $("btn-run-triage").addEventListener("click", handleRunTriage);
    $("inp-triage-search").addEventListener(
      "input",
      debounce(() => {
        state.triageFnPage = 1;
        renderTriageFunctionsPage();
      }, 150)
    );

    $("btn-copy-ai-context").addEventListener("click", () => {
      if (!state.lastAiContextMarkdown) return alert("请先运行一键 Auto 生成 AI_CONTEXT.md");
      navigator.clipboard.writeText(state.lastAiContextMarkdown);
      $("btn-copy-ai-context").textContent = "✔ 已复制 AI_CONTEXT.md 上下文";
      setTimeout(() => ($("btn-copy-ai-context").textContent = "🤖 一键复制 AI 业务分析上下文 (AI_CONTEXT.md)"), 1500);
    });
    $("btn-copy-native-disasm").addEventListener("click", () => {
      if (!state.lastNativeDisasmText) return;
      navigator.clipboard.writeText(state.lastNativeDisasmText);
      $("btn-copy-native-disasm").textContent = "✔ 已复制";
      setTimeout(() => ($("btn-copy-native-disasm").textContent = "📋 复制汇编"), 1400);
    });
    $("btn-close-native-disasm").addEventListener("click", () => {
      $("triage-disasm-panel").classList.add("hidden");
    });
    $("btn-run-xrefs").addEventListener("click", handleRunXrefs);
    $("btn-run-vmt").addEventListener("click", handleRunVmt);
    if ($("btn-run-sweep-callsites")) {
      $("btn-run-sweep-callsites").addEventListener("click", handleRunSweepCallsites);
    }

    $("btn-run-diff").addEventListener("click", handleRunDiff);
    $("inp-diff-filter").addEventListener(
      "input",
      debounce(() => {
        state.diffPage = 1;
        renderDiffStringsPage();
      }, 150)
    );
    $("btn-pick-trace").addEventListener("click", async () => {
      const p = await pickNativeFile("trace");
      if (p) $("inp-trace-path").value = p;
    });
    $("btn-pick-cmp-trace").addEventListener("click", async () => {
      const p = await pickNativeFile("trace");
      if (p) $("inp-cmp-trace-path").value = p;
    });
    $("btn-run-correlate").addEventListener("click", handleRunCorrelate);

    $("btn-run-cfg").addEventListener("click", handleRunCfg);
    $("btn-cfg-fit").addEventListener("click", () => state.cfgController && state.cfgController.fit());
    $("btn-cfg-zin").addEventListener("click", () => state.cfgController && state.cfgController.zoomIn());
    $("btn-cfg-zout").addEventListener("click", () => state.cfgController && state.cfgController.zoomOut());
    $("btn-cfg-to-decomp").addEventListener("click", () => {
      const at = ($("inp-cfg-at").value || "").trim();
      const k = ($("inp-cfg-key").value || "").trim();
      if (at) $("inp-dec-at").value = at;
      $("inp-dec-key").value = k;
      switchTab("tab-decompile");
      handleRunDecompile();
    });

    $("btn-run-decompile").addEventListener("click", handleRunDecompile);
    $("btn-gen-frida").addEventListener("click", () => handleGenSnapshot("frida"));
    $("btn-gen-windbg").addEventListener("click", () => handleGenSnapshot("windbg"));
    $("btn-reveal-devirt-pe").addEventListener("click", () => {
      if (state.lastDevirtPePath) {
        apiFetch("/api/dialog/reveal", {
          method: "POST",
          body: JSON.stringify({ path: state.lastDevirtPePath }),
        }).catch((err) => appendLog(`定位文件失败: ${(err && err.message) || err}`));
      }
    });

    $("btn-copy-ir").addEventListener("click", () => {
      navigator.clipboard.writeText($("pre-vir-ir").textContent || "");
    });
    $("btn-copy-c").addEventListener("click", () => {
      navigator.clipboard.writeText($("pre-pseudo-c").textContent || "");
    });

    $("btn-run-diagnostics").addEventListener("click", handleRunDiagnostics);
    $("btn-copy-diag-md").addEventListener("click", () => {
      const md = state.diagData ? state.diagData.markdown_digest || JSON.stringify(state.diagData, null, 2) : "";
      if (!md) return alert("请先运行一次缺陷自检生成排障摘要");
      navigator.clipboard.writeText(md);
      $("btn-copy-diag-md").textContent = "✔ 已复制排障摘要";
      setTimeout(() => ($("btn-copy-diag-md").textContent = "📋 一键复制 AI 排障摘要"), 1400);
    });
    $("btn-refresh-history").addEventListener("click", refreshJobHistory);
    $("btn-copy-history-detail").addEventListener("click", () => {
      navigator.clipboard.writeText($("pre-history-detail").textContent || "");
    });

    $("log-drawer-toggle").addEventListener("click", () => {
      const b = $("log-drawer-body");
      b.classList.toggle("hidden");
      const open = !b.classList.contains("hidden");
      $("lbl-log-count").textContent = `${state.logLines} lines ${open ? "▼" : "▲"}`;
    });

    /* ---------------- v1.8 LLM Config & AI Business Analysis Listeners ---------------- */
    $("btn-open-llm-cfg").addEventListener("click", openLlmModal);
    $("btn-ai-open-cfg").addEventListener("click", openLlmModal);
    $("btn-close-llm-modal").addEventListener("click", closeLlmModal);
    $("modal-llm-config").addEventListener("click", (ev) => {
      if (ev.target === $("modal-llm-config")) closeLlmModal();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !$("modal-llm-config").classList.contains("hidden")) {
        closeLlmModal();
      }
    });

    $("btn-toggle-llm-key").addEventListener("click", () => {
      const inp = $("inp-llm-apikey");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    $("btn-clear-llm-key").addEventListener("click", () => {
      state.llmClearKeyPending = true;
      $("inp-llm-apikey").value = "";
      $("lbl-llm-key-status").textContent = "⚠ 已标记清空密钥（点击下方保存生效）";
      $("lbl-llm-key-status").style.color = "#fcd34d";
    });
    $("inp-llm-apikey").addEventListener("input", () => {
      if ($("inp-llm-apikey").value.trim()) {
        state.llmClearKeyPending = false;
      }
    });

    if ($("sel-llm-provider")) {
      $("sel-llm-provider").addEventListener("change", handleProviderSelectChange);
    }
    $("btn-llm-test").addEventListener("click", handleTestLlmProfile);
    $("btn-llm-save").addEventListener("click", () => handleSaveLlmProfile(false));
    $("btn-llm-save-active").addEventListener("click", () => handleSaveLlmProfile(true));

    $("sel-ai-profile").addEventListener("change", async () => {
      const pid = $("sel-ai-profile").value;
      if (!pid) return;
      try {
        const res = await apiFetch("/api/llm/config", {
          method: "POST",
          body: JSON.stringify({ action: "set_active", profile_id: pid }),
        });
        state.llmConfig = res;
        syncLlmHeaderAndSelector();
        appendLog(`🤖 Switched active LLM profile -> ${pid}`);
      } catch (err) {
        appendLog(`切换模型失败: ${err.message}`);
      }
    });

    $("btn-ai-refresh-ctx").addEventListener("click", () => refreshAiContext(true));
    $("btn-ai-pick-outdir").addEventListener("click", async () => {
      const p = await pickNativeFile("any");
      if (p) {
        $("inp-ai-outdir").value = p;
        refreshAiContext(true);
      }
    });
    $("inp-ai-outdir").addEventListener("change", () => refreshAiContext(true));
    $("sel-ai-budget").addEventListener("change", () => refreshAiContext(false));
    if ($("sel-ai-ctx-mode")) {
      $("sel-ai-ctx-mode").addEventListener("change", () => {
        state.aiContextMode = $("sel-ai-ctx-mode").value || "reference";
        state.aiSourceModes = {};
        persistAiSettingsToProject();
        refreshAiContext(false);
      });
    }
    if ($("btn-admin-status")) {
      $("btn-admin-status").addEventListener("click", handleRelaunchElevated);
      syncAdminBadge(state.isAdmin, state.canElevate);
    }
    if ($("sel-ai-exec-mode")) {
      $("sel-ai-exec-mode").addEventListener("change", () => {
        state.aiExecutionMode = normalizeExecMode($("sel-ai-exec-mode").value);
        syncExecModeUi();
        persistAiSettingsToProject();
      });
      syncExecModeUi();
    }
    if ($("chk-ai-agent-tools")) {
      $("chk-ai-agent-tools").addEventListener("change", () => {
        persistAiSettingsToProject();
        refreshAiContext(false);
      });
    }
    document.querySelectorAll(".chk-ai-sec").forEach((chk) => {
      chk.addEventListener("change", () => refreshAiContext(false));
    });
    document.querySelectorAll(".ai-sec-mode-pill").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        const key = btn.getAttribute("data-sec-mode");
        if (!key) return;
        const curIsInline = btn.classList.contains("inline");
        state.aiSourceModes[key] = curIsInline ? "reference" : "inline";
        persistAiSettingsToProject();
        refreshAiContext(false);
      });
    });
    $("btn-toggle-ai-preview").addEventListener("click", () => {
      const pre = $("pre-ai-ctx-preview");
      pre.classList.toggle("hidden");
      $("btn-toggle-ai-preview").textContent = pre.classList.contains("hidden") ? "👁️ 预览上下文" : "🙈 收起预览";
    });
    $("btn-copy-ai-agg").addEventListener("click", () => {
      const txt = state.aiContextData ? state.aiContextData.context_markdown || "" : "";
      if (!txt) return alert("当前尚无可复制的汇总上下文");
      navigator.clipboard.writeText(txt);
      $("btn-copy-ai-agg").textContent = "✔ 已复制";
      setTimeout(() => ($("btn-copy-ai-agg").textContent = "📋 复制汇总"), 1300);
    });

    document.querySelectorAll("#ai-quick-chips .ai-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const key = chip.getAttribute("data-chip");
        let prompt = QUICK_PROMPT_MAP[key];
        if (!prompt) return;
        const execMode = normalizeExecMode(($("sel-ai-exec-mode") && $("sel-ai-exec-mode").value) || state.aiExecutionMode);
        if (execMode === "exec" && (key === "hook" || key === "diag" || key === "ttd")) {
          prompt += "\n- 当前已开启 `exec` 本地验证模式，如需编译探测 DLL 或运行动态探针，可直接调用工具实测并汇报结果。";
        }
        sendAiMessage(prompt);
      });
    });

    $("btn-ai-send").addEventListener("click", () => {
      const txt = ($("inp-ai-prompt").value || "").trim();
      if (!txt) return;
      $("inp-ai-prompt").value = "";
      sendAiMessage(txt);
    });
    $("inp-ai-prompt").addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        const txt = ($("inp-ai-prompt").value || "").trim();
        if (!txt || state.aiStreaming) return;
        $("inp-ai-prompt").value = "";
        sendAiMessage(txt);
      }
    });
    $("btn-ai-stop").addEventListener("click", stopAiStream);
    $("btn-ai-clear").addEventListener("click", clearAiChat);
    $("btn-ai-export").addEventListener("click", exportAiReport);

    const aiFeedEl = $("ai-chat-feed");
    aiFeedEl.addEventListener("scroll", () => {
      const dist = aiFeedEl.scrollHeight - aiFeedEl.scrollTop - aiFeedEl.clientHeight;
      const pinned = dist < 80;
      state.aiUserPinnedBottom = pinned;
      if (pinned) {
        $("btn-ai-scroll-bottom").classList.add("hidden");
      }
    });
    $("btn-ai-scroll-bottom").addEventListener("click", () => {
      state.aiUserPinnedBottom = true;
      $("btn-ai-scroll-bottom").classList.add("hidden");
      aiFeedEl.scrollTo({ top: aiFeedEl.scrollHeight, behavior: "smooth" });
    });

    $("btn-ask-ai-disasm").addEventListener("click", askAiAboutDisasm);
    $("btn-ask-ai-decomp").addEventListener("click", askAiAboutDecomp);

    /* ---------------- v1.9 Project Workspace & Multi-Session Listeners ---------------- */
    $("btn-open-projects").addEventListener("click", openProjectsModal);
    $("btn-rail-projects").addEventListener("click", openProjectsModal);
    $("btn-close-proj-modal").addEventListener("click", closeProjectsModal);
    $("modal-projects").addEventListener("click", (ev) => {
      if (ev.target === $("modal-projects")) closeProjectsModal();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !$("modal-projects").classList.contains("hidden")) {
        closeProjectsModal();
      }
    });
    $("btn-relocate-pe").addEventListener("click", async () => {
      const p = await pickNativeFile("pe");
      if (p && state.activeProjectId) {
        await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/update`, {
          method: "POST",
          body: JSON.stringify({ pe_path: p }),
        });
        await activateProject(state.activeProjectId);
      }
    });

    $("btn-proj-new").addEventListener("click", handleCreateNewProjectForm);
    $("btn-proj-import").addEventListener("click", () => $("file-proj-import").click());
    $("file-proj-import").addEventListener("change", (ev) => {
      const f = ev.target.files && ev.target.files[0];
      if (f) handleImportProjectFile(f);
      ev.target.value = "";
    });
    $("inp-proj-search").addEventListener("input", debounce(() => renderProjectsModalList(), 120));
    $("chk-proj-pinned").addEventListener("change", () => renderProjectsModalList());
    $("btn-proj-pick-pe").addEventListener("click", async () => {
      const p = await pickNativeFile("pe");
      if (p) {
        $("inp-proj-pe").value = p;
        if (!$("inp-proj-name").value.trim()) {
          $("inp-proj-name").value = p.split(/[\\/]/).pop() || "新项目";
        }
      }
    });
    $("btn-proj-pick-img").addEventListener("click", async () => {
      const p = await pickNativeFile("image");
      if (p) $("inp-proj-image").value = p;
    });
    $("btn-proj-save").addEventListener("click", () => handleSaveProjectForm(false));
    $("btn-proj-open").addEventListener("click", () => handleSaveProjectForm(true));
    $("btn-proj-delete").addEventListener("click", handleDeleteSelectedProject);
    $("btn-proj-export").addEventListener("click", handleExportSelectedProject);

    document.querySelectorAll("#ai-side-tabs .ai-side-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchAiSideTab(btn.getAttribute("data-ai-side")));
    });
    $("btn-ai-new-session").addEventListener("click", handleNewSession);
    if ($("btn-ai-new-session-top")) {
      $("btn-ai-new-session-top").addEventListener("click", handleNewSession);
    }
    $("btn-ai-rename-session").addEventListener("click", () => {
      if (state.activeSessionId) handleRenameSession(state.activeSessionId, state.activeSessionTitle);
    });
    $("btn-ai-fork-session").addEventListener("click", () => {
      if (state.activeSessionId) handleForkSession(state.activeSessionId);
    });
    const runSessionSearch = debounce(() => handleSessionSearchInput(), 160);
    $("inp-ai-sess-search").addEventListener("input", runSessionSearch);
    $("chk-sess-global-search").addEventListener("change", runSessionSearch);

    $("inp-project-notes").addEventListener(
      "input",
      debounce(() => {
        state.projectNotes = $("inp-project-notes").value || "";
        saveProjectNotesNow(true);
      }, 650)
    );
    $("btn-save-notes-now").addEventListener("click", () => {
      state.projectNotes = $("inp-project-notes").value || "";
      saveProjectNotesNow(false);
    });
    $("btn-add-bookmark").addEventListener("click", handleAddBookmark);
    $("inp-bm-label").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") handleAddBookmark();
    });

    // Save AI context preferences to active project automatically
    const saveAiPrefsDebounced = debounce(() => persistAiSettingsToProject(), 400);
    $("sel-ai-budget").addEventListener("change", saveAiPrefsDebounced);
    $("chk-ai-agent-tools").addEventListener("change", saveAiPrefsDebounced);
    $("inp-ai-outdir").addEventListener("change", saveAiPrefsDebounced);
    document.querySelectorAll(".chk-ai-sec").forEach((chk) => {
      chk.addEventListener("change", saveAiPrefsDebounced);
    });

    // v1.13 Multi-Target Project Switcher & Dependency Manager controls
    if ($("sel-active-target")) {
      $("sel-active-target").addEventListener("change", (ev) => {
        const tid = ev.target.value;
        if (tid && tid !== state.activeTargetId) {
          switchActiveTarget(tid);
        }
      });
    }
    if ($("btn-rail-add-target")) {
      $("btn-rail-add-target").addEventListener("click", () => {
        switchTab("tab-ai-chat");
        switchAiSideTab("targets");
      });
    }
    if ($("btn-tgt-discover")) $("btn-tgt-discover").addEventListener("click", handleDiscoverTargets);
    if ($("btn-tgt-analyze-all")) $("btn-tgt-analyze-all").addEventListener("click", handleAnalyzeAllTargets);
    if ($("btn-tgt-add-pe")) $("btn-tgt-add-pe").addEventListener("click", () => handleAddTargetDialog("module"));
    if ($("btn-tgt-add-att")) $("btn-tgt-add-att").addEventListener("click", () => handleAddTargetDialog("attachment"));
    if ($("btn-tgt-quick-add")) $("btn-tgt-quick-add").addEventListener("click", handleQuickAddTargetPath);
    if ($("inp-tgt-quick-path")) {
      $("inp-tgt-quick-path").addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") handleQuickAddTargetPath();
      });
    }
    if ($("btn-overview-inspect-mod")) {
      $("btn-overview-inspect-mod").addEventListener("click", () => {
        if (state.activeTargetId) handleAnalyzeTarget(state.activeTargetId);
      });
    }
    if ($("btn-overview-ask-driver")) {
      $("btn-overview-ask-driver").addEventListener("click", () => {
        if (state.activeTargetId) askAiAboutTarget(state.activeTargetId);
      });
    }
    if ($("btn-proj-add-target")) {
      $("btn-proj-add-target").addEventListener("click", async () => {
        const pid = state.projEditingId || state.activeProjectId;
        if (!pid) return;
        await handleAddTargetDialog("module", pid);
        if (state.projEditingId) await loadProjectIntoModalEditor(state.projEditingId);
      });
    }
    if ($("btn-proj-manage-targets")) {
      $("btn-proj-manage-targets").addEventListener("click", async () => {
        const pid = state.projEditingId;
        closeProjectsModal();
        if (pid && pid !== state.activeProjectId) {
          await activateProject(pid, { targetTab: "tab-ai-chat" });
        } else {
          switchTab("tab-ai-chat");
        }
        switchAiSideTab("targets");
      });
    }
  }

  /* =========================================================================
   * v1.8 Multi-Profile LLM Configuration & Streaming AI Business Assistant
   * ========================================================================= */
  const QUICK_PROMPT_MAP = {
    summary:
      "请基于当前汇总的所有 VMPLens 分析上下文，输出一份结构化的《目标程序核心业务逻辑汇总报告》，包含：\n" +
      "1. 程序整体定位、加壳保护特征与关键模块依赖；\n" +
      "2. 核心业务功能模块拆解（列出对应的函数 RVA、调用的关键 API 及核心解密字符串）；\n" +
      "3. 最值得优先深入分析的 3–5 个关键函数/决策点及原因。",
    auth:
      "请专门梳理目标程序的授权鉴权、账号登录、硬件指纹/加密狗校验及联网通信流程：\n" +
      "- 列出涉及网络请求、加密哈希、证书/Token、错误提示字符串的函数 RVA 与调用顺序；\n" +
      "- 标注是否存在 VM_SANDWICH 守卫或条件虚表分发门（CONDITIONAL_VMT_GATE）；\n" +
      "- 给出鉴权通过与失败的关键分叉判断点。",
    vm:
      "请整理目标程序中高价值的 VMProtect 虚拟化入口（VM_ENTER / Callsite RVA）以及 C++ 混合虚表（VMT）桥接槽位：\n" +
      "- 区分出真正承载核心业务逻辑的 VM 入口与编译器噪音（如 GS Cookie）；\n" +
      "- 结合已提取的反汇编或伪 C，解释这些虚拟化函数的业务职责，并排定逆向优先级。",
    hook:
      "请基于当前提取的原生业务函数 RVA、混淆导入桩 API、VMT 槽位和运行态字符串，设计一套可落地的动态分析与 Hook 切入方案：\n" +
      "- 推荐具体的 Frida / WinDbg Hook 地址（标明 RVA）、需要观察的参数/返回值与寄存器；\n" +
      "- 指出需要避开的反调试 / CRC 完整性校验点（若有）。",
    ttd:
      "请对当前工程执行《WinDbg TTD 时间旅行溯源与硬件驱动审计》：\n" +
      "1. 若工程包含伴随 .sys 驱动或怀疑无 API 硬件通信，先调用 ttd_audit_hardware 审计用户态 MMIO 映射窗口、常量桩与高危蓝屏红线（do_not_bare_probe）；\n" +
      "2. 若工程/目录内已有 .run TTD 录像，请先通过 ttd_query_and_context 自主探查触发的弹窗/输出汇点符号（无需反问我 --sink），再生成并执行 ttd_backward_slice 将关键错误码或状态值一路反向回溯至物理/堆内存诞生点（含精确 Seq:Step 与指令 RVA）；\n" +
      "3. 若回溯终点位于 VMProtect handler，请导出该时刻运行态上下文并结合 vmp_decompile 还原关键判断逻辑。",
    diag:
      "请结合引擎诊断与当前分析上下文，评估当前逆向分析的完整度与盲区：\n" +
      "- 哪些关键区域尚未脱壳/未反编译/存在残缺导入桩？\n" +
      "- 下一步应该在 VMPLens 中执行哪些具体操作或命令来补齐关键证据？",
  };

  function getActiveLlmProfile() {
    if (!state.llmConfig || !Array.isArray(state.llmConfig.profiles)) return null;
    const aid = state.llmConfig.active_profile_id;
    return state.llmConfig.profiles.find((p) => p.id === aid) || state.llmConfig.profiles[0] || null;
  }

  function isLoopbackUrl(u) {
    try {
      const parsed = new URL(u || "");
      return ["127.0.0.1", "localhost", "::1", "[::1]"].includes(parsed.hostname.toLowerCase());
    } catch (_e) {
      return false;
    }
  }

  async function loadLlmConfig() {
    try {
      const res = await apiFetch("/api/llm/config");
      state.llmConfig = res;
      syncLlmHeaderAndSelector();
    } catch (err) {
      appendLog(`加载 LLM 配置失败: ${err.message}`);
    }
  }

  const PROVIDER_UI_LABELS = {
    openai_compat: "OpenAI-Compat",
    anthropic: "Anthropic",
    gemini_native: "Gemini",
  };

  const PROVIDER_DEFAULTS = {
    openai_compat: { base_url: "https://api.deepseek.com/v1", api_key_env: "DEEPSEEK_API_KEY", model: "deepseek-chat" },
    anthropic: { base_url: "https://api.anthropic.com", api_key_env: "ANTHROPIC_API_KEY", model: "claude-sonnet-4-20250514" },
    gemini_native: { base_url: "https://generativelanguage.googleapis.com/v1beta", api_key_env: "GEMINI_API_KEY", model: "gemini-2.5-pro" },
  };

  function handleProviderSelectChange() {
    const prov = ($("sel-llm-provider") && $("sel-llm-provider").value) || "openai_compat";
    const defs = PROVIDER_DEFAULTS[prov] || PROVIDER_DEFAULTS.openai_compat;
    const urlInp = $("inp-llm-baseurl");
    const envInp = $("inp-llm-keyenv");
    if (urlInp) {
      urlInp.placeholder = defs.base_url;
      const curUrl = (urlInp.value || "").trim();
      const knownDefaults = new Set(Object.values(PROVIDER_DEFAULTS).map((x) => x.base_url));
      if (!curUrl || knownDefaults.has(curUrl)) {
        urlInp.value = defs.base_url;
      }
    }
    if (envInp) {
      envInp.placeholder = defs.api_key_env;
      const curEnv = (envInp.value || "").trim();
      const knownEnvs = new Set(Object.values(PROVIDER_DEFAULTS).map((x) => x.api_key_env));
      if (!curEnv || knownEnvs.has(curEnv)) {
        envInp.value = defs.api_key_env;
      }
    }
  }

  function syncLlmHeaderAndSelector() {
    const cfg = state.llmConfig;
    if (!cfg) return;
    const active = getActiveLlmProfile();
    const lbl = $("lbl-active-llm");
    const dot = $("dot-llm-status");
    if (active) {
      const ready = Boolean(active.has_api_key || isLoopbackUrl(active.base_url));
      const pTag = PROVIDER_UI_LABELS[active.provider] || active.provider || "LLM";
      lbl.textContent = `${active.model || active.name}`;
      dot.className = ready ? "status-dot ready" : "status-dot";
      $("btn-open-llm-cfg").title = `${active.name} (${pTag} · ${active.model}) · 密钥状态: ${
        active.has_api_key ? active.api_key_masked + " [" + active.key_source + "]" : "未配置"
      }`;
    } else {
      lbl.textContent = "模型配置";
      dot.className = "status-dot";
    }

    const sel = $("sel-ai-profile");
    if (sel) {
      sel.innerHTML = (cfg.profiles || [])
        .map((p) => {
          const readyTag = p.has_api_key || isLoopbackUrl(p.base_url) ? "●" : "○";
          const pShort = PROVIDER_UI_LABELS[p.provider] || p.provider || "LLM";
          return `<option value="${esc(p.id)}" ${p.id === cfg.active_profile_id ? "selected" : ""}>${readyTag} ${esc(
            p.name
          )} [${esc(pShort)}: ${esc(p.model)}]</option>`;
        })
        .join("");
    }
  }

  function setLlmTestBanner(kind, text) {
    const box = $("llm-test-banner");
    if (!text) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.className = `llm-test-banner ${kind}`;
    box.textContent = text;
  }

  function openLlmModal() {
    setLlmTestBanner("", "");
    $("modal-llm-config").classList.remove("hidden");
    loadLlmConfig().then(() => {
      renderLlmModalSidebar();
      const active = getActiveLlmProfile();
      if (active) fillLlmForm(active);
    });
  }

  function closeLlmModal() {
    $("modal-llm-config").classList.add("hidden");
  }

  function renderLlmModalSidebar() {
    const cfg = state.llmConfig;
    if (!cfg) return;
    $("lbl-llm-cfg-path").textContent = `引擎: 原生零依赖流式 HTTP/SSE (OpenAI / Anthropic / Gemini)\n配置文件: ${
      cfg.config_path || "~/.vmplens/llm_config.json"
    }`;

    const presetHost = $("llm-preset-buttons");
    presetHost.innerHTML = (cfg.presets || [])
      .map(
        (pr) =>
          `<button type="button" class="btn btn-xs btn-llm-preset" data-preset="${esc(pr.preset_id)}" title="${esc(
            pr.description || ""
          )}">+ ${esc(pr.name)}</button>`
      )
      .join("");

    presetHost.querySelectorAll(".btn-llm-preset").forEach((btn) => {
      btn.addEventListener("click", () => {
        const pid = btn.getAttribute("data-preset");
        const pr = (cfg.presets || []).find((x) => x.preset_id === pid);
        if (pr) applyLlmPreset(pr);
      });
    });

    const listHost = $("llm-profile-list");
    listHost.innerHTML = (cfg.profiles || [])
      .map((p) => {
        const isActive = p.id === cfg.active_profile_id;
        const isSel = p.id === state.llmEditingId;
        const ready = Boolean(p.has_api_key || isLoopbackUrl(p.base_url));
        const pTag = PROVIDER_UI_LABELS[p.provider] || p.provider || "openai_compat";
        const provPill = `<span class="pill pill-cyan mono" style="font-size:10px; padding:0 5px;">${esc(pTag)}</span>`;
        return `
          <div class="llm-profile-item ${isSel ? "selected" : ""}" data-pid="${esc(p.id)}">
            <div style="display:flex; align-items:center; justify-content:space-between; gap:5px;">
              <span style="display:flex; align-items:center; gap:5px; font-weight:700; color:#f8fafc; font-size:12px;">
                <span class="status-dot ${ready ? "ready" : ""}"></span>
                ${esc(p.name)}
              </span>
              <div style="display:flex; align-items:center; gap:4px;">
                ${isActive ? '<span class="pill pill-emerald" style="font-size:10px; padding:0 5px;">当前</span>' : ""}
                <button type="button" class="btn btn-xs btn-del-llm" data-del-pid="${esc(p.id)}" title="删除此配置" style="padding:1px 5px;">🗑️</button>
              </div>
            </div>
            <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
              ${provPill}
              <span class="mono" style="font-size:11px; color:var(--text-secondary);">${esc(p.model)}</span>
            </div>
          </div>`;
      })
      .join("");

    listHost.querySelectorAll(".llm-profile-item").forEach((card) => {
      card.addEventListener("click", (ev) => {
        if (ev.target && ev.target.closest(".btn-del-llm")) return;
        const pid = card.getAttribute("data-pid");
        const found = (cfg.profiles || []).find((x) => x.id === pid);
        if (found) {
          setLlmTestBanner("", "");
          fillLlmForm(found);
          renderLlmModalSidebar();
        }
      });
    });

    listHost.querySelectorAll(".btn-del-llm").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        handleDeleteLlmProfile(btn.getAttribute("data-del-pid"));
      });
    });
  }

  function fillLlmForm(p) {
    state.llmEditingId = p.id || "";
    state.llmClearKeyPending = false;
    const prov = p.provider || "openai_compat";
    const defs = PROVIDER_DEFAULTS[prov] || PROVIDER_DEFAULTS.openai_compat;
    $("inp-llm-name").value = p.name || "";
    $("inp-llm-id").value = p.id || "";
    if ($("sel-llm-provider")) $("sel-llm-provider").value = prov;
    $("inp-llm-baseurl").value = p.base_url || defs.base_url;
    $("inp-llm-apikey").value = "";
    $("inp-llm-apikey").type = "password";
    $("inp-llm-keyenv").value = p.api_key_env != null ? p.api_key_env : defs.api_key_env;
    $("inp-llm-model").value = p.model || defs.model;
    $("inp-llm-maxtok").value = p.max_tokens != null ? p.max_tokens : 8192;
    $("inp-llm-timeout").value = p.timeout_sec != null ? p.timeout_sec : 180;
    $("sel-llm-effort").value = p.reasoning_effort || "";
    $("inp-llm-proxy").value = p.proxy_url || "";

    const stEl = $("lbl-llm-key-status");
    if (p.has_api_key) {
      const srcDesc = p.key_source === "saved" ? "已保存在本机配置" : `来自环境变量 ${p.key_source}`;
      stEl.textContent = `✔ 当前密钥: ${p.api_key_masked} (${srcDesc}；留空保存将保留原密钥)`;
      stEl.style.color = "#6ee7b7";
    } else if (isLoopbackUrl(p.base_url)) {
      stEl.textContent = "✔ 本地地址（无需 API Key）";
      stEl.style.color = "#7dd3fc";
    } else {
      stEl.textContent = "⚠ 尚未配置 API Key（请填写密钥或配置右侧环境变量）";
      stEl.style.color = "#fcd34d";
    }
  }

  function applyLlmPreset(pr) {
    const existingIds = new Set(((state.llmConfig && state.llmConfig.profiles) || []).map((x) => x.id));
    let newId = pr.preset_id;
    let idx = 2;
    while (existingIds.has(newId)) {
      newId = `${pr.preset_id}_${idx++}`;
    }
    fillLlmForm({
      id: newId,
      name: idx > 2 ? `${pr.name} #${idx - 1}` : pr.name,
      provider: pr.provider || "openai_compat",
      base_url: pr.base_url,
      api_key_env: pr.api_key_env || "",
      model: pr.model,
      max_tokens: pr.max_tokens,
      timeout_sec: pr.timeout_sec,
      proxy_url: "",
      reasoning_effort: pr.reasoning_effort || "",
      has_api_key: false,
      api_key_masked: "",
      key_source: "none",
    });
    renderLlmModalSidebar();
    setLlmTestBanner("info", `已载入模板「${pr.name}」：${pr.description || ""}。请填写 API Key（或修改 Base URL / 模型 ID）后保存。`);
  }

  function readLlmForm() {
    const prov = ($("sel-llm-provider") && $("sel-llm-provider").value) || "openai_compat";
    const defs = PROVIDER_DEFAULTS[prov] || PROVIDER_DEFAULTS.openai_compat;
    return {
      id: ($("inp-llm-id").value || "").trim() || ($("inp-llm-name").value || "custom_llm").trim(),
      name: ($("inp-llm-name").value || `${prov}: ${$("inp-llm-model").value || defs.model}`).trim(),
      provider: prov,
      base_url: ($("inp-llm-baseurl").value || "").trim() || defs.base_url,
      api_key: ($("inp-llm-apikey").value || "").trim(),
      api_key_env: ($("inp-llm-keyenv").value || "").trim(),
      model: ($("inp-llm-model").value || "").trim(),
      max_tokens: Number($("inp-llm-maxtok").value || 8192),
      timeout_sec: Number($("inp-llm-timeout").value || 180),
      proxy_url: ($("inp-llm-proxy").value || "").trim(),
      reasoning_effort: ($("sel-llm-effort").value || "").trim(),
    };
  }

  async function handleSaveLlmProfile(setActive) {
    let prof;
    try {
      prof = readLlmForm();
    } catch (err) {
      setLlmTestBanner("err", err.message);
      return;
    }
    if (!prof.model) {
      setLlmTestBanner("err", "请填写模型 ID（例如 deepseek-chat / claude-sonnet-4-20250514 / gemini-2.5-pro）。");
      return;
    }
    if (!prof.base_url) {
      setLlmTestBanner("err", "请填写 Base URL。");
      return;
    }
    try {
      const res = await apiFetch("/api/llm/config", {
        method: "POST",
        body: JSON.stringify({
          action: "upsert",
          profile: prof,
          set_active: Boolean(setActive),
          clear_api_key: state.llmClearKeyPending,
        }),
      });
      state.llmConfig = res;
      state.llmClearKeyPending = false;
      syncLlmHeaderAndSelector();
      if (res.saved_profile) {
        fillLlmForm(res.saved_profile);
      }
      renderLlmModalSidebar();
      const autoNote = res.auto_activated
        ? "（原默认配置尚未填写密钥，已自动设为当前模型）"
        : setActive
        ? " 并设为当前默认模型"
        : "";
      setLlmTestBanner("ok", `✔ 已保存配置「${prof.name}」(${prof.model})${autoNote}。`);
      appendLog(`⚙️ Saved LLM profile '${prof.id}' (${prof.provider} / ${prof.model})${res.auto_activated ? " [auto-activated]" : ""}`);
    } catch (err) {
      setLlmTestBanner("err", `保存失败: ${err.message}`);
    }
  }

  async function handleDeleteLlmProfile(pid) {
    if (!pid) return;
    try {
      const res = await apiFetch("/api/llm/config", {
        method: "POST",
        body: JSON.stringify({ action: "delete", profile_id: pid }),
      });
      state.llmConfig = res;
      syncLlmHeaderAndSelector();
      const active = getActiveLlmProfile();
      if (active) fillLlmForm(active);
      renderLlmModalSidebar();
      setLlmTestBanner("info", `已删除配置 ${pid}。`);
    } catch (err) {
      setLlmTestBanner("err", `删除失败: ${err.message}`);
    }
  }

  async function handleTestLlmProfile() {
    let prof;
    try {
      prof = readLlmForm();
    } catch (err) {
      setLlmTestBanner("err", err.message);
      return;
    }
    setLlmTestBanner("info", `⏳ 正在通过原生 HTTP (${prof.provider}) 测试 ${prof.model} 连通性...`);
    $("btn-llm-test").disabled = true;
    try {
      const res = await apiFetch("/api/llm/test", {
        method: "POST",
        body: JSON.stringify({ profile: prof, clear_api_key: state.llmClearKeyPending }),
      });
      setLlmTestBanner(
        "ok",
        `✔ 连通性测试成功！延迟 ${res.latency_ms} ms · 模型 ${res.model} · 协议 ${res.sdk_backend || prof.provider} · 密钥来源 ${res.key_source}\n响应预览: ${res.reply_preview || "OK"}`
      );
    } catch (err) {
      setLlmTestBanner("err", `✖ 连通性测试失败:\n${err.message}`);
    } finally {
      $("btn-llm-test").disabled = false;
    }
  }

  /* ---------------- Context Aggregator ---------------- */
  function collectSessionDataForAi() {
    return {
      auto_out_dir: state.lastAutoOutDir || "",
      ai_context_markdown: state.lastAiContextMarkdown || "",
      summary_markdown: state.lastSummaryMarkdown || "",
      inspect: state.inspectData || null,
      mechanisms: state.mechanismsData || null,
      triage: state.triageData || null,
      disasm_history: state.disasmHistory || [],
      explored_functions: state.aiExploredFuncs || [],
      notes_markdown: state.projectNotes || "",
      bookmarks: state.projectBookmarks || [],
      project_targets: state.targets || [],
      active_target_id: state.activeTargetId || "",
      module_profile: state.moduleProfile || null,
      xrefs: state.xrefsData
        ? {
            summary: state.xrefsData.summary,
            _ui_query: state.xrefsData._ui_query || state.xrefsData.query || "",
            api_xrefs: (state.xrefsData.api_xrefs || []).slice(0, 60),
            string_xrefs: (state.xrefsData.string_xrefs || []).slice(0, 60),
            constant_xrefs: (state.xrefsData.constant_xrefs || []).slice(0, 40),
          }
        : null,
      vmt: state.vmtData || null,
      diff: state.diffData
        ? {
            total_new_strings_count: state.diffData.total_new_strings_count,
            new_runtime_strings: (state.diffData.new_runtime_strings || []).slice(0, 120),
            new_runtime_guids: (state.diffData.new_runtime_guids || []).slice(0, 30),
          }
        : null,
      correlate: state.correlateData || null,
      decompile: state.decompData || null,
      pseudo_c: state.decompData ? state.decompData.combined_pseudo_c || "" : "",
      diagnostics: state.diagData
        ? {
            defect_tags: state.diagData.defect_tags,
            markdown_digest: state.diagData.markdown_digest,
          }
        : null,
    };
  }

  function getSelectedAiSections() {
    const secs = [];
    document.querySelectorAll(".chk-ai-sec").forEach((chk) => {
      if (chk.checked) secs.push(chk.value);
    });
    return secs;
  }

  function getEffectiveContextMode() {
    const raw = ($("sel-ai-ctx-mode") && $("sel-ai-ctx-mode").value) || state.aiContextMode || "reference";
    const enableTools = Boolean($("chk-ai-agent-tools") && $("chk-ai-agent-tools").checked);
    return enableTools ? raw : "inline";
  }

  async function refreshAiContext(verboseLog) {
    try {
      const explicitDir = ($("inp-ai-outdir").value || "").trim() || null;
      const maxChars = Number($("sel-ai-budget").value || 32000);
      const sections = getSelectedAiSections();
      const enableTools = Boolean($("chk-ai-agent-tools") && $("chk-ai-agent-tools").checked);
      const ctxMode = getEffectiveContextMode();
      const res = await apiFetch("/api/llm/context", {
        method: "POST",
        body: JSON.stringify({
          project_id: state.activeProjectId || null,
          pe_path: state.pePath || null,
          image_path: state.imagePath || null,
          explicit_out_dir: explicitDir,
          session_data: collectSessionDataForAi(),
          sections,
          max_chars: maxChars,
          enable_tools: enableTools,
          context_mode: ctxMode,
          source_modes: state.aiSourceModes || {},
        }),
      });
      state.aiContextData = res;
      renderAiContextPanel(res);
      if (verboseLog) {
        appendLog(
          `📦 Refreshed AI context (${res.context_mode || ctxMode}): ${res.char_count} chars (~${res.approx_tokens} tok), inline=[${(res.inline_sources || []).join(",")}], ref=[${(res.referenced_sources || []).join(",")}]`
        );
      }
      return res;
    } catch (err) {
      if (verboseLog) appendLog(`汇总 AI 上下文失败: ${err.message}`);
      return null;
    }
  }

  function renderAiContextPanel(ctx) {
    if (!ctx) return;
    const avail = ctx.available_sources || {};
    const effModes = ctx.source_modes_effective || {};
    document.querySelectorAll("[data-sec-dot]").forEach((dot) => {
      const k = dot.getAttribute("data-sec-dot");
      if (avail[k]) {
        dot.classList.add("avail");
        dot.title = "已有可用分析数据";
      } else {
        dot.classList.remove("avail");
        dot.title = "当前尚无此项数据";
      }
    });
    document.querySelectorAll(".ai-sec-mode-pill").forEach((pill) => {
      const k = pill.getAttribute("data-sec-mode");
      const m = effModes[k] || (ctx.context_mode === "inline" ? "inline" : "reference");
      const isInline = m === "inline";
      pill.classList.toggle("inline", isInline);
      pill.classList.toggle("ref", !isInline);
      pill.textContent = isInline ? "内联" : "引用";
      pill.title = isInline
        ? "当前：正文内联进首轮上下文（点击切换为按需引用）"
        : "当前：仅提供 1 行引用目录，由 AI 按需调用 MCP 查询（点击切换为内联）";
    });

    const dirEl = $("lbl-ai-discovered-dir");
    if (ctx.discovered_out_dir) {
      dirEl.textContent = `✔ 已关联产物目录: ${ctx.discovered_out_dir}`;
      dirEl.classList.add("found");
    } else {
      dirEl.textContent = "未发现磁盘 vmplens_out_* 目录（仅使用当前实时会话数据）";
      dirEl.classList.remove("found");
    }

    const pct = Math.min(100, Math.round((Number(ctx.char_count || 0) / Math.max(1, Number(ctx.max_chars || 32000))) * 100));
    const fill = $("ai-ctx-bar-fill");
    fill.style.width = `${pct}%`;
    fill.className = pct >= 92 ? "ai-budget-fill warn" : "ai-budget-fill";

    const inlCnt = (ctx.inline_sources || []).length;
    const refCnt = (ctx.referenced_sources || []).length;
    const incCnt = (ctx.included_sources || []).length;
    const modeTag = ctx.context_mode === "reference" ? "⚡引用" : "📦内联";
    $("lbl-ai-ctx-stats").textContent = `${ctx.char_count || 0} / ${ctx.max_chars || 32000} chars · ~${ctx.approx_tokens || 0} tok · ${modeTag} (${inlCnt}内联/${refCnt}引用)`;
    $("pre-ai-ctx-preview").textContent = ctx.context_markdown || "";
    $("badge-ai").textContent = incCnt > 0 ? `${incCnt}源` : "AI";
  }

  /* ---------------- Safe Lightweight Markdown Renderer ---------------- */
  function formatInlineMd(escapedText) {
    const codeTokens = [];
    let s = escapedText.replace(/`([^`\n]+)`/g, (_m, inner) => {
      const idx = codeTokens.length;
      const isHex = /^0x[0-9a-fA-F]{4,16}$/.test(inner.trim());
      codeTokens.push(
        isHex
          ? `<span class="addr-pill" data-addr="${inner.trim()}" title="点击复制地址；双击在「③ 核心逻辑分诊」反混淆汇编">${inner.trim()}</span>`
          : `<code>${inner}</code>`
      );
      return `\u0000CODE${idx}\u0000`;
    });

    // Bold & italic
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");

    // Highlight standalone hex addresses outside backticks
    s = s.replace(
      /\b(0x[0-9a-fA-F]{4,16})\b/g,
      '<span class="addr-pill" data-addr="$1" title="点击复制地址；双击在「③ 核心逻辑分诊」反混淆汇编">$1</span>'
    );

    s = s.replace(/\u0000CODE(\d+)\u0000/g, (_m, i) => codeTokens[Number(i)] || "");
    return s;
  }

  function renderMarkdownSafe(rawMd) {
    const text = String(rawMd || "").replace(/\r\n/g, "\n");
    if (!text.trim()) return "";

    // Extract fenced code blocks first
    const blocks = [];
    const placeholderText = text.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_m, lang, code) => {
      const idx = blocks.length;
      blocks.push({ lang: (lang || "text").trim(), code: code.replace(/\n$/, "") });
      return `\n\u0000FENCE${idx}\u0000\n`;
    });

    const lines = placeholderText.split("\n");
    const htmlParts = [];
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      const fenceMatch = /^\u0000FENCE(\d+)\u0000$/.exec(trimmed);
      if (fenceMatch) {
        const blk = blocks[Number(fenceMatch[1])];
        if (!blk) {
          htmlParts.push(`<p>${formatInlineMd(esc(line))}</p>`);
          i++;
          continue;
        }
        const langLow = String(blk.lang || "").trim().toLowerCase();
        const isRunnableLang = /^(?:powershell|pwsh|bash|sh|shell|cmd|bat|console|dos|python|py|js|javascript)$/.test(langLow);
        const runBtnHtml = isRunnableLang
          ? `<button type="button" class="btn btn-xs btn-run-md-code" data-lang="${esc(blk.lang)}" title="将此代码块交由 AI 在本机亲自执行并汇报实测结果">▶ 让 AI 执行</button>`
          : "";
        htmlParts.push(
          `<div class="ai-md-codewrap">` +
            `<div class="ai-md-codehdr"><span class="mono">${esc(blk.lang)}</span><div class="ai-md-codehdr-actions">${runBtnHtml}<button type="button" class="btn btn-xs btn-copy-md-code">📋 复制</button></div></div>` +
            `<pre><code>${esc(blk.code)}</code></pre>` +
          `</div>`
        );
        i++;
        continue;
      }

      if (!trimmed) {
        i++;
        continue;
      }

      // Headings
      const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (hMatch) {
        const lvl = hMatch[1].length;
        htmlParts.push(`<h${lvl}>${formatInlineMd(esc(hMatch[2]))}</h${lvl}>`);
        i++;
        continue;
      }

      // Horizontal rule
      if (/^---+$/.test(trimmed) || /^\*\*\*+$/.test(trimmed)) {
        htmlParts.push('<hr style="border:none; border-top:1px solid var(--border-subtle); margin:10px 0;" />');
        i++;
        continue;
      }

      // Markdown table
      if (trimmed.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
        const parseRow = (r) =>
          r
            .trim()
            .replace(/^\|/, "")
            .replace(/\|$/, "")
            .split("|")
            .map((c) => c.trim());
        const headers = parseRow(trimmed);
        i += 2;
        const bodyRows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
          bodyRows.push(parseRow(lines[i]));
          i++;
        }
        const thHtml = headers.map((h) => `<th>${formatInlineMd(esc(h))}</th>`).join("");
        const tbHtml = bodyRows
          .map((row) => `<tr>${row.map((c) => `<td>${formatInlineMd(esc(c))}</td>`).join("")}</tr>`)
          .join("");
        htmlParts.push(`<table><thead><tr>${thHtml}</tr></thead><tbody>${tbHtml}</tbody></table>`);
        continue;
      }

      // Blockquote
      if (trimmed.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i++;
        }
        htmlParts.push(`<blockquote>${qLines.map((l) => formatInlineMd(esc(l))).join("<br/>")}</blockquote>`);
        continue;
      }

      // Unordered list
      if (/^[-*+]\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*[-*+]\s+/, ""));
          i++;
        }
        htmlParts.push(`<ul>${items.map((it) => `<li>${formatInlineMd(esc(it))}</li>`).join("")}</ul>`);
        continue;
      }

      // Ordered list
      if (/^\d+\.\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
          i++;
        }
        htmlParts.push(`<ol>${items.map((it) => `<li>${formatInlineMd(esc(it))}</li>`).join("")}</ol>`);
        continue;
      }

      // Paragraph
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(#{1,4}\s|[-*+]\s|\d+\.\s|>|\u0000FENCE|---+$)/.test(lines[i].trim())
      ) {
        pLines.push(lines[i]);
        i++;
      }
      htmlParts.push(`<p>${pLines.map((l) => formatInlineMd(esc(l))).join("<br/>")}</p>`);
    }

    return htmlParts.join("");
  }

  function wireAiMessageInteractions(container) {
    container.querySelectorAll(".btn-run-md-code").forEach((btn) => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = "1";
      btn.addEventListener("click", () => {
        if (state.aiStreaming) return;
        const pre = btn.closest(".ai-md-codewrap").querySelector("pre");
        const codeTxt = (pre ? pre.textContent || "" : "").trim();
        if (!codeTxt) return;
        const lang = btn.getAttribute("data-lang") || "powershell";
        // Ensure exec mode is active when user explicitly clicks "Run"
        const curMode = normalizeExecMode(($("sel-ai-exec-mode") && $("sel-ai-exec-mode").value) || state.aiExecutionMode);
        if (curMode !== "exec") {
          state.aiExecutionMode = "exec";
          syncExecModeUi();
          persistAiSettingsToProject();
        }
        const runPrompt =
          `请直接在本机亲自执行以下 \`${lang}\` 命令/脚本（如有编译请优先用 \`vmp_build_native\`，启动目标/Frida/注入请用 \`vmp_run_dynamic_probe\` 防止阻塞超时），自行处理路径与中间报错，最后只向我汇报实测结果与关键日志：\n\n` +
          "```" + lang + "\n" + codeTxt + "\n```";
        sendAiMessage(runPrompt);
      });
    });

    container.querySelectorAll(".btn-copy-md-code").forEach((btn) => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = "1";
      btn.addEventListener("click", () => {
        const pre = btn.closest(".ai-md-codewrap").querySelector("pre");
        navigator.clipboard.writeText(pre ? pre.textContent || "" : "");
        btn.textContent = "✔ 已复制";
        setTimeout(() => (btn.textContent = "📋 复制"), 1200);
      });
    });

    container.querySelectorAll(".addr-pill").forEach((pill) => {
      if (pill.dataset.wired) return;
      pill.dataset.wired = "1";
      pill.title = "单击复制地址；双击反混淆汇编；Shift+单击收藏到项目地址书签";
      pill.addEventListener("click", (ev) => {
        const addr = pill.getAttribute("data-addr");
        if (ev.shiftKey && addr) {
          ev.preventDefault();
          quickBookmarkAddress(addr);
          return;
        }
        navigator.clipboard.writeText(addr || "");
        const prev = pill.textContent;
        pill.textContent = `${addr} ✔`;
        setTimeout(() => (pill.textContent = prev), 900);
      });
      pill.addEventListener("dblclick", () => {
        const addr = pill.getAttribute("data-addr");
        if (addr && state.pePath) {
          switchTab("tab-triage");
          handleDisasmNative(addr);
        }
      });
    });
  }

  /* ---------------- Streaming Chat UI & Agent Tool Loop ---------------- */
  function refreshAiStreamStatusLabel() {
    const st = $("lbl-ai-stream-status");
    if (!st) return;
    if (!state.aiStreaming) {
      st.textContent = state.aiStreamStatusBase || "就绪";
      st.className = "pill mono";
      return;
    }
    const sec = Math.max(0, Math.floor((Date.now() - (state.aiStreamStartMs || Date.now())) / 1000));
    const parts = [];
    if (state.aiCurrentRound > 0) parts.push(`第 ${state.aiCurrentRound} 轮`);
    if (state.aiToolCallsCurrent > 0) parts.push(`已钻取 ${state.aiToolCallsCurrent} 次`);
    parts.push(`${sec}s`);
    const prefix = state.aiStreamStatusBase || "生成中...";
    st.textContent = `${prefix} · ${parts.join(" · ")}`;
    st.className = "pill pill-cyan mono";
  }

  function setAiStreamingState(streaming, statusText) {
    const wasStreaming = state.aiStreaming;
    state.aiStreaming = streaming;
    if (statusText !== undefined) {
      state.aiStreamStatusBase = statusText || (streaming ? "生成中..." : "就绪");
    }
    $("btn-ai-send").disabled = streaming;
    $("btn-ai-stop").classList.toggle("hidden", !streaming);

    document.querySelectorAll("#ai-quick-chips .ai-chip").forEach((b) => {
      b.disabled = streaming;
    });

    if (streaming && !wasStreaming) {
      state.aiStreamStartMs = Date.now();
      if (state.aiStreamTimer) clearInterval(state.aiStreamTimer);
      state.aiStreamTimer = setInterval(refreshAiStreamStatusLabel, 1000);
    } else if (!streaming && state.aiStreamTimer) {
      clearInterval(state.aiStreamTimer);
      state.aiStreamTimer = null;
    }
    refreshAiStreamStatusLabel();
  }

  function maybeAutoScrollAiFeed() {
    const feed = $("ai-chat-feed");
    if (!feed) return;
    if (state.aiUserPinnedBottom) {
      feed.scrollTop = feed.scrollHeight;
      $("btn-ai-scroll-bottom").classList.add("hidden");
    } else {
      $("btn-ai-scroll-bottom").classList.remove("hidden");
    }
  }

  function renderAiChatFeed() {
    const feed = $("ai-chat-feed");
    if (!state.aiMessages.length) {
      feed.innerHTML = `
        <div class="ai-welcome" id="ai-welcome-box">
          <div style="font-size:15px; font-weight:700; color:#f8fafc; margin-bottom:6px;">欢迎使用 VMPLens AI 业务分析助手</div>
          <div style="font-size:12.5px; color:var(--text-secondary); line-height:1.6;">
            左侧已自动汇总当前样本的 <code>AI_CONTEXT.md</code>、分诊函数、运行态解密字符串、原生反混淆汇编与反编译伪 C。<br/>
            你可以直接点击上方 <b>快捷分析按钮</b> 生成结构化业务报告，或在下方自由提问（如 <i>“这个程序的核心网络校验在哪里？0x14002a100 做了什么？”</i>）。<br/>
            勾选 <b>🔍 允许 AI 自主钻取（Agent 模式）</b> 后，AI 会以实证收敛方式自动批量鸟瞰并深度核实可疑地址，中途也可随时点击 <b>⚡ 立即总结</b> 让 AI 基于已收集证据直接输出完整报告。
          </div>
        </div>`;
      $("btn-ai-scroll-bottom").classList.add("hidden");
      return;
    }

    feed.innerHTML = "";
    state.aiMessages.forEach((msg, idx) => {
      const el = buildMessageElement(msg, idx);
      feed.appendChild(el);
    });
    maybeAutoScrollAiFeed();
  }

  function buildMessageElement(msg, idx) {
    const div = document.createElement("div");
    div.dataset.msgIdx = String(idx);
    if (msg.role === "user") {
      div.className = "ai-msg ai-msg-user";
      div.textContent = msg.content || "";
      return div;
    }
    div.className = "ai-msg ai-msg-assistant";
    ensureAssistantSlots(div);
    populateAssistantElement(div, msg, true);
    return div;
  }

  function ensureAssistantSlots(div) {
    if (div.dataset.slotsReady === "1") return;
    div.dataset.slotsReady = "1";
    div.innerHTML =
      '<div class="ai-msg-meta"></div>' +
      '<div class="ai-thinking-slot"></div>' +
      '<div class="ai-tools-slot"></div>' +
      '<div class="ai-content-slot"></div>' +
      '<div class="ai-error-slot"></div>';
  }

  function renderToolCardHtml(t) {
    const argStr = JSON.stringify(t.arguments || {});
    const argShort = argStr.length > 140 ? argStr.slice(0, 140) + "…" : argStr;
    const stTxt = t.done
      ? t.ok
        ? `<span style="color:#6ee7b7;">✔ ${esc(t.summary || "完成")} (${num(t.elapsed_sec)}s)</span>`
        : `<span style="color:#fca5a5;">✖ ${esc(t.summary || "失败")}</span>`
      : `<span style="color:#7dd3fc;">⏳ 正在隔离 Worker 中钻取分析...</span>`;
    return `
      <div class="ai-tool-card ${t.done && !t.ok ? "err" : ""}">
        <div class="mono" style="color:#f8fafc;">🔧 <b>${esc(t.name)}</b>(${esc(argShort)})</div>
        <div>${stTxt}</div>
      </div>`;
  }

  function populateAssistantElement(div, msg, forceContent) {
    ensureAssistantSlots(div);

    // 1) Meta slot
    const meta = msg.meta || {};
    const headerLeft = meta.model
      ? `🤖 <b>${esc(meta.profile_name || meta.model)}</b> <span class="mono" style="color:#7dd3fc;">(${esc(meta.model)})</span>`
      : `🤖 <b>AI 逆向助手</b>`;
    const metaBadges = [];
    if (meta.sdk_backend) metaBadges.push(`<span class="pill pill-cyan" style="padding:0 5px; font-size:10px;">${esc(meta.sdk_backend)}</span>`);
    if (meta.execution_mode === "exec" || meta.execution_mode === "auto") {
      metaBadges.push('<span class="pill pill-emerald" style="padding:0 5px; font-size:10px;">⚡ 本地验证</span>');
    } else if (meta.execution_mode === "read_only" || meta.execution_mode === "plan_only") {
      metaBadges.push('<span class="pill" style="padding:0 5px; font-size:10px;">🔍 只读分析</span>');
    }
    if (meta.enable_tools) metaBadges.push('<span class="pill pill-violet" style="padding:0 5px; font-size:10px;">工具</span>');
    if (meta.context_chars) metaBadges.push(`<span>上下文 ${fmtBytes(meta.context_chars)}</span>`);
    if (meta.rounds_used) metaBadges.push(`<span>${num(meta.rounds_used)} 步</span>`);
    if (meta.tool_calls_count) metaBadges.push(`<span>工具 ${num(meta.tool_calls_count)} 次</span>`);
    if (meta.elapsed_sec != null) metaBadges.push(`<span>${num(meta.elapsed_sec)}s</span>`);
    if (meta.finish_reason === "max-tokens") metaBadges.push('<span class="pill pill-amber" style="padding:0 5px; font-size:10px;">⚠ 达到 max_tokens 上限</span>');
    if (meta.cancelled) metaBadges.push('<span style="color:#fcd34d;">已停止</span>');

    const canAct = !msg.streaming && Boolean(msg.content || msg.error);
    const actBtnsHtml = canAct
      ? `<span class="ai-msg-actions">` +
          `<button type="button" class="ai-msg-act-btn btn-msg-pin-note" title="将本条回答沉淀追加到当前项目笔记">📌 存笔记</button>` +
          `<button type="button" class="ai-msg-act-btn btn-msg-copy" title="复制本条 Markdown 回答">📋</button>` +
          (msg.id && state.activeSessionId
            ? `<button type="button" class="ai-msg-act-btn btn-msg-del" title="删除此条回复及后续对话，并将对应提问放回输入栏">🗑️</button>`
            : "") +
        `</span>`
      : "";

    const metaKey = `${headerLeft}|${metaBadges.join("|")}|${canAct ? 1 : 0}|${msg.id || ""}`;
    if (div._lastMetaKey !== metaKey) {
      div._lastMetaKey = metaKey;
      const metaEl = div.querySelector(".ai-msg-meta");
      metaEl.innerHTML =
        `<div>${headerLeft}</div><div class="mono" style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">${metaBadges.join(" · ")}${actBtnsHtml}</div>`;
      const btnPin = metaEl.querySelector(".btn-msg-pin-note");
      if (btnPin) {
        btnPin.addEventListener("click", () => {
          appendMarkdownToProjectNotes(msg.content || msg.error || "", `AI 结论 (${meta.model || "LLM"})`);
          btnPin.textContent = "✔ 已存笔记";
          setTimeout(() => (btnPin.textContent = "📌 存笔记"), 1300);
        });
      }
      const btnCopy = metaEl.querySelector(".btn-msg-copy");
      if (btnCopy) {
        btnCopy.addEventListener("click", () => {
          navigator.clipboard.writeText(msg.content || msg.error || "");
          btnCopy.textContent = "✔";
          setTimeout(() => (btnCopy.textContent = "📋"), 1000);
        });
      }
      const btnDel = metaEl.querySelector(".btn-msg-del");
      if (btnDel) {
        btnDel.addEventListener("click", () => handleDeleteMessageFrom(msg.id));
      }
    }

    // 2) Thinking slot — preserves user's manual <details> open/close toggle across streaming updates!
    const thinkSlot = div.querySelector(".ai-thinking-slot");
    if (msg.thinking) {
      let det = thinkSlot.querySelector("details.ai-thinking-box");
      if (!det) {
        det = document.createElement("details");
        det.className = "ai-thinking-box";
        if (msg.streaming && !msg.content) det.open = true;
        const sum = document.createElement("summary");
        const body = document.createElement("div");
        body.className = "ai-thinking-body";
        det.appendChild(sum);
        det.appendChild(body);
        thinkSlot.innerHTML = "";
        thinkSlot.appendChild(det);
      }
      if (div._lastThinkingLen !== msg.thinking.length) {
        div._lastThinkingLen = msg.thinking.length;
        det.querySelector("summary").textContent = `🧠 思考过程 (${msg.thinking.length} 字)`;
        det.querySelector(".ai-thinking-body").textContent = msg.thinking;
      }
    } else if (thinkSlot.childNodes.length) {
      thinkSlot.innerHTML = "";
      div._lastThinkingLen = 0;
    }

    // 3) Tools slot — auto-collapses into a persistent <details class="ai-tools-group"> once >= 3 tool calls
    const tools = msg.tools || [];
    const toolsKey = tools
      .map((t) => `${t.id || t.name}:${t.done ? 1 : 0}:${t.ok ? 1 : 0}:${t.elapsed_sec || 0}:${(t.summary || "").length}`)
      .join("|");
    if (div._lastToolsKey !== toolsKey) {
      div._lastToolsKey = toolsKey;
      const toolsSlot = div.querySelector(".ai-tools-slot");
      if (!tools.length) {
        toolsSlot.innerHTML = "";
      } else if (tools.length <= 2) {
        toolsSlot.innerHTML = `<div class="ai-tools-wrap">${tools.map(renderToolCardHtml).join("")}</div>`;
      } else {
        let grp = toolsSlot.querySelector("details.ai-tools-group");
        let activeBox = toolsSlot.querySelector(".ai-tools-active");
        if (!grp) {
          toolsSlot.innerHTML = "";
          grp = document.createElement("details");
          grp.className = "ai-tools-group";
          const sum = document.createElement("summary");
          const list = document.createElement("div");
          list.className = "ai-tools-group-list";
          grp.appendChild(sum);
          grp.appendChild(list);
          activeBox = document.createElement("div");
          activeBox.className = "ai-tools-active";
          toolsSlot.appendChild(grp);
          toolsSlot.appendChild(activeBox);
        }
        const doneTools = tools.filter((t) => t.done);
        const activeTools = tools.filter((t) => !t.done);
        const totalSec = doneTools.reduce((acc, t) => acc + Number(t.elapsed_sec || 0), 0);
        grp.querySelector("summary").textContent =
          `🔧 自主钻取过程（已完成 ${doneTools.length}/${tools.length} 次 · 共 ${totalSec.toFixed(1)}s，点击展开明细）`;
        grp.querySelector(".ai-tools-group-list").innerHTML = tools.map(renderToolCardHtml).join("");
        activeBox.innerHTML = activeTools.length
          ? `<div class="ai-tools-wrap" style="margin-top:4px;">${activeTools.map(renderToolCardHtml).join("")}</div>`
          : "";
      }
    }

    // 4) Markdown content slot — throttled to 32ms (~30fps) while streaming, flushed immediately on forceContent
    const nowMs = performance.now();
    const contentChanged = div._lastContent !== msg.content || div._lastStreaming !== msg.streaming || div._lastErrFlag !== Boolean(msg.error);
    if (contentChanged && (forceContent || nowMs - (div._lastMdTs || 0) >= 32)) {
      div._lastContent = msg.content;
      div._lastStreaming = msg.streaming;
      div._lastErrFlag = Boolean(msg.error);
      div._lastMdTs = nowMs;
      const contentSlot = div.querySelector(".ai-content-slot");
      if (msg.content) {
        contentSlot.innerHTML = `<div class="ai-md">${renderMarkdownSafe(msg.content)}</div>`;
        wireAiMessageInteractions(contentSlot);
      } else if (msg.streaming && !msg.error) {
        contentSlot.innerHTML = '<div style="color:var(--text-muted); font-size:12px;">⏳ 正在接收模型流式响应...</div>';
      } else {
        contentSlot.innerHTML = "";
      }
    }

    // 6) Error / truncation warning slot
    const errSlot = div.querySelector(".ai-error-slot");
    const truncWarn = !msg.streaming && !msg.error && meta.finish_reason === "max-tokens"
      ? "单步输出达到 max_tokens 上限而中断（推理思考链已耗尽本步额度）。可调大「⚙️ LLM 配置 → Max Tokens」（建议 ≥ 65536），或直接发送「继续」接续当前进度。"
      : "";
    const errKey = `${msg.error || ""}|${truncWarn}`;
    if (div._lastError !== errKey) {
      div._lastError = errKey;
      if (msg.error) {
        errSlot.innerHTML = `<div class="ai-error-box">✖ ${esc(msg.error)}</div>`;
      } else if (truncWarn) {
        errSlot.innerHTML = `<div class="ai-error-box" style="background:rgba(245,158,11,0.12); border-color:rgba(245,158,11,0.45); color:#fde68a;">⚠ ${esc(truncWarn)}</div>`;
      } else {
        errSlot.innerHTML = "";
      }
    }
  }

  async function sendAiMessage(promptText) {
    if (state.aiStreaming) return;
    const cleanPrompt = String(promptText || "").trim();
    if (!cleanPrompt) return;

    // Ensure a persistent project exists so this conversation is durably saved on server
    if (!state.activeProjectId) {
      try {
        const autoName = state.pePath ? state.pePath.split(/[\\/]/).pop() : "通用逆向项目";
        const created = await apiFetch("/api/projects", {
          method: "POST",
          body: JSON.stringify({
            name: autoName,
            pe_path: state.pePath || "",
            image_path: state.imagePath || "",
            lab_dir: state.labDir || "",
            auto_out_dir: state.lastAutoOutDir || "",
            set_active: true,
          }),
        });
        state.projects = created.projects || state.projects;
        state.activeProjectId = created.project ? created.project.id : null;
        state.activeProject = created.project || null;
        syncProjectIndicators();
      } catch (_e) {}
    }

    // Ensure latest context is summarized first
    if (!state.aiContextData) {
      await refreshAiContext(false);
    }

    const historyForApi = [];
    state.aiMessages.forEach((m) => {
      if ((m.role === "user" || m.role === "assistant") && m.content && !m.error) {
        historyForApi.push({ role: m.role, content: m.content });
      }
    });
    historyForApi.push({ role: "user", content: cleanPrompt });

    state.aiUserPinnedBottom = true;
    state.aiCurrentRound = 0;
    state.aiToolCallsCurrent = 0;

    const userMsg = { role: "user", content: cleanPrompt };
    state.aiMessages.push(userMsg);
    const asstMsg = {
      role: "assistant",
      content: "",
      thinking: "",
      tools: [],
      meta: {},
      error: "",
      streaming: true,
    };
    state.aiMessages.push(asstMsg);
    const asstIdx = state.aiMessages.length - 1;
    renderAiChatFeed();

    const feed = $("ai-chat-feed");
    const getAsstEl = () => feed.querySelector(`[data-msg-idx="${asstIdx}"]`);

    let rafPending = false;
    let flushTimer = null;
    const scheduleRepaint = (forceNow) => {
      if (forceNow) {
        if (flushTimer) {
          clearTimeout(flushTimer);
          flushTimer = null;
        }
        const el = getAsstEl();
        if (el) {
          populateAssistantElement(el, asstMsg, true);
          maybeAutoScrollAiFeed();
        }
        return;
      }
      if (!rafPending) {
        rafPending = true;
        requestAnimationFrame(() => {
          rafPending = false;
          const el = getAsstEl();
          if (el) {
            populateAssistantElement(el, asstMsg, false);
            maybeAutoScrollAiFeed();
          }
        });
      }
      if (!flushTimer) {
        flushTimer = setTimeout(() => {
          flushTimer = null;
          const el = getAsstEl();
          if (el) {
            populateAssistantElement(el, asstMsg, true);
            maybeAutoScrollAiFeed();
          }
        }, 50);
      }
    };

    const ctrl = new AbortController();
    state.aiAbortCtrl = ctrl;
    state.activeChatId = null;
    const pEpoch = state.projectEpoch;
    const sEpoch = ++state.streamEpoch;
    const isStaleStream = () => sEpoch !== state.streamEpoch || pEpoch !== state.projectEpoch;
    const enableTools = Boolean($("chk-ai-agent-tools") && $("chk-ai-agent-tools").checked);
    const executionMode = normalizeExecMode(($("sel-ai-exec-mode") && $("sel-ai-exec-mode").value) || state.aiExecutionMode);
    const selectedProfileId = $("sel-ai-profile").value || (state.llmConfig && state.llmConfig.active_profile_id) || "";
    const explicitDir = ($("inp-ai-outdir").value || "").trim() || null;

    setAiStreamingState(true, executionMode === "exec" ? "⚡ 分析与验证中" : "🔍 分析生成中");
    appendLog(`🤖 Copilot chat started (profile=${selectedProfileId}, mode=${executionMode}, tools=${enableTools})`);

    try {
      const resp = await fetch("/api/llm/chat", {
        method: "POST",
        headers: {
          "X-VMPLens-Token": TOKEN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          profile_id: selectedProfileId || null,
          project_id: state.activeProjectId || null,
          session_id: state.activeSessionId || null,
          messages: historyForApi,
          enable_tools: enableTools,
          execution_mode: executionMode,
          pe_path: state.pePath || null,
          image_path: state.imagePath || null,
          lab_dir: state.labDir || null,
          explicit_out_dir: explicitDir,
          session_data: collectSessionDataForAi(),
          sections: getSelectedAiSections(),
          max_chars: Number($("sel-ai-budget").value || 32000),
          context_mode: getEffectiveContextMode(),
          source_modes: state.aiSourceModes || {},
          rebuild_context: true,
        }),
        signal: ctrl.signal,
      });

      if (isStaleStream()) return;

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
        throw new Error(errData.error || `HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let sseBuf = "";

      const handleSseBlock = (rawBlock) => {
        if (isStaleStream()) return;
        const lines = rawBlock.split(/\r?\n/);
        let evName = "message";
        const dataLines = [];
        for (const ln of lines) {
          if (ln.startsWith("event:")) evName = ln.slice(6).trim();
          else if (ln.startsWith("data:")) dataLines.push(ln.slice(5).trim());
        }
        if (!dataLines.length) return;
        let payload = {};
        try {
          payload = JSON.parse(dataLines.join("\n"));
        } catch (_e) {
          return;
        }

        if (evName === "meta") {
          state.activeChatId = payload.chat_id || null;
          state.aiMaxRounds = Number(payload.max_rounds || 40);
          if (payload.session_id) {
            state.activeSessionId = payload.session_id;
          }
          if (payload.session_title) {
            state.activeSessionTitle = payload.session_title;
            updateSessionHeaderUi();
          }
          if (payload.user_message_id) {
            userMsg.id = payload.user_message_id;
          }
          Object.assign(asstMsg.meta, payload);
          setAiStreamingState(true, `生成中 (${payload.model || "LLM"})`);
          scheduleRepaint(false);
          if (state.activeProjectId) {
            loadProjectSessions(state.activeProjectId);
          }
        } else if (evName === "round_start") {
          state.aiCurrentRound = Number(payload.round || state.aiCurrentRound + 1);
          state.aiMaxRounds = Number(payload.max_rounds || state.aiMaxRounds || 40);
          refreshAiStreamStatusLabel();
        } else if (evName === "thinking_delta") {
          asstMsg.thinking += payload.text || "";
          setAiStreamingState(true, "思考中");
          scheduleRepaint(false);
        } else if (evName === "content_delta") {
          asstMsg.content += payload.text || "";
          setAiStreamingState(true, "输出中");
          scheduleRepaint(false);
        } else if (evName === "tool_call") {
          state.aiToolCallsCurrent += 1;
          asstMsg.tools.push({
            id: payload.id,
            name: payload.name,
            arguments: payload.arguments || {},
            done: false,
            ok: true,
            summary: "",
          });
          setAiStreamingState(true, `钻取: ${payload.name}`);
          appendLog(`🔧 AI Agent tool_call: ${payload.name}(${JSON.stringify(payload.arguments || {})})`);
          scheduleRepaint(false);
        } else if (evName === "tool_result") {
          const tItem = asstMsg.tools.find((t) => t.id === payload.id) || asstMsg.tools[asstMsg.tools.length - 1];
          if (tItem) {
            tItem.done = true;
            tItem.ok = Boolean(payload.ok);
            tItem.summary = payload.summary || "";
            tItem.elapsed_sec = payload.elapsed_sec;
          }
          setAiStreamingState(true, "汇总分析中");
          appendLog(`✔ AI Agent tool_result: ${payload.name} -> ${payload.summary}`);
          scheduleRepaint(false);
        } else if (evName === "error") {
          asstMsg.error = payload.error || "Unknown LLM error";
          appendLog(`✖ AI Chat error: ${asstMsg.error}`);
          scheduleRepaint(true);
        } else if (evName === "done") {
          Object.assign(asstMsg.meta, payload);
          asstMsg.streaming = false;
          if (Array.isArray(payload.explored_functions) && payload.explored_functions.length) {
            const byRva = new Map();
            (state.aiExploredFuncs || []).forEach((f) => {
              if (f && f.function_rva) byRva.set(f.function_rva, f);
            });
            payload.explored_functions.forEach((f) => {
              if (f && f.function_rva) byRva.set(f.function_rva, f);
            });
            state.aiExploredFuncs = Array.from(byRva.values()).slice(-30);
          }
          scheduleRepaint(true);
        }
      };

      while (true) {
        const { done, value } = await reader.read();
        if (isStaleStream()) {
          try {
            reader.cancel().catch(() => {});
          } catch (_e) {}
          break;
        }
        if (done) break;
        sseBuf += decoder.decode(value, { stream: true });
        const parts = sseBuf.split(/\r?\n\r?\n/);
        sseBuf = parts.pop() || "";
        for (const blk of parts) {
          if (blk.trim()) handleSseBlock(blk);
        }
      }
      if (sseBuf.trim() && !isStaleStream()) handleSseBlock(sseBuf);
    } catch (err) {
      if (!isStaleStream()) {
        if (err.name === "AbortError") {
          asstMsg.meta.cancelled = true;
          appendLog("⏹ AI streaming cancelled by user.");
        } else {
          asstMsg.error = err.message || String(err);
          appendLog(`✖ AI Chat failed: ${asstMsg.error}`);
        }
      }
    } finally {
      if (flushTimer) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      asstMsg.streaming = false;
      if (isStaleStream()) return;
      state.aiAbortCtrl = null;
      state.activeChatId = null;
      const el = getAsstEl();
      if (el) {
        populateAssistantElement(el, asstMsg, true);
        maybeAutoScrollAiFeed();
      }
      setAiStreamingState(false, asstMsg.error ? "出错" : "就绪");
      // Sync persisted message IDs & sidebar session stats from SQLite
      if (state.activeProjectId) {
        loadProjectSessions(state.activeProjectId);
        refreshActiveProjectMetaQuiet();
      }
      const syncSid = state.activeSessionId;
      if (syncSid) {
        apiFetch(`/api/sessions/${encodeURIComponent(syncSid)}`)
          .then((res) => {
            if (isStaleStream()) return;
            if (res.session && Array.isArray(res.session.messages) && res.session.id === state.activeSessionId && !state.aiStreaming) {
              const srvMsgs = res.session.messages;
              if (srvMsgs.length === state.aiMessages.length) {
                srvMsgs.forEach((sm, i) => {
                  if (state.aiMessages[i]) state.aiMessages[i].id = sm.id;
                });
                const lastEl = getAsstEl();
                if (lastEl) populateAssistantElement(lastEl, asstMsg, false);
              }
            }
          })
          .catch(() => {});
      }
    }
  }

  async function stopAiStream() {
    const cid = state.activeChatId || "active";
    state.streamEpoch += 1;
    try {
      await apiFetch(`/api/llm/chat/${encodeURIComponent(cid)}/cancel`, {
        method: "POST",
        body: "{}",
      });
    } catch (_e) {}
    if (state.aiAbortCtrl) {
      state.aiAbortCtrl.abort();
      state.aiAbortCtrl = null;
    }
    state.activeChatId = null;
    setAiStreamingState(false, "已停止");
  }

  function clearAiChat() {
    if (state.aiStreaming) stopAiStream();
    state.streamEpoch += 1;
    // Preserve previous persisted session in sidebar; start a fresh unsaved blank draft
    state.activeSessionId = null;
    state.activeSessionTitle = "新会话";
    state.aiMessages = [];
    state.aiUserPinnedBottom = true;
    state.aiCurrentRound = 0;
    state.aiToolCallsCurrent = 0;
    updateSessionHeaderUi();
    renderSessionsSidebar(state.sessions, false);
    renderAiChatFeed();
    setAiStreamingState(false, "就绪");
  }

  function exportAiReport() {
    if (!state.aiMessages.length) {
      return alert("当前对话为空，请先向 AI 发起汇总或提问。");
    }
    const peName = state.inspectData && state.inspectData.pe ? state.inspectData.pe.name : "target";
    const lines = [
      `# VMPLens AI 逆向业务分析报告 — ${peName}`,
      "",
      `- 生成时间: ${new Date().toLocaleString()}`,
      `- 目标 PE: \`${state.pePath || "-"}\``,
      `- 运行态镜像: \`${state.imagePath || "-"}\``,
      "",
      "---",
      "",
    ];
    state.aiMessages.forEach((m, idx) => {
      if (m.role === "user") {
        lines.push(`## Q${Math.floor(idx / 2) + 1} — 用户提问`, "", m.content || "", "");
      } else {
        const mdModel = (m.meta && m.meta.model) || "LLM";
        lines.push(`### AI 分析回答 (${mdModel})`, "");
        if (m.tools && m.tools.length) {
          lines.push("**自主钻取工具记录：**");
          m.tools.forEach((t) => {
            lines.push(`- \`${t.name}(${JSON.stringify(t.arguments || {})})\` → ${t.summary || ""}`);
          });
          lines.push("");
        }
        lines.push(m.content || m.error || "", "", "---", "");
      }
    });
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vmplens_ai_report_${peName.replace(/[^a-zA-Z0-9._-]/g, "_")}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function askAiAboutDisasm() {
    const obj = state.lastNativeDisasmObj;
    if (!obj || !obj.annotated_asm) {
      return alert("当前尚未反汇编任何原生函数。");
    }
    switchTab("tab-ai-chat");
    await refreshAiContext(false);
    const fnRva = obj.function_rva || "当前函数";
    const prompt =
      `请详细解读我在「③ 核心逻辑分诊」刚反混淆提取的原生函数 \`${fnRva}\` (${obj.label || ""})：\n` +
      `1. 逐步梳理它的执行流程、关键参数与返回值含义；\n` +
      `2. 结合其中调用的外部 API、引用字符串、虚表槽位或 VM_ENTER 调用，判断它在整个程序中的业务职责；\n` +
      `3. 给出对应的伪代码逻辑总结与动态 Hook 观察点。`;
    sendAiMessage(prompt);
  }

  async function askAiAboutDecomp() {
    const pseudoC = ($("pre-pseudo-c") && $("pre-pseudo-c").textContent) || "";
    if (!pseudoC.trim() || pseudoC.includes("结构化 C 伪代码将在此处高亮展示")) {
      return alert("请先运行反编译生成伪 C 代码。");
    }
    switchTab("tab-ai-chat");
    await refreshAiContext(false);
    const curFn =
      state.decompData && state.decompData.functions && state.decompData.functions[state.decompSelectedIdx]
        ? state.decompData.functions[state.decompSelectedIdx].function || {}
        : {};
    const label = curFn.name || curFn.callsite_rva || "当前反编译函数";
    const snippet = pseudoC.length > 4500 ? pseudoC.slice(0, 4500) + "\n/* ... truncated ... */" : pseudoC;
    const prompt =
      `请解读目标虚拟化函数 \`${label}\` 的反编译伪 C 代码，还原其真实算法/校验意图，并结合上下文说明它与外层调用者的关系：\n\n` +
      "```c\n" +
      snippet +
      "\n```";
    sendAiMessage(prompt);
  }

  /* =========================================================================
   * v1.9 Project Workspace, Snapshot Hydration, Multi-Session & Notes Manager
   * ========================================================================= */
  function fmtRelTime(epochSec) {
    if (!epochSec) return "-";
    const d = new Date(Number(epochSec) * 1000);
    const diff = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (diff < 60) return "刚刚";
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    const hh = String(d.getHours()).padStart(2, "0");
    const mi = String(d.getMinutes()).padStart(2, "0");
    return `${mm}-${dd} ${hh}:${mi}`;
  }

  let _projPatchTimer = null;
  let _projPatchBuf = {};
  let _projPatchTargetPid = null;

  function flushProjectPatch() {
    if (_projPatchTimer) {
      clearTimeout(_projPatchTimer);
      _projPatchTimer = null;
    }
    const targetPid = _projPatchTargetPid;
    const toSend = _projPatchBuf;
    _projPatchBuf = {};
    _projPatchTargetPid = null;
    if (!targetPid || !Object.keys(toSend).length) return;
    apiFetch(`/api/projects/${encodeURIComponent(targetPid)}/update`, {
      method: "POST",
      body: JSON.stringify(toSend),
    })
      .then((res) => {
        if (res.project && res.project.id === state.activeProjectId) {
          state.activeProject = res.project;
          const idx = state.projects.findIndex((p) => p.id === res.project.id);
          if (idx >= 0) state.projects[idx] = res.project;
          syncProjectIndicators();
        }
      })
      .catch(() => {});
  }

  function scheduleProjectPatch(patch) {
    const targetPid = state.activeProjectId;
    if (!targetPid) return;
    if (_projPatchTargetPid && _projPatchTargetPid !== targetPid) {
      flushProjectPatch();
    }
    _projPatchTargetPid = targetPid;
    Object.assign(_projPatchBuf, patch || {});
    if (_projPatchTimer) clearTimeout(_projPatchTimer);
    _projPatchTimer = setTimeout(() => {
      flushProjectPatch();
    }, 350);
  }

  function persistAiSettingsToProject() {
    if (!state.activeProjectId || state._hydratingProject) return;
    scheduleProjectPatch({
      ai_settings: {
        sections: getSelectedAiSections(),
        sections_v2: true,
        sections_v3: true,
        context_mode: ($("sel-ai-ctx-mode") && $("sel-ai-ctx-mode").value) || state.aiContextMode || "reference",
        source_modes: state.aiSourceModes || {},
        budget: Number($("sel-ai-budget").value || 32000),
        enable_tools: Boolean($("chk-ai-agent-tools").checked),
        execution_mode: normalizeExecMode(($("sel-ai-exec-mode") && $("sel-ai-exec-mode").value) || state.aiExecutionMode),
        explicit_out_dir: ($("inp-ai-outdir").value || "").trim(),
      },
    });
  }

  function syncProjectIndicators() {
    const p = state.activeProject;
    const topLbl = $("lbl-top-project");
    const railName = $("lbl-rail-project-name");
    const railMeta = $("lbl-rail-project-meta");
    if (p) {
      if (topLbl) topLbl.textContent = p.name || "项目";
      if (railName) {
        railName.textContent = p.name || "项目";
        railName.title = `${p.name}\n${p.pe_path || "(未绑定 PE)"}`;
      }
      const snapCnt = (p.snapshot_kinds || []).length;
      const sessCnt = p.session_count != null ? p.session_count : state.sessions.length;
      const tgtCnt = (state.targets && state.targets.length) || p.target_count || 1;
      if (railMeta) railMeta.textContent = `${tgtCnt} 模块 · ${sessCnt} 会话 · ${snapCnt} 快照`;
    } else {
      if (topLbl) topLbl.textContent = "项目管理";
      if (railName) railName.textContent = "未选择项目";
      if (railMeta) railMeta.textContent = "0 模块 · 0 会话 · 0 快照";
    }
    const cntEl = $("lbl-ai-sess-cnt");
    if (cntEl) cntEl.textContent = String((state.sessions || []).length);
    const tgtCntEl = $("lbl-ai-tgt-cnt");
    if (tgtCntEl) tgtCntEl.textContent = String((state.targets || []).length);
  }

  function updateSessionHeaderUi() {
    const el = $("lbl-ai-session-title");
    if (el) {
      el.textContent = state.activeSessionTitle || "新会话";
      el.title = state.activeSessionTitle || "新会话";
    }
    const hasSess = Boolean(state.activeSessionId);
    const btnRen = $("btn-ai-rename-session");
    const btnFork = $("btn-ai-fork-session");
    if (btnRen) btnRen.disabled = !hasSess;
    if (btnFork) btnFork.disabled = !hasSess;
  }

  async function loadProjectsList() {
    try {
      const res = await apiFetch("/api/projects");
      state.projects = res.projects || [];
      if (res.workspace_dir) state.workspaceDir = res.workspace_dir;
      if (!state.activeProjectId && res.active_project_id) {
        state.activeProjectId = res.active_project_id;
      }
      state.activeProject = state.projects.find((p) => p.id === state.activeProjectId) || null;
      syncProjectIndicators();
      return res;
    } catch (err) {
      appendLog(`加载项目列表失败: ${err.message}`);
      return null;
    }
  }

  async function refreshActiveProjectMetaQuiet() {
    if (!state.activeProjectId) return;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}`);
      if (res.project && res.project.id === state.activeProjectId) {
        state.activeProject = res.project;
        const idx = state.projects.findIndex((p) => p.id === res.project.id);
        if (idx >= 0) state.projects[idx] = res.project;
        else state.projects.unshift(res.project);
        syncProjectIndicators();
      }
    } catch (_e) {}
  }

  function clearVolatileTabDatasets() {
    if (state.cfgController && typeof state.cfgController.destroy === "function") {
      state.cfgController.destroy();
      state.cfgController = null;
    }
    state.mechanismsData = null;
    state.triageData = null;
    state.triageFnPage = 1;
    state.xrefsData = null;
    state.xrefsPage = 1;
    state.vmtData = null;
    state.sweepData = null;
    state.diffData = null;
    state.diffPage = 1;
    state.correlateData = null;
    state.decompData = null;
    state.decompSelectedIdx = 0;
    state.diagData = null;
    state.moduleProfile = null;
    state.disasmHistory = [];
    state.lastNativeDisasmText = "";
    state.lastNativeDisasmObj = null;
    state.lastAutoOutDir = "";
    state.lastAiContextMarkdown = "";
    state.lastSummaryMarkdown = "";
    state.lastDevirtPePath = "";
    state.aiContextData = null;

    ["badge-triage", "badge-xrefs", "badge-diff", "badge-decomp", "badge-diag"].forEach((id) => {
      const b = $(id);
      if (b) b.textContent = "-";
    });
    const tdPanel = $("triage-disasm-panel");
    if (tdPanel) tdPanel.classList.add("hidden");
    renderVmt();
    renderSweepCallsites();
    renderCorrelate();
    renderDriverCard();
  }

  function hydrateProjectSnapshots(proj) {
    const snaps = (proj && proj.snapshots) || {};
    state.targets = Array.isArray(proj.targets) ? proj.targets.slice() : [];
    state.activeTargetId = proj.active_target_id || (state.targets[0] && state.targets[0].id) || "";
    state.selectedTargetIds = new Set();
    const discBox = $("tgt-discover-box");
    if (discBox) discBox.classList.add("hidden");
    state.lastAutoOutDir = proj.auto_out_dir || "";
    state.aiExploredFuncs = Array.isArray(proj.explored_functions) ? proj.explored_functions.slice() : [];
    state.projectNotes = proj.notes_markdown || "";
    state.projectBookmarks = Array.isArray(proj.bookmarks) ? proj.bookmarks.slice() : [];
    renderProjectNotesAndBookmarks();
    renderTargetsUi();

    // Restore AI sidebar preferences (auto-enabling newly added vmt/correlate/project_targets sources on legacy projects)
    const aiSet = proj.ai_settings || {};
    state.aiContextMode = aiSet.context_mode === "inline" ? "inline" : "reference";
    state.aiSourceModes = aiSet.source_modes && typeof aiSet.source_modes === "object" ? Object.assign({}, aiSet.source_modes) : {};
    if ($("sel-ai-ctx-mode")) {
      $("sel-ai-ctx-mode").value = state.aiContextMode;
    }
    if (aiSet.budget && $("sel-ai-budget")) {
      $("sel-ai-budget").value = String(aiSet.budget);
    }
    if (typeof aiSet.enable_tools === "boolean" && $("chk-ai-agent-tools")) {
      $("chk-ai-agent-tools").checked = aiSet.enable_tools;
    }
    state.aiExecutionMode = aiSet.execution_mode ? normalizeExecMode(aiSet.execution_mode) : "read_only";
    syncExecModeUi();
    if ($("inp-ai-outdir")) {
      $("inp-ai-outdir").value = aiSet.explicit_out_dir || proj.auto_out_dir || "";
    }
    if (Array.isArray(aiSet.sections) && aiSet.sections.length) {
      const selSet = new Set(aiSet.sections);
      const isLegacyNoVmt = !selSet.has("vmt") && !selSet.has("correlate") && aiSet.sections_v2 !== true;
      const isLegacyNoTgt = !selSet.has("project_targets") && aiSet.sections_v3 !== true;
      document.querySelectorAll(".chk-ai-sec").forEach((chk) => {
        if ((isLegacyNoVmt && (chk.value === "vmt" || chk.value === "correlate")) || (isLegacyNoTgt && chk.value === "project_targets")) {
          chk.checked = true;
        } else {
          chk.checked = selSet.has(chk.value);
        }
      });
    }
    applySnapshotsToTabs(snaps);
  }

  function applySnapshotsToTabs(snaps) {
    if (!snaps || typeof snaps !== "object") return;
    if (snaps.module_profile) {
      state.moduleProfile = snaps.module_profile;
    } else {
      state.moduleProfile = null;
    }
    renderDriverCard();

    if (snaps.auto_docs) {
      state.lastAiContextMarkdown = snaps.auto_docs.ai_context_markdown || "";
      state.lastSummaryMarkdown = snaps.auto_docs.summary_markdown || "";
      if (snaps.auto_docs.out_dir && !state.lastAutoOutDir) {
        state.lastAutoOutDir = snaps.auto_docs.out_dir;
      }
      if (state.lastAiContextMarkdown && $("btn-copy-ai-context")) {
        $("btn-copy-ai-context").classList.remove("hidden");
      }
    }

    if (snaps.mechanisms) {
      state.mechanismsData = snaps.mechanisms.mechanisms || snaps.mechanisms;
      try {
        renderMechanismsResult(snaps.mechanisms);
      } catch (_e) {}
    }
    if (snaps.triage) {
      state.triageData = snaps.triage;
      state.triageFnPage = 1;
      try {
        renderTriage();
      } catch (_e) {}
    }
    if (snaps.xrefs) {
      state.xrefsData = snaps.xrefs;
      state.xrefsPage = 1;
      if ($("inp-xrefs-query") && typeof snaps.xrefs._ui_query === "string") {
        $("inp-xrefs-query").value = snaps.xrefs._ui_query;
      }
      $("badge-xrefs").textContent = String((snaps.xrefs.api_xrefs || []).length);
      try {
        renderXrefs();
      } catch (_e) {}
    }
    if (snaps.vmt) {
      state.vmtData = snaps.vmt;
      if ($("inp-vmt-table") && typeof snaps.vmt._ui_table_rva === "string") {
        $("inp-vmt-table").value = snaps.vmt._ui_table_rva;
      }
      if ($("inp-vmt-compare") && typeof snaps.vmt._ui_compare_table_rva === "string") {
        $("inp-vmt-compare").value = snaps.vmt._ui_compare_table_rva;
      }
      if ($("inp-vmt-slot") && typeof snaps.vmt._ui_slot_offset === "string") {
        $("inp-vmt-slot").value = snaps.vmt._ui_slot_offset;
      }
      try {
        renderVmt();
      } catch (_e) {}
    }
    if (snaps.diff) {
      state.diffData = snaps.diff;
      state.diffPage = 1;
      $("badge-diff").textContent = String(snaps.diff.total_new_strings_count || 0);
      try {
        renderDiff();
      } catch (_e) {}
    }
    if (snaps.correlate) {
      state.correlateData = snaps.correlate;
      if ($("inp-trace-path") && typeof snaps.correlate._ui_trace_input === "string") {
        $("inp-trace-path").value = snaps.correlate._ui_trace_input;
      }
      if ($("inp-cmp-trace-path") && typeof snaps.correlate._ui_compare_trace_input === "string") {
        $("inp-cmp-trace-path").value = snaps.correlate._ui_compare_trace_input;
      }
      if (!snaps.diff && $("badge-diff")) {
        const lcaCnt = (snaps.correlate.lca_decision_gates || []).length;
        if (lcaCnt > 0) $("badge-diff").textContent = `${lcaCnt} LCA`;
      }
      try {
        renderCorrelate();
      } catch (_e) {}
    }
    if (snaps.decompile) {
      state.decompData = snaps.decompile;
      state.decompSelectedIdx = 0;
      $("badge-decomp").textContent = String(snaps.decompile.decompiled_count || 0);
      try {
        renderDecompileView();
      } catch (_e) {}
    }
    if (snaps.diagnostics) {
      state.diagData = snaps.diagnostics;
      try {
        renderDiagnosticsView();
      } catch (_e) {}
    }
    if (Array.isArray(snaps.disasm_history) && snaps.disasm_history.length) {
      state.disasmHistory = snaps.disasm_history;
      state.lastNativeDisasmObj = snaps.disasm_history[0];
      state.lastNativeDisasmText = snaps.disasm_history[0].annotated_asm || "";
    }
  }

  async function openProjectForTarget(pePath, imgPath, inspectData) {
    flushProjectPatch();
    const pEpoch = ++state.projectEpoch;
    state.targetEpoch += 1;
    try {
      const res = await apiFetch("/api/projects/open-target", {
        method: "POST",
        body: JSON.stringify({
          pe_path: pePath,
          image_path: imgPath || null,
          lab_dir: state.labDir || null,
          minidump_path: state.minidumpPath || null,
          inspect_data: inspectData || null,
        }),
      });
      if (pEpoch !== state.projectEpoch) return;
      state.projects = res.projects || state.projects;
      const proj = res.project;
      if (!proj) return;
      state._hydratingProject = true;
      try {
        state.activeProjectId = proj.id;
        state.activeProject = proj;
        state.sessions = res.sessions || [];
        clearVolatileTabDatasets();
        hydrateProjectSnapshots(proj);
        syncProjectIndicators();
        renderSessionsSidebar(state.sessions, false);

        const targetSid = proj.active_session_id || (state.sessions[0] && state.sessions[0].id) || null;
        if (targetSid) {
          await selectSession(targetSid, true);
          if (pEpoch !== state.projectEpoch) return;
        } else {
          state.activeSessionId = null;
          state.activeSessionTitle = "新会话";
          state.aiMessages = [];
          updateSessionHeaderUi();
          renderAiChatFeed();
        }
        appendLog(
          res.created
            ? `📁 Auto-created project '${proj.name}' (${proj.id})`
            : `📁 Resumed existing project '${proj.name}' (${state.sessions.length} sessions, ${(proj.snapshot_kinds || []).length} snapshots)`
        );
      } finally {
        if (pEpoch === state.projectEpoch) {
          state._hydratingProject = false;
        }
      }
    } catch (err) {
      if (pEpoch === state.projectEpoch) {
        appendLog(`同步目标项目失败: ${err.message}`);
      }
    }
  }

  async function activateProject(projectId, opts) {
    const options = opts || {};
    if (state.aiStreaming) {
      if (!confirm("当前 AI 正在生成中，切换项目将停止本次生成。确定切换吗？")) return;
      await stopAiStream();
    }
    flushProjectPatch();
    const pEpoch = ++state.projectEpoch;
    state.targetEpoch += 1;
    state.streamEpoch += 1;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(projectId)}/activate`, {
        method: "POST",
        body: "{}",
      });
      if (pEpoch !== state.projectEpoch) return;
      const proj = res.project;
      if (!proj) return;

      state._hydratingProject = true;
      try {
        state.projects = res.projects || state.projects;
        state.activeProjectId = proj.id;
        state.activeProject = proj;
        state.sessions = res.sessions || [];
        clearVolatileTabDatasets();

        const activeTgt =
          (Array.isArray(proj.targets) && proj.targets.find((t) => t.id === proj.active_target_id)) ||
          (Array.isArray(proj.targets) && proj.targets[0]) ||
          null;
        state.pePath = (activeTgt && activeTgt.file_path) || proj.pe_path || "";
        state.imagePath = (activeTgt && activeTgt.image_path) || proj.image_path || "";
        state.labDir = (activeTgt && activeTgt.lab_dir) || proj.lab_dir || "";
        state.minidumpPath = (activeTgt && activeTgt.minidump_path) || proj.minidump_path || "";
        $("inp-pe-path").value = state.pePath;

        const targetExists = activeTgt ? Boolean(activeTgt.file_exists) : Boolean(proj.pe_exists);
        if (state.pePath && targetExists) {
          $("missing-pe-banner").classList.add("hidden");
          await inspectPe(state.pePath, state.imagePath, { skipProjectSync: true, silentError: true });
          if (pEpoch !== state.projectEpoch) return;
        } else if (state.pePath) {
          $("missing-pe-text").textContent = `⚠ 项目关联的 PE 文件不存在或已移动 (${state.pePath}) — 仍可完整查看历史快照、笔记与 AI 会话。`;
          $("missing-pe-banner").classList.remove("hidden");
        } else {
          $("missing-pe-banner").classList.add("hidden");
        }

        hydrateProjectSnapshots(proj);
        syncProjectIndicators();
        renderSessionsSidebar(state.sessions, false);

        const targetSid = options.targetSessionId || proj.active_session_id || (state.sessions[0] && state.sessions[0].id) || null;
        if (targetSid) {
          await selectSession(targetSid, true);
          if (pEpoch !== state.projectEpoch) return;
        } else {
          state.activeSessionId = null;
          state.activeSessionTitle = "新会话";
          state.aiMessages = [];
          updateSessionHeaderUi();
          renderAiChatFeed();
        }

        const wantTab = options.targetTab || proj.active_tab || "tab-overview";
        if (wantTab && document.getElementById(wantTab)) {
          switchTab(wantTab);
        }
        await refreshAiContext(false);
        if (pEpoch !== state.projectEpoch) return;
        appendLog(
          `📁 Activated project '${proj.name}' (${state.sessions.length} sessions, ${(proj.snapshot_kinds || []).length} snapshots restored)`
        );
      } finally {
        if (pEpoch === state.projectEpoch) {
          state._hydratingProject = false;
        }
      }
    } catch (err) {
      if (pEpoch === state.projectEpoch) {
        appendLog(`切换项目失败: ${err.message}`);
        alert(`打开项目失败: ${err.message}`);
      }
    }
  }

  /* ---------------- Project Manager Modal ---------------- */
  function setProjModalBanner(kind, text) {
    const box = $("proj-modal-banner");
    if (!text) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.className = `llm-test-banner ${kind}`;
    box.textContent = text;
  }

  function openProjectsModal() {
    setProjModalBanner("", "");
    $("modal-projects").classList.remove("hidden");
    loadProjectsList().then(async () => {
      $("lbl-workspace-path").textContent = `工作区目录: ${state.workspaceDir}`;
      const sel =
        state.projects.find((p) => p.id === state.activeProjectId) ||
        state.projects[0] ||
        null;
      state.projEditingId = sel ? sel.id : null;
      renderProjectsModalList();
      if (sel) {
        await loadProjectIntoModalEditor(sel.id);
      } else {
        handleCreateNewProjectForm();
      }
    });
  }

  function closeProjectsModal() {
    $("modal-projects").classList.add("hidden");
  }

  function renderProjectsModalList() {
    const host = $("proj-list-host");
    const q = ($("inp-proj-search").value || "").trim().toLowerCase();
    const pinnedOnly = Boolean($("chk-proj-pinned").checked);
    const items = (state.projects || []).filter((p) => {
      if (pinnedOnly && !p.pinned) return false;
      if (!q) return true;
      const hay = `${p.name} ${p.description} ${p.pe_path} ${(p.tags || []).join(" ")} ${p.vmp_summary}`.toLowerCase();
      return hay.includes(q);
    });

    if (!items.length) {
      host.innerHTML = '<div class="ai-sess-empty">暂无匹配项目。点击「➕ 新建项目」或在顶栏载入任意 PE 自动创建。</div>';
      return;
    }

    host.innerHTML = items
      .map((p) => {
        const isAct = p.id === state.activeProjectId;
        const isSel = p.id === state.projEditingId;
        const snapCnt = (p.snapshot_kinds || []).length;
        const missBadge = p.pe_path && !p.pe_exists ? '<span class="pill pill-amber" style="font-size:9.5px; padding:0 4px;">PE缺失</span>' : "";
        return `
          <div class="llm-profile-item ${isSel ? "selected" : ""}" data-proj-id="${esc(p.id)}">
            <div style="display:flex; align-items:center; justify-content:space-between; gap:5px;">
              <span style="font-weight:700; color:#f8fafc; font-size:12px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                ${p.pinned ? "📌 " : ""}${esc(p.name)}
              </span>
              <div style="display:flex; gap:3px; flex-shrink:0;">
                ${isAct ? '<span class="pill pill-emerald" style="font-size:9.5px; padding:0 5px;">当前</span>' : ""}
                ${missBadge}
              </div>
            </div>
            <div class="mono" style="font-size:10.5px; color:var(--text-secondary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(p.pe_path || "")}">
              ${esc(p.arch ? `[${p.arch}] ` : "")}${esc(p.pe_path ? p.pe_path.split(/[\\/]/).pop() : "(未绑定 PE)")} · ${p.session_count || 0}会话 · ${snapCnt}快照
            </div>
            <div class="mono" style="font-size:10px; color:var(--text-muted);">更新于 ${esc(fmtRelTime(p.updated_at))}</div>
          </div>`;
      })
      .join("");

    host.querySelectorAll("[data-proj-id]").forEach((card) => {
      card.addEventListener("click", async () => {
        const pid = card.getAttribute("data-proj-id");
        state.projEditingId = pid;
        setProjModalBanner("", "");
        renderProjectsModalList();
        await loadProjectIntoModalEditor(pid);
      });
    });
  }

  async function loadProjectIntoModalEditor(pid) {
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(pid)}`);
      if (!res.project) return;
      state.projModalSessions = res.sessions || [];
      fillProjectForm(res.project, state.projModalSessions);
    } catch (err) {
      setProjModalBanner("err", `加载项目详情失败: ${err.message}`);
    }
  }

  function fillProjectForm(p, sessions) {
    state.projEditingId = p ? p.id : null;
    $("inp-proj-name").value = (p && p.name) || "";
    $("inp-proj-tags").value = p && Array.isArray(p.tags) ? p.tags.join(", ") : "";
    $("chk-proj-form-pinned").checked = Boolean(p && p.pinned);
    $("inp-proj-desc").value = (p && p.description) || "";
    $("inp-proj-pe").value = (p && p.pe_path) || "";
    $("inp-proj-image").value = (p && p.image_path) || "";
    $("inp-proj-outdir").value = (p && p.auto_out_dir) || "";

    const tgtPrev = $("proj-targets-preview");
    if (tgtPrev) {
      const tList = (p && Array.isArray(p.targets) && p.targets) || [];
      if (!tList.length) {
        tgtPrev.innerHTML = '<span style="font-size:11px; color:var(--text-muted);">暂无附加模块（点击「📂 添加驱动/模块」或打开工程后在「🧩 模块」面板一键扫描）</span>';
      } else {
        tgtPrev.innerHTML = tList
          .map((t) => {
            const roleTxt = t.is_primary ? "★ 主" : (t.role === "driver" ? "SYS" : (t.role === "attachment" ? "资料" : (t.pe_kind || t.role)));
            const rc = t.is_primary ? "primary" : (t.role || "dll");
            const ds = t.driver_summary || {};
            const ioTag = Array.isArray(ds.matched_ioctls) && ds.matched_ioctls.length ? ` · IOCTL×${ds.matched_ioctls.length}` : "";
            return `<span class="pill mono" style="font-size:10.5px; display:inline-flex; align-items:center; gap:4px;"><span class="tgt-role-pill tgt-role-${esc(rc)}">${esc(roleTxt)}</span>${esc(t.label)}${esc(ioTag)}</span>`;
          })
          .join("");
      }
    }

    const snapBox = $("proj-snapshots-box");
    const smeta = (p && p.snapshots_meta) || {};
    const kinds = Object.keys(smeta);
    if (!kinds.length) {
      snapBox.innerHTML = '<span style="font-size:11px; color:var(--text-muted);">暂无已存快照（在各 Tab 运行分析后自动压缩落盘）</span>';
    } else {
      snapBox.innerHTML = kinds
        .map((k) => {
          const info = smeta[k] || {};
          const sz = info.size_bytes ? ` ${fmtBytes(info.size_bytes)}` : "";
          const sm = info.summary ? ` · ${info.summary}` : "";
          return `<span class="pill pill-cyan mono" style="font-size:10.5px;">${esc(k)}${esc(sz)}${esc(sm)} <button type="button" class="ai-sess-icon-btn btn-del-snap" data-snap-kind="${esc(k)}" title="清除该快照">×</button></span>`;
        })
        .join("");
      snapBox.querySelectorAll(".btn-del-snap").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const kind = btn.getAttribute("data-snap-kind");
          if (!state.projEditingId) return;
          await apiFetch(`/api/projects/${encodeURIComponent(state.projEditingId)}/snapshots/${encodeURIComponent(kind)}/delete`, {
            method: "POST",
            body: "{}",
          });
          await loadProjectsList();
          await loadProjectIntoModalEditor(state.projEditingId);
          renderProjectsModalList();
        });
      });
    }

    const sessHost = $("proj-sessions-preview");
    const sList = sessions || [];
    if (!sList.length) {
      sessHost.innerHTML = '<div style="font-size:11px; color:var(--text-muted);">该项目尚无 AI 历史会话</div>';
    } else {
      sessHost.innerHTML = sList
        .slice(0, 12)
        .map(
          (s) => `
          <div class="proj-sess-preview-row" data-jump-sid="${esc(s.id)}">
            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#f8fafc;">${s.pinned ? "📌 " : "💬 "}${esc(s.title)}</span>
            <span class="mono" style="font-size:10.5px; color:var(--text-secondary); flex-shrink:0;">${s.message_count || 0}消息 · ${s.tool_calls_total || 0}工具 · ${esc(fmtRelTime(s.updated_at))}</span>
          </div>`
        )
        .join("");
      sessHost.querySelectorAll("[data-jump-sid]").forEach((row) => {
        row.addEventListener("click", async () => {
          const sid = row.getAttribute("data-jump-sid");
          const pid = state.projEditingId;
          closeProjectsModal();
          if (pid) {
            await activateProject(pid, { targetSessionId: sid, targetTab: "tab-ai-chat" });
          }
        });
      });
    }

    $("btn-proj-delete").disabled = !state.projEditingId;
    $("btn-proj-export").disabled = !state.projEditingId;
    $("btn-proj-open").textContent = state.projEditingId ? "🚀 切换并打开此项目" : "🚀 创建并打开项目";
  }

  function handleCreateNewProjectForm() {
    state.projEditingId = null;
    fillProjectForm(
      {
        id: null,
        name: "",
        tags: [],
        pinned: false,
        description: "",
        pe_path: state.pePath || "",
        image_path: state.imagePath || "",
        auto_out_dir: state.lastAutoOutDir || "",
        snapshots_meta: {},
      },
      []
    );
    renderProjectsModalList();
    setProjModalBanner("info", "正在创建新项目：填写项目名称与目标 PE（可为同一 PE 创建不同专题项目），点击右下角「创建并打开项目」。");
    $("inp-proj-name").focus();
  }

  async function handleSaveProjectForm(andOpen) {
    const name = ($("inp-proj-name").value || "").trim();
    const pe = ($("inp-proj-pe").value || "").trim();
    const img = ($("inp-proj-image").value || "").trim();
    const outDir = ($("inp-proj-outdir").value || "").trim();
    const desc = ($("inp-proj-desc").value || "").trim();
    const tags = ($("inp-proj-tags").value || "")
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const pinned = Boolean($("chk-proj-form-pinned").checked);

    try {
      let pid = state.projEditingId;
      if (!pid) {
        const res = await apiFetch("/api/projects", {
          method: "POST",
          body: JSON.stringify({
            name: name || (pe ? pe.split(/[\\/]/).pop() : "新逆向项目"),
            pe_path: pe,
            image_path: img,
            auto_out_dir: outDir,
            description: desc,
            tags,
            set_active: Boolean(andOpen),
          }),
        });
        state.projects = res.projects || state.projects;
        pid = res.project.id;
        state.projEditingId = pid;
        if (pinned) {
          await apiFetch(`/api/projects/${encodeURIComponent(pid)}/update`, {
            method: "POST",
            body: JSON.stringify({ pinned: true }),
          });
        }
      } else {
        await apiFetch(`/api/projects/${encodeURIComponent(pid)}/update`, {
          method: "POST",
          body: JSON.stringify({
            name: name || "未命名项目",
            pe_path: pe,
            image_path: img,
            auto_out_dir: outDir,
            description: desc,
            tags,
            pinned,
          }),
        });
      }
      await loadProjectsList();
      renderProjectsModalList();
      if (andOpen && pid) {
        closeProjectsModal();
        await activateProject(pid);
      } else if (pid) {
        await loadProjectIntoModalEditor(pid);
        setProjModalBanner("ok", "✔ 项目信息已保存。");
      }
    } catch (err) {
      setProjModalBanner("err", `保存项目失败: ${err.message}`);
    }
  }

  async function handleDeleteSelectedProject() {
    const pid = state.projEditingId;
    if (!pid) return;
    const target = state.projects.find((p) => p.id === pid);
    if (!confirm(`确定永久删除项目「${(target && target.name) || pid}」及其全部快照和历史会话？此操作不可撤销。`)) {
      return;
    }
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(pid)}/delete`, {
        method: "POST",
        body: "{}",
      });
      state.projects = res.projects || [];
      const wasActive = state.activeProjectId === pid;
      if (wasActive) {
        state.activeProjectId = res.active_project_id || null;
        state.activeProject = state.projects.find((p) => p.id === state.activeProjectId) || null;
        if (state.activeProjectId) {
          await activateProject(state.activeProjectId);
        } else {
          clearVolatileTabDatasets();
          state.sessions = [];
          state.activeSessionId = null;
          state.aiMessages = [];
          renderAiChatFeed();
          syncProjectIndicators();
        }
      }
      const nextEdit = state.projects[0] || null;
      state.projEditingId = nextEdit ? nextEdit.id : null;
      renderProjectsModalList();
      if (nextEdit) {
        await loadProjectIntoModalEditor(nextEdit.id);
      } else {
        handleCreateNewProjectForm();
      }
      setProjModalBanner("info", "已删除项目。");
    } catch (err) {
      setProjModalBanner("err", `删除失败: ${err.message}`);
    }
  }

  async function handleExportSelectedProject() {
    const pid = state.projEditingId;
    if (!pid) return;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(pid)}/export`);
      const bundle = res.bundle || res;
      const pname = ((bundle.project && bundle.project.name) || pid).replace(/[^a-zA-Z0-9._\-\u4e00-\u9fa5]/g, "_");
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vmplens_project_${pname}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setProjModalBanner("ok", "✔ 已导出零密钥便携项目包（含项目笔记、书签与全部历史会话）。");
    } catch (err) {
      setProjModalBanner("err", `导出失败: ${err.message}`);
    }
  }

  async function handleImportProjectFile(file) {
    try {
      const rawText = await file.text();
      const parsed = JSON.parse(rawText);
      const res = await apiFetch("/api/projects/import", {
        method: "POST",
        body: JSON.stringify({ bundle: parsed, set_active: true }),
      });
      state.projects = res.projects || [];
      const newP = res.project;
      if (newP) {
        closeProjectsModal();
        await activateProject(newP.id);
        appendLog(`📤 Imported project '${newP.name}' (${res.imported_sessions || 0} sessions)`);
      }
    } catch (err) {
      setProjModalBanner("err", `导入项目包失败: ${err.message}`);
    }
  }

  /* ---------------- AI Sidebar: 3 Subtabs, Multi-Session & Notes/Bookmarks ---------------- */
  function switchAiSideTab(tabKey) {
    state.aiSideTab = tabKey || "sessions";
    document.querySelectorAll("#ai-side-tabs .ai-side-tab").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-ai-side") === state.aiSideTab);
    });
    ["sessions", "targets", "context", "notes"].forEach((k) => {
      const panel = $(`ai-side-${k}`);
      if (panel) panel.classList.toggle("active", k === state.aiSideTab);
    });
    if (state.aiSideTab === "targets") {
      renderTargetsUi();
      if (state.activeProjectId && (!state.targets || !state.targets.length)) {
        refreshProjectTargetsList();
      }
    }
    if (state.aiSideTab === "context") {
      refreshAiContext(false);
    }
  }

  async function loadProjectSessions(projectId, query) {
    if (!projectId) {
      state.sessions = [];
      renderSessionsSidebar([], false);
      syncProjectIndicators();
      return;
    }
    try {
      const qPart = query ? `?q=${encodeURIComponent(query)}` : "";
      const res = await apiFetch(`/api/projects/${encodeURIComponent(projectId)}/sessions${qPart}`);
      state.sessions = res.sessions || [];
      renderSessionsSidebar(state.sessions, false);
      syncProjectIndicators();
    } catch (err) {
      appendLog(`读取会话列表失败: ${err.message}`);
    }
  }

  async function handleSessionSearchInput() {
    const q = ($("inp-ai-sess-search").value || "").trim();
    const isGlobal = Boolean($("chk-sess-global-search").checked);
    if (!q) {
      await loadProjectSessions(state.activeProjectId);
      return;
    }
    try {
      const pidParam = !isGlobal && state.activeProjectId ? `&project_id=${encodeURIComponent(state.activeProjectId)}` : "";
      const res = await apiFetch(`/api/sessions/search?q=${encodeURIComponent(q)}${pidParam}&limit=40`);
      renderSessionsSidebar(res.hits || [], true);
    } catch (err) {
      appendLog(`搜索会话失败: ${err.message}`);
    }
  }

  function renderSessionsSidebar(items, isSearchHits) {
    const host = $("ai-session-list");
    if (!host) return;
    if (!items || !items.length) {
      host.innerHTML = isSearchHits
        ? '<div class="ai-sess-empty">未搜索到匹配的历史会话或消息内容</div>'
        : '<div class="ai-sess-empty">尚无历史会话。发送提问或点击「➕ 新建会话」将自动持久记录。</div>';
      return;
    }

    if (isSearchHits) {
      host.innerHTML = items
        .map(
          (h) => `
          <div class="ai-sess-card ${h.session_id === state.activeSessionId ? "active" : ""}" data-hit-sid="${esc(h.session_id)}" data-hit-pid="${esc(h.project_id)}">
            <div class="ai-sess-card-head">
              <span class="ai-sess-card-title">${esc(h.session_title)}</span>
              <span class="pill pill-cyan mono" style="font-size:9.5px; padding:0 4px;">${esc(h.match_field)}</span>
            </div>
            <div class="ai-sess-card-excerpt">${esc(h.snippet)}</div>
            <div class="ai-sess-card-meta mono">
              <span>📁 ${esc(h.project_name)}</span>
              <span>${esc(fmtRelTime(h.updated_at))}</span>
            </div>
          </div>`
        )
        .join("");
      host.querySelectorAll("[data-hit-sid]").forEach((el) => {
        el.addEventListener("click", async () => {
          const sid = el.getAttribute("data-hit-sid");
          const pid = el.getAttribute("data-hit-pid");
          if (pid && pid !== state.activeProjectId) {
            await activateProject(pid, { targetSessionId: sid, targetTab: "tab-ai-chat" });
          } else {
            await selectSession(sid);
          }
        });
      });
      return;
    }

    host.innerHTML = items
      .map(
        (s) => `
        <div class="ai-sess-card ${s.id === state.activeSessionId ? "active" : ""}" data-sid="${esc(s.id)}">
          <div class="ai-sess-card-head">
            <span class="ai-sess-card-title" title="${esc(s.title)}">${s.pinned ? "📌 " : ""}${esc(s.title)}</span>
            <div class="ai-sess-card-actions">
              <button type="button" class="ai-sess-icon-btn btn-sess-pin" data-sid="${esc(s.id)}" data-pinned="${s.pinned ? 1 : 0}" title="${s.pinned ? "取消置顶" : "置顶会话"}">📌</button>
              <button type="button" class="ai-sess-icon-btn btn-sess-ren" data-sid="${esc(s.id)}" title="重命名">✏️</button>
              <button type="button" class="ai-sess-icon-btn btn-sess-fork" data-sid="${esc(s.id)}" title="分支复制新会话">🌿</button>
              <button type="button" class="ai-sess-icon-btn btn-sess-del" data-sid="${esc(s.id)}" title="删除会话">🗑️</button>
            </div>
          </div>
          ${s.summary_excerpt ? `<div class="ai-sess-card-excerpt">${esc(s.summary_excerpt)}</div>` : ""}
          <div class="ai-sess-card-meta mono">
            <span>${s.message_count || 0}消息 · ${s.tool_calls_total || 0}工具</span>
            <span>${esc(fmtRelTime(s.updated_at))}</span>
          </div>
        </div>`
      )
      .join("");

    host.querySelectorAll(".ai-sess-card").forEach((card) => {
      card.addEventListener("click", (ev) => {
        if (ev.target && ev.target.closest(".ai-sess-icon-btn")) return;
        const sid = card.getAttribute("data-sid");
        if (sid) selectSession(sid);
      });
    });
    host.querySelectorAll(".btn-sess-pin").forEach((b) => {
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        handleTogglePinSession(b.getAttribute("data-sid"), b.getAttribute("data-pinned") === "1");
      });
    });
    host.querySelectorAll(".btn-sess-ren").forEach((b) => {
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const sid = b.getAttribute("data-sid");
        const found = state.sessions.find((x) => x.id === sid);
        handleRenameSession(sid, (found && found.title) || "");
      });
    });
    host.querySelectorAll(".btn-sess-fork").forEach((b) => {
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        handleForkSession(b.getAttribute("data-sid"));
      });
    });
    host.querySelectorAll(".btn-sess-del").forEach((b) => {
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        handleDeleteSession(b.getAttribute("data-sid"));
      });
    });
  }

  async function selectSession(sessionId, quiet) {
    if (!sessionId) return;
    if (state.aiStreaming && !quiet) {
      if (!confirm("当前 AI 正在生成中，切换会话将停止生成。确定切换吗？")) return;
      await stopAiStream();
    }
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
      const sess = res.session;
      if (!sess) return;
      state.activeSessionId = sess.id;
      state.activeSessionTitle = sess.title || "新会话";
      state.aiMessages = (sess.messages || []).map((m) => ({
        id: m.id,
        role: m.role,
        content: m.content || "",
        thinking: m.thinking || "",
        tools: Array.isArray(m.tools) ? m.tools : [],
        meta: m.meta || {},
        error: m.error || "",
        streaming: false,
      }));
      // Merge session explored functions with project ledger
      if (Array.isArray(sess.explored_functions) && sess.explored_functions.length) {
        const byRva = new Map();
        (state.aiExploredFuncs || []).forEach((f) => f && f.function_rva && byRva.set(f.function_rva, f));
        sess.explored_functions.forEach((f) => f && f.function_rva && byRva.set(f.function_rva, f));
        state.aiExploredFuncs = Array.from(byRva.values()).slice(-40);
      }
      state.aiUserPinnedBottom = true;
      updateSessionHeaderUi();
      renderSessionsSidebar(state.sessions, false);
      renderAiChatFeed();
      // Mark active on server silently
      if (!quiet) {
        apiFetch(`/api/sessions/${encodeURIComponent(sess.id)}/update`, {
          method: "POST",
          body: JSON.stringify({ set_active: true }),
        }).catch(() => {});
      }
    } catch (err) {
      appendLog(`加载会话失败: ${err.message}`);
    }
  }

  async function handleNewSession() {
    if (state.aiStreaming) await stopAiStream();
    if (!state.activeProjectId) {
      clearAiChat();
      return;
    }
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/sessions`, {
        method: "POST",
        body: JSON.stringify({ title: "新会话", set_active: true }),
      });
      state.sessions = res.sessions || state.sessions;
      state.activeSessionId = res.session ? res.session.id : null;
      state.activeSessionTitle = (res.session && res.session.title) || "新会话";
      state.aiMessages = [];
      state.aiUserPinnedBottom = true;
      updateSessionHeaderUi();
      renderSessionsSidebar(state.sessions, false);
      renderAiChatFeed();
      syncProjectIndicators();
      $("inp-ai-prompt").focus();
    } catch (err) {
      appendLog(`新建会话失败: ${err.message}`);
    }
  }

  async function handleRenameSession(sid, curTitle) {
    if (!sid) return;
    const nextTitle = prompt("输入新的会话标题：", curTitle || "");
    if (nextTitle === null || !nextTitle.trim()) return;
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/update`, {
        method: "POST",
        body: JSON.stringify({ title: nextTitle.trim() }),
      });
      state.sessions = res.sessions || state.sessions;
      if (sid === state.activeSessionId) {
        state.activeSessionTitle = nextTitle.trim();
        updateSessionHeaderUi();
      }
      renderSessionsSidebar(state.sessions, false);
    } catch (err) {
      alert(`重命名失败: ${err.message}`);
    }
  }

  async function handleTogglePinSession(sid, curPinned) {
    if (!sid) return;
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/update`, {
        method: "POST",
        body: JSON.stringify({ pinned: !curPinned }),
      });
      state.sessions = res.sessions || state.sessions;
      renderSessionsSidebar(state.sessions, false);
    } catch (err) {
      appendLog(`置顶会话失败: ${err.message}`);
    }
  }

  async function handleForkSession(sid, upToMessageId) {
    if (!sid) return;
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/fork`, {
        method: "POST",
        body: JSON.stringify({ up_to_message_id: upToMessageId || null }),
      });
      state.sessions = res.sessions || state.sessions;
      if (res.session) {
        await selectSession(res.session.id, true);
        appendLog(`🌿 Forked session -> '${res.session.title}'`);
      }
      syncProjectIndicators();
    } catch (err) {
      alert(`分支会话失败: ${err.message}`);
    }
  }

  async function handleDeleteSession(sid) {
    if (!sid) return;
    if (!confirm("确定删除此会话及其全部消息记录？")) return;
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/delete`, {
        method: "POST",
        body: "{}",
      });
      state.sessions = res.sessions || [];
      if (state.activeSessionId === sid) {
        if (res.next_session_id) {
          await selectSession(res.next_session_id, true);
        } else {
          state.activeSessionId = null;
          state.activeSessionTitle = "新会话";
          state.aiMessages = [];
          updateSessionHeaderUi();
          renderAiChatFeed();
        }
      }
      renderSessionsSidebar(state.sessions, false);
      syncProjectIndicators();
      refreshActiveProjectMetaQuiet();
    } catch (err) {
      alert(`删除会话失败: ${err.message}`);
    }
  }

  async function handleDeleteMessageFrom(messageId) {
    if (!state.activeSessionId || !messageId) return;
    if (!confirm("删除此条回复及后续对话，并将对应的提问内容放回输入栏以便修改重发？")) return;

    // Local fallback: find the corresponding user prompt immediately preceding this reply
    let fallbackPrompt = "";
    const msgIdx = state.aiMessages.findIndex((m) => m && m.id === messageId);
    if (msgIdx >= 0) {
      const targetMsg = state.aiMessages[msgIdx];
      if (targetMsg.role === "user") {
        fallbackPrompt = String(targetMsg.content || "");
      } else if (msgIdx > 0 && state.aiMessages[msgIdx - 1] && state.aiMessages[msgIdx - 1].role === "user") {
        fallbackPrompt = String(state.aiMessages[msgIdx - 1].content || "");
      }
    }

    try {
      const res = await apiFetch(
        `/api/sessions/${encodeURIComponent(state.activeSessionId)}/messages/${encodeURIComponent(messageId)}/delete`,
        {
          method: "POST",
          body: JSON.stringify({ truncate_after: true, include_paired_user: true }),
        }
      );
      if (res.session) {
        await selectSession(res.session.id, true);
        loadProjectSessions(state.activeProjectId);
      }
      const restored = String(res.restored_prompt || fallbackPrompt || "");
      const inp = $("inp-ai-prompt");
      if (inp && restored) {
        inp.value = restored;
        inp.focus();
        try {
          inp.setSelectionRange(restored.length, restored.length);
        } catch (_) {}
        inp.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    } catch (err) {
      alert(`删除消息失败: ${err.message}`);
    }
  }

  /* ---------------- Project Notes & Address Bookmarks ---------------- */
  function renderProjectNotesAndBookmarks() {
    const ta = $("inp-project-notes");
    if (ta && ta.value !== (state.projectNotes || "")) {
      ta.value = state.projectNotes || "";
    }
    const host = $("project-bookmarks-list");
    if (!host) return;
    const bms = state.projectBookmarks || [];
    if (!bms.length) {
      host.innerHTML = '<div class="ai-sess-empty">尚无地址书签</div>';
      return;
    }
    host.innerHTML = bms
      .map(
        (b) => `
        <div class="ai-bm-item">
          <div style="min-width:0; flex:1;">
            <span class="addr-pill" data-addr="${esc(b.rva)}">${esc(b.rva)}</span>
            <span style="color:#f8fafc; font-weight:600; margin-left:4px;">${esc(b.label)}</span>
            ${b.note ? `<div style="color:var(--text-secondary); font-size:10.5px;">${esc(b.note)}</div>` : ""}
          </div>
          <button type="button" class="ai-sess-icon-btn btn-del-bm" data-bm-rva="${esc(b.rva)}" title="删除书签">×</button>
        </div>`
      )
      .join("");
    wireAiMessageInteractions(host);
    host.querySelectorAll(".btn-del-bm").forEach((btn) => {
      btn.addEventListener("click", () => handleDeleteBookmark(btn.getAttribute("data-bm-rva")));
    });
  }

  async function saveProjectNotesNow(quiet) {
    if (!state.activeProjectId) return;
    const st = $("lbl-notes-save-status");
    if (st) st.textContent = "保存中...";
    try {
      await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/update`, {
        method: "POST",
        body: JSON.stringify({ notes_markdown: state.projectNotes || "" }),
      });
      if (st) st.textContent = "✔ 已保存";
      if (!quiet) refreshAiContext(false);
    } catch (err) {
      if (st) st.textContent = "保存失败";
      if (!quiet) appendLog(`保存项目笔记失败: ${err.message}`);
    }
  }

  async function appendMarkdownToProjectNotes(mdText, heading) {
    const clean = String(mdText || "").trim();
    if (!clean) return;
    const stamp = new Date().toLocaleString();
    const block = `\n\n### ${heading || "AI 结论"} (${stamp})\n${clean.slice(0, 4000)}`;
    state.projectNotes = (state.projectNotes || "").trim() ? (state.projectNotes + block) : block.trim();
    renderProjectNotesAndBookmarks();
    await saveProjectNotesNow(false);
    appendLog("📌 Pinned AI finding to project notes");
  }

  async function handleAddBookmark() {
    const rva = ($("inp-bm-rva").value || "").trim();
    const label = ($("inp-bm-label").value || "").trim();
    if (!rva) return;
    await quickBookmarkAddress(rva, label);
    $("inp-bm-rva").value = "";
    $("inp-bm-label").value = "";
  }

  async function quickBookmarkAddress(rva, presetLabel) {
    if (!state.activeProjectId) {
      alert("请先打开或创建一个项目后再收藏地址书签。");
      return;
    }
    const label = presetLabel !== undefined ? presetLabel : prompt(`为地址 ${rva} 添加语义书签标注：`, "");
    if (label === null) return;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/bookmarks`, {
        method: "POST",
        body: JSON.stringify({ action: "upsert", rva, label: label.trim() || `addr_${rva}` }),
      });
      state.projectBookmarks = res.bookmarks || [];
      renderProjectNotesAndBookmarks();
      refreshAiContext(false);
      appendLog(`🔖 Bookmarked ${rva} (${label.trim() || rva})`);
    } catch (err) {
      appendLog(`收藏书签失败: ${err.message}`);
    }
  }

  async function handleDeleteBookmark(rva) {
    if (!state.activeProjectId || !rva) return;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/bookmarks`, {
        method: "POST",
        body: JSON.stringify({ action: "delete", rva }),
      });
      state.projectBookmarks = res.bookmarks || [];
      renderProjectNotesAndBookmarks();
      refreshAiContext(false);
    } catch (err) {
      appendLog(`删除书签失败: ${err.message}`);
    }
  }

  /* =========================================================================
   * v1.13 Multi-Target Project Switcher, Kernel .sys Driver Inspector & Dependencies
   * ========================================================================= */
  function roleBadgeMeta(t) {
    if (t && t.is_primary) return { cls: "primary", text: "★ 主目标" };
    const r = String((t && t.role) || "dll").toLowerCase();
    if (r === "driver") return { cls: "driver", text: "🔧 SYS 驱动" };
    if (r === "dll") return { cls: "dll", text: "🧩 DLL" };
    if (r === "exe") return { cls: "exe", text: "⚙️ EXE" };
    return { cls: "attachment", text: "📎 资料" };
  }

  function getDiscoverCheckedCandidates() {
    const box = $("tgt-discover-box");
    if (!box || box.classList.contains("hidden")) return [];
    const picked = [];
    box.querySelectorAll(".chk-tgt-disc:checked").forEach((el) => {
      if (el.disabled) return;
      const c = (state.discoveredTargets || [])[Number(el.getAttribute("data-disc-idx"))];
      if (c && !c.already_added) picked.push(c);
    });
    return picked;
  }

  function updateTargetAnalyzeButtons() {
    const discPicked = getDiscoverCheckedCandidates().length;
    const targets = Array.isArray(state.targets) ? state.targets : [];
    const peTargets = targets.filter((t) => t.role !== "attachment" && t.pe_kind !== "FILE" && t.file_exists !== false);
    const validIds = new Set(peTargets.map((t) => t.id));
    if (!(state.selectedTargetIds instanceof Set)) state.selectedTargetIds = new Set();
    for (const id of Array.from(state.selectedTargetIds)) {
      if (!validIds.has(id)) state.selectedTargetIds.delete(id);
    }
    const cardPicked = state.selectedTargetIds.size;
    const totalPicked = discPicked + cardPicked;

    const topBtn = $("btn-tgt-analyze-all");
    if (topBtn) {
      topBtn.textContent = totalPicked > 0 ? `⚡ 分析所选 (${totalPicked})` : "⚡ 分析所选";
      topBtn.title =
        totalPicked > 0
          ? `将仅对当前勾选的 ${totalPicked} 个指定模块执行深度分析`
          : "请先在扫描候选或工程模块列表中勾选要分析的指定模块";
    }
    const impBtn = $("btn-tgt-disc-import");
    if (impBtn) {
      impBtn.textContent = `➕ 仅加入所选 (${discPicked})`;
      impBtn.disabled = discPicked === 0;
    }
    const impAnaBtn = $("btn-tgt-disc-import-analyze");
    if (impAnaBtn) {
      impAnaBtn.textContent = `⚡ 加入并分析 (${discPicked})`;
      impAnaBtn.disabled = discPicked === 0;
    }
    const selLbl = $("lbl-tgt-selected-cnt");
    if (selLbl) {
      selLbl.textContent = `已选 ${cardPicked}/${peTargets.length}`;
    }
  }

  function renderTargetsUi() {
    const targets = Array.isArray(state.targets) ? state.targets : [];
    const sel = $("sel-active-target");
    if (sel) {
      const peTargets = targets.filter((t) => t.role !== "attachment" && t.pe_kind !== "FILE");
      if (!peTargets.length) {
        sel.innerHTML = `<option value="">🎯 ${state.pePath ? esc(state.pePath.split(/[\\/]/).pop()) : "未载入目标"}</option>`;
      } else {
        sel.innerHTML = peTargets
          .map((t) => {
            const prefix = t.is_primary ? "★ " : (t.role === "driver" ? "🔧 " : (t.role === "dll" ? "🧩 " : "⚙️ "));
            const arch = t.arch ? ` [${t.arch}]` : "";
            const selected = t.id === state.activeTargetId ? " selected" : "";
            return `<option value="${esc(t.id)}"${selected}>${esc(prefix + t.label + arch)}</option>`;
          })
          .join("");
      }
    }
    const cntEl = $("lbl-ai-tgt-cnt");
    if (cntEl) cntEl.textContent = String(targets.length);

    const listEl = $("ai-target-list");
    if (!listEl) return;
    if (!state.activeProjectId) {
      listEl.innerHTML = '<div class="ai-sess-empty">请先载入或创建一个工程，然后在此添加附加 .sys 驱动 / .dll / .exe 或辅助资料。</div>';
      updateTargetAnalyzeButtons();
      return;
    }
    if (!targets.length) {
      listEl.innerHTML = '<div class="ai-sess-empty">暂无工程目标，点击上方「🔍 扫描依赖」或「📂 加 PE/驱动」快速添加。</div>';
      updateTargetAnalyzeButtons();
      return;
    }

    if (!(state.selectedTargetIds instanceof Set)) state.selectedTargetIds = new Set();
    const peTargetsAll = targets.filter((t) => t.role !== "attachment" && t.pe_kind !== "FILE" && t.file_exists !== false);
    const zeroRawTargets = peTargetsAll.filter((t) => {
      const ds0 = t.driver_summary && typeof t.driver_summary === "object" ? t.driver_summary : {};
      return !t.is_primary && t.role !== "driver" && Boolean(ds0.needs_runtime_dump && !t.image_path);
    });
    const batchLiveDumpChip = zeroRawTargets.length
      ? `<button type="button" id="btn-tgt-batch-live-dump" class="tgt-disc-chip" style="color:#6ee7b7; border-color:rgba(16,185,129,0.45);" title="自动查找运行中宿主进程，按模块名批量抓取零落盘 VMP DLL/EXE 的运行态内存 Dump 并自动绑定+深度分析（已勾选时仅抓所选）">🧲 批量抓Dump(${zeroRawTargets.length})</button>`
      : "";
    const selectBarHtml = peTargetsAll.length
      ? `<div id="tgt-select-bar" class="tgt-select-bar">
          <span id="lbl-tgt-selected-cnt" class="mono">已选 ${state.selectedTargetIds.size}/${peTargetsAll.length}</span>
          <div style="display:flex; gap:3px; flex-wrap:wrap;">
            ${batchLiveDumpChip}
            <button type="button" class="tgt-disc-chip" data-tgt-sel="unanalyzed" title="勾选所有尚未深度分析的附加模块">未分析</button>
            <button type="button" class="tgt-disc-chip" data-tgt-sel="drivers" title="仅勾选 .sys 内核驱动">仅驱动</button>
            <button type="button" class="tgt-disc-chip" data-tgt-sel="all" title="勾选全部非主目标模块">全选</button>
            <button type="button" class="tgt-disc-chip" data-tgt-sel="none" title="清空勾选">清空</button>
          </div>
        </div>`
      : "";

    listEl.innerHTML =
      selectBarHtml +
      targets
        .map((t) => {
          const rb = roleBadgeMeta(t);
          const isAct = t.id === state.activeTargetId;
          const isAtt = t.role === "attachment" || t.pe_kind === "FILE";
          const ds = t.driver_summary && typeof t.driver_summary === "object" ? t.driver_summary : {};
          const summ = ds.summary_line || t.vmp_summary || (t.arch ? `${t.pe_kind || "PE"} · ${t.arch}` : "");
          const matchedIoctls = Array.isArray(ds.matched_ioctls) ? ds.matched_ioctls : [];
          const ioctlBadges = matchedIoctls.length
            ? `<div style="display:flex; gap:4px; flex-wrap:wrap; margin-top:2px;">` +
              matchedIoctls
                .slice(0, 4)
                .map((c) => `<span class="pill pill-amber mono" style="font-size:9.5px; padding:1px 5px;">🔗 ${esc(c)}</span>`)
                .join("") +
              (matchedIoctls.length > 4 ? `<span class="mono" style="font-size:9.5px; color:#fcd34d;">+${matchedIoctls.length - 4}</span>` : "") +
              `</div>`
            : "";
          const devLink = (Array.isArray(ds.symbolic_links) && ds.symbolic_links[0]) || (Array.isArray(ds.device_names) && ds.device_names[0]) || "";
          const snapKinds = Array.isArray(t.snapshot_kinds) ? t.snapshot_kinds : [];
          const snapCnt = snapKinds.length;
          const needsDump = Boolean(ds.needs_runtime_dump && !t.image_path && t.role !== "driver");
          const isMetaOnly =
            ds.analysis_status === "metadata_only_needs_dump" ||
            (needsDump && !ds.xrefs_apis && !ds.triage_scored && !ds.triage_total);
          const hasDeepAnalysis = (snapKinds.includes("xrefs") || snapKinds.includes("triage")) && !isMetaOnly;
          const analysisBadge = hasDeepAnalysis
            ? `<span class="pill pill-emerald" style="font-size:9.5px; padding:1px 5px;">✅ 已分析${num(ds.xrefs_apis) ? ` · ${num(ds.xrefs_apis)}API` : ""}${num(ds.triage_scored) ? ` · ${num(ds.triage_scored)}函数` : ""}</span>`
            : "";
          const dumpWarnBadge = needsDump
            ? `<span class="pill pill-amber" style="font-size:9.5px; padding:1px 5px;" title="该 VMP 模块磁盘 .text 为零落盘，目前仅含导出/导入表与 VMP 机制；点击「🧲 抓Dump并分析」自动从运行中进程抓取，或点击「📦 绑Dump」手动绑定">${isMetaOnly ? "⚠ VMP零落盘(仅元信息)" : "⚠ VMP零落盘"}</span>`
            : "";
          const boundDumpBadge =
            !t.is_primary && !isAtt && t.role !== "driver" && t.image_path
              ? `<span class="pill pill-cyan" style="font-size:9.5px; padding:1px 5px;" title="已绑定运行态镜像: ${esc(t.image_path)}">📦 已绑Dump</span>`
              : "";
          const mdmpObj = ds.minidump && typeof ds.minidump === "object" ? ds.minidump : null;
          const mdmpExc = mdmpObj && mdmpObj.exception ? mdmpObj.exception : null;
          const mdmpBadge = mdmpObj
            ? mdmpExc
              ? `<span class="pill pill-red mono" style="font-size:9.5px; padding:1px 5px;" title="异常地址 ${esc(mdmpExc.exception_address || "-")} (${esc(mdmpExc.exception_name || "")})">💥 .ecxr ${esc(mdmpExc.exception_code || "")}</span>`
              : `<span class="pill pill-cyan mono" style="font-size:9.5px; padding:1px 5px;">📸 MDMP (${num(mdmpObj.module_count)}模/${num(mdmpObj.thread_count)}线程)</span>`
            : "";
          const missTag = t.file_exists === false ? ' <span style="color:#fca5a5;">(文件不存在)</span>' : "";
          const canCheck = !isAtt && t.file_exists !== false;
          const checkedAttr = canCheck && state.selectedTargetIds.has(t.id) ? " checked" : "";
          const headTitleHtml = canCheck
            ? `<label class="tgt-card-check" title="勾选此模块后点击顶部「⚡ 分析所选」可定向批量分析">
                <input type="checkbox" class="chk-tgt-card" data-tid="${esc(t.id)}"${checkedAttr} />
                <span class="tgt-card-name" title="${esc(t.file_path)}">${isAct ? "🎯 " : ""}${esc(t.label)}</span>
              </label>`
            : `<span class="tgt-card-name" title="${esc(t.file_path)}">${isAct ? "🎯 " : ""}${esc(t.label)}</span>`;
          return `
            <div class="tgt-card${isAct ? " active" : ""}" data-tid="${esc(t.id)}">
              <div class="tgt-card-head">
                ${headTitleHtml}
                <span class="tgt-role-pill tgt-role-${esc(rb.cls)}">${esc(rb.text)}</span>
              </div>
              <div class="tgt-card-sub mono">
                ${esc(summ || t.file_path)}${missTag}${snapCnt ? ` · 💾${snapCnt}快照` : ""}
                ${devLink ? `<div style="color:#93c5fd;">${esc(devLink)}</div>` : ""}
              </div>
              ${(analysisBadge || boundDumpBadge || dumpWarnBadge || mdmpBadge || ioctlBadges) ? `<div style="display:flex; gap:4px; flex-wrap:wrap; align-items:center;">${analysisBadge}${boundDumpBadge}${dumpWarnBadge}${mdmpBadge}</div>` : ""}
              ${ioctlBadges}
              <div class="tgt-card-actions">
                ${
                  !isAtt && t.role !== "driver" && needsDump
                    ? `<button type="button" class="btn btn-xs btn-emerald btn-tgt-live-dump" data-tid="${esc(t.id)}" title="自动查找正在加载此模块的宿主进程（优先主程序），零侵入按模块名抓取运行态 Dump 并自动绑定 + 深度分析">🧲 抓Dump并分析</button>`
                    : ""
                }
                ${
                  !isAtt
                    ? `<button type="button" class="btn btn-xs ${hasDeepAnalysis || needsDump ? "" : "btn-emerald"} btn-tgt-analyze" data-tid="${esc(t.id)}" title="后台一键深度分析此模块（驱动/IOCTL + 交叉引用 + 核心函数分诊 + M2-M10），结果自动保存独立快照并带入 AI 引用">${hasDeepAnalysis ? "🔄 重跑分析" : "⚡ 深度分析"}</button>`
                    : `<button type="button" class="btn btn-xs btn-tgt-inspect" data-tid="${esc(t.id)}" title="刷新文件元数据预览">🔬 预览</button>`
                }
                ${
                  !isAtt
                    ? `<button type="button" class="btn btn-xs ${isAct ? "" : "btn-primary"} btn-tgt-switch" data-tid="${esc(t.id)}" title="在工作台 Tab ①–⑧ 中打开此模块进行细粒度反汇编/反编译（AI 会话保持连续）">${isAct ? "📂 查看面板" : "📂 打开工作台"}</button>`
                    : ""
                }
                ${
                  !isAtt && needsDump
                    ? `<button type="button" class="btn btn-xs btn-tgt-bind-dump" data-tid="${esc(t.id)}" title="手动选择本地已有的运行态 image.bin 绑定到此模块">📦 绑Dump</button>`
                    : (!isAtt && !t.is_primary && t.role !== "driver" && t.image_path
                        ? `<button type="button" class="btn btn-xs btn-tgt-live-dump" data-tid="${esc(t.id)}" title="重新从运行中进程抓取此模块的最新运行态 Dump 并重跑分析">🧲 重抓</button>`
                        : "")
                }
                <button type="button" class="btn btn-xs btn-tgt-ask" data-tid="${esc(t.id)}" title="在右侧 AI 会话中发起跨模块联动分析提问">🤖 问 AI</button>
                ${
                  !t.is_primary
                    ? `<button type="button" class="btn btn-xs btn-tgt-del" data-tid="${esc(t.id)}" title="从工程中移除该依赖模块（不删除磁盘文件）">🗑️</button>`
                    : ""
                }
              </div>
            </div>`;
        })
        .join("");

    listEl.querySelectorAll(".chk-tgt-card").forEach((chk) => {
      chk.addEventListener("change", () => {
        const tid = chk.getAttribute("data-tid");
        if (!tid) return;
        if (chk.checked) state.selectedTargetIds.add(tid);
        else state.selectedTargetIds.delete(tid);
        updateTargetAnalyzeButtons();
      });
    });
    listEl.querySelectorAll("[data-tgt-sel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-tgt-sel");
        state.selectedTargetIds.clear();
        if (mode === "unanalyzed") {
          peTargetsAll.forEach((t) => {
            const sk = Array.isArray(t.snapshot_kinds) ? t.snapshot_kinds : [];
            const ds = t.driver_summary && typeof t.driver_summary === "object" ? t.driver_summary : {};
            const isDone = (sk.includes("xrefs") || sk.includes("triage")) && ds.analysis_status !== "metadata_only_needs_dump";
            if (!t.is_primary && !isDone) {
              state.selectedTargetIds.add(t.id);
            }
          });
        } else if (mode === "drivers") {
          peTargetsAll.forEach((t) => {
            if (t.role === "driver") state.selectedTargetIds.add(t.id);
          });
        } else if (mode === "all") {
          peTargetsAll.forEach((t) => {
            if (!t.is_primary) state.selectedTargetIds.add(t.id);
          });
        }
        listEl.querySelectorAll(".chk-tgt-card").forEach((chk) => {
          chk.checked = state.selectedTargetIds.has(chk.getAttribute("data-tid"));
        });
        updateTargetAnalyzeButtons();
      });
    });

    const batchDumpBtn = $("btn-tgt-batch-live-dump");
    if (batchDumpBtn) {
      batchDumpBtn.addEventListener("click", () => handleBatchLiveDumpTargets());
    }
    listEl.querySelectorAll(".btn-tgt-live-dump").forEach((b) => {
      b.addEventListener("click", () => handleLiveDumpAndAnalyzeTarget(b.getAttribute("data-tid")));
    });
    listEl.querySelectorAll(".btn-tgt-analyze").forEach((b) => {
      b.addEventListener("click", () => handleAnalyzeTarget(b.getAttribute("data-tid")));
    });
    listEl.querySelectorAll(".btn-tgt-switch").forEach((b) => {
      b.addEventListener("click", () => switchActiveTarget(b.getAttribute("data-tid"), { jumpToOverview: true }));
    });
    listEl.querySelectorAll(".btn-tgt-bind-dump").forEach((b) => {
      b.addEventListener("click", () => handleBindTargetDump(b.getAttribute("data-tid")));
    });
    listEl.querySelectorAll(".btn-tgt-inspect").forEach((b) => {
      b.addEventListener("click", () => handleInspectTarget(b.getAttribute("data-tid")));
    });
    listEl.querySelectorAll(".btn-tgt-ask").forEach((b) => {
      b.addEventListener("click", () => askAiAboutTarget(b.getAttribute("data-tid")));
    });
    listEl.querySelectorAll(".btn-tgt-del").forEach((b) => {
      b.addEventListener("click", () => handleDeleteTarget(b.getAttribute("data-tid")));
    });
    updateTargetAnalyzeButtons();
  }

  function renderDriverCard() {
    const card = $("overview-driver-card");
    const body = $("overview-driver-body");
    const fwEl = $("lbl-driver-fw");
    if (!card || !body) return;
    const prof = state.moduleProfile;
    const actTgt = (state.targets || []).find((t) => t.id === state.activeTargetId);
    const isDriverTarget = Boolean(
      (prof && (prof.is_kernel_driver || (prof.matched_ioctls && prof.matched_ioctls.length))) ||
        (actTgt && actTgt.role === "driver")
    );
    if (!prof && !isDriverTarget) {
      card.classList.add("hidden");
      body.innerHTML = "";
      return;
    }
    card.classList.remove("hidden");
    if (!prof) {
      if (fwEl) fwEl.textContent = "待分析";
      body.innerHTML = `<div style="font-size:12px; color:var(--text-secondary);">当前目标为内核驱动（<code>${esc((actTgt && actTgt.label) || "")}</code>），点击右上角 <b>⚡ 深度分析模块</b> 提取 <code>DriverEntry</code>、设备符号链接、内核 API、交叉引用、核心函数分诊与跨模块 IOCTL 映射。</div>`;
      return;
    }

    if (fwEl) {
      fwEl.textContent = prof.is_kernel_driver
        ? `${prof.driver_framework || "WDM"} · ${prof.arch || ""}`
        : `${prof.pe_kind || "PE"} · ${prof.arch || ""}`;
    }

    const devs = (prof.device_names || []).map((d) => `<code>${esc(d)}</code>`).join(", ") || '<span style="color:var(--text-muted);">未发现明文 \\Device\\ 字符串</span>';
    const syms = (prof.symbolic_links || []).map((s) => `<code>${esc(s)}</code>`).join(", ") || '<span style="color:var(--text-muted);">未发现明文 \\DosDevices\\ 链接</span>';
    const kGroups = prof.kernel_api_groups || {};
    const kHtml = Object.keys(kGroups).length
      ? Object.entries(kGroups)
          .map(([cat, list]) => `<div><b style="color:#93c5fd;">${esc(cat)}</b>: <span class="mono" style="font-size:10.5px;">${esc((list || []).slice(0, 6).join(", "))}</span></div>`)
          .join("")
      : `<div style="color:var(--text-muted);">导入 DLL: ${num(prof.imports_dll_count)} · 导出函数: ${num(prof.exports_count)}</div>`;

    const ioctls = Array.isArray(prof.ioctl_candidates) ? prof.ioctl_candidates : [];
    let ioctlTbl = "";
    if (ioctls.length) {
      const rows = ioctls
        .slice(0, 24)
        .map((ic) => {
          const refsHtml = (ic.refs || [])
            .slice(0, 4)
            .map((r) => `<span class="addr-pill" data-addr="${esc(r.rva)}">${esc(r.rva)}</span>`)
            .join(" ");
          const matchBadge = ic.matched_primary
            ? '<span class="pill pill-amber" style="font-size:10px;">🔗 命中主程序</span>'
            : '<span class="pill" style="font-size:10px;">驱动内检出</span>';
          return `<tr>
            <td class="mono" style="font-weight:700; color:${ic.matched_primary ? "#fcd34d" : "#e2e8f0"};">${esc(ic.code)}</td>
            <td>${matchBadge}</td>
            <td class="mono" style="font-size:11px;">${esc(ic.device_name || ic.device_type)} / fn=${esc(ic.function)}</td>
            <td class="mono" style="font-size:10.5px;">${esc(ic.method)} · ${esc(ic.access)}</td>
            <td>${refsHtml || "-"}</td>
          </tr>`;
        })
        .join("");
      ioctlTbl = `
        <div style="font-size:11.5px; font-weight:700; color:#fcd34d; margin:6px 0 4px 0;">
          ⚡ IOCTL 分发候选与跨模块配对（命中主程序 ${num(prof.matched_ioctl_count)} 个 / 共 ${ioctls.length} 个，双击 RVA 反汇编）：
        </div>
        <div class="table-wrap" style="max-height:220px;">
          <table class="data-table">
            <thead><tr><th>IOCTL Code</th><th>关联状态</th><th>设备 / 功能码</th><th>传输方式</th><th>驱动内代码 RVA</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    }

    body.innerHTML = `
      <div class="driver-grid">
        <div class="driver-subpanel">
          <div><b>EntryPoint (DriverEntry):</b> <span class="addr-pill" data-addr="${esc(prof.driver_entry_rva || "0x0")}">${esc(prof.driver_entry_rva || "0x0")}</span> · Base <code class="mono">${esc(prof.image_base || "")}</code></div>
          <div style="margin-top:4px;"><b>设备路径:</b> ${devs}</div>
          <div style="margin-top:4px;"><b>符号链接:</b> ${syms}</div>
        </div>
        <div class="driver-subpanel">
          <div style="margin-bottom:3px;"><b>关键内核 / 模块 API 归类:</b></div>
          ${kHtml}
        </div>
      </div>
      ${ioctlTbl}
    `;
    wireAiMessageInteractions(body);
  }

  async function switchActiveTarget(targetId, opts) {
    const options = opts || {};
    if (!state.activeProjectId || !targetId) return;
    if (targetId === state.activeTargetId && options.jumpToOverview) {
      switchTab("tab-overview");
      return;
    }
    const pEpoch = state.projectEpoch;
    const tEpoch = ++state.targetEpoch;
    const isStale = () => pEpoch !== state.projectEpoch || tEpoch !== state.targetEpoch;
    try {
      const res = await apiFetch(
        `/api/projects/${encodeURIComponent(state.activeProjectId)}/targets/${encodeURIComponent(targetId)}/activate`,
        { method: "POST", body: "{}" }
      );
      if (isStale()) return;
      const tgt = res.target;
      if (!tgt) return;
      state.targets = res.targets || state.targets;
      state.activeTargetId = tgt.id;
      if (res.project) state.activeProject = res.project;

      clearVolatileTabDatasets();
      state.pePath = tgt.file_path || "";
      state.imagePath = tgt.image_path || "";
      state.labDir = tgt.lab_dir || "";
      state.minidumpPath = tgt.minidump_path || "";
      $("inp-pe-path").value = state.pePath;

      if (res.inspect) {
        state.inspectData = res.inspect;
        renderOverview(res.inspect);
        $("missing-pe-banner").classList.add("hidden");
      } else if (state.pePath && tgt.file_exists) {
        await inspectPe(state.pePath, state.imagePath, { skipProjectSync: true, silentError: true });
        if (isStale()) return;
      } else if (state.pePath) {
        $("missing-pe-text").textContent = `⚠ 模块文件不存在 (${state.pePath})`;
        $("missing-pe-banner").classList.remove("hidden");
      }

      applySnapshotsToTabs(res.snapshots || {});
      renderTargetsUi();
      syncProjectIndicators();
      await refreshAiContext(false);
      if (isStale()) return;
      if (options.jumpToOverview) {
        switchTab("tab-overview");
      }
      appendLog(`🎯 已在当前工程内切换工作台目标至 '${tgt.label}' (${tgt.pe_kind || tgt.role}, AI 会话保持连续)`);
    } catch (err) {
      if (!isStale()) {
        alert(`切换分析目标失败: ${err.message}`);
      }
    }
  }

  async function refreshProjectTargetsList() {
    if (!state.activeProjectId) return;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/targets`);
      state.targets = res.targets || state.targets;
      renderTargetsUi();
      syncProjectIndicators();
    } catch (_e) {}
  }

  async function handleAnalyzeTarget(targetId, opts) {
    const options = opts || {};
    if (!state.activeProjectId || !targetId) return false;
    const t = (state.targets || []).find((x) => x.id === targetId);
    if (!t || t.role === "attachment" || t.pe_kind === "FILE") {
      await handleInspectTarget(targetId);
      return true;
    }
    if (!t.file_exists) {
      if (!options.quiet) alert(`模块文件不存在，无法分析: ${t.file_path}`);
      return false;
    }
    try {
      appendLog(`⚡ 开始后台深度分析依赖模块 [${t.label}]（驱动/IOCTL + 交叉引用 + 核心函数分诊）...`);
      const res = await runWorkerJob(
        "analyze_target",
        {
          pe_path: t.file_path,
          image_path: t.image_path || "",
          lab_dir: t.lab_dir || "",
          minidump_path: t.minidump_path || "",
          target_id: t.id,
        },
        `vmplens xrefs "${t.file_path}" && vmplens triage "${t.file_path}"`
      );
      const out = res && typeof res === "object" ? res : {};
      await refreshProjectTargetsList();
      if (targetId === state.activeTargetId) {
        const snaps = {};
        if (out.module_profile) snaps.module_profile = out.module_profile;
        if (out.xrefs) snaps.xrefs = out.xrefs;
        if (out.triage) snaps.triage = out.triage;
        if (out.mechanisms) snaps.mechanisms = out.mechanisms;
        applySnapshotsToTabs(snaps);
      }
      await refreshAiContext(false);
      if (Array.isArray(out.warnings) && out.warnings.length) {
        out.warnings.forEach((w) => appendLog(`⚠ [${t.label}] ${w}`));
      }
      appendLog(`✅ [${t.label}] 深度分析完成并已同步至 AI 引用目录: ${out.summary_line || "OK"}`);
      return true;
    } catch (err) {
      appendLog(`深度分析 [${t.label}] 失败: ${err.message}`);
      if (err && err.message === "任务已被强制终止") {
        if (options.rethrowCancel) throw err;
        return false;
      }
      if (!options.quiet) alert(`分析模块 [${t.label}] 失败: ${err.message}`);
      return false;
    }
  }

  async function runAnalyzeTargetList(targetIds) {
    const uniqIds = Array.from(new Set((targetIds || []).filter(Boolean)));
    const targetsToRun = uniqIds
      .map((id) => (state.targets || []).find((x) => x.id === id))
      .filter((t) => t && t.role !== "attachment" && t.pe_kind !== "FILE" && t.file_exists !== false);
    if (!targetsToRun.length) return;

    const btn = $("btn-tgt-analyze-all");
    if (btn) btn.disabled = true;
    let okCnt = 0;
    let cancelled = false;
    try {
      for (let i = 0; i < targetsToRun.length; i++) {
        const t = targetsToRun[i];
        appendLog(`⚡ 定向模块分析进度 (${i + 1}/${targetsToRun.length}): ${t.label}...`);
        try {
          const ok = await handleAnalyzeTarget(t.id, { quiet: true, rethrowCancel: true });
          if (ok) {
            okCnt++;
            state.selectedTargetIds.delete(t.id);
          }
        } catch (err) {
          if (err && err.message === "任务已被强制终止") {
            cancelled = true;
            break;
          }
        }
      }
      renderTargetsUi();
      await refreshAiContext(false);
      if (cancelled) {
        appendLog(`⏹ 定向模块分析已终止：已完成 ${okCnt}/${targetsToRun.length} 个模块。`);
      } else {
        appendLog(`🎉 定向模块深度分析完成：成功 ${okCnt}/${targetsToRun.length} 个指定模块，结果已自动挂入 AI 引用目录！`);
      }
    } finally {
      if (btn) btn.disabled = false;
      updateTargetAnalyzeButtons();
    }
  }

  async function handleAnalyzeAllTargets() {
    if (!state.activeProjectId) {
      alert("请先打开或创建一个工程。");
      return;
    }
    const discPicked = getDiscoverCheckedCandidates();
    const targetIds = Array.from(state.selectedTargetIds || []);

    // If user just scanned & checked candidates inside the discover panel, import them seamlessly first!
    if (discPicked.length) {
      const added = await handleAddTargetsBatch(
        discPicked.map((c) => ({ file_path: c.path, role: c.role }))
      );
      const box = $("tgt-discover-box");
      if (box) box.classList.add("hidden");
      (added || []).forEach((t) => {
        if (t && t.id && !targetIds.includes(t.id)) targetIds.push(t.id);
      });
    }

    if (!targetIds.length) {
      const box = $("tgt-discover-box");
      const discOpen = box && !box.classList.contains("hidden");
      const secondaryPes = (state.targets || []).filter(
        (t) => !t.is_primary && t.role !== "attachment" && t.pe_kind !== "FILE" && t.file_exists !== false
      );
      if (discOpen) {
        alert("请先在扫描结果中勾选要分析的指定模块，再点击「⚡ 分析所选」或「⚡ 加入并分析」。");
      } else if (secondaryPes.length) {
        alert("请先在下方模块列表中勾选要分析的指定模块（支持多选，也可直接点单个模块上的「⚡ 深度分析」）。");
      } else {
        alert("请先点击「🔍 扫描依赖」勾选指定模块，或点击「📂 加 PE/驱动」手动添加。");
      }
      return;
    }

    await runAnalyzeTargetList(targetIds);
  }

  async function handleBindTargetDump(targetId) {
    if (!state.activeProjectId || !targetId) return;
    const t = (state.targets || []).find((x) => x.id === targetId);
    if (!t) return;
    try {
      const dlg = await apiFetch("/api/dialog/open-file", {
        method: "POST",
        body: JSON.stringify({ kind: "image", initial_dir: t.file_path || "" }),
      });
      if (dlg.cancelled || !dlg.path) return;
      await apiFetch(
        `/api/projects/${encodeURIComponent(state.activeProjectId)}/targets/${encodeURIComponent(targetId)}/update`,
        { method: "POST", body: JSON.stringify({ image_path: dlg.path }) }
      );
      await refreshProjectTargetsList();
      if (targetId === state.activeTargetId) {
        state.imagePath = dlg.path;
      }
      appendLog(`📦 已为模块 [${t.label}] 绑定运行态镜像: ${dlg.path}`);
      if (confirm(`已为 ${t.label} 绑定 Dump 镜像，是否立即重新运行深度分析？`)) {
        await handleAnalyzeTarget(targetId);
      }
    } catch (err) {
      alert(`绑定模块 Dump 失败: ${err.message}`);
    }
  }

  async function handleLiveDumpAndAnalyzeTarget(targetId, opts) {
    const options = opts || {};
    if (!state.activeProjectId || !targetId) return false;
    const t = (state.targets || []).find((x) => x.id === targetId);
    if (!t || t.role === "attachment" || t.pe_kind === "FILE" || t.role === "driver") return false;
    if (!t.file_exists) {
      if (!options.quiet) alert(`模块文件不存在，无法抓取 Dump: ${t.file_path}`);
      return false;
    }
    try {
      const hostHint = options.pid ? `PID ${options.pid}` : (options.process_name || "运行中宿主进程");
      appendLog(`🧲 开始从 ${hostHint} 自动按模块名抓取 [${t.label}] 运行态 Dump 并深度分析...`);
      const jobParams = {
        pe_path: t.file_path,
        image_path: "",
        lab_dir: "",
        minidump_path: "",
        target_id: t.id,
        module_name: t.label,
      };
      if (options.pid) jobParams.pid = Number(options.pid);
      if (options.process_name) jobParams.process_name = String(options.process_name);

      const cliPreview = options.pid
        ? `vmplens dump "${t.file_path}" --pid ${options.pid} --module "${t.label}"`
        : (options.process_name
            ? `vmplens dump "${t.file_path}" --process-name "${options.process_name}" --module "${t.label}"`
            : `vmplens dump "${t.file_path}" --module "${t.label}" --auto-find-host`);

      const res = await runWorkerJob("dump_and_analyze_target", jobParams, cliPreview);
      const out = res && typeof res === "object" ? res : {};
      await refreshProjectTargetsList();
      if (targetId === state.activeTargetId) {
        if (out.image_path) state.imagePath = out.image_path;
        if (out.lab_dir) state.labDir = out.lab_dir;
        const snaps = {};
        if (out.module_profile) snaps.module_profile = out.module_profile;
        if (out.xrefs) snaps.xrefs = out.xrefs;
        if (out.triage) snaps.triage = out.triage;
        if (out.mechanisms) snaps.mechanisms = out.mechanisms;
        applySnapshotsToTabs(snaps);
      }
      await refreshAiContext(false);
      if (Array.isArray(out.warnings) && out.warnings.length) {
        out.warnings.forEach((w) => appendLog(`⚠ [${t.label}] ${w}`));
      }
      const dmp = out.dump || {};
      const hostTag = dmp.host_process_name ? `${dmp.host_process_name}(PID ${dmp.pid})` : `PID ${dmp.pid || "?"}`;
      const pages = (dmp.memory_stats && dmp.memory_stats.copied_pages) || 0;
      appendLog(`✅ [${t.label}] 已从 ${hostTag} 抓取 ${pages} 页并自动绑定分析，已同步至 AI 引用目录: ${out.summary_line || "OK"}`);
      return true;
    } catch (err) {
      appendLog(`🧲 抓取 [${t.label}] 运行态 Dump 失败: ${err.message}`);
      if (err && err.message === "任务已被强制终止") {
        if (options.rethrowCancel) throw err;
        return false;
      }
      if (!options.quiet && !options._retried) {
        const manual = prompt(
          `自动抓取 [${t.label}] 失败：\n${err.message}\n\n如需手动指定宿主进程，请输入进程 PID（纯数字）或进程名（如 target.exe），留空取消：`,
          ""
        );
        const rawIn = (manual || "").trim();
        if (rawIn) {
          if (/^\d+$/.test(rawIn)) {
            return handleLiveDumpAndAnalyzeTarget(targetId, { pid: Number(rawIn), _retried: true });
          }
          return handleLiveDumpAndAnalyzeTarget(targetId, { process_name: rawIn, _retried: true });
        }
      }
      return false;
    }
  }

  async function handleBatchLiveDumpTargets() {
    if (!state.activeProjectId) return;
    const targets = state.targets || [];
    const zeroRaw = targets.filter((t) => {
      const ds = t.driver_summary && typeof t.driver_summary === "object" ? t.driver_summary : {};
      return !t.is_primary && t.role !== "attachment" && t.pe_kind !== "FILE" && t.role !== "driver" && t.file_exists !== false && Boolean(ds.needs_runtime_dump && !t.image_path);
    });
    if (!zeroRaw.length) {
      alert("当前没有待抓取运行态 Dump 的零落盘 VMP 附加模块。");
      return;
    }
    const selSet = state.selectedTargetIds instanceof Set ? state.selectedTargetIds : new Set();
    const picked = zeroRaw.filter((t) => selSet.has(t.id));
    const list = picked.length ? picked : zeroRaw;

    const btn = $("btn-tgt-batch-live-dump");
    if (btn) btn.disabled = true;
    let okCnt = 0;
    let skipCnt = 0;
    let cancelled = false;
    try {
      for (let i = 0; i < list.length; i++) {
        const t = list[i];
        appendLog(`🧲 批量抓取进度 (${i + 1}/${list.length}): ${t.label}...`);
        try {
          const ok = await handleLiveDumpAndAnalyzeTarget(t.id, { quiet: true, rethrowCancel: true });
          if (ok) {
            okCnt++;
            state.selectedTargetIds.delete(t.id);
          } else {
            skipCnt++;
          }
        } catch (err) {
          if (err && err.message === "任务已被强制终止") {
            cancelled = true;
            break;
          }
          skipCnt++;
        }
      }
      renderTargetsUi();
      await refreshAiContext(false);
      if (cancelled) {
        appendLog(`⏹ 批量抓取已终止：成功 ${okCnt}/${list.length} 个模块。`);
      } else {
        appendLog(`🎉 批量抓取运行态 Dump 完成：成功 ${okCnt}/${list.length} 个模块${skipCnt ? `（未加载或跳过 ${skipCnt} 个，详见日志）` : ""}，全部结果已绑定并同步至 AI 引用目录！`);
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleDiscoverTargets() {
    if (!state.activeProjectId) {
      alert("请先打开或创建一个工程后再扫描依赖模块。");
      return;
    }
    const box = $("tgt-discover-box");
    const btn = $("btn-tgt-discover");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(state.activeProjectId)}/targets/discover`, {
        method: "POST",
        body: "{}",
      });
      const cands = res.candidates || [];
      state.discoveredTargets = cands;
      if (!box) return;
      box.classList.remove("hidden");
      if (!cands.length) {
        box.innerHTML = `<div style="font-size:11px; color:var(--text-secondary);">未在同目录、<code>modules.json</code> 或系统驱动目录发现新的私有依赖模块。可使用「📂 加 PE/驱动」手动选择任意路径。</div>`;
        return;
      }
      box.innerHTML =
        `<div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
          <span style="font-size:11px; font-weight:700; color:#7dd3fc;">发现 ${cands.length} 个候选（驱动 ${res.drivers_count || 0} / DLL ${res.dlls_count || 0} / EXE ${res.exes_count || 0} · ${res.elapsed_ms || 0}ms）</span>
          <button type="button" id="btn-tgt-disc-close" class="btn btn-xs">✖</button>
        </div>` +
        `<input id="inp-tgt-disc-filter" class="input-text mono" style="width:100%; font-size:11px; padding:3px 6px;" type="text" placeholder="🔎 筛选候选模块名 / 路径..." />` +
        `<div class="tgt-disc-toolbar">
          <button type="button" class="tgt-disc-chip" data-disc-pick="drivers">仅驱动</button>
          <button type="button" class="tgt-disc-chip" data-disc-pick="vmp">仅VMP</button>
          <button type="button" class="tgt-disc-chip" data-disc-pick="recommended">推荐</button>
          <button type="button" class="tgt-disc-chip" data-disc-pick="visible_all">全选当前</button>
          <button type="button" class="tgt-disc-chip" data-disc-pick="none">清空</button>
        </div>` +
        `<div class="tgt-disc-scroll">` +
        cands
          .map((c, idx) => {
            const dis = c.already_added ? " disabled" : "";
            const chk = c.recommended && !c.already_added ? " checked" : "";
            const vmpTag = c.is_vmp ? ' <span class="pill pill-amber" style="font-size:9px; padding:0 4px;">VMP</span>' : "";
            const addedTag = c.already_added ? ' <span style="color:#6ee7b7;">(已添加)</span>' : "";
            const searchTxt = `${c.name || ""} ${c.path || ""} ${c.role || ""} ${c.reason || ""}`.toLowerCase();
            return `<label class="tgt-disc-row" data-disc-search="${esc(searchTxt)}">
              <input type="checkbox" class="chk-tgt-disc" data-disc-idx="${idx}"${chk}${dis} />
              <div style="min-width:0; flex:1;">
                <div><span class="tgt-role-pill tgt-role-${esc(c.role)}">${esc(c.pe_kind || c.role)}</span> <b class="mono">${esc(c.name)}</b> <span class="mono" style="color:var(--text-muted);">${esc(c.arch || "")} · ${fmtBytes(c.size_bytes)}</span>${vmpTag}${addedTag}</div>
                <div style="font-size:10px; color:var(--text-secondary);">${esc(c.reason)}</div>
              </div>
            </label>`;
          })
          .join("") +
        `</div>` +
        `<div class="tgt-disc-footer">
          <button type="button" id="btn-tgt-disc-import" class="btn btn-primary btn-xs" style="flex:1; justify-content:center;">➕ 仅加入所选 (0)</button>
          <button type="button" id="btn-tgt-disc-import-analyze" class="btn btn-emerald btn-xs" style="flex:1; justify-content:center;">⚡ 加入并分析 (0)</button>
        </div>`;

      const closeBtn = $("btn-tgt-disc-close");
      if (closeBtn) {
        closeBtn.addEventListener("click", () => {
          box.classList.add("hidden");
          updateTargetAnalyzeButtons();
        });
      }

      const filterInp = $("inp-tgt-disc-filter");
      if (filterInp) {
        filterInp.addEventListener("input", () => {
          const q = (filterInp.value || "").trim().toLowerCase();
          box.querySelectorAll(".tgt-disc-row").forEach((row) => {
            const hay = row.getAttribute("data-disc-search") || "";
            row.classList.toggle("hidden", Boolean(q) && !hay.includes(q));
          });
        });
      }

      box.querySelectorAll(".chk-tgt-disc").forEach((chk) => {
        chk.addEventListener("change", updateTargetAnalyzeButtons);
      });

      box.querySelectorAll("[data-disc-pick]").forEach((chip) => {
        chip.addEventListener("click", () => {
          const mode = chip.getAttribute("data-disc-pick");
          box.querySelectorAll(".tgt-disc-row").forEach((row) => {
            const chk = row.querySelector(".chk-tgt-disc");
            if (!chk || chk.disabled) return;
            const c = cands[Number(chk.getAttribute("data-disc-idx"))];
            if (!c) return;
            if (mode === "drivers") chk.checked = c.role === "driver";
            else if (mode === "vmp") chk.checked = Boolean(c.is_vmp);
            else if (mode === "recommended") chk.checked = Boolean(c.recommended);
            else if (mode === "visible_all") {
              if (!row.classList.contains("hidden")) chk.checked = true;
            } else if (mode === "none") chk.checked = false;
          });
          updateTargetAnalyzeButtons();
        });
      });

      const impBtn = $("btn-tgt-disc-import");
      if (impBtn) {
        impBtn.addEventListener("click", async () => {
          const picked = getDiscoverCheckedCandidates().map((c) => ({ file_path: c.path, role: c.role }));
          if (!picked.length) {
            alert("请至少勾选一个要加入工程的模块。");
            return;
          }
          await handleAddTargetsBatch(picked);
          box.classList.add("hidden");
          updateTargetAnalyzeButtons();
        });
      }

      const impAnaBtn = $("btn-tgt-disc-import-analyze");
      if (impAnaBtn) {
        impAnaBtn.addEventListener("click", async () => {
          const picked = getDiscoverCheckedCandidates().map((c) => ({ file_path: c.path, role: c.role }));
          if (!picked.length) {
            alert("请至少勾选一个要分析的模块。");
            return;
          }
          const added = await handleAddTargetsBatch(picked);
          box.classList.add("hidden");
          updateTargetAnalyzeButtons();
          const newIds = (added || []).map((t) => t && t.id).filter(Boolean);
          if (newIds.length) {
            await runAnalyzeTargetList(newIds);
          }
        });
      }

      updateTargetAnalyzeButtons();
    } catch (err) {
      alert(`扫描工程依赖失败: ${err.message}`);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleAddTargetsBatch(items, overrideProjectId) {
    const pid = overrideProjectId || state.activeProjectId;
    if (!pid) {
      alert("请先载入或创建一个工程。");
      return [];
    }
    try {
      const res = await apiFetch(`/api/projects/${encodeURIComponent(pid)}/targets`, {
        method: "POST",
        body: JSON.stringify({ items, auto_inspect: true }),
      });
      const added = Array.isArray(res.added) ? res.added : [];
      if (pid === state.activeProjectId) {
        state.targets = res.targets || state.targets;
        if (res.project) state.activeProject = res.project;
        if (!(state.selectedTargetIds instanceof Set)) state.selectedTargetIds = new Set();
        added.forEach((t) => {
          if (t && t.id && t.role !== "attachment" && t.pe_kind !== "FILE" && t.file_exists !== false) {
            state.selectedTargetIds.add(t.id);
          }
        });
        renderTargetsUi();
        syncProjectIndicators();
        await refreshAiContext(false);
      }
      const names = added.map((t) => t.label).join(", ");
      appendLog(`🧩 已向工程添加 ${added.length} 个依赖模块: ${names}`);
      return added;
    } catch (err) {
      alert(`添加依赖模块失败: ${err.message}`);
      return [];
    }
  }

  async function handleAddTargetDialog(kind, overrideProjectId) {
    const pid = overrideProjectId || state.activeProjectId;
    if (!pid) {
      alert("请先载入或创建一个工程后再添加依赖模块。");
      return;
    }
    try {
      const dlg = await apiFetch("/api/dialog/open-file", {
        method: "POST",
        body: JSON.stringify({
          kind: kind || "module",
          initial_dir: state.pePath || "",
          multi: true,
        }),
      });
      if (!dlg.cancelled && Array.isArray(dlg.paths) && dlg.paths.length) {
        const items = dlg.paths.map((p) => ({
          file_path: p,
          role: kind === "attachment" ? "attachment" : undefined,
        }));
        await handleAddTargetsBatch(items, pid);
      }
    } catch (err) {
      alert(`打开文件选择框失败: ${err.message}`);
    }
  }

  async function handleQuickAddTargetPath() {
    const inp = $("inp-tgt-quick-path");
    const raw = (inp && inp.value || "").trim().replace(/^"(.*)"$/, "$1");
    if (!raw) return;
    await handleAddTargetsBatch([{ file_path: raw }]);
    if (inp) inp.value = "";
  }

  async function handleInspectTarget(targetId) {
    if (!state.activeProjectId || !targetId) return;
    try {
      appendLog(`🔬 正在执行模块/驱动体检 (${targetId})...`);
      const res = await apiFetch(
        `/api/projects/${encodeURIComponent(state.activeProjectId)}/targets/${encodeURIComponent(targetId)}/inspect`,
        { method: "POST", body: "{}" }
      );
      state.targets = res.targets || state.targets;
      if (targetId === state.activeTargetId && res.profile) {
        state.moduleProfile = res.profile;
        renderDriverCard();
      }
      renderTargetsUi();
      await refreshAiContext(false);
      const tLbl = (res.target && res.target.label) || targetId;
      const summ = (res.profile && res.profile.summary_line) || "完成";
      appendLog(`✅ 模块体检完成 [${tLbl}]: ${summ}`);
    } catch (err) {
      alert(`模块体检失败: ${err.message}`);
    }
  }

  async function handleDeleteTarget(targetId) {
    if (!state.activeProjectId || !targetId) return;
    const t = (state.targets || []).find((x) => x.id === targetId);
    if (!confirm(`确定从当前工程中移除「${(t && t.label) || targetId}」及其独立快照？（不会删除磁盘原文件）`)) return;
    try {
      const res = await apiFetch(
        `/api/projects/${encodeURIComponent(state.activeProjectId)}/targets/${encodeURIComponent(targetId)}/delete`,
        { method: "POST", body: "{}" }
      );
      state.targets = res.targets || [];
      if (res.project) state.activeProject = res.project;
      if (state.activeTargetId === targetId && res.active_target_id) {
        await switchActiveTarget(res.active_target_id);
      } else {
        renderTargetsUi();
        syncProjectIndicators();
        await refreshAiContext(false);
      }
      appendLog(`🗑️ 已移除工程模块 ${(t && t.label) || targetId}`);
    } catch (err) {
      alert(`移除模块失败: ${err.message}`);
    }
  }

  function askAiAboutTarget(targetId) {
    const t = (state.targets || []).find((x) => x.id === targetId);
    if (!t) return;
    const prim = (state.targets || []).find((x) => x.is_primary);
    const primName = (prim && prim.label) || "主程序";
    const ds = t.driver_summary || {};
    let promptTxt = "";
    if (t.role === "driver") {
      const ioList = Array.isArray(ds.matched_ioctls) && ds.matched_ioctls.length ? `（已自动匹配到与主程序重合的 IOCTL：${ds.matched_ioctls.slice(0, 6).join(", ")}）` : "";
      promptTxt =
        `请联动分析主程序 \`${primName}\` 与内核驱动 \`${t.label}\`（路径 \`${t.file_path}\`）${ioList}：\n` +
        `1. 使用 \`vmp_inspect_driver\` / \`vmp_query_snapshot\` / \`vmp_disasm_function\` 定位驱动中的 \`IRP_MJ_DEVICE_CONTROL\` 分发逻辑及对应 IOCTL 处理分支；\n` +
        `2. 对照主程序的 \`DeviceIoControl\` 调用点，还原输入输出缓冲区结构与硬件/鉴权交互语义。`;
    } else if (t.role === "attachment") {
      if (ds.format === "MINIDUMP" || /\.m?dmp$/i.test(String(t.file_path || ""))) {
        promptTxt =
          `请结合工程主目标 \`${primName}\`，调用 \`vmp_inspect_minidump(dmp_path="${t.file_path}")\` 分析 Minidump 文件 \`${t.label}\`：\n` +
          `1. 还原 \`.ecxr\` 异常代码、故障指令、关键寄存器与符号化栈帧；\n` +
          `2. 若存在指向 \`.vmp*\` 节的候选 \`VIP\` 寄存器，结合 \`vmp_decompile\` / \`vmp_disasm_function\` 定位根因。`;
      } else {
        promptTxt = `请结合工程主目标 \`${primName}\`，按需读取辅助资料文件 \`${t.file_path}\`（\`${t.label}\`），提炼其中与当前逆向问题直接相关的关键信息并给出实证结论。`;
      }
    } else {
      promptTxt =
        `请联动分析主程序 \`${primName}\` 与工程附加模块 \`${t.label}\`（路径 \`${t.file_path}\`）：\n` +
        `定位两者之间的关键导出/导入调用关系，并分析 \`${t.label}\` 中的核心业务逻辑。`;
    }
    switchTab("tab-ai-chat");
    const inp = $("inp-ai-prompt");
    if (inp) {
      inp.value = promptTxt;
      inp.focus();
    }
  }

  async function boot() {
    initEvents();
    await Promise.all([refreshWorkerPing(), loadLlmConfig(), loadProjectsList()]);
    setInterval(refreshWorkerPing, 8000);
    if (BOOT.initial_project) {
      await activateProject(BOOT.initial_project);
    } else if (BOOT.initial_pe) {
      await inspectPe(BOOT.initial_pe, BOOT.initial_image || "");
    } else if (state.activeProjectId) {
      // Seamless resume: automatically reopen last active project, snapshots & latest AI session!
      await activateProject(state.activeProjectId);
    } else {
      await refreshAiContext(false);
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
