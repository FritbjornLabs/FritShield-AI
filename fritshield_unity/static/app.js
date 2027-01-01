(() => {
  const token = document.querySelector('meta[name="unity-token"]')?.content || "";
  let currentState = null;
  let genuiMode = "generate"; // "generate" | "refine"
  let cliOpen = false;
  let cliEntries = [];
  let cliCmdHistory = [];
  let cliHistoryCursor = -1;
  let cliSuggestions = [];
  let cliSuggestIdx = -1;
  let suggestDebounce = null;
  let skillSearchQuery = "";
  let activeHudPage = "deck";
  let coachOpen = false;
  let coachSectionsCache = [];
  let coachRecommended = { section_id: "visual_tour", hint: "Guide: HUD Visual Tour", reason: "", tone: "cyan" };
  let coachActiveSectionId = "visual_tour";
  let coachSearchDebounce = null;
  const dropDrafts = new Map(); // Persistent per-dropzone state across state refreshes

  function formatBytes(bytes) {
    const b = Number(bytes) || 0;
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function randomHexId(len = 16) {
    const arr = new Uint8Array(Math.ceil(len / 2));
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("").slice(0, len);
  }

  async function collectDroppedEntryFiles(entry, prefix = "") {
    if (!entry) return [];
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      return [{ file, relPath: prefix ? `${prefix}/${file.name}` : file.name }];
    }
    if (entry.isDirectory) {
      const reader = entry.createReader();
      const allEntries = [];
      while (true) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch || !batch.length) break;
        allEntries.push(...batch);
      }
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const out = [];
      for (const child of allEntries) {
        const sub = await collectDroppedEntryFiles(child, nextPrefix);
        out.push(...sub);
      }
      return out;
    }
    return [];
  }

  async function uploadBrowserDropFiles(fileItems, onProgress) {
    const batchId = randomHexId(16);
    let lastRes = null;
    for (let i = 0; i < fileItems.length; i++) {
      const { file, relPath } = fileItems[i];
      if (onProgress) onProgress(`Staging ${i + 1}/${fileItems.length}: ${relPath || file.name} (${formatBytes(file.size)})...`);
      const res = await fetch("/api/v1/transfer/stage", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Unity-Token": token,
          "X-Drop-Batch": batchId,
          "X-Drop-Filename": encodeURIComponent(file.name),
          "X-Drop-Relpath": encodeURIComponent(relPath || file.name),
        },
        body: file,
      });
      if (res.status === 401) {
        window.location.reload();
        return { ok: false, error: "Session token refreshed; reloading HUD..." };
      }
      const data = await res.json();
      if (!data.ok) return data;
      lastRes = data;
    }
    return lastRes || { ok: false, error: "No files found to stage." };
  }

  const TONE_COLORS = {
    emerald: "#34d399",
    cyan: "#22d3ee",
    gold: "#fbbf24",
    red: "#f87171",
    primary: "#38bdf8",
    muted: "#94a3b8",
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getFirstPendingAdviceIndex(state) {
    const liveItems = state?.telemetry?.live_advice || [];
    const pending = liveItems.find((it) => String(it.status || "").toLowerCase() === "pending");
    if (!pending) return null;
    const n = Number(pending.index);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  async function apiGet(path) {
    const res = await fetch(path, { cache: "no-store" });
    let data = {};
    try {
      data = await res.json();
    } catch (_e) {
      data = { ok: false, error: `http_${res.status}` };
    }
    if (!res.ok && data && typeof data === "object") {
      data._httpStatus = res.status;
    }
    return data;
  }

  async function apiMutate(method, path, body = {}) {
    const res = await fetch(path, {
      method,
      headers: {
        "Content-Type": "application/json",
        "X-Unity-Token": token,
      },
      body: method === "DELETE" ? undefined : JSON.stringify(body),
    });
    if (res.status === 401) {
      // Service restarted with a new ephemeral session token — reload cleanly to pick it up
      window.location.reload();
      return { ok: false, error: "Session token refreshed; reloading HUD..." };
    }
    return res.json();
  }

  const apiPost = (path, body = {}) => apiMutate("POST", path, body);

  function resolveBind(state, bindPath) {
    if (!bindPath || !state) return "";
    const parts = String(bindPath).split(".");
    let cur = state;
    for (const p of parts) {
      if (cur == null) return "";
      if (p === "length" && Array.isArray(cur)) {
        cur = cur.length;
      } else {
        cur = cur[p];
      }
    }
    if (typeof cur === "boolean") return cur ? "YES" : "NO";
    if (cur == null) return "--";
    return String(cur);
  }

  // =========================================================================
  // Full-Fledged Program-Aware CLI Dropdown Console
  // =========================================================================
  function setCliOpen(open) {
    cliOpen = Boolean(open);
    const panel = document.getElementById("cli-dropdown");
    const btn = document.getElementById("btn-cli-dropdown");
    const caret = document.getElementById("cli-caret");
    panel.classList.toggle("hidden", !cliOpen);
    btn.classList.toggle("open", cliOpen);
    btn.setAttribute("aria-expanded", String(cliOpen));
    caret.innerHTML = cliOpen ? "&#9652;" : "&#9662;";
    if (cliOpen) {
      if (cliEntries.length === 0) {
        cliEntries.push({
          prompt: currentState?.cli_prompt || "fritshield $",
          command: "welcome",
          ok: true,
          reply: "Program-Aware FritShield Unity CLI ready. Type `help`, `topics`, `man c2`, `ask which nodes are online?`, `skills | grep -i host`, or `ui build service manager`. Press Tab for live autocomplete.",
          output: "",
          suggested_commands: ["help", "whoami", "topics", "runbook list", "ui build all-in-one tabbed admin cockpit"],
        });
        renderCliOutput();
      }
      setTimeout(() => document.getElementById("cli-input")?.focus(), 20);
    } else {
      hideCliSuggest();
    }
  }

  function hideCliSuggest() {
    cliSuggestions = [];
    cliSuggestIdx = -1;
    const box = document.getElementById("cli-suggest");
    box.classList.add("hidden");
    box.innerHTML = "";
  }

  function renderCliSuggest() {
    const box = document.getElementById("cli-suggest");
    if (!cliSuggestions.length) {
      hideCliSuggest();
      return;
    }
    box.classList.remove("hidden");
    box.innerHTML = cliSuggestions
      .map(
        (s, idx) => `
      <div class="cli-suggest-item ${idx === cliSuggestIdx ? "active" : ""}" data-sug-idx="${idx}">
        <span class="cli-suggest-val">${esc(s.value)}</span>
        <span class="pill pill-cyan">${esc(s.kind)}</span>
        <span class="cli-suggest-desc">${esc(s.desc)}</span>
      </div>`
      )
      .join("");
    box.querySelectorAll("[data-sug-idx]").forEach((el) => {
      el.addEventListener("mousedown", (e) => {
        e.preventDefault();
        applyCliSuggestion(Number(el.dataset.sugIdx));
      });
    });
  }

  function applyCliSuggestion(idx) {
    const sug = cliSuggestions[idx];
    if (!sug) return;
    const input = document.getElementById("cli-input");
    const raw = input.value;
    if (!raw.trim() || raw.endsWith(" ")) {
      input.value = raw + sug.value + " ";
    } else {
      const parts = raw.split(/\s+/);
      parts[parts.length - 1] = sug.value;
      input.value = parts.join(" ") + " ";
    }
    hideCliSuggest();
    input.focus();
  }

  async function fetchCliSuggestions(val) {
    const res = await apiPost("/api/v1/cli/complete", { input: val });
    cliSuggestions = res.suggestions || [];
    cliSuggestIdx = cliSuggestions.length ? 0 : -1;
    renderCliSuggest();
  }

  function renderCliOutput() {
    const box = document.getElementById("cli-output");
    if (!cliEntries.length) {
      box.innerHTML = '<div class="muted">CLI cleared. Type `help` or press Tab for completions.</div>';
      return;
    }
    box.innerHTML = cliEntries
      .map((entry, i) => {
        const apr = entry.approval;
        const aprBtns = apr
          ? `<div class="cli-inline-actions">
               <button class="btn btn-emerald btn-xs" data-cli-approve="${esc(apr.approval_id)}" type="button">Approve &amp; Run (${esc(apr.approval_id)})</button>
               <button class="btn btn-danger btn-xs" data-cli-reject="${esc(apr.approval_id)}" type="button">Reject</button>
             </div>`
          : "";
        const uiBtn = entry.blueprint
          ? `<div class="cli-inline-actions">
               <button class="btn btn-primary btn-xs" data-cli-view-ui="${i}" type="button">View Generated Workspace: ${esc(entry.blueprint.name)}</button>
             </div>`
          : "";
        const sugChips =
          entry.suggested_commands && entry.suggested_commands.length
            ? `<div class="cli-inline-actions">${entry.suggested_commands
                .map((c) => `<button class="cli-pill" data-cli-run-inline="${esc(c)}" type="button">${esc(c)}</button>`)
                .join("")}</div>`
            : "";
        const sugActBtns =
          entry.suggested_actions && entry.suggested_actions.length
            ? `<div class="cli-inline-actions"><span class="muted" style="align-self:center;font-size:0.72rem;">Next steps:</span>${entry.suggested_actions
                .map((a) => renderActionButton(a))
                .join("")}</div>`
            : "";
        return `
        <div class="cli-entry ${entry.ok === false ? "err" : ""}">
          <div class="cli-entry-cmd">
            <span>${esc(entry.prompt)} ${esc(entry.command)}</span>
            <span class="pill ${entry.ok === false ? "pill-red" : "pill-cyan"}">${esc(entry.intent || "cli")}</span>
          </div>
          ${entry.reply ? `<div class="cli-entry-reply">${esc(entry.reply)}</div>` : ""}
          ${entry.output ? `<pre>${esc(entry.output)}</pre>` : ""}
          ${aprBtns}
          ${uiBtn}
          ${sugChips}
          ${sugActBtns}
        </div>`;
      })
      .join("");

    box.querySelectorAll("[data-cli-approve]").forEach((btn) => {
      btn.addEventListener("click", () => execCliCommand(`approve ${btn.dataset.cliApprove}`));
    });
    box.querySelectorAll("[data-cli-reject]").forEach((btn) => {
      btn.addEventListener("click", () => execCliCommand(`reject ${btn.dataset.cliReject}`));
    });
    box.querySelectorAll("[data-cli-run-inline]").forEach((btn) => {
      btn.addEventListener("click", () => execCliCommand(btn.dataset.cliRunInline));
    });
    box.querySelectorAll("[data-gen-action]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setCliOpen(false);
        executeGenAction(JSON.parse(btn.dataset.genAction));
      });
    });
    box.querySelectorAll("[data-cli-view-ui]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setCliOpen(false);
        document.getElementById("genui-grid")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });

    box.scrollTop = box.scrollHeight;
  }

  let chatFilter = "all";
  let lastChatData = null;

  async function execCliCommand(commandLine, { openDrawer = false, confirmId = null } = {}) {
    const clean = String(commandLine || "").trim();
    if (!clean) return;
    if (openDrawer && !cliOpen) setCliOpen(true);
    cliCmdHistory.push(clean);
    if (cliCmdHistory.length > 80) cliCmdHistory = cliCmdHistory.slice(-80);
    cliHistoryCursor = cliCmdHistory.length;
    hideCliSuggest();

    const targetNode = document.getElementById("cli-target-node")?.value || "local";
    const promptBefore = currentState?.cli_prompt || "fritshield $";
    const payload = { command: clean, target_node: targetNode };
    if (confirmId) payload.confirm_id = confirmId;
    const res = await apiPost("/api/v1/cli/exec", payload);
    if (res.confirm_required && res.confirm_id) {
      if (window.confirm(res.reply || `Confirm remote action on ${targetNode}?`)) {
        return execCliCommand(clean, { openDrawer, confirmId: res.confirm_id });
      }
    }
    if (res.intent === "clear_cli") {
      cliEntries = [];
    } else {
      cliEntries.push({
        prompt: targetNode && targetNode !== "local" ? `[${targetNode}]$` : promptBefore,
        command: clean,
        ok: res.ok !== false,
        intent: res.intent || "cli",
        reply: res.reply || res.error || "",
        output: res.output || "",
        approval: res.approval || null,
        blueprint: res.blueprint || null,
        suggested_commands: res.suggested_commands || [],
        suggested_actions: res.suggested_actions || [],
      });
      if (cliEntries.length > 60) cliEntries = cliEntries.slice(-60);
    }
    renderCliOutput();
    await refreshState();
  }

  // =========================================================================
  // Composable GenUI v2 Primitives Renderer (Zero Raw HTML / Zero XSS)
  // =========================================================================
  function getDynamicOptions(source, state) {
    if (source === "$fleet_nodes") {
      return (state.fleet?.nodes || []).map((n) => ({ value: n.node_id, label: `${n.node_id} (Tier ${n.hardware_tier})` }));
    }
    if (source === "$ssh_fleet_nodes") {
      return (state.fleet?.nodes || [])
        .filter((n) => String(n.kind || "node") !== "mobile")
        .map((n) => ({ value: n.node_id, label: `${n.node_id}${n.peer_ip ? ` (${n.peer_ip})` : ` (Tier ${n.hardware_tier})`}` }));
    }
    if (source === "$fleet_nodes_with_all") {
      return [{ value: "*", label: "ALL NODES (BROADCAST)" }].concat(
        (state.fleet?.nodes || []).map((n) => ({ value: n.node_id, label: `${n.node_id} (${n.posture})` }))
      );
    }
    if (source === "$allowed_services") {
      return (state.allowed_services || []).map((s) => ({ value: s, label: s }));
    }
    if (source === "$allowed_scan_roots") {
      return (state.allowed_scan_roots || ["/tmp", "/var/tmp", "/home"]).map((p) => ({ value: p, label: `${p} (allowlisted)` }));
    }
    if (source === "$postures") {
      return (state.allowed_postures || ["NORMAL", "ELEVATED", "CONTAINMENT"]).map((p) => ({ value: p, label: p }));
    }
    if (source === "$c2_actions") {
      return (state.allowed_c2_actions || ["clam_scan", "endpoint_check", "suite_update", "reapply_tier"]).map((c) => ({ value: c, label: c }));
    }
    if (source === "$sniper_operations") {
      return (state.sniper?.operations || []).map((op) => ({
        value: op.id,
        label: `${op.id} [${op.risk_tier}] — ${op.title}`,
      }));
    }
    if (source === "$rollback_ready_nodes") {
      return (state.fleet?.nodes || [])
        .filter((n) => Boolean(n.rollback_available))
        .map((n) => ({ value: n.node_id, label: `${n.node_id} (${n.version} -> LKG ${n.previous_version || "cached"})` }));
    }
    if (source === "$role_skills") {
      return (state.skills || []).map((s) => ({ value: s.id, label: `${s.id} (${s.risk})` }));
    }
    if (source === "$ai_providers") {
      return (state.ai_engine?.available_providers || []).map((p) => ({ value: p, label: p }));
    }
    if (source === "$bashcraft_tools") {
      return (state.bashcraft_tools || []).map((t) => ({ value: t.id, label: `${t.id} [${t.risk}] — ${t.desc}` }));
    }
    return [];
  }

  function resolveChartSeries(comp, state) {
    if (comp.source === "fleet_attestation") {
      return (state.fleet?.nodes || []).map((n) => ({
        label: n.node_id,
        value: Number(n.attestation_score || 0),
        tone: Number(n.attestation_score || 0) >= 95 ? "emerald" : "gold",
      }));
    }
    if (comp.source === "skills_by_risk") {
      const counts = { read_only: 0, mutating: 0, privileged: 0 };
      for (const s of state.skills || []) {
        if (counts[s.risk] != null) counts[s.risk] += 1;
      }
      return [
        { label: "Read-Only", value: counts.read_only, tone: "cyan" },
        { label: "Mutating", value: counts.mutating, tone: "emerald" },
        { label: "Privileged", value: counts.privileged, tone: "gold" },
      ];
    }
    if (comp.source === "skills_by_category") {
      const counts = {};
      for (const s of state.skills || []) {
        counts[s.category] = (counts[s.category] || 0) + 1;
      }
      const tones = ["cyan", "emerald", "gold", "primary", "red"];
      return Object.entries(counts)
        .slice(0, 7)
        .map(([k, v], i) => ({ label: k, value: v, tone: tones[i % tones.length] }));
    }
    if (comp.source === "cpu_history") {
      return (state.telemetry?.history || []).map((pt, i) => ({
        label: String(i),
        value: Number(pt.cpu_pct || 0),
        tone: "cyan",
      }));
    }
    if (comp.source === "mem_history") {
      return (state.telemetry?.history || []).map((pt, i) => ({
        label: String(i),
        value: Number(pt.mem_pct || 0),
        tone: "emerald",
      }));
    }
    if (comp.source === "gpu_history") {
      return (state.telemetry?.history || [])
        .filter((pt) => pt.gpu_pct != null)
        .map((pt, i) => ({
          label: String(i),
          value: Number(pt.gpu_pct || 0),
          tone: "gold",
        }));
    }
    return comp.series || [];
  }

  function renderSvgChart(comp, state) {
    const series = resolveChartSeries(comp, state);
    if (!series.length) return '<div class="muted">Collecting live samples...</div>';
    const maxVal = Math.max(1, ...series.map((s) => Number(s.value) || 0));

    if (comp.chart_type === "sparkline") {
      const w = 320;
      const h = 76;
      const pad = 6;
      const ceiling = Math.max(100, maxVal);
      const pts = series.map((s, idx) => {
        const x = series.length === 1 ? w / 2 : pad + (idx / (series.length - 1)) * (w - pad * 2);
        const y = h - pad - (Math.max(0, Number(s.value || 0)) / ceiling) * (h - pad * 2);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      });
      const color = TONE_COLORS[series[series.length - 1]?.tone] || TONE_COLORS.cyan;
      const latest = series[series.length - 1]?.value ?? 0;
      const areaPts = `${pad},${h - pad} ${pts.join(" ")} ${w - pad},${h - pad}`;
      return `
        <div class="g-chart-box">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;">
            <span class="g-chart-title" style="margin:0;">${esc(comp.title || "Live Trend")}</span>
            <strong style="color:${color};font-family:var(--mono);font-size:0.84rem;">${esc(latest)}%</strong>
          </div>
          <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:76px;" aria-label="${esc(comp.title || "Sparkline")}">
            <polygon points="${areaPts}" fill="${color}" fill-opacity="0.14" />
            <polyline fill="none" stroke="${color}" stroke-width="2" points="${pts.join(" ")}" />
          </svg>
        </div>`;
    }

    if (comp.chart_type === "donut") {
      const total = Math.max(1, series.reduce((acc, s) => acc + Math.max(0, Number(s.value) || 0), 0));
      const r = 42;
      const circ = 2 * Math.PI * r;
      let offset = 0;
      const segs = series
        .map((s) => {
          const v = Math.max(0, Number(s.value) || 0);
          const len = (v / total) * circ;
          const color = TONE_COLORS[s.tone] || TONE_COLORS.cyan;
          const seg = `<circle cx="58" cy="58" r="${r}" fill="transparent" stroke="${color}" stroke-width="14" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 58 58)" />`;
          offset += len;
          return seg;
        })
        .join("");
      const legend = series
        .map((s) => `<span class="g-legend-item"><span class="g-legend-dot" style="background:${TONE_COLORS[s.tone] || TONE_COLORS.cyan};"></span>${esc(s.label)}: <strong>${esc(s.value)}</strong></span>`)
        .join("");
      return `
        <div class="g-chart-box">
          ${comp.title ? `<div class="g-chart-title">${esc(comp.title)}</div>` : ""}
          <div style="display:flex;align-items:center;gap:0.9rem;flex-wrap:wrap;">
            <svg width="116" height="116" viewBox="0 0 116 116" aria-label="${esc(comp.title || "Donut chart")}">
              <circle cx="58" cy="58" r="${r}" fill="transparent" stroke="#132036" stroke-width="14" />
              ${segs}
              <text x="58" y="62" text-anchor="middle" fill="#e2e8f0" font-size="14" font-weight="700">${esc(total)}</text>
            </svg>
            <div class="g-chart-legend" style="flex-direction:column;margin-top:0;">${legend}</div>
          </div>
        </div>`;
    }

    if (comp.chart_type === "horizontal_bar") {
      const rows = series
        .map((s) => {
          const pct = Math.max(4, Math.min(100, (Number(s.value || 0) / maxVal) * 100));
          const color = TONE_COLORS[s.tone] || TONE_COLORS.emerald;
          return `
            <div class="g-meter-row">
              <div class="g-meter-meta"><span>${esc(s.label)}</span><strong>${esc(s.value)}</strong></div>
              <div class="g-meter-track"><div class="g-meter-fill" style="width:${pct.toFixed(1)}%;background:${color};"></div></div>
            </div>`;
        })
        .join("");
      return `<div class="g-chart-box">${comp.title ? `<div class="g-chart-title">${esc(comp.title)}</div>` : ""}${rows}</div>`;
    }

    // Vertical SVG Bar Chart
    const w = 320;
    const h = 110;
    const barW = Math.max(16, Math.floor((w - 20) / series.length) - 8);
    const bars = series
      .map((s, idx) => {
        const bh = Math.max(6, Math.round((Number(s.value || 0) / maxVal) * (h - 28)));
        const x = 12 + idx * (barW + 8);
        const y = h - 18 - bh;
        const color = TONE_COLORS[s.tone] || TONE_COLORS.cyan;
        return `
          <rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="3" fill="${color}" />
          <text x="${x + barW / 2}" y="${y - 3}" text-anchor="middle" fill="#cbd5e1" font-size="9">${esc(s.value)}</text>
          <text x="${x + barW / 2}" y="${h - 4}" text-anchor="middle" fill="#94a3b8" font-size="8.5">${esc(String(s.label).slice(0, 9))}</text>`;
      })
      .join("");
    return `
      <div class="g-chart-box">
        ${comp.title ? `<div class="g-chart-title">${esc(comp.title)}</div>` : ""}
        <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:118px;" aria-label="${esc(comp.title || "Bar chart")}">${bars}</svg>
      </div>`;
  }

  function resolveTableRows(comp, state) {
    let rows = [];
    if (comp.source === "fleet.nodes") rows = state.fleet?.nodes || [];
    else if (comp.source === "fleet.rollbacks") rows = state.fleet?.rollbacks || [];
    else if (comp.source === "fleet.recent_tasks") rows = state.fleet?.recent_tasks || [];
    else if (comp.source === "fleet.correlation_alerts") rows = state.fleet?.correlation_alerts || [];
    else if (comp.source === "sniper.executions") rows = state.sniper?.executions || [];
    else if (comp.source === "remote_sessions") rows = state.remote_sessions || [];
    else if (comp.source === "skills") rows = state.skills || [];
    else if (comp.source === "audit_recent") rows = state.audit_recent || [];
    else if (comp.source === "approvals") rows = state.approvals || [];
    else if (comp.source === "pipeline.stages") rows = state.pipeline?.stages || [];
    else if (comp.source === "fleet.recent_messages") rows = state.fleet?.recent_messages || [];
    else if (comp.source === "telemetry.top_processes") rows = state.telemetry?.top_processes || [];
    else if (comp.source === "telemetry.services") rows = state.telemetry?.services || [];
    else if (comp.source === "telemetry.journal_events") rows = state.telemetry?.journal_events || [];
    else if (comp.source === "telemetry.live_advice") rows = state.telemetry?.live_advice || [];
    else rows = comp.rows || [];

    if (comp.filter_key && comp.filter_value) {
      const fv = String(comp.filter_value).toLowerCase();
      rows = rows.filter((r) => String(r[comp.filter_key] ?? "").toLowerCase().includes(fv));
    }
    return rows.slice(0, comp.limit || 12);
  }

  function renderActionButton(act, extraAttrs = "") {
    const toneClass = act.tone ? `btn-${act.tone}` : "btn-cyan";
    const payload = esc(JSON.stringify(act));
    return `<button class="btn ${toneClass} btn-sm" data-gen-action="${payload}" ${extraAttrs} type="button">${esc(act.label)}</button>`;
  }

  function renderComponent(comp, state, uidPrefix) {
    if (!comp || !comp.kind) return "";

    if (comp.kind === "callout") {
      return `
        <div class="g-callout tone-${esc(comp.tone || "cyan")}">
          ${comp.title ? `<strong>${esc(comp.title)}</strong>` : ""}
          <div>${esc(comp.text)}</div>
        </div>`;
    }

    if (comp.kind === "kpi_strip") {
      return `
        <div class="g-kpi-strip">
          ${(comp.items || [])
            .map((it) => {
              const rawVal = it.bind ? resolveBind(state, it.bind) : it.value ?? "--";
              return `
                <div class="g-kpi">
                  <div class="g-kpi-label">${esc(it.label)}</div>
                  <div class="g-kpi-val tone-${esc(it.tone || "cyan")}">${esc(rawVal)}${esc(it.suffix || "")}</div>
                </div>`;
            })
            .join("")}
        </div>`;
    }

    if (comp.kind === "bar_meter") {
      return `
        <div>
          ${(comp.meters || [])
            .map((m) => {
              const rawVal = m.bind ? Number(resolveBind(state, m.bind)) || 0 : Number(m.value ?? 0);
              const pct = Math.max(0, Math.min(100, (rawVal / (m.max || 100)) * 100));
              return `
                <div class="g-meter-row">
                  <div class="g-meter-meta"><span>${esc(m.label)}</span><strong>${esc(rawVal)}${esc(m.unit || "%")}</strong></div>
                  <div class="g-meter-track"><div class="g-meter-fill tone-${esc(m.tone || "emerald")}" style="width:${pct.toFixed(1)}%"></div></div>
                </div>`;
            })
            .join("")}
        </div>`;
    }

    if (comp.kind === "mini_chart") {
      return renderSvgChart(comp, state);
    }

    if (comp.kind === "kv_list") {
      return `
        <div>
          ${(comp.rows || [])
            .map((r) => {
              const val = r.bind ? resolveBind(state, r.bind) : r.value ?? "--";
              return `
                <div class="node-row">
                  <span>${esc(r.key)}</span>
                  ${r.badge ? `<span class="pill pill-${esc(r.tone || "cyan")}">${esc(val)}</span>` : `<code>${esc(val)}</code>`}
                </div>`;
            })
            .join("")}
        </div>`;
    }

    if (comp.kind === "action_bar") {
      return `<div class="btn-row">${(comp.actions || []).map((a) => renderActionButton(a)).join("")}</div>`;
    }

    if (comp.kind === "action_form") {
      const formMeta = esc(JSON.stringify({ skill_id: comp.skill_id, cli_template: comp.cli_template }));
      const fieldsHtml = (comp.fields || [])
        .map((f) => {
          const fid = `${uidPrefix}-${f.name}`;
          if (f.type === "select") {
            const opts = f.options_source ? getDynamicOptions(f.options_source, state) : f.options || [];
            return `
              <label class="g-field">
                <span>${esc(f.label)}</span>
                <select name="${esc(f.name)}" id="${esc(fid)}">
                  ${opts
                    .map((o) => `<option value="${esc(o.value)}" ${String(f.default ?? "") === String(o.value) ? "selected" : ""}>${esc(o.label)}</option>`)
                    .join("")}
                </select>
              </label>`;
          }
          if (f.type === "checkbox") {
            return `
              <label class="g-field" style="flex-direction:row;align-items:center;gap:0.45rem;">
                <input type="checkbox" name="${esc(f.name)}" ${f.default ? "checked" : ""}>
                <span>${esc(f.label)}</span>
              </label>`;
          }
          return `
            <label class="g-field">
              <span>${esc(f.label)}</span>
              <input type="${f.type === "number" ? "number" : "text"}" name="${esc(f.name)}" value="${esc(f.default ?? "")}" placeholder="${esc(f.placeholder || "")}" ${f.required ? "required" : ""}>
            </label>`;
        })
        .join("");

      return `
        <form class="g-form" data-gen-form="${formMeta}">
          ${comp.title ? `<div class="g-form-title">${esc(comp.title)}</div>` : ""}
          ${comp.description ? `<div class="muted">${esc(comp.description)}</div>` : ""}
          <div class="g-form-fields">${fieldsHtml}</div>
          <div class="btn-row">
            <button class="btn btn-${esc(comp.submit_tone || "emerald")} btn-sm" type="submit">${esc(comp.submit_label || "Execute")}</button>
          </div>
        </form>`;
    }

    if (comp.kind === "file_drop") {
      if (state.role !== "host") return "";
      const sshNodes = getDynamicOptions("$ssh_fleet_nodes", state);
      const draftKey = comp._draftKey || uidPrefix;
      const draft = dropDrafts.get(draftKey) || {};
      const selNode = draft.node_id || comp.default_node || (sshNodes[0]?.value || "");
      const localPath = draft.local_path ?? "";
      const remoteDest = draft.remote_dest ?? comp.default_remote_dest ?? "";
      const resume = draft.resume !== undefined ? Boolean(draft.resume) : Boolean(comp.default_resume ?? true);
      const statusHtml = draft.error
        ? `<div class="drop-status drop-status-err">${esc(draft.error)}</div>`
        : draft.display_name
        ? `<div class="drop-status drop-status-ok">Ready: <strong>${esc(draft.display_name)}</strong> (${esc(formatBytes(draft.size_bytes || 0))}) &rarr; <code>${esc(localPath)}</code></div>`
        : `<div class="drop-status muted">Tip: Drag from Files/Desktop (0-copy local path when available) or click Browse Files.</div>`;
      const nodeOptions = sshNodes.length
        ? sshNodes.map((o) => `<option value="${esc(o.value)}" ${String(selNode) === String(o.value) ? "selected" : ""}>${esc(o.label)}</option>`).join("")
        : `<option value="">No SSH-capable workstation nodes paired yet</option>`;

      return `
        <div class="file-drop-card" data-file-drop-card="${esc(draftKey)}" data-drop-skill="${esc(comp.skill_id || "bashcraft_send_file")}">
          ${comp.title ? `<div class="g-form-title">${esc(comp.title)}</div>` : ""}
          ${comp.description ? `<div class="muted" style="margin-bottom:0.45rem;">${esc(comp.description)}</div>` : ""}
          <div class="file-drop-zone" data-drop-zone="${esc(draftKey)}" tabindex="0" role="button" aria-label="Drag and drop files or folders here, or click to browse">
            <div class="file-drop-icon">&#8682;</div>
            <div class="file-drop-headline">Drag &amp; Drop File or Folder Here</div>
            <div class="muted" style="font-size:0.76rem;">One-way Host &rarr; Node SSH transfer &bull; Click to browse files or paste a local path below</div>
            <div class="btn-row" style="justify-content:center;margin-top:0.45rem;">
              <button class="btn btn-cyan btn-xs" data-drop-browse-files="${esc(draftKey)}" type="button">Browse Files</button>
              <button class="btn btn-ghost btn-xs" data-drop-browse-dir="${esc(draftKey)}" type="button">Browse Folder</button>
              ${localPath ? `<button class="btn btn-ghost btn-xs" data-drop-clear="${esc(draftKey)}" type="button">Clear</button>` : ""}
            </div>
            <input type="file" class="hidden" data-drop-file-input="${esc(draftKey)}" multiple>
            <input type="file" class="hidden" data-drop-dir-input="${esc(draftKey)}" webkitdirectory directory multiple>
          </div>
          ${statusHtml}
          <div class="g-form-fields" style="margin-top:0.5rem;">
            <label class="g-field">
              <span>Target SSH Workstation Node</span>
              <select data-drop-field="node_id">
                ${nodeOptions}
              </select>
            </label>
            <label class="g-field">
              <span>Local Host Path (auto-filled on drop, or paste any multi-GB backup path)</span>
              <input type="text" data-drop-field="local_path" value="${esc(localPath)}" placeholder="~/Downloads/archive.tar.zst">
            </label>
            <label class="g-field">
              <span>Remote Destination on Node (blank = remote home ~)</span>
              <input type="text" data-drop-field="remote_dest" value="${esc(remoteDest)}" placeholder="~/Downloads/">
            </label>
            <label class="g-field" style="flex-direction:row;align-items:center;gap:0.45rem;">
              <input type="checkbox" data-drop-field="resume" ${resume ? "checked" : ""}>
              <span>Resumable multi-GB transfer (<code>rsync --partial</code>, no wall-clock timeout)</span>
            </label>
          </div>
          <div class="btn-row" style="margin-top:0.5rem;">
            <button class="btn btn-${esc(comp.submit_tone || "cyan")} btn-sm" data-drop-submit="${esc(draftKey)}" type="button" ${!sshNodes.length ? "disabled" : ""}>${esc(comp.submit_label || "Stage Host -> Node Transfer (Approval + pkexec)")}</button>
          </div>
        </div>`;
    }

    if (comp.kind === "data_table") {
      const rows = resolveTableRows(comp, state);
      const cols = comp.columns && comp.columns.length ? comp.columns : rows.length ? Object.keys(rows[0]).slice(0, 4).map((k) => ({ key: k, label: k })) : [];
      const hasActions = (comp.row_actions || []).length > 0;
      const tableId = `${uidPrefix}-tbl`;
      return `
        <div class="g-table-wrap" data-table-id="${esc(tableId)}">
          ${comp.searchable ? `<input class="g-table-search" data-table-search="${esc(tableId)}" type="search" placeholder="Filter ${rows.length} row(s)...">` : ""}
          <table class="g-table" id="${esc(tableId)}">
            <thead>
              <tr>
                ${cols.map((c) => `<th>${esc(c.label)}</th>`).join("")}
                ${hasActions ? "<th>Actions</th>" : ""}
              </tr>
            </thead>
            <tbody>
              ${
                rows
                  .map((r) => {
                    const cells = cols
                      .map((c) => {
                        let v = r[c.key];
                        if (c.key === "entry_hash" && typeof v === "string") v = v.slice(0, 14);
                        return `<td>${c.badge ? `<span class="pill pill-cyan">${esc(v)}</span>` : esc(v)}</td>`;
                      })
                      .join("");
                    const actCell = hasActions
                      ? `<td><div class="btn-row">${(comp.row_actions || [])
                          .map((ra) => {
                            const bound = JSON.parse(JSON.stringify(ra));
                            if (bound.type === "skill" && bound.param_map) {
                              bound.params = bound.params || {};
                              for (const [pk, colKey] of Object.entries(bound.param_map)) {
                                bound.params[pk] = r[colKey];
                              }
                            }
                            if (bound.type === "cli" && bound.command) {
                              bound.command = bound.command.replace(/\{([A-Za-z0-9_]+)\}/g, (_, k) => String(r[k] ?? ""));
                            }
                            if (bound.type === "genui" && bound.prompt) {
                              bound.prompt = bound.prompt.replace(/\{([A-Za-z0-9_]+)\}/g, (_, k) => String(r[k] ?? ""));
                            }
                            return renderActionButton(bound);
                          })
                          .join("")}</div></td>`
                      : "";
                    return `<tr>${cells}${actCell}</tr>`;
                  })
                  .join("") || `<tr><td colspan="${cols.length + (hasActions ? 1 : 0)}" class="muted">No records available.</td></tr>`
              }
            </tbody>
          </table>
        </div>`;
    }

    if (comp.kind === "stepper") {
      return `
        <div class="g-stepper">
          ${(comp.steps || [])
            .map(
              (st) => `
            <div class="g-step">
              <div>
                <div class="g-step-title">${esc(st.title)}</div>
                <div class="muted">${esc(st.detail)}</div>
              </div>
              ${st.action ? renderActionButton(st.action) : ""}
            </div>`
            )
            .join("")}
        </div>`;
    }

    if (comp.kind === "tabs") {
      const tabs = comp.tabs || [];
      if (!tabs.length) return "";
      const groupId = `${uidPrefix}-tabs`;
      return `
        <div data-tab-group="${esc(groupId)}">
          <div class="g-tabs-bar">
            ${tabs
              .map((t, i) => `<button class="g-tab-btn ${i === 0 ? "active" : ""}" data-tab-btn="${esc(groupId)}" data-tab-idx="${i}" type="button">${esc(t.label)}</button>`)
              .join("")}
          </div>
          ${tabs
            .map(
              (t, i) => `
            <div class="g-tab-pane ${i === 0 ? "" : "hidden"}" data-tab-pane="${esc(groupId)}" data-tab-idx="${i}">
              ${(t.components || []).map((ch, ci) => renderComponent(ch, state, `${groupId}-${i}-${ci}`)).join("")}
            </div>`
            )
            .join("")}
        </div>`;
    }

    if (comp.kind === "log_stream") {
      let entries = [];
      if (comp.source === "audit_recent") {
        entries = (state.audit_recent || []).slice(0, comp.limit || 8).map((e) => ({
          left: `#${e.seq} ${e.event_type}`,
          right: String(e.entry_hash || "").slice(0, 12),
        }));
      } else if (comp.source === "fleet.recent_messages") {
        entries = (state.fleet?.recent_messages || []).slice(0, comp.limit || 8).map((m) => ({
          left: `[${m.from} -> ${m.to}] ${m.summary}`,
          right: m.kind,
        }));
      } else if (comp.source === "cli_history") {
        entries = (state.cli_history || []).slice(-(comp.limit || 8)).reverse().map((c) => ({
          left: `$ ${c.command}`,
          right: c.ok ? "OK" : "ERR",
        }));
      } else if (comp.source === "telemetry.journal_events") {
        entries = (state.telemetry?.journal_events || []).slice(0, comp.limit || 10).map((ev) => ({
          left: `[${ev.unit}] ${ev.message}`,
          right: String(ev.severity || "info").toUpperCase(),
        }));
      } else if (comp.source === "sniper.executions") {
        entries = (state.sniper?.executions || []).slice(0, comp.limit || 8).map((ex) => ({
          left: `[${ex.target_node}] ${ex.operation}: ${ex.instruction}`,
          right: String(ex.status || "planned").toUpperCase(),
        }));
      } else if (comp.source === "fleet.recent_tasks") {
        entries = (state.fleet?.recent_tasks || []).slice(0, comp.limit || 8).map((t) => ({
          left: `[${t.assigned_to || "*"}] ${t.task_type}`,
          right: String(t.status || "queued").toUpperCase(),
        }));
      } else if (comp.source === "fleet.correlation_alerts") {
        entries = (state.fleet?.correlation_alerts || []).slice(0, comp.limit || 8).map((a) => ({
          left: `[${a.nodes || "fleet"}] ${a.explanation || a.summary}`,
          right: String(a.verdict || a.severity || "info").toUpperCase(),
        }));
      } else {
        entries = (state.stage_transcript || []).slice(0, comp.limit || 8).map((t) => ({
          left: `${t.input} -> ${t.reply}`,
          right: t.intent,
        }));
      }
      return `
        <div>
          ${comp.title ? `<div class="muted" style="margin-bottom:0.35rem;">${esc(comp.title)}</div>` : ""}
          <div class="g-log-box">
            ${entries.map((r) => `<div class="g-log-row"><span>${esc(r.left)}</span><code class="muted">${esc(r.right)}</code></div>`).join("") || '<div class="muted">No log events yet.</div>'}
          </div>
        </div>`;
    }

    if (comp.kind === "cli_snippet") {
      return `
        <div class="g-cli-snippet">
          ${comp.title ? `<div class="muted">${esc(comp.title)}</div>` : ""}
          <div class="btn-row">
            ${(comp.commands || [])
              .map((c) => `<button class="cli-pill" data-widget-cli="${esc(c.command)}" type="button">$ ${esc(c.label)}</button>`)
              .join("")}
          </div>
          <form class="g-cli-inline-form" data-widget-cli-form="1">
            <input type="text" placeholder="${esc(comp.placeholder || "Run governed CLI command...")}" autocomplete="off">
            <button class="btn btn-emerald btn-xs" type="submit">Run</button>
          </form>
        </div>`;
    }

    if (comp.kind === "diff_view") {
      let leftLabel = comp.left_label || "Before / Baseline";
      let rightLabel = comp.right_label || "After / Target";
      let beforeObj = comp.before || {};
      let afterObj = comp.after || {};
      if (comp.source === "sniper.latest_diff") {
        const latest = (state.sniper?.executions || [])[0];
        if (latest && latest.diff) {
          leftLabel = latest.diff.left_label || leftLabel;
          rightLabel = latest.diff.right_label || rightLabel;
          beforeObj = latest.diff.before || {};
          afterObj = latest.diff.after || {};
        } else {
          beforeObj = { status: "No Sniper plan executed yet" };
          afterObj = { hint: "Run a Sniper command or click Preview Plan & Diff" };
        }
      } else if (comp.source === "fleet.version_diff") {
        const rbs = state.fleet?.rollbacks || [];
        beforeObj = {};
        afterObj = {};
        for (const r of rbs.slice(0, 8)) {
          beforeObj[r.node_id] = r.rollback_available ? `LKG ${r.previous_version}` : "No LKG cached yet";
          afterObj[r.node_id] = `${r.version} (${r.health_gate_status})`;
        }
        if (!rbs.length) {
          beforeObj = { fleet: "No workstation nodes paired" };
          afterObj = { fleet: "Pair a node to track versions & LKG snapshots" };
        }
      }
      const allKeys = Array.from(new Set([...Object.keys(beforeObj), ...Object.keys(afterObj)]));
      const renderSide = (obj, otherObj, isAfter) =>
        allKeys
          .map((k) => {
            const val = obj[k] ?? "--";
            const changed = String(beforeObj[k] ?? "") !== String(afterObj[k] ?? "");
            const cls = changed ? (isAfter ? "g-diff-row g-diff-added" : "g-diff-row g-diff-removed") : "g-diff-row";
            return `<div class="${cls}"><span>${esc(k)}</span><code>${esc(val)}</code></div>`;
          })
          .join("");
      return `
        <div class="g-diff-card">
          ${comp.title ? `<div class="g-form-title">${esc(comp.title)}</div>` : ""}
          <div class="g-diff-grid">
            <div class="g-diff-col">
              <div class="g-diff-hdr">${esc(leftLabel)}</div>
              ${renderSide(beforeObj, afterObj, false)}
            </div>
            <div class="g-diff-col">
              <div class="g-diff-hdr">${esc(rightLabel)}</div>
              ${renderSide(afterObj, beforeObj, true)}
            </div>
          </div>
          ${(comp.actions || []).length ? `<div class="btn-row" style="margin-top:0.5rem;">${comp.actions.map((a) => renderActionButton(a)).join("")}</div>` : ""}
        </div>`;
    }

    if (comp.kind === "exec_timeline") {
      let rows = [];
      if (comp.source === "sniper.executions") {
        rows = (state.sniper?.executions || []).slice(0, comp.limit || 8).map((ex) => ({
          id: ex.exec_id,
          title: `${ex.title || ex.operation} -> ${ex.target_node}`,
          status: ex.status || "planned",
          transport: ex.transport || "hive",
          preview: ex.command_preview || ex.instruction,
          steps: ex.steps || [],
        }));
      } else if (comp.source === "fleet.recent_tasks") {
        rows = (state.fleet?.recent_tasks || []).slice(-(comp.limit || 8)).reverse().map((t) => ({
          id: String(t.task_id || "").slice(0, 8),
          title: `${t.task_type} -> ${t.assigned_to || "*"}`,
          status: t.status || "queued",
          transport: "hive_task",
          preview: t.result ? JSON.stringify(t.result).slice(0, 160) : (t.timestamp || ""),
          steps: [],
        }));
      } else if (comp.source === "fleet.correlation_alerts") {
        rows = (state.fleet?.correlation_alerts || []).slice(0, comp.limit || 8).map((a) => ({
          id: String(a.alert_id || "").slice(0, 8),
          title: `${a.classification || a.alert_type} -> ${a.nodes || "fleet"}`,
          status: a.verdict === "benign" ? "done" : (a.severity === "critical" || a.verdict === "malicious" ? "failed" : "confirm_required"),
          transport: a.verdict || a.severity || "analyzed",
          preview: a.explanation || a.summary || "",
          steps: (a.recommended_actions || []).map((act, idx) => ({
            step: `Action ${idx + 1}`,
            status: "queued",
            detail: act,
          })),
        }));
      } else {
        rows = (comp.items || []).map((it, idx) => ({
          id: `st-${idx + 1}`,
          title: `${it.title}${it.target ? ` -> ${it.target}` : ""}`,
          status: it.status || "done",
          transport: "governed",
          preview: it.detail || "",
          steps: [],
        }));
      }
      const toneFor = (st) => {
        const s = String(st || "").toLowerCase();
        if (s === "completed" || s === "dispatched" || s === "done") return "emerald";
        if (s === "failed" || s === "blocked" || s === "rejected") return "red";
        if (s === "confirm_required" || s === "approval_required" || s === "queued") return "gold";
        return "cyan";
      };
      return `
        <div class="g-timeline-box">
          ${comp.title ? `<div class="g-form-title">${esc(comp.title)}</div>` : ""}
          ${
            rows.length
              ? rows
                  .map(
                    (r) => `
                <div class="g-tl-item">
                  <div class="g-tl-top">
                    <strong>${esc(r.title)}</strong>
                    <div style="display:flex;gap:0.35rem;align-items:center;">
                      <code class="muted">${esc(r.transport)}</code>
                      <span class="pill pill-${toneFor(r.status)}">${esc(r.status)}</span>
                    </div>
                  </div>
                  ${r.preview ? `<div class="g-tl-preview"><code>${esc(r.preview)}</code></div>` : ""}
                  ${
                    r.steps && r.steps.length
                      ? `<div class="g-tl-steps">${r.steps
                          .map((st) => `<span class="pill pill-${toneFor(st.status)}">${esc(st.step)}: ${esc(st.status)}</span>`)
                          .join("")}</div>`
                      : ""
                  }
                </div>`
                  )
                  .join("")
              : '<div class="muted">No remote executions recorded yet. Dispatch a Sniper or Node action to populate live timeline.</div>'
          }
        </div>`;
    }

    if (comp.kind === "target_matrix") {
      const nodes = (state.fleet?.nodes || []).filter((n) => String(n.kind || "node") === "node");
      return `
        <div class="g-matrix-wrap">
          ${comp.title ? `<div class="g-form-title">${esc(comp.title)}</div>` : ""}
          <div class="g-matrix-grid">
            ${
              nodes.length
                ? nodes
                    .map((n) => {
                      const nid = n.node_id;
                      const onlineTone = n.online !== false ? "emerald" : "muted";
                      const gateTone = n.health_gate_status === "healthy" ? "emerald" : n.health_gate_status === "rolled_back" ? "gold" : "cyan";
                      const customActs = (comp.node_actions || []).map((na) => {
                        const bound = JSON.parse(JSON.stringify(na));
                        if (bound.command) bound.command = bound.command.replace(/\{node_id\}/g, nid);
                        if (bound.prompt) bound.prompt = bound.prompt.replace(/\{node_id\}/g, nid);
                        return renderActionButton(bound);
                      });
                      const defaultActs = [];
                      if (comp.show_sniper) {
                        defaultActs.push(renderActionButton({ type: "cli", label: "Sniper Probe", tone: "cyan", command: `sniper exec ${nid} probe` }));
                        defaultActs.push(renderActionButton({ type: "cli", label: "Scan /tmp", tone: "primary", command: `sniper exec ${nid} scan /tmp` }));
                      }
                      if (comp.show_rollback) {
                        defaultActs.push(renderActionButton({ type: "cli", label: "Update", tone: "emerald", command: `node update ${nid}` }));
                        defaultActs.push(renderActionButton({ type: "cli", label: "Rollback LKG", tone: "gold", command: `node rollback ${nid}` }));
                      }
                      return `
                        <div class="g-matrix-card">
                          <div class="g-tl-top">
                            <strong>${esc(nid)}</strong>
                            <span class="pill pill-${onlineTone}">${n.online !== false ? "ONLINE" : "OFFLINE"}</span>
                          </div>
                          <div class="node-row"><span>Active Version</span><code>${esc(n.version || "unknown")}</code></div>
                          ${
                            comp.show_rollback
                              ? `<div class="node-row"><span>Cached LKG</span><code>${esc(n.rollback_available ? (n.previous_version || "ready") : "none")}</code></div>
                                 <div class="node-row"><span>Health Gate</span><span class="pill pill-${gateTone}">${esc(n.health_gate_status || "untested")}</span></div>`
                              : ""
                          }
                          <div class="node-row"><span>Posture / Tier</span><span><code>${esc(n.posture)}</code> &bull; T${esc(n.hardware_tier ?? 0)}</span></div>
                          <div class="btn-row" style="margin-top:0.45rem;">
                            ${(customActs.length ? customActs : defaultActs).join("")}
                          </div>
                        </div>`;
                    })
                    .join("")
                : '<div class="muted">No paired workstation nodes found.</div>'
            }
          </div>
        </div>`;
    }

    return "";
  }

  async function executeGenAction(act) {
    if (!act || !act.type) return;
    if (act.type === "skill") {
      await runSkill(act.skill_id, act.params || {});
    } else if (act.type === "cli") {
      await execCliCommand(act.command, { openDrawer: true });
    } else if (act.type === "preset") {
      await apiPost("/api/v1/genui/preset", { preset: act.preset });
      await refreshState();
    } else if (act.type === "genui") {
      await composeGenUI(act.prompt, "generate");
    } else if (act.type === "guide") {
      const secId = act.section || act.section_id || coachRecommended.section_id || "visual_tour";
      if (act.mode === "pin") {
        await manifestGuideSection(secId);
      } else {
        await openGuideCoach(secId, act.query || "");
      }
    }
  }

  // =========================================================================
  // Sticky Context-Aware User Guide & Interactive Coach Drawer
  // =========================================================================
  function syncStickyCoach(state) {
    if (!state) return;
    let rec = state.guide_context || { section_id: "visual_tour", hint: "Guide: HUD Visual Tour", reason: "", tone: "cyan" };
    if (activeHudPage === "comms" && !(state.approvals && state.approvals.length)) {
      rec = {
        section_id: "visual_tour",
        hint: "Learn: Fleet Chat & @mentions",
        reason: "You are viewing the Fleet Comms & Logs room.",
        tone: "cyan",
      };
    }
    coachRecommended = rec;
    const dock = document.getElementById("sticky-guide-dock");
    const hintEl = document.getElementById("sticky-coach-hint");
    if (hintEl) hintEl.textContent = rec.hint || "Guide: HUD Visual Tour";
    if (dock) {
      dock.classList.remove("tone-gold", "tone-emerald", "tone-cyan");
      if (rec.tone === "gold") dock.classList.add("tone-gold");
      else if (rec.tone === "emerald") dock.classList.add("tone-emerald");
      else dock.classList.add("tone-cyan");
    }
    if (coachOpen) {
      renderCoachSectionPills();
    }
  }

  function renderCoachSectionPills() {
    const box = document.getElementById("coach-section-pills");
    if (!box) return;
    const secs = coachSectionsCache || [];
    if (!secs.length) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = secs
      .map((s) => {
        const isAct = s.id === coachActiveSectionId;
        const isRec = s.id === coachRecommended.section_id;
        return `<button class="coach-sec-pill ${isAct ? "active" : ""} ${isRec ? "recommended" : ""}" data-coach-sec="${esc(s.id)}" type="button" title="${esc(s.title)}${isRec ? " (Recommended for current view)" : ""}">${esc(s.number)}. ${esc(s.short_title)}</button>`;
      })
      .join("");
    box.querySelectorAll("[data-coach-sec]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = document.getElementById("coach-search-input");
        if (inp) inp.value = "";
        loadCoachSection(btn.dataset.coachSec);
      });
    });
  }

  function renderCoachSectionBody(sec) {
    const body = document.getElementById("coach-drawer-body");
    if (!body || !sec) return;
    const badge = document.getElementById("coach-context-badge");
    const reason = document.getElementById("coach-context-reason");
    const isRec = sec.id === coachRecommended.section_id;
    if (badge) {
      badge.textContent = isRec ? "CONTEXT MATCH" : `SECTION ${sec.number}/10`;
      badge.className = `pill ${isRec ? "pill-emerald" : "pill-cyan"}`;
    }
    if (reason) {
      reason.textContent = isRec && coachRecommended.reason
        ? coachRecommended.reason
        : `Live section from docs/UNITY_HUD_USERS_GUIDE.md`;
    }

    const bulletsHtml = (sec.bullets || []).length
      ? `<div class="coach-sub-card"><strong>Key Takeaways</strong><ul class="coach-bullets">${sec.bullets.map((b) => `<li>${esc(b)}</li>`).join("")}</ul></div>`
      : "";
    const subsHtml = (sec.subsections || []).length
      ? sec.subsections
          .slice(0, 8)
          .map(
            (sub) => `<div class="coach-sub-card"><strong>${esc(sub.title)}</strong><div class="muted">${esc(sub.excerpt || "")}</div></div>`
          )
          .join("")
      : "";
    const tryHtml = (sec.try_actions || []).length
      ? `<div class="coach-try-box"><strong style="color:var(--emerald);font-size:0.8rem;">Try It Live (Hands-On Practice)</strong><div class="btn-row">${sec.try_actions.map((a) => renderActionButton(a)).join("")}</div></div>`
      : "";
    const tableHtml = (sec.table_rows || []).length
      ? `<div class="coach-sub-card">
           <strong>Quick Reference Table (${esc(sec.table_rows.length)} items)</strong>
           <table class="g-table" style="margin-top:0.35rem;">
             <thead><tr><th>Term / Control</th><th>Meaning</th></tr></thead>
             <tbody>${sec.table_rows
               .slice(0, 20)
               .map((r) => `<tr><td><code>${esc(r.term)}</code></td><td>${esc(r.meaning)}</td></tr>`)
               .join("")}</tbody>
           </table>
         </div>`
      : "";

    body.innerHTML = `
      <div class="g-callout tone-${esc(sec.tone || "cyan")}">
        <strong>${esc(sec.title)}</strong>
        ${esc(sec.summary || "")}
      </div>
      ${tryHtml}
      ${bulletsHtml}
      ${subsHtml}
      ${tableHtml}
    `;
    body.querySelectorAll("[data-gen-action]").forEach((btn) => {
      btn.addEventListener("click", () => executeGenAction(JSON.parse(btn.dataset.genAction)));
    });
  }

  async function loadCoachSection(sectionId) {
    const targetId = sectionId || coachRecommended.section_id || "visual_tour";
    coachActiveSectionId = targetId;
    renderCoachSectionPills();
    const body = document.getElementById("coach-drawer-body");
    if (body) body.innerHTML = '<div class="muted">Loading section&hellip;</div>';
    const res = await apiGet(`/api/v1/guide/section?id=${encodeURIComponent(targetId)}`);
    if (res && res.ok && res.section) {
      coachActiveSectionId = res.section.id;
      renderCoachSectionPills();
      renderCoachSectionBody(res.section);
    } else if (body) {
      body.innerHTML = `<div class="muted">${esc(res?.error || "Could not load guide section.")}</div>`;
    }
  }

  async function runCoachSearch(query) {
    const q = String(query || "").trim();
    if (!q) {
      await loadCoachSection(coachActiveSectionId);
      return;
    }
    const body = document.getElementById("coach-drawer-body");
    const res = await apiGet(`/api/v1/guide/search?q=${encodeURIComponent(q)}`);
    if (!res || !res.ok || !body) return;
    const parts = [];
    if (res.term_match) {
      const tm = res.term_match;
      parts.push(`
        <div class="g-callout tone-emerald">
          <strong>Direct Definition: ${esc(tm.term)}</strong>
          <div>${esc(tm.meaning)}</div>
          ${tm.extra ? `<div class="muted" style="margin-top:0.2rem;">${esc(tm.extra)}</div>` : ""}
        </div>`);
    }
    if (res.matching_terms && res.matching_terms.length) {
      parts.push(`
        <div class="coach-sub-card">
          <strong>Matching Symbols &amp; Acronyms (${esc(res.matching_terms.length)})</strong>
          <table class="g-table" style="margin-top:0.3rem;">
            <tbody>${res.matching_terms
              .map((t) => `<tr><td><code>${esc(t.term)}</code></td><td>${esc(t.meaning)}</td></tr>`)
              .join("")}</tbody>
          </table>
        </div>`);
    }
    if (res.matches && res.matches.length) {
      parts.push(
        res.matches
          .map(
            (m) => `
          <div class="coach-sub-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;">
              <strong>${esc(m.title)}</strong>
              <div class="btn-row">
                <button class="btn btn-cyan btn-xs" data-coach-open="${esc(m.id)}" type="button">Read</button>
                <button class="btn btn-emerald btn-xs" data-coach-pin="${esc(m.id)}" type="button">Pin</button>
              </div>
            </div>
            <div class="muted" style="margin-top:0.2rem;">${esc(m.summary)}</div>
          </div>`
          )
          .join("")
      );
    }
    if (!parts.length) {
      parts.push(`<div class="muted">No exact match for "${esc(q)}". Try asking the AI Coach below!</div>`);
    }
    body.innerHTML = parts.join("");
    body.querySelectorAll("[data-coach-open]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = document.getElementById("coach-search-input");
        if (inp) inp.value = "";
        loadCoachSection(btn.dataset.coachOpen);
      });
    });
    body.querySelectorAll("[data-coach-pin]").forEach((btn) => {
      btn.addEventListener("click", () => manifestGuideSection(btn.dataset.coachPin));
    });
  }

  async function openGuideCoach(sectionId = null, searchQuery = "") {
    const drawer = document.getElementById("guide-coach-drawer");
    if (!drawer) return;
    coachOpen = true;
    drawer.classList.remove("hidden");
    const listRes = await apiGet(`/api/v1/guide/sections?page=${encodeURIComponent(activeHudPage)}`);
    if (listRes && listRes.ok) {
      coachSectionsCache = listRes.sections || [];
      if (listRes.recommended) coachRecommended = listRes.recommended;
    }
    const targetSec = sectionId || coachRecommended.section_id || "visual_tour";
    coachActiveSectionId = targetSec;
    renderCoachSectionPills();
    const searchInp = document.getElementById("coach-search-input");
    if (searchQuery && searchInp) {
      searchInp.value = searchQuery;
      await runCoachSearch(searchQuery);
    } else {
      if (searchInp) searchInp.value = "";
      await loadCoachSection(targetSec);
    }
  }

  function closeGuideCoach() {
    coachOpen = false;
    document.getElementById("guide-coach-drawer")?.classList.add("hidden");
  }

  async function manifestGuideSection(sectionId = null) {
    const secId = sectionId || coachRecommended.section_id || "visual_tour";
    const res = await apiPost("/api/v1/guide/manifest", {
      section_id: secId,
      mode: "pin",
      page: activeHudPage,
    });
    if (!res || !res.ok) {
      window.alert(res?.error || "Could not manifest guide section.");
      return;
    }
    if (activeHudPage === "comms") {
      setHudPage("deck");
    }
    await refreshState();
    document.getElementById("genui-grid")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // =========================================================================
  // Legacy Domain Widget Renderer (100% preserved)
  // =========================================================================
  function renderLegacyWidgetContent(w, state) {
    const isHost = state.role === "host";
    const eng = state.ai_engine || {};
    const ckey = eng.cloud_key || {};

    if (w.type === "security_posture") {
      return `
        <div>
          <div class="node-row"><span>Posture</span><span class="pill pill-emerald">${esc(state.fleet.host_posture)}</span></div>
          <div class="node-row"><span>Package</span><code>${esc(state.package_name)}</code></div>
          <div class="node-row"><span>Topology</span><span>Hub-and-Spoke (Ed25519)</span></div>
          <div class="node-row"><span>Update Boundary</span><span class="pill pill-cyan">Pull-Only Enforced</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="${isHost ? "sentinel_status" : "system_health"}" type="button">Check Status</button>
          <button class="btn btn-ghost btn-sm" data-switch-preset="incident_response" type="button">Incident Layout</button>
        </div>`;
    }
    if (w.type === "system_gauges") {
      const tel = state.telemetry || {};
      const mem = tel.memory || {};
      const disk = tel.disk || {};
      const gpu = tel.gpu;
      return `
        <div>
          <div class="g-meter-row">
            <div class="g-meter-meta"><span>CPU Load</span><strong>${esc(tel.cpu_pct ?? 0)}%</strong></div>
            <div class="g-meter-track"><div class="g-meter-fill tone-cyan" style="width:${Math.min(100, Number(tel.cpu_pct || 0))}%"></div></div>
          </div>
          <div class="g-meter-row">
            <div class="g-meter-meta"><span>Memory (${esc(Math.round(mem.used_mb || 0))}/${esc(Math.round(mem.total_mb || 0))} MB)</span><strong>${esc(mem.percent ?? 0)}%</strong></div>
            <div class="g-meter-track"><div class="g-meter-fill tone-emerald" style="width:${Math.min(100, Number(mem.percent || 0))}%"></div></div>
          </div>
          <div class="g-meter-row">
            <div class="g-meter-meta"><span>Disk / (${esc(disk.used_gb ?? 0)}/${esc(disk.total_gb ?? 0)} GB)</span><strong>${esc(disk.percent ?? 0)}%</strong></div>
            <div class="g-meter-track"><div class="g-meter-fill tone-gold" style="width:${Math.min(100, Number(disk.percent || 0))}%"></div></div>
          </div>
          ${
            gpu
              ? `<div class="g-meter-row">
                  <div class="g-meter-meta"><span>GPU (${esc(gpu.temp_c)}&deg;C)</span><strong>${esc(gpu.utilization_pct)}%</strong></div>
                  <div class="g-meter-track"><div class="g-meter-fill tone-cyan" style="width:${Math.min(100, Number(gpu.utilization_pct || 0))}%"></div></div>
                </div>`
              : ""
          }
          <div class="node-row"><span>Active AI Engine</span><span class="pill pill-cyan">${esc(
            eng.provider === "local_ollama"
              ? `FritShield Sniper (${eng.ollama_model || "fritshield-sniper"})`
              : eng.provider === "hybrid_auto"
              ? `Hybrid Sniper (${eng.ollama_model || "fritshield-sniper"})`
              : eng.provider && eng.provider.startsWith("cloud_")
              ? `${eng.provider.replace("cloud_", "Cloud ").toUpperCase()} (${eng.cloud_model || "auto"})`
              : eng.provider || "deterministic"
          )}</span></div>
          <div class="node-row"><span>Pending Approvals / Paired Nodes</span><strong>${state.approvals.length} / ${state.fleet.node_count}</strong></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="disk_usage" type="button">Disk Usage</button>
          <button class="btn btn-sm" data-quick-skill="network_interfaces" type="button">LAN Ports</button>
        </div>`;
    }
    if (w.type === "policy_control_center") {
      return `
        <div>
          <div class="node-row"><span>Cloud AI Key (BYOK)</span><span class="pill ${ckey.configured ? "pill-emerald" : "pill-gold"}">${ckey.configured ? `SET (${esc(ckey.fingerprint)})` : "NOT SET"}</span></div>
          <div class="node-row"><span>Cloud Model</span><code>${esc(eng.cloud_model || "gemini-flash-lite-latest")}</code></div>
          <div class="inline-form">
            <input id="inp-cloud-key" type="password" placeholder="Optional Gemini API key (0600 local)">
            <button class="btn btn-emerald btn-sm" id="btn-save-cloud-key" type="button">Save Key</button>
            ${ckey.configured ? '<button class="btn btn-danger btn-sm" id="btn-clear-cloud-key" type="button">Clear</button>' : ""}
          </div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-gold btn-sm" data-quick-skill="pause_monitoring" type="button">Pause (Game Mode)</button>
          <button class="btn btn-emerald btn-sm" data-quick-skill="resume_monitoring" type="button">Resume</button>
          ${isHost ? '<button class="btn btn-sm" data-quick-skill="test_alert" type="button">Test Alert</button>' : ""}
        </div>`;
    }
    if (w.type === "advice_queue") {
      if (!isHost) return '<div class="muted">AI Advice Triage is Host-only. Nodes forward ambiguous anomalies to the Host Hub.</div>';
      const liveItems = state.telemetry?.live_advice || [];
      if (!state.sandbox_mode) {
        if (!liveItems.length) {
          return `
            <div class="muted">No Host AI advice items right now (bridge ${state.telemetry?.bridge_connected ? "connected" : "offline"}).</div>
            <div class="btn-row" style="margin-top:0.45rem;">
              <button class="btn btn-sm" data-quick-skill="sentinel_advice" type="button">Refresh Queue</button>
            </div>`;
        }
        const pendingItems = liveItems.filter((it) => String(it.status || "").toLowerCase() === "pending");
        const displayItems = pendingItems.length ? pendingItems : liveItems;
        return `
          <div>
            ${displayItems
              .slice(0, 4)
              .map((it, i) => {
                const idx = Number(it.index ?? (i + 1));
                const riskLow = String(it.risk_level || "info").toLowerCase();
                const riskColor = (riskLow === "high" || riskLow === "critical") ? "red" : (riskLow === "medium" ? "gold" : "cyan");
                const isPending = String(it.status || "").toLowerCase() === "pending";
                const confStr = it.confidence != null ? ` (${Math.round(Number(it.confidence) * 100)}%)` : "";
                return `
              <div class="triage-card">
                <div style="display:flex;justify-content:space-between;width:100%;align-items:center;gap:0.5rem;">
                  <strong style="font-size:0.95rem;color:var(--text);">#${esc(idx)} ${esc(it.component || "System Anomaly")}${it.code ? ` <span class="muted">(${esc(it.code)})</span>` : ""}</strong>
                  <span class="pill ${isPending ? "pill-gold" : "pill-emerald"}">${esc(String(it.status || "review").toUpperCase())}</span>
                </div>
                <div class="muted" style="font-size:0.8rem;display:flex;flex-wrap:wrap;gap:0.75rem;">
                  <span><strong>Risk:</strong> <span style="color:var(--${riskColor});font-weight:700;">${esc(String(it.risk_level || "INFO").toUpperCase())}</span></span>
                  <span><strong>Verdict:</strong> ${esc(it.verdict || "triage")}${esc(confStr)}</span>
                  ${it.timestamp ? `<span><strong>Time:</strong> ${esc(it.timestamp)}</span>` : ""}
                </div>
                <div style="font-size:0.84rem;line-height:1.4;color:var(--text);">
                  <strong>Issue:</strong> ${esc(it.root_cause || it.description || it.title || "No detailed root cause available.")}
                </div>
                <div class="triage-fix">
                  <strong>Proposed Fix:</strong> ${esc(it.proposed_fix || "No automated command; escalate to AI for analysis.")}
                </div>
                <div class="btn-row" style="width:100%;justify-content:flex-end;">
                  ${isPending ? `
                    <button class="btn btn-gold btn-sm" data-quick-skill="escalate_advice" data-params='${esc(JSON.stringify({ index: idx }))}' type="button">Escalate to AI</button>
                    <button class="btn btn-emerald btn-sm" data-quick-skill="apply_advice" data-params='${esc(JSON.stringify({ index: idx }))}' type="button">Apply Fix</button>
                  ` : `<span class="muted" style="font-size:0.8rem;">Resolved (${esc(it.status)})</span>`}
                </div>
              </div>`;
              })
              .join("")}
            ${!pendingItems.length ? '<div class="muted" style="margin-top:0.35rem;">All listed advice items are already resolved; no pending items to escalate or apply.</div>' : ""}
          </div>
          <div class="btn-row" style="margin-top:0.45rem;">
            <button class="btn btn-sm" data-quick-skill="sentinel_advice" type="button">Refresh Queue</button>
          </div>`;
      }
      const sandboxIdx = getFirstPendingAdviceIndex(state) ?? 1;
      return `
        <div>
          <div class="node-row"><span>#${esc(sandboxIdx)} EDR_KERNEL_MODULE_ACTIVITY</span><span class="pill pill-cyan">low &bull; 92%</span></div>
          <div class="muted" style="margin:0.35rem 0;">Routine desktop modprobe event awaiting review, Cloud escalation, or safe remediation.</div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="sentinel_advice" type="button">Refresh Queue</button>
          <button class="btn btn-gold btn-sm" data-quick-skill="escalate_advice" data-params='${esc(JSON.stringify({ index: sandboxIdx }))}' type="button">Escalate #${esc(sandboxIdx)} &rarr; Cloud</button>
          <button class="btn btn-emerald btn-sm" data-quick-skill="apply_advice" data-params='${esc(JSON.stringify({ index: sandboxIdx }))}' type="button">Apply #${esc(sandboxIdx)}</button>
        </div>`;
    }
    if (w.type === "c2_command_panel") {
      if (!isHost) return '<div class="muted">Ed25519 C2 Console is Host-only and never exposed on Node packages.</div>';
      const opts = ['<option value="*">ALL NODES (BROADCAST)</option>']
        .concat((state.fleet.nodes || []).map((n) => `<option value="${esc(n.node_id)}">${esc(n.node_id)}${n.peer_ip ? ` (${esc(n.peer_ip)})` : ""}</option>`))
        .join("");
      return `
        <div class="inline-form"><select id="sel-c2-node">${opts}</select></div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" id="btn-c2-attest" type="button">Attest</button>
          <button class="btn btn-gold btn-sm" id="btn-c2-elevated" type="button">ELEVATED</button>
          <button class="btn btn-danger btn-sm" id="btn-c2-contain" type="button">CONTAINMENT</button>
          <button class="btn btn-emerald btn-sm" id="btn-c2-normal" type="button">Restore NORMAL</button>
          <button class="btn btn-sm" id="btn-c2-purge" type="button">Purge AI Context</button>
          <button class="btn btn-primary btn-sm" id="btn-c2-warroom" type="button">War Room</button>
          <button class="btn btn-emerald btn-sm" id="btn-c2-tunnel" type="button">Pop-Up Tunnel</button>
        </div>`;
    }
    if (w.type === "doctor_workbench") {
      return `
        <div>
          <div class="node-row"><span>IPv4/DNS + UFW + Auditd</span><span class="pill pill-emerald">VERIFIED</span></div>
          <div class="node-row"><span>Ed25519 Pinning + Pull-Only Gate</span><span class="pill pill-emerald">VERIFIED</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="doctor_check" type="button">Run Doctor Check</button>
          ${isHost ? '<button class="btn btn-emerald btn-sm" data-quick-skill="post_install_doctor_fix" type="button">Auto-Fix All (1 pkexec)</button>' : ""}
        </div>`;
    }
    if (w.type === "usbguard_matrix") {
      return `
        <div>
          <div class="node-row"><span>Lockout-Safe Keyboard/Mouse Policy</span><span class="pill pill-emerald">PROTECTED</span></div>
          <div class="muted" style="margin-top:0.35rem;">Inspect attached USB hardware or allow/block devices without terminal commands.</div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="usb_devices" type="button">List USB Devices</button>
          ${isHost ? '<button class="btn btn-emerald btn-sm" data-quick-skill="usbguard_allow_device" data-params=\'{"device_id":1}\' type="button">Allow #1</button>' : ""}
          ${isHost ? '<button class="btn btn-danger btn-sm" data-quick-skill="usbguard_block_device" data-params=\'{"device_id":1}\' type="button">Block #1</button>' : ""}
        </div>`;
    }
    if (w.type === "vault_fim_explorer") {
      return `
        <div>
          <div class="node-row"><span>Golden-Master Vault</span><span class="pill pill-emerald">15 Files Sealed</span></div>
          <div class="node-row"><span>SHA-256 Audit Ledger</span><span class="pill pill-cyan">${state.audit_verify.valid ? "INTACT" : "CHECK"} (${state.audit_verify.entries})</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          ${isHost ? '<button class="btn btn-sm" data-quick-skill="verify_ledger" type="button">Verify Ledger</button>' : '<button class="btn btn-sm" data-quick-skill="auditd_status" type="button">Check Auditd</button>'}
        </div>`;
    }
    if (w.type === "quarantine_manager") {
      return `
        <div class="inline-form">
          <select id="sel-clam-path">
            <option value="/tmp">/tmp (allowlisted)</option>
            <option value="/var/tmp">/var/tmp (allowlisted)</option>
            <option value="/home">/home (allowlisted)</option>
          </select>
          <button class="btn btn-emerald btn-sm" id="btn-clam-scan" type="button">Request Scan</button>
        </div>`;
    }
    if (w.type === "webshield_panel") {
      if (!isHost) return '<div class="muted">WebShield SFTP Monitor is a Host-only capability.</div>';
      return `
        <div>
          <div class="node-row"><span>/var/www/site-primary</span><span class="pill pill-emerald">20 CLEAN</span></div>
          <div class="node-row"><span>/var/www/site-support</span><span class="pill pill-emerald">20 CLEAN</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="webshield_scan" type="button">Scan Webroots</button>
          <button class="btn btn-gold btn-sm" data-quick-skill="webshield_baseline" type="button">Accept Baseline</button>
        </div>`;
    }
    if (w.type === "knowledge_trainer_studio") {
      if (!isHost) return '<div class="muted">Knowledgebank training &amp; 24-drill harness run on the Host.</div>';
      return `
        <div>
          <div class="node-row"><span>Knowledgebank v2.1</span><span class="pill pill-emerald">24/24 Drills</span></div>
          <div class="node-row"><span>Fleet Agreement Rate</span><span class="pill pill-cyan">96%</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="inspect_knowledge_gaps" type="button">Inspect Gaps</button>
          <button class="btn btn-emerald btn-sm" data-quick-skill="run_gemma_drills" type="button">Run 24 Drills</button>
          <button class="btn btn-gold btn-sm" data-quick-skill="rebuild_gemma_models" type="button">Rebuild Models</button>
        </div>`;
    }
    if (w.type === "updater_card") {
      const u = state.updater || {};
      return `
        <div>
          <div class="node-row"><span>Auto-Update (15m)</span><span class="pill pill-emerald">${u.auto_update ? "ACTIVE" : "PAUSED"}</span></div>
          <div class="node-row"><span>Boundary</span><span>Pull-Only (End-User Safe)</span></div>
        </div>
        <div class="btn-row" style="margin-top:0.45rem;">
          <button class="btn btn-sm" data-quick-skill="updater_status" type="button">Status</button>
          <button class="btn btn-emerald btn-sm" data-quick-skill="pull_suite_updates" type="button">Pull Updates</button>
        </div>`;
    }
    if (w.type === "fleet_map") {
      const nodes = state.fleet.nodes || [];
      const rows = nodes
        .map((n) => {
          const isMobile = String(n.kind || "node") === "mobile";
          const pillTone = !n.online ? "pill-muted" : (n.posture === "NORMAL" ? "pill-emerald" : "pill-gold");
          const ipLabel = n.peer_ip ? ` &bull; <code>${esc(n.peer_ip)}</code>` : "";
          const tunnelBtn = (isHost && !isMobile)
            ? `<button class="btn btn-emerald btn-xs" data-tunnel-node="${esc(n.node_id)}" data-tunnel-ip="${esc(n.peer_ip || "")}" type="button" title="Stage ephemeral BashCraft pop-up CMD tunnel">Pop-Up Tunnel</button>`
            : "";
          const suggestBtn = `<button class="btn btn-cyan btn-xs" data-suggest-node="${esc(n.node_id)}" type="button" title="AI-suggested next steps for this node">AI Steps</button>`;
          return `
          <div class="node-row">
            <div><strong>${esc(n.node_id)}</strong><div class="muted">Tier ${esc(n.hardware_tier)} &bull; ${esc(n.ai_mode)}${ipLabel}</div></div>
            <div class="btn-row">
              <span class="pill ${pillTone}">${esc(n.posture)}${n.online ? ` &bull; ${esc(n.attestation_score)}` : ""}</span>
              <button class="btn btn-primary btn-xs" data-warroom-node="${esc(n.node_id)}" type="button">War Room</button>
              ${tunnelBtn}
              ${suggestBtn}
            </div>
          </div>`;
        })
        .join("");
      const pairControl = isHost
        ? `<div class="inline-form"><button class="btn btn-emerald btn-sm" data-quick-skill="generate_pair_code" type="button">Generate Pairing Key</button><button class="btn btn-cyan btn-sm" data-quick-skill="generate_mobile_pair_code" data-params='{"role":"mobile_operator"}' type="button">Pair MobileMan Phone</button><button class="btn btn-sm" data-quick-skill="dispatch_node_command" data-params='{"node_id":"*","cmd":"suite_update"}' type="button">Push Update to Nodes</button><button class="btn btn-ghost btn-sm" data-switch-preset="bashcraft_ops" type="button">BashCraft Cockpit</button></div>`
        : `<div class="inline-form"><input id="node-pair-input" placeholder="FRIT-XXXX-XXXX-XXXX"><button class="btn btn-emerald btn-sm" id="btn-node-pair" type="button">Pair With Host</button></div>`;
      const inlineDropBox = isHost
        ? `<div style="margin-top:0.75rem;padding-top:0.65rem;border-top:1px solid var(--border);">${renderComponent(
            {
              kind: "file_drop",
              _draftKey: "fleet-map-drop",
              title: "Quick Drag & Drop File Transfer (Host -> Workstation)",
              description: "Drop a file or folder here to stage a one-way BashCraft SSH transfer to a paired workstation.",
              skill_id: "bashcraft_send_file",
              submit_label: "Stage File Transfer (Approval + pkexec)",
              submit_tone: "cyan",
            },
            state,
            "fleet-map-drop"
          )}</div>`
        : "";
      return `<div>${rows || '<div class="muted">No nodes paired yet.</div>'}</div>${pairControl}${inlineDropBox}`;
    }
    if (w.type === "service_matrix") {
      const svcs = state.telemetry?.services || [];
      if (svcs.length) {
        return `<div>${svcs
          .map((s) => {
            const loadSt = String(s.load_state || "");
            const st = loadSt === "masked" ? "masked" : String(s.active_state || "unknown");
            const pill = st === "active" ? "pill-emerald" : st === "failed" || st === "masked" ? "pill-red" : "pill-muted";
            return `<div class="node-row"><code>${esc(s.unit)}</code><span class="pill ${pill}">${esc(st)}${s.pid ? ` (${esc(s.pid)})` : ""}</span></div>`;
          })
          .join("")}</div>`;
      }
      const units = state.allowed_services || [];
      return `<div>${units.map((u) => `<div class="node-row"><code>${esc(u)}</code><span class="pill pill-emerald">managed</span></div>`).join("")}</div>`;
    }
    if (w.type === "skill_audit_log") {
      const items = (state.audit_recent || []).slice(0, 6);
      return `<div>${items.map((e) => `<div class="audit-row"><span>#${esc(e.seq)} <strong>${esc(e.event_type)}</strong></span><code class="muted">${esc(String(e.entry_hash || "").slice(0, 12))}</code></div>`).join("") || '<div class="muted">No audit events yet.</div>'}</div>`;
    }
    if (w.type === "mobileman_reach") {
      if (!isHost) return '<div class="muted">MobileMan WAN Reach &amp; Phone Registration is Host-only and never exposed on Node packages.</div>';
      return `
        <div class="mobileman-reach-widget" data-mobileman-reach-root>
          <div class="grid-2" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;">
            <div style="border:1px solid var(--border);border-radius:10px;padding:12px;background:rgba(15,23,42,0.45);">
              <div class="node-row" style="margin-bottom:8px;">
                <strong>1. Relay &amp; Reach Policy</strong>
                <span class="pill pill-primary" data-mm-reach-badge>Loading…</span>
              </div>
              <div class="muted" style="font-size:12px;margin-bottom:8px;">
                Host Ed25519 Fingerprint: <code data-mm-host-fp>—</code>
              </div>
              <div style="display:flex;gap:6px;margin-bottom:10px;align-items:center;">
                <input type="text" readonly data-mm-host-pubkey class="compact-input" style="flex:1;font-family:monospace;font-size:11px;" placeholder="Host Ed25519 Public Key (Base64)">
                <button type="button" class="btn btn-ghost btn-xs" data-mm-copy-pubkey>Copy Key</button>
              </div>
              <form data-mm-config-form style="display:flex;flex-direction:column;gap:8px;">
                <label class="muted" style="font-size:11px;">Reach Mode
                  <select name="reach_mode" class="compact-select" style="width:100%;margin-top:3px;">
                    <option value="lan_only">LAN Only (Home Wi-Fi direct :8791)</option>
                    <option value="lan_and_wan_readonly">LAN + WAN Read-Only (Single-Tenant HTTPS Relay)</option>
                  </select>
                </label>
                <label class="muted" style="font-size:11px;">Single-Tenant VPS Relay URL (HTTPS)
                  <input type="url" name="relay_url" class="compact-input" style="width:100%;margin-top:3px;" placeholder="https://relay.example.com">
                </label>
                <label class="muted" style="font-size:11px;">Relay VAPID Public Key (Optional — generic wake-up push)
                  <input type="text" name="vapid_public_key" class="compact-input" style="width:100%;margin-top:3px;" placeholder="VAPID public key">
                </label>
                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:4px;">
                  <button type="submit" class="btn btn-emerald btn-sm">Save Reach Config</button>
                  <button type="button" class="btn btn-ghost btn-sm" data-quick-skill="generate_mobile_pair_code" data-params='{"role":"mobile_operator"}'>Generate LAN Pair QR</button>
                </div>
              </form>
              <div class="muted" data-mm-config-msg style="font-size:11px;margin-top:6px;"></div>
            </div>

            <div style="border:1px solid var(--border);border-radius:10px;padding:12px;background:rgba(15,23,42,0.45);">
              <div class="node-row" style="margin-bottom:8px;">
                <strong>2. Register Phone for WAN Read-Only</strong>
                <span class="pill pill-emerald">zone=wan</span>
              </div>
              <p class="muted" style="font-size:12px;margin:0 0 8px 0;">Issues a per-phone HMAC credential (saved 0600 on Host) and generates a scannable MobileMan WAN setup QR.</p>
              <form data-mm-register-form style="display:flex;flex-direction:column;gap:8px;">
                <input type="text" name="device_id" class="compact-input" placeholder="Device ID (e.g. phone-01)" required pattern="[A-Za-z0-9._-]{1,64}">
                <input type="text" name="label" class="compact-input" placeholder="Friendly Label (e.g. Primary Phone)">
                <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;">
                  <input type="checkbox" name="include_key_in_qr" checked>
                  <span>Include one-time Device HMAC Key in QR fragment (1-scan phone setup)</span>
                </label>
                <button type="submit" class="btn btn-primary btn-sm">Register Phone &amp; Generate WAN QR</button>
              </form>
              <div data-mm-qr-box class="hidden" style="margin-top:10px;padding:10px;border:1px solid rgba(34,211,238,0.35);border-radius:8px;background:rgba(2,6,23,0.7);">
                <div style="font-size:12px;font-weight:600;color:#67e8f9;margin-bottom:6px;">Scan with Phone Camera or Copy One-Time Key</div>
                <div data-mm-qr-svg style="background:#fff;padding:10px;border-radius:8px;display:inline-block;max-width:200px;"></div>
                <div style="margin-top:8px;font-size:11px;">
                  <div class="muted">One-Time Device HMAC Key (shown once only):</div>
                  <div style="display:flex;gap:6px;margin-top:3px;">
                    <input type="text" readonly data-mm-issued-key class="compact-input" style="flex:1;font-family:monospace;font-size:11px;">
                    <button type="button" class="btn btn-ghost btn-xs" data-mm-copy-issued>Copy</button>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div style="margin-top:12px;border:1px solid var(--border);border-radius:10px;padding:12px;background:rgba(15,23,42,0.45);">
            <div class="node-row" style="margin-bottom:8px;">
              <strong>3. Registered MobileMan WAN Devices</strong>
              <button type="button" class="btn btn-ghost btn-xs" data-mm-reload>Refresh</button>
            </div>
            <div data-mm-devices-list class="muted" style="font-size:12px;">Loading registered WAN devices…</div>
          </div>
        </div>`;
    }
    return '<div class="muted">Live widget ready.</div>';
  }

  function renderGenUI(state) {
    const bp = state.blueprint;
    document.getElementById("genui-title").textContent = bp.name;
    document.getElementById("genui-desc").textContent = bp.description;
    document.getElementById("btn-genui-undo").disabled = !state.can_undo;
    document.getElementById("btn-genui-redo").disabled = !state.can_redo;

    // Saved workspaces dropdown
    const wsSel = document.getElementById("sel-saved-workspaces");
    const prevWs = wsSel.value;
    const saved = state.saved_workspaces || [];
    wsSel.innerHTML =
      `<option value="">Saved Views (${saved.length})</option>` +
      saved.map((w) => `<option value="${esc(w.id)}">${esc(w.name)} [${esc(w.role.toUpperCase())}]</option>`).join("");
    if (saved.some((w) => w.id === prevWs)) wsSel.value = prevWs;
    document.getElementById("btn-delete-workspace").classList.toggle("hidden", !wsSel.value);

    // Rationale & suggested followups bar
    const ratBar = document.getElementById("genui-rationale-bar");
    if (bp.rationale || (bp.suggested_followups && bp.suggested_followups.length)) {
      ratBar.classList.remove("hidden");
      document.getElementById("genui-rationale-text").textContent = bp.rationale || "Custom generative workspace active.";
      const fBox = document.getElementById("genui-followups");
      fBox.innerHTML = (bp.suggested_followups || [])
        .map((f) => `<button class="chip" data-followup-refine="${esc(f)}" type="button">+ ${esc(f)}</button>`)
        .join("");
      fBox.querySelectorAll("[data-followup-refine]").forEach((btn) => {
        btn.addEventListener("click", () => composeGenUI(btn.dataset.followupRefine, "refine"));
      });
    } else {
      ratBar.classList.add("hidden");
    }

    // Generative idea chips
    const primaryWorkstation = (state.fleet?.nodes || []).find((n) => String(n.kind || "node") !== "mobile")?.node_id || "laptop-tier0-sandbox";
    const ideaChips = state.role === "host"
      ? [
          `build a containment war room for ${primaryWorkstation}`,
          "open bashcraft remote tunnel cockpit",
          "build a live system monitor with CPU, RAM sparklines & journal",
          "build an all-in-one tabbed admin cockpit",
          "build a service manager with restart form",
          "build an interactive workstation onboarding wizard",
        ]
      : [
          "build a live system monitor with CPU, RAM sparklines & journal",
          "build an all-in-one tabbed admin cockpit",
          "build a service manager with restart form",
          "build an interactive workstation onboarding wizard",
          "build a network & malware triage station with charts",
        ];
    const ideaBox = document.getElementById("genui-idea-chips");
    ideaBox.innerHTML =
      '<span class="muted" style="align-self:center;">Generate:</span>' +
      ideaChips.map((idea) => `<button class="chip" data-gen-idea="${esc(idea)}" type="button">${esc(idea)}</button>`).join("");
    ideaBox.querySelectorAll("[data-gen-idea]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("genui-prompt-input").value = btn.dataset.genIdea;
        composeGenUI(btn.dataset.genIdea, "generate");
      });
    });

    const grid = document.getElementById("genui-grid");
    grid.innerHTML = (bp.widgets || [])
      .map((w, idx) => {
        const isComposed = w.type === "composed";
        const bodyHtml = isComposed
          ? (w.components || []).map((c, ci) => renderComponent(c, state, `w${idx}-c${ci}`)).join("")
          : renderLegacyWidgetContent(w, state);
        return `
        <div class="widget ${isComposed ? "widget-composed" : ""}" style="grid-column: span ${Number(w.col_span || 6)};">
          <div class="widget-head">
            <div>
              <h3>${esc(w.title)}</h3>
              ${w.subtitle ? `<div class="muted">${esc(w.subtitle)}</div>` : ""}
            </div>
            <div class="widget-controls">
              <span class="pill ${isComposed ? "pill-primary" : "pill-muted"}">${isComposed ? "GENUI" : esc(w.type)}</span>
              <button class="btn btn-ghost btn-xs" data-resize-widget="${idx}" data-span="4" type="button" title="1/3 width">4</button>
              <button class="btn btn-ghost btn-xs" data-resize-widget="${idx}" data-span="6" type="button" title="Half width">6</button>
              <button class="btn btn-ghost btn-xs" data-resize-widget="${idx}" data-span="12" type="button" title="Full width">12</button>
              ${(bp.widgets || []).length > 1 ? `<button class="btn btn-danger btn-xs" data-remove-widget="${idx}" type="button" title="Remove panel">&times;</button>` : ""}
            </div>
          </div>
          <div class="widget-body">${bodyHtml}</div>
        </div>`;
      })
      .join("");

    // Bind GenUI v2 interactive events
    bindFileDropCards(grid);
    bindMobileManReachWidgets(grid);
    grid.querySelectorAll("[data-gen-action]").forEach((btn) => {
      btn.addEventListener("click", () => executeGenAction(JSON.parse(btn.dataset.genAction)));
    });
    grid.querySelectorAll("[data-gen-form]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const meta = JSON.parse(form.dataset.genForm);
        const fd = new FormData(form);
        const params = {};
        for (const [k, v] of fd.entries()) {
          params[k] = v;
        }
        form.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
          params[cb.name] = cb.checked;
        });
        if (meta.skill_id) {
          await runSkill(meta.skill_id, params);
        } else if (meta.cli_template) {
          const cmd = meta.cli_template.replace(/\{([A-Za-z0-9_]+)\}/g, (_, k) => String(params[k] ?? ""));
          await execCliCommand(cmd, { openDrawer: true });
        }
      });
    });
    grid.querySelectorAll("[data-table-search]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const q = inp.value.trim().toLowerCase();
        const tbl = document.getElementById(inp.dataset.tableSearch);
        if (!tbl) return;
        tbl.querySelectorAll("tbody tr").forEach((tr) => {
          tr.classList.toggle("hidden", Boolean(q) && !tr.textContent.toLowerCase().includes(q));
        });
      });
    });
    grid.querySelectorAll("[data-tab-btn]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const gid = btn.dataset.tabBtn;
        const idx = btn.dataset.tabIdx;
        grid.querySelectorAll(`[data-tab-btn="${gid}"]`).forEach((b) => b.classList.toggle("active", b.dataset.tabIdx === idx));
        grid.querySelectorAll(`[data-tab-pane="${gid}"]`).forEach((p) => p.classList.toggle("hidden", p.dataset.tabIdx !== idx));
      });
    });
    grid.querySelectorAll("[data-widget-cli]").forEach((btn) => {
      btn.addEventListener("click", () => execCliCommand(btn.dataset.widgetCli, { openDrawer: true }));
    });
    grid.querySelectorAll("[data-widget-cli-form]").forEach((form) => {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const inp = form.querySelector("input");
        const val = inp?.value.trim();
        if (val) {
          execCliCommand(val, { openDrawer: true });
          inp.value = "";
        }
      });
    });

    // Per-widget live resize & remove
    grid.querySelectorAll("[data-resize-widget]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextBp = JSON.parse(JSON.stringify(currentState.blueprint));
        nextBp.widgets[Number(btn.dataset.resizeWidget)].col_span = Number(btn.dataset.span);
        await apiPost("/api/v1/genui/blueprint", { blueprint: nextBp });
        await refreshState();
      });
    });
    grid.querySelectorAll("[data-remove-widget]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextBp = JSON.parse(JSON.stringify(currentState.blueprint));
        if (nextBp.widgets.length <= 1) return;
        nextBp.widgets.splice(Number(btn.dataset.removeWidget), 1);
        await apiPost("/api/v1/genui/blueprint", { blueprint: nextBp });
        await refreshState();
      });
    });

    // Legacy widget bindings
    grid.querySelectorAll("[data-quick-skill]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const params = btn.dataset.params ? JSON.parse(btn.dataset.params) : {};
        runSkill(btn.dataset.quickSkill, params);
      });
    });
    grid.querySelectorAll("[data-switch-preset]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiPost("/api/v1/genui/preset", { preset: btn.dataset.switchPreset });
        await refreshState();
      });
    });
    grid.querySelectorAll("[data-warroom-node]").forEach((btn) => {
      btn.addEventListener("click", () => composeGenUI(`build a containment war room for ${btn.dataset.warroomNode}`, "generate"));
    });
    grid.querySelectorAll("[data-tunnel-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nid = btn.dataset.tunnelNode;
        const params = {
          node_id: nid,
          ttl_minutes: 15,
          reason: `HUD quick pop-up BashCraft tunnel to ${nid}`,
        };
        if (btn.dataset.tunnelIp) params.host_target = btn.dataset.tunnelIp;
        runSkill("bashcraft_remote_terminal", params);
      });
    });
    grid.querySelectorAll("[data-suggest-node]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nid = btn.dataset.suggestNode;
        await apiPost(`/api/v1/nodes/${encodeURIComponent(nid)}/suggestions`, {});
        await refreshState();
        document.getElementById("stage-transcript")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    });

    grid.querySelector("#btn-save-cloud-key")?.addEventListener("click", async () => {
      const key = grid.querySelector("#inp-cloud-key")?.value || "";
      const res = await apiPost("/api/v1/ai/cloud-key", { api_key: key });
      if (!res.ok) window.alert(res.error || "Could not save key");
      await refreshState();
    });
    grid.querySelector("#btn-clear-cloud-key")?.addEventListener("click", async () => {
      await apiMutate("DELETE", "/api/v1/ai/cloud-key");
      await refreshState();
    });
    document.getElementById("btn-clam-scan")?.addEventListener("click", () => {
      const p = document.getElementById("sel-clam-path")?.value || "/tmp";
      runSkill("clam_scan_path", { path: p });
    });
    document.getElementById("btn-node-pair")?.addEventListener("click", () => {
      const code = document.getElementById("node-pair-input")?.value || "";
      runSkill("pair_with_host", { pair_code: code });
    });

    const getC2Node = () => document.getElementById("sel-c2-node")?.value || "*";
    const getSingleTargetNode = () => {
      const sel = getC2Node();
      if (sel && sel !== "*") return sel;
      const first = (currentState?.fleet?.nodes || []).find((n) => String(n.kind || "node") !== "mobile");
      return first ? first.node_id : null;
    };
    document.getElementById("btn-c2-attest")?.addEventListener("click", () => runSkill("c2_attest_node", { node_id: getC2Node() }));
    document.getElementById("btn-c2-elevated")?.addEventListener("click", () => runSkill("c2_set_posture", { node_id: getC2Node(), posture: "ELEVATED" }));
    document.getElementById("btn-c2-contain")?.addEventListener("click", () => runSkill("c2_set_posture", { node_id: getC2Node(), posture: "CONTAINMENT" }));
    document.getElementById("btn-c2-normal")?.addEventListener("click", () => runSkill("c2_set_posture", { node_id: getC2Node(), posture: "NORMAL" }));
    document.getElementById("btn-c2-purge")?.addEventListener("click", () => runSkill("c2_purge_context", { node_id: getC2Node() }));
    document.getElementById("btn-c2-warroom")?.addEventListener("click", () => {
      const nid = getSingleTargetNode();
      if (!nid) {
        window.alert("Select a specific paired workstation first.");
        return;
      }
      composeGenUI(`build a containment war room for ${nid}`, "generate");
    });
    document.getElementById("btn-c2-tunnel")?.addEventListener("click", () => {
      const nid = getSingleTargetNode();
      if (!nid) {
        window.alert("Select a specific paired workstation to open a BashCraft pop-up tunnel.");
        return;
      }
      const nodeObj = (currentState?.fleet?.nodes || []).find((n) => n.node_id === nid);
      const params = { node_id: nid, ttl_minutes: 15, reason: `C2 Console pop-up BashCraft tunnel to ${nid}` };
      if (nodeObj?.peer_ip) params.host_target = nodeObj.peer_ip;
      runSkill("bashcraft_remote_terminal", params);
    });
  }

  function bindMobileManReachWidgets(root) {
    root.querySelectorAll("[data-mobileman-reach-root]").forEach((box) => {
      const badge = box.querySelector("[data-mm-reach-badge]");
      const fpEl = box.querySelector("[data-mm-host-fp]");
      const pubEl = box.querySelector("[data-mm-host-pubkey]");
      const cfgForm = box.querySelector("[data-mm-config-form]");
      const cfgMsg = box.querySelector("[data-mm-config-msg]");
      const regForm = box.querySelector("[data-mm-register-form]");
      const qrBox = box.querySelector("[data-mm-qr-box]");
      const qrSvg = box.querySelector("[data-mm-qr-svg]");
      const issuedKeyEl = box.querySelector("[data-mm-issued-key]");
      const devList = box.querySelector("[data-mm-devices-list]");

      const loadWanState = async () => {
        try {
          const st = await apiGet("/api/v1/mobileman/wan");
          if (fpEl) fpEl.textContent = String(st.host_fingerprint || "—").slice(0, 24);
          if (pubEl) pubEl.value = st.host_public_key_b64 || "";
          const cfg = st.config || {};
          if (badge) {
            badge.textContent = cfg.reach_mode === "lan_and_wan_readonly" ? "LAN + WAN READ-ONLY" : "LAN ONLY";
            badge.className = `pill ${cfg.reach_mode === "lan_and_wan_readonly" ? "pill-emerald" : "pill-muted"}`;
          }
          if (cfgForm) {
            cfgForm.querySelector('[name="reach_mode"]').value = cfg.reach_mode || "lan_only";
            cfgForm.querySelector('[name="relay_url"]').value = cfg.relay_url || "";
            cfgForm.querySelector('[name="vapid_public_key"]').value = cfg.vapid_public_key || "";
          }
          const devs = Array.isArray(st.devices) ? st.devices : [];
          if (devList) {
            if (!devs.length) {
              devList.innerHTML = '<div class="muted">No phones registered for WAN Read-Only yet.</div>';
            } else {
              devList.innerHTML = devs
                .map(
                  (d) => `
                  <div class="node-row" style="padding:6px 0;border-bottom:1px solid var(--border);">
                    <div>
                      <code>${esc(d.device_id)}</code> <span class="muted">(${esc(d.label)})</span>
                      <div class="muted" style="font-size:11px;">zone=${esc(d.zone)} · caps: ${esc((d.capabilities || []).join(", "))}</div>
                    </div>
                    <button type="button" class="btn btn-danger btn-xs" data-mm-revoke="${esc(d.device_id)}">Revoke</button>
                  </div>`
                )
                .join("");
              devList.querySelectorAll("[data-mm-revoke]").forEach((btn) => {
                btn.addEventListener("click", async () => {
                  const did = btn.dataset.mmRevoke;
                  try {
                    await apiMutate("POST", "/api/v1/mobileman/wan/devices/revoke", { device_id: did });
                    await loadWanState();
                  } catch (err) {
                    if (cfgMsg) cfgMsg.textContent = `Revoke failed: ${err.message || err}`;
                  }
                });
              });
            }
          }
        } catch (err) {
          if (devList) devList.textContent = `Failed to load WAN state: ${err.message || err}`;
        }
      };

      box.querySelector("[data-mm-copy-pubkey]")?.addEventListener("click", () => {
        if (pubEl && pubEl.value) navigator.clipboard?.writeText(pubEl.value).catch(() => {});
      });
      box.querySelector("[data-mm-copy-issued]")?.addEventListener("click", () => {
        if (issuedKeyEl && issuedKeyEl.value) navigator.clipboard?.writeText(issuedKeyEl.value).catch(() => {});
      });
      box.querySelector("[data-mm-reload]")?.addEventListener("click", loadWanState);

      cfgForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(cfgForm);
        const reachMode = String(fd.get("reach_mode") || "lan_only");
        try {
          await apiMutate("POST", "/api/v1/mobileman/wan/config", {
            reach_mode: reachMode,
            relay_url: String(fd.get("relay_url") || "").trim(),
            vapid_public_key: String(fd.get("vapid_public_key") || "").trim(),
            enabled: reachMode === "lan_and_wan_readonly",
          });
          if (cfgMsg) cfgMsg.textContent = "Reach configuration saved (0600 on Host).";
          await loadWanState();
        } catch (err) {
          if (cfgMsg) cfgMsg.textContent = `Error: ${err.message || err}`;
        }
      });

      regForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(regForm);
        const includeKey = !!regForm.querySelector('[name="include_key_in_qr"]')?.checked;
        try {
          const res = await apiMutate("POST", "/api/v1/mobileman/wan/devices/register", {
            device_id: String(fd.get("device_id") || "").trim(),
            label: String(fd.get("label") || "").trim(),
            include_key_in_qr: includeKey,
          });
          if (qrSvg) qrSvg.innerHTML = res.qr_svg || '<div class="muted">QR unavailable</div>';
          if (issuedKeyEl) issuedKeyEl.value = res.device_hmac_key || "";
          qrBox?.classList.remove("hidden");
          await loadWanState();
        } catch (err) {
          if (cfgMsg) cfgMsg.textContent = `Register failed: ${err.message || err}`;
        }
      });

      loadWanState();
    });
  }

  function bindFileDropCards(root) {
    root.querySelectorAll("[data-file-drop-card]").forEach((card) => {
      const key = card.dataset.fileDropCard;
      const skillId = card.dataset.dropSkill || "bashcraft_send_file";
      const zone = card.querySelector(`[data-drop-zone="${key}"]`);
      const fileInput = card.querySelector(`[data-drop-file-input="${key}"]`);
      const dirInput = card.querySelector(`[data-drop-dir-input="${key}"]`);
      const statusEl = card.querySelector(".drop-status");

      const syncDraftFromDom = () => {
        const prev = dropDrafts.get(key) || {};
        const nodeEl = card.querySelector('[data-drop-field="node_id"]');
        const pathEl = card.querySelector('[data-drop-field="local_path"]');
        const destEl = card.querySelector('[data-drop-field="remote_dest"]');
        const resEl = card.querySelector('[data-drop-field="resume"]');
        const next = {
          ...prev,
          node_id: nodeEl ? nodeEl.value : prev.node_id,
          local_path: pathEl ? pathEl.value : prev.local_path,
          remote_dest: destEl ? destEl.value : prev.remote_dest,
          resume: resEl ? resEl.checked : prev.resume,
        };
        dropDrafts.set(key, next);
        return next;
      };

      card.querySelectorAll("[data-drop-field]").forEach((el) => {
        el.addEventListener("change", syncDraftFromDom);
        el.addEventListener("input", syncDraftFromDom);
      });

      const setStatus = (msg, isErr = false) => {
        if (!statusEl) return;
        statusEl.className = `drop-status ${isErr ? "drop-status-err" : "drop-status-ok"}`;
        statusEl.textContent = msg;
      };

      const applyResolvedDrop = (res) => {
        const cur = syncDraftFromDom();
        if (!res || !res.ok) {
          const errMsg = res?.error || "Could not stage dropped file.";
          dropDrafts.set(key, { ...cur, error: errMsg });
          setStatus(errMsg, true);
          return;
        }
        const pathEl = card.querySelector('[data-drop-field="local_path"]');
        if (pathEl) pathEl.value = res.local_path || "";
        dropDrafts.set(key, {
          ...cur,
          local_path: res.local_path || "",
          display_name: res.display_name || "",
          size_bytes: res.size_bytes || 0,
          error: "",
        });
        setStatus(`Ready: ${res.display_name} (${formatBytes(res.size_bytes || 0)}) -> ${res.local_path}`, false);
      };

      card.querySelector(`[data-drop-browse-files="${key}"]`)?.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput?.click();
      });
      card.querySelector(`[data-drop-browse-dir="${key}"]`)?.addEventListener("click", (e) => {
        e.stopPropagation();
        dirInput?.click();
      });
      card.querySelector(`[data-drop-clear="${key}"]`)?.addEventListener("click", (e) => {
        e.stopPropagation();
        const cur = syncDraftFromDom();
        dropDrafts.set(key, { node_id: cur.node_id, remote_dest: cur.remote_dest, resume: cur.resume });
        if (currentState) renderGenUI(currentState);
      });

      zone?.addEventListener("click", (e) => {
        if (e.target.closest("button") || e.target.closest("input")) return;
        fileInput?.click();
      });
      zone?.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          fileInput?.click();
        }
      });

      const handleInputPick = async (inp) => {
        const files = Array.from(inp.files || []);
        if (!files.length) return;
        const items = files.map((f) => ({ file: f, relPath: f.webkitRelativePath || f.name }));
        inp.value = "";
        try {
          const res = await uploadBrowserDropFiles(items, (msg) => setStatus(msg, false));
          applyResolvedDrop(res);
        } catch (err) {
          applyResolvedDrop({ ok: false, error: `Drop staging failed: ${err.message || err}` });
        }
      };
      fileInput?.addEventListener("change", () => handleInputPick(fileInput));
      dirInput?.addEventListener("change", () => handleInputPick(dirInput));

      ["dragenter", "dragover"].forEach((evName) => {
        zone?.addEventListener(evName, (e) => {
          e.preventDefault();
          e.stopPropagation();
          zone.classList.add("drag-over");
        });
      });
      ["dragleave", "dragend"].forEach((evName) => {
        zone?.addEventListener(evName, (e) => {
          e.preventDefault();
          e.stopPropagation();
          zone.classList.remove("drag-over");
        });
      });
      zone?.addEventListener("drop", async (e) => {
        e.preventDefault();
        e.stopPropagation();
        zone.classList.remove("drag-over");
        const dt = e.dataTransfer;
        if (!dt) return;

        // 1. Zero-copy fast path if desktop file manager exposes local file:// URIs
        const rawUriList = dt.getData("text/uri-list") || "";
        const rawPlain = dt.getData("text/plain") || "";
        const uris = rawUriList
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith("#") && l.startsWith("file://"));
        const plainPaths = !uris.length
          ? rawPlain
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter((l) => l.startsWith("file://") || l.startsWith("/") || l.startsWith("~/"))
          : [];
        if (uris.length || plainPaths.length) {
          setStatus("Resolving local Host path...", false);
          const resolved = await apiPost("/api/v1/transfer/resolve-drop", {
            uris: uris.concat(plainPaths.filter((p) => p.startsWith("file://"))),
            paths: plainPaths.filter((p) => !p.startsWith("file://")),
          });
          if (resolved && resolved.ok) {
            applyResolvedDrop(resolved);
            return;
          }
          // Fall through to File/DirectoryEntry streaming if URI resolution wasn't applicable
          if (!dt.files?.length && !dt.items?.length) {
            applyResolvedDrop(resolved);
            return;
          }
        }

        // 2. Directory / multi-file streaming fallback via webkitGetAsEntry or dt.files
        try {
          const collected = [];
          const dtItems = Array.from(dt.items || []);
          const entries = dtItems
            .filter((it) => it.kind === "file" && typeof it.webkitGetAsEntry === "function")
            .map((it) => it.webkitGetAsEntry())
            .filter(Boolean);
          if (entries.length) {
            for (const ent of entries) {
              const sub = await collectDroppedEntryFiles(ent, "");
              collected.push(...sub);
            }
          } else {
            for (const f of Array.from(dt.files || [])) {
              collected.push({ file: f, relPath: f.webkitRelativePath || f.name });
            }
          }
          if (!collected.length) {
            applyResolvedDrop({ ok: false, error: "No readable local file or folder found in drop." });
            return;
          }
          const res = await uploadBrowserDropFiles(collected, (msg) => setStatus(msg, false));
          applyResolvedDrop(res);
        } catch (err) {
          applyResolvedDrop({ ok: false, error: `Drop failed: ${err.message || err}` });
        }
      });

      card.querySelector(`[data-drop-submit="${key}"]`)?.addEventListener("click", async () => {
        const draft = syncDraftFromDom();
        const nid = (draft.node_id || "").trim();
        const lp = (draft.local_path || "").trim();
        if (!nid) {
          setStatus("Select a paired SSH workstation node first.", true);
          return;
        }
        if (!lp) {
          setStatus("Drop a file/folder or enter a local Host path first.", true);
          return;
        }
        const nodeObj = (currentState?.fleet?.nodes || []).find((n) => n.node_id === nid);
        const params = {
          node_id: nid,
          local_path: lp,
          resume: Boolean(draft.resume),
          reason: `HUD drag-and-drop Host -> Node transfer to ${nid}`,
        };
        if ((draft.remote_dest || "").trim()) params.remote_dest = draft.remote_dest.trim();
        if (nodeObj?.peer_ip) params.host_target = nodeObj.peer_ip;
        await runSkill(skillId, params);
        document.getElementById("approvals-section")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    });
  }

  // =========================================================================
  // Stage, Approvals, Pipeline & Skills
  // =========================================================================
  function renderChips(role) {
    const hostChips = [
      "/help",
      "/doctor",
      "/advice",
      "/fleet",
      "/scan /tmp",
      "/c2 attest *",
      "add a chart of fleet attestation",
      "generate pairing key",
    ];
    const nodeChips = ["/help", "/doctor", "/auditd", "/fleet", "/scan /tmp", "pull latest updates", "add audit table"];
    const container = document.getElementById("quick-chips");
    container.innerHTML = "";
    for (const label of role === "host" ? hostChips : nodeChips) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      btn.textContent = label;
      btn.addEventListener("click", () => {
        document.getElementById("ai-prompt").value = label;
        submitPrompt(label);
      });
      container.appendChild(btn);
    }
  }

  function renderTranscript(items) {
    const box = document.getElementById("stage-transcript");
    if (!items || !items.length) {
      box.innerHTML = '<div class="muted">Stage cleared. Enter a request or open the CLI Console dropdown above.</div>';
      return;
    }
    box.innerHTML = items
      .map(
        (it) => `
      <div class="stage-entry ${it.ok === false ? "err" : ""}">
        <div class="stage-meta">
          <span><code>${esc(it.input)}</code></span>
          <span class="pill pill-cyan">${esc(it.provider)} &bull; ${esc(it.intent)}</span>
        </div>
        <div>${esc(it.reply)}</div>
        ${it.barcode_svg ? `<div class="barcode-card">${it.barcode_svg}</div>` : ""}
        ${it.pair_url ? `<div style="margin:4px 0;"><a href="${esc(it.pair_url)}" target="_blank" style="color:#06b6d4;text-decoration:underline;word-break:break-all;font-size:0.85em;">${esc(it.pair_url)}</a></div>` : ""}
        ${it.output ? `<pre>${esc(it.output)}</pre>` : ""}
        ${
          it.suggested_actions && it.suggested_actions.length
            ? `<div class="stage-suggested-actions"><span class="muted" style="font-size:0.74rem;">Suggested Next Steps:</span>${it.suggested_actions
                .map((act) => renderActionButton(act))
                .join("")}</div>`
            : ""
        }
      </div>`
      )
      .join("");
    box.querySelectorAll("[data-gen-action]").forEach((btn) => {
      btn.addEventListener("click", () => executeGenAction(JSON.parse(btn.dataset.genAction)));
    });
  }

  function renderApprovals(approvals) {
    const sec = document.getElementById("approvals-section");
    const list = document.getElementById("approvals-list");
    if (!approvals || approvals.length === 0) {
      sec.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    sec.classList.remove("hidden");
    list.innerHTML = approvals
      .map((a) => {
        const isTunnel = a.skill_id === "bashcraft_remote_terminal";
        const isPopup = isTunnel && !(a.params && a.params.remote_cmd);
        const badgeText = isTunnel
          ? (isPopup ? "POP-UP CMD TUNNEL &bull; PKEXEC" : "ONE-SHOT LAN SSH &bull; PKEXEC")
          : `${esc(a.risk.toUpperCase())}${a.requires_root ? " &bull; PKEXEC" : ""}`;
        const tunnelSummary = isTunnel && a.params
          ? `<div class="muted" style="margin-top:0.2rem;color:var(--emerald);">Target: <code>${esc(a.params.ssh_user || "")}@${esc(a.params.host_target || "")}:${esc(a.params.ssh_port || 22)}</code> &bull; TTL: <strong>${esc(a.params.ttl_minutes || 15)}m</strong> &bull; ${isPopup ? "Opens standalone pop-up CMD window (remote kernel + local CLI + AI)" : `One-shot command: ${esc(a.params.remote_cmd)}`}</div>`
          : "";
        return `
      <div class="approval-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
          <strong>${esc(a.title)}</strong>
          <span class="pill ${isPopup ? "pill-emerald" : "pill-gold"}">${badgeText}</span>
        </div>
        <div class="muted" style="margin-top:0.25rem;">Requested by ${esc(a.requested_by)} &mdash; ${esc(a.reason)}</div>
        ${tunnelSummary}
        <code>${esc(a.command_preview)}</code>
        <div class="btn-row">
          <button class="btn btn-emerald btn-sm" data-approve="${esc(a.approval_id)}" type="button">${isPopup ? "Approve &amp; Launch Pop-Up Window" : "Approve &amp; Run"}</button>
          <button class="btn btn-danger btn-sm" data-reject="${esc(a.approval_id)}" type="button">Reject</button>
        </div>
      </div>`;
      })
      .join("");

    list.querySelectorAll("[data-approve]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Running / Transferring...";
        try {
          await apiPost(`/api/v1/approvals/${btn.dataset.approve}/approve`);
        } finally {
          await refreshState();
        }
      });
    });
    list.querySelectorAll("[data-reject]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiPost(`/api/v1/approvals/${btn.dataset.reject}/reject`);
        await refreshState();
      });
    });
  }

  function renderRemoteSessions(sessions) {
    const sec = document.getElementById("remote-sessions-section");
    const list = document.getElementById("remote-sessions-list");
    if (!sec || !list) return;
    const active = Array.isArray(sessions) ? sessions : [];
    if (!active.length) {
      sec.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    sec.classList.remove("hidden");
    list.innerHTML = active
      .map((s) => {
        const rem = Number(s.remaining_seconds || 0);
        const mm = Math.floor(rem / 60);
        const ss = String(rem % 60).padStart(2, "0");
        const ttlText = s.status === "active" ? `${mm}m ${ss}s left` : String(s.status || "pending").toUpperCase();
        return `
      <div class="remote-session-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
          <strong>${esc(s.node_id)} <span class="muted">(${esc(s.session_id)})</span></strong>
          <span class="pill ${s.status === "active" ? "pill-emerald" : "pill-gold"}">${esc(ttlText)}</span>
        </div>
        <div class="muted">Tunnel: <code>${esc(s.ssh_user)}@${esc(s.host_target)}:${esc(s.ssh_port || 22)}</code>${s.pid ? ` &bull; PID ${esc(s.pid)}` : ""} &bull; ${esc(s.reason || "")}</div>
        <div class="btn-row">
          <button class="btn btn-primary btn-xs" data-session-warroom="${esc(s.node_id)}" type="button">Node War Room</button>
          <button class="btn btn-danger btn-xs" data-revoke-session="${esc(s.session_id)}" type="button">Revoke &amp; Close Window</button>
        </div>
      </div>`;
      })
      .join("");

    list.querySelectorAll("[data-session-warroom]").forEach((btn) => {
      btn.addEventListener("click", () => composeGenUI(`build a containment war room for ${btn.dataset.sessionWarroom}`, "generate"));
    });
    list.querySelectorAll("[data-revoke-session]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiPost(`/api/v1/bashcraft/sessions/${encodeURIComponent(btn.dataset.revokeSession)}/revoke`, { reason: "Revoked from Unity HUD active tunnel banner" });
        await refreshState();
      });
    });
  }

  function renderPipeline(pipeline) {
    document.getElementById("pipeline-title").textContent = `Self-Ordering Deployment Pipeline (${pipeline.package_name})`;
    document.getElementById("pipeline-subtitle").textContent = `${pipeline.completed_stages}/${pipeline.total_stages} stages verified (${pipeline.percent}%)`;
    document.getElementById("pipeline-fill").style.width = `${pipeline.percent}%`;
    document.getElementById("pipeline-stages").innerHTML = pipeline.stages
      .map(
        (s) => `
      <div class="stage-card ${s.status === "completed" ? "completed" : ""}">
        <span class="pill ${s.status === "completed" ? "pill-emerald" : "pill-cyan"}">Stage ${s.stage} &bull; ${esc(s.status)}</span>
        <h4>${esc(s.title)}</h4>
        <div class="muted">${esc(s.detail || s.description)}</div>
      </div>`
      )
      .join("");
  }

  function renderSkills(skills) {
    const q = skillSearchQuery.trim().toLowerCase();
    const visible = q
      ? skills.filter((s) => `${s.id} ${s.title} ${s.category} ${s.risk} ${s.description}`.toLowerCase().includes(q))
      : skills;
    document.getElementById("skill-count").textContent = String(visible.length);
    const grid = document.getElementById("skills-grid");
    grid.innerHTML = visible
      .map(
        (s) => `
      <div class="skill-card">
        <div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;margin-bottom:0.35rem;">
            <span class="pill ${s.risk === "read_only" ? "pill-cyan" : "pill-gold"}">${s.risk === "read_only" ? "AUTO READ-ONLY" : "1-CLICK APPROVAL"}</span>
            <span class="muted">${esc(s.category)}</span>
          </div>
          <h4>${esc(s.title)}</h4>
          <p>${esc(s.description)}</p>
        </div>
        <div class="btn-row">
          <button class="btn btn-sm" data-run-skill="${esc(s.id)}" type="button">${s.risk === "read_only" ? "Run on Stage" : "Request Approval"}</button>
          <button class="btn btn-ghost btn-xs" data-man-skill="${esc(s.id)}" type="button">man</button>
        </div>
      </div>`
      )
      .join("");

    grid.querySelectorAll("[data-man-skill]").forEach((btn) => {
      btn.addEventListener("click", () => execCliCommand(`man ${btn.dataset.manSkill}`, { openDrawer: true }));
    });
    grid.querySelectorAll("[data-run-skill]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sid = btn.dataset.runSkill;
        const defaults = {};
        if (sid === "clam_scan_path") defaults.path = "/tmp";
        if (sid === "restart_sentinel_service") defaults.service = currentState.role === "host" ? "auditd.service" : "fritnet-client-ai.service";
        if (sid === "dispatch_node_command") { defaults.node_id = "*"; defaults.cmd = "endpoint_check"; }
        if (sid === "c2_set_posture") { defaults.node_id = "*"; defaults.posture = "ELEVATED"; }
        if (sid === "c2_attest_node" || sid === "c2_purge_context") defaults.node_id = "*";
        if (sid === "c2_rotate_keys" || sid === "node_query_status" || sid === "suggest_node_next_steps" || sid === "bashcraft_remote_terminal" || sid === "bashcraft_send_file" || sid === "revoke_hive_node") {
          const first = (currentState.fleet.nodes || []).find((n) => String(n.kind || "node") !== "mobile") || (currentState.fleet.nodes || [])[0];
          defaults.node_id = first ? first.node_id : "laptop-tier0-sandbox";
          if ((sid === "bashcraft_remote_terminal" || sid === "bashcraft_send_file") && first?.peer_ip) {
            defaults.host_target = first.peer_ip;
            if (sid === "bashcraft_remote_terminal") defaults.ttl_minutes = 15;
          }
          if (sid === "bashcraft_send_file") {
            const lp = window.prompt("Host -> Node One-Way Transfer: Enter local Host file or folder path:", "");
            if (!lp) return;
            defaults.local_path = lp;
            const rd = window.prompt("Optional remote destination path on node (leave blank for remote home):", "");
            if (rd) defaults.remote_dest = rd;
          }
        }
        if (sid === "escalate_advice" || sid === "apply_advice") {
          const pendingIdx = getFirstPendingAdviceIndex(currentState);
          if (!currentState.sandbox_mode && pendingIdx === null) {
            window.alert("No pending advice items available to escalate or apply.");
            return;
          }
          defaults.index = pendingIdx ?? 1;
        }
        if (sid === "usbguard_allow_device" || sid === "usbguard_block_device") defaults.device_id = 1;
        if (sid === "pair_with_host") {
          const code = window.prompt("Enter Host pairing key (FRIT-XXXX-XXXX-XXXX):", "");
          if (!code) return;
          defaults.pair_code = code;
        }
        runSkill(sid, defaults);
      });
    });
  }

  async function runSkill(skillId, params = {}) {
    await apiPost("/api/v1/skills/run", { skill_id: skillId, params });
    await refreshState();
  }

  async function submitPrompt(promptText, confirmId = null) {
    const provider = document.getElementById("sel-ai-provider").value;
    const targetNode = document.getElementById("stage-target-node")?.value || "local";
    const payload = { prompt: promptText, provider, target_node: targetNode };
    if (confirmId) payload.confirm_id = confirmId;
    const res = await apiPost("/api/v1/ai/ask", payload);
    if (res && res.confirm_required && res.confirm_id) {
      if (window.confirm(res.reply || `Confirm remote action on ${targetNode}?`)) {
        return submitPrompt(promptText, res.confirm_id);
      }
    }
    await refreshState();
  }

  async function composeGenUI(promptText, mode = genuiMode, confirmId = null, targetNodeOverride = null) {
    const provider = document.getElementById("sel-ai-provider").value;
    const targetNode = targetNodeOverride || document.getElementById("genui-target-node")?.value || "local";
    const payload = { prompt: promptText, mode, provider, target_node: targetNode };
    if (confirmId) payload.confirm_id = confirmId;
    const res = await apiPost("/api/v1/genui/compose", payload);
    if (res && res.confirm_required && res.confirm_id) {
      if (window.confirm(res.reply || `Confirm governed action on ${res.target_node || targetNode}?`)) {
        return composeGenUI(promptText, mode, res.confirm_id, res.target_node || targetNode);
      }
      await refreshState();
      return res;
    }
    if (!res || (!res.ok && !res.confirm_required && res.intent !== "approval_required")) {
      window.alert((res && (res.reply || res.error)) || "Could not process request");
    } else if (res.intent === "approval_required" && res.approval) {
      await refreshState();
      document.getElementById("approvals-section")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      return res;
    }
    await refreshState();
    return res;
  }

  function renderVitalsBar(tel) {
    if (!tel) return;
    const mem = tel.memory || {};
    const disk = tel.disk || {};
    const net = tel.network || {};
    const gpu = tel.gpu;
    const oll = tel.ollama || {};
    const elCpu = document.getElementById("v-cpu");
    if (elCpu) elCpu.textContent = `${tel.cpu_pct ?? 0}%${tel.cpu_temp_c != null ? ` (${tel.cpu_temp_c}°C)` : ""}`;
    const elRam = document.getElementById("v-ram");
    if (elRam) elRam.textContent = `${mem.percent ?? 0}% (${Math.round(mem.used_mb || 0)}M)`;
    const elDisk = document.getElementById("v-disk");
    if (elDisk) elDisk.textContent = `${disk.percent ?? 0}%`;
    const elNet = document.getElementById("v-net");
    if (elNet) elNet.textContent = `↓${net.rx_kbs ?? 0} ↑${net.tx_kbs ?? 0} KB/s`;
    const gpuWrap = document.getElementById("v-gpu-wrap");
    if (gpuWrap) {
      gpuWrap.classList.toggle("hidden", !gpu);
      if (gpu) {
        document.getElementById("v-gpu").textContent = `${gpu.utilization_pct}% (${gpu.temp_c}°C)`;
      }
    }
    const elOll = document.getElementById("v-ollama");
    if (elOll) {
      elOll.textContent = oll.reachable ? `ONLINE (${(oll.models || []).length})` : "OFFLINE";
      elOll.className = `pill ${oll.reachable ? "pill-emerald" : "pill-muted"}`;
    }
    const elBr = document.getElementById("v-bridge");
    if (elBr) {
      elBr.textContent = tel.bridge_connected ? "LIVE" : "STANDALONE";
      elBr.className = `pill ${tel.bridge_connected ? "pill-emerald" : "pill-cyan"}`;
    }
  }

  async function pollTelemetryQuietly() {
    try {
      const [res, chatRes] = await Promise.all([
        apiGet("/api/v1/telemetry"),
        apiGet("/api/v1/chat/room?room=fleet&since=0").catch(() => null),
      ]);
      if (res && res.ok && res.telemetry) {
        renderVitalsBar(res.telemetry);
        if (Array.isArray(res.remote_sessions)) {
          renderRemoteSessions(res.remote_sessions);
        }
        if (currentState) {
          currentState.telemetry = res.telemetry;
          if (Array.isArray(res.telemetry.journal_events)) {
            currentState.journal = res.telemetry.journal_events;
          }
          if (Array.isArray(res.remote_sessions)) {
            currentState.remote_sessions = res.remote_sessions;
          }
          // Refresh GenUI grid cleanly only when user isn't typing inside a widget form/search
          const activeTag = document.activeElement?.tagName?.toLowerCase() || "";
          const insideGrid = Boolean(document.activeElement?.closest?.("#genui-grid"));
          if (!insideGrid || (activeTag !== "input" && activeTag !== "select" && activeTag !== "textarea")) {
            renderGenUI(currentState);
          }
        }
      }
      if (chatRes && chatRes.ok) {
        lastChatData = chatRes;
        renderChatRoom(chatRes, res?.telemetry?.journal_events || currentState?.journal || [], currentState?.fleet);
      } else if (res?.telemetry?.journal_events) {
        renderChatRoom(lastChatData || currentState?.chat_room, res.telemetry.journal_events, currentState?.fleet);
      }
    } catch (_e) {
      // Ignore transient poll errors
    }
  }

  function syncTargetNodeSelectors(fleet) {
    const nodes = (fleet && Array.isArray(fleet.nodes)) ? fleet.nodes : [];
    const ids = ["cli-target-node", "stage-target-node", "genui-target-node"];
    ids.forEach((selId) => {
      const sel = document.getElementById(selId);
      if (!sel) return;
      const prev = sel.value || "local";
      const opts = [
        `<option value="local">${selId === "cli-target-node" ? "Target: Local" : "Local (Host)"}</option>`,
        `<option value="*">${selId === "cli-target-node" ? "Target: * (All Nodes)" : "* (All Nodes)"}</option>`,
      ];
      nodes.forEach((n) => {
        const nid = String(n.node_id || "");
        if (!nid) return;
        const status = n.online ? (n.posture || "ONLINE") : "OFFLINE";
        opts.push(`<option value="${esc(nid)}">${esc(nid)} (${esc(status)})</option>`);
      });
      sel.innerHTML = opts.join("");
      if ([...sel.options].some((o) => o.value === prev)) {
        sel.value = prev;
      }
    });
  }

  function renderChatRoom(chatRoom, journal, fleet) {
    const box = document.getElementById("ai-chat-box");
    if (!box) return;
    const modePill = document.getElementById("chat-mode-pill");
    if (modePill) {
      modePill.textContent = chatRoom?.live ? "LIVE MESH" : "SANDBOX ROOM";
      modePill.className = `pill ${chatRoom?.live ? "pill-emerald" : "pill-cyan"}`;
    }

    const partEl = document.getElementById("chat-participants");
    const participants = (chatRoom && Array.isArray(chatRoom.participants)) ? chatRoom.participants : [];
    if (partEl) {
      if (participants.length) {
        partEl.innerHTML = participants.map((p) => {
          const cls = p.online ? (p.type === "human" ? "pill-cyan" : "pill-emerald") : "pill-muted";
          return `<span class="pill ${cls}">${esc(p.id)} (${esc(p.type || "ai")})</span>`;
        }).join("");
      } else {
        partEl.innerHTML = '<span class="pill pill-emerald">host (ai)</span>';
      }
    }

    const mentionsEl = document.getElementById("chat-mentions");
    if (mentionsEl) {
      const nodes = (fleet && Array.isArray(fleet.nodes)) ? fleet.nodes : [];
      const mentionTargets = ["host", "all"].concat(nodes.map((n) => n.node_id).filter(Boolean));
      mentionsEl.innerHTML = '<span class="muted" style="align-self:center;font-size:0.76rem;">Quick @mention:</span>' +
        mentionTargets.slice(0, 8).map((t) =>
          `<button class="chip" type="button" data-mention="@${esc(t)}">@${esc(t)}</button>`
        ).join("");
      mentionsEl.querySelectorAll("[data-mention]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const inp = document.getElementById("chat-input");
          if (!inp) return;
          const m = btn.dataset.mention;
          if (!inp.value.includes(m)) {
            inp.value = `${m} ${inp.value}`.trimStart();
          }
          inp.focus();
        });
      });
    }

    const roomMsgs = (chatRoom && Array.isArray(chatRoom.messages)) ? chatRoom.messages : [];
    const merged = roomMsgs.map((m) => ({
      ts: Number(m.ts || m.ts_epoch || 0),
      sender: String(m.from || "system"),
      fromType: String(m.from_type || "system"),
      text: String(m.text || m.summary || ""),
      mentions: Array.isArray(m.mentions) ? m.mentions : [],
      seq: m.seq || 0,
    }));

    // Integrate local journald system reporting events into the unified room feed
    (Array.isArray(journal) ? journal : []).forEach((j) => {
      const msgText = String(j.message || j.MESSAGE || "").trim();
      if (!msgText) return;
      const ts = Number(j.ts || 0);
      const unit = String(j.unit || j._SYSTEMD_UNIT || "system");
      const sev = String(j.severity || "info").toUpperCase();
      merged.push({
        ts,
        sender: unit,
        fromType: "system",
        text: `[${sev}] ${msgText}`,
        mentions: [],
        seq: 0,
      });
    });

    const seenKeys = new Set();
    const deduped = [];
    merged.sort((a, b) => (a.ts - b.ts) || (a.seq - b.seq));
    merged.forEach((m) => {
      const k = `${m.fromType}|${m.text.slice(0, 90)}`;
      if (m.fromType === "system" && seenKeys.has(k)) return;
      seenKeys.add(k);
      deduped.push(m);
    });
    const searchQ = (document.getElementById("chat-search")?.value || "").trim().toLowerCase();
    const alertCount = deduped.filter((m) => /\[(?:ALERT|WARN|WARNING|CRITICAL|ERROR|HIGH)\]/i.test(m.text)).length;
    const badge = document.getElementById("comms-alert-badge");
    if (badge) {
      badge.textContent = String(alertCount);
      badge.className = `pill ${alertCount > 0 ? "pill-red" : "pill-muted"}`;
    }
    const filtered = deduped.filter((m) => {
      if (chatFilter === "chat" && !(m.fromType === "human" || m.fromType === "ai")) return false;
      if (chatFilter === "system" && m.fromType !== "system") return false;
      if (chatFilter === "alerts" && !/\[(?:ALERT|WARN|WARNING|CRITICAL|ERROR|HIGH)\]/i.test(m.text)) return false;
      if (searchQ && !(`${m.sender} ${m.text}`.toLowerCase().includes(searchQ))) return false;
      return true;
    }).slice(-1000);

    if (!filtered.length) {
      box.innerHTML = '<div class="muted">No messages or system events in this view yet...</div>';
      return;
    }

    const wasAtBottom = (box.scrollHeight - box.scrollTop - box.clientHeight) < 40;
    box.innerHTML = filtered.map((m) => {
      const timeStr = m.ts
        ? new Date(m.ts * 1000).toLocaleString([], {
            year: "numeric",
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          })
        : "--:--:--";
      const isAlert = /\[(?:ALERT|WARN|WARNING|CRITICAL|ERROR|HIGH)\]/i.test(m.text);
      const cls = m.fromType === "human"
        ? "chat-human"
        : (m.fromType === "ai" ? "chat-ai" : (isAlert ? "chat-alert" : "chat-system"));
      const badgeColor = m.fromType === "human"
        ? "var(--primary)"
        : (m.fromType === "ai" ? "var(--emerald)" : (isAlert ? "var(--red)" : "var(--gold)"));
      const mentionStr = m.mentions.length ? ` <span class="muted">&rarr; ${esc(m.mentions.map((x) => "@" + x).join(" "))}</span>` : "";
      return `<div class="chat-msg ${cls}">
        <span class="muted">[${esc(timeStr)}]</span>
        <strong style="color:${badgeColor};">${esc(m.sender)}</strong>${mentionStr}
        <span class="muted">[${esc(m.fromType.toUpperCase())}]</span>
        <span style="color:var(--text);white-space:pre-wrap;">${esc(m.text)}</span>
      </div>`;
    }).join("");
    if (wasAtBottom) {
      box.scrollTop = box.scrollHeight;
    }
  }

  async function refreshState() {
    const nextState = await apiGet("/api/v1/state");
    const authBanner = document.getElementById("auth-banner");
    if (!nextState || nextState._httpStatus === 401 || !nextState.audit_verify) {
      if (authBanner) authBanner.classList.remove("hidden");
      return;
    }
    if (authBanner) authBanner.classList.add("hidden");
    currentState = nextState;
    renderVitalsBar(currentState.telemetry);
    syncTargetNodeSelectors(currentState.fleet);
    lastChatData = currentState.chat_room || { ok: true, live: false, messages: currentState.messages || [], participants: [] };
    renderChatRoom(lastChatData, currentState.journal, currentState.fleet);
    const rolePill = document.getElementById("role-pill");
    rolePill.textContent = currentState.role === "host" ? "HOST EDITION" : "NODE EDITION";
    rolePill.className = `pill ${currentState.role === "host" ? "pill-emerald" : "pill-cyan"}`;
    const sandboxPill = document.getElementById("sandbox-pill");
    if (sandboxPill) {
      sandboxPill.textContent = currentState.sandbox_mode ? "SANDBOX MODE" : "LIVE MODE";
    }
    const roleSwitcher = document.getElementById("role-switcher");
    if (roleSwitcher) {
      roleSwitcher.classList.toggle("hidden", !currentState.sandbox_mode);
    }
    document.getElementById("btn-role-host").classList.toggle("active", currentState.role === "host");
    document.getElementById("btn-role-node").classList.toggle("active", currentState.role === "node");
    document.getElementById("sel-ai-provider").value = currentState.ai_engine?.provider || "deterministic";
    const lblAiModel = document.getElementById("lbl-ai-model");
    if (lblAiModel) {
      const prov = currentState.ai_engine?.provider || "deterministic";
      lblAiModel.textContent = prov === "deterministic"
        ? "Off (0MB)"
        : (prov.startsWith("cloud_")
          ? (currentState.ai_engine?.cloud_model || prov.replace("cloud_", ""))
          : (currentState.ai_engine?.ollama_model || "auto"));
    }
    document.getElementById("ledger-pill").textContent = `Ledger: ${currentState.audit_verify.valid ? "INTACT" : "TAMPERED"} (${currentState.audit_verify.entries})`;
    document.getElementById("cli-prompt-label").textContent = currentState.cli_prompt || "fritshield $";
    renderChips(currentState.role);
    renderTranscript(currentState.stage_transcript);
    renderApprovals(currentState.approvals);
    renderRemoteSessions(currentState.remote_sessions);
    renderGenUI(currentState);
    syncStickyCoach(currentState);
    renderPipeline(currentState.pipeline);
    renderSkills(currentState.skills);
  }

  // =========================================================================
  // Event Wiring
  // =========================================================================
  document.getElementById("btn-cli-dropdown").addEventListener("click", () => setCliOpen(!cliOpen));
  document.getElementById("btn-stage-open-cli").addEventListener("click", () => setCliOpen(true));
  document.getElementById("btn-cli-close").addEventListener("click", () => setCliOpen(false));
  document.getElementById("btn-cli-clear").addEventListener("click", () => execCliCommand("clear"));

  document.querySelectorAll("[data-cli-size]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panel = document.getElementById("cli-dropdown");
      panel.classList.remove("size-tall", "size-full");
      if (btn.dataset.cliSize === "tall") panel.classList.add("size-tall");
      if (btn.dataset.cliSize === "full") panel.classList.add("size-full");
      document.querySelectorAll("[data-cli-size]").forEach((b) => b.classList.toggle("active", b === btn));
    });
  });

  document.querySelectorAll("[data-cli-run]").forEach((btn) => {
    btn.addEventListener("click", () => execCliCommand(btn.dataset.cliRun));
  });

  const cliInput = document.getElementById("cli-input");
  document.getElementById("cli-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = cliInput.value.trim();
    if (!val) return;
    cliInput.value = "";
    await execCliCommand(val);
  });

  cliInput.addEventListener("input", () => {
    clearTimeout(suggestDebounce);
    const val = cliInput.value;
    if (!val.trim()) {
      hideCliSuggest();
      return;
    }
    suggestDebounce = setTimeout(() => fetchCliSuggestions(val), 90);
  });

  cliInput.addEventListener("keydown", async (e) => {
    if (e.key === "Tab") {
      e.preventDefault();
      if (!cliSuggestions.length) {
        await fetchCliSuggestions(cliInput.value);
      }
      if (cliSuggestions.length) {
        applyCliSuggestion(cliSuggestIdx >= 0 ? cliSuggestIdx : 0);
      }
      return;
    }
    if (e.key === "ArrowDown") {
      if (cliSuggestions.length) {
        e.preventDefault();
        cliSuggestIdx = (cliSuggestIdx + 1) % cliSuggestions.length;
        renderCliSuggest();
        return;
      }
      if (cliCmdHistory.length && cliHistoryCursor < cliCmdHistory.length - 1) {
        e.preventDefault();
        cliHistoryCursor += 1;
        cliInput.value = cliCmdHistory[cliHistoryCursor];
      }
      return;
    }
    if (e.key === "ArrowUp") {
      if (cliSuggestions.length) {
        e.preventDefault();
        cliSuggestIdx = (cliSuggestIdx - 1 + cliSuggestions.length) % cliSuggestions.length;
        renderCliSuggest();
        return;
      }
      if (cliCmdHistory.length && cliHistoryCursor > 0) {
        e.preventDefault();
        cliHistoryCursor -= 1;
        cliInput.value = cliCmdHistory[cliHistoryCursor];
      }
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === "l") {
      e.preventDefault();
      execCliCommand("clear");
      return;
    }
    if (e.key === "Escape") {
      if (cliSuggestions.length) hideCliSuggest();
      else setCliOpen(false);
    }
  });

  // Global keyboard shortcuts: Ctrl+` toggles CLI dropdown; Shift+? toggles Guide Coach; Escape closes open modals/drawers
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.key === "`") {
      e.preventDefault();
      setCliOpen(!cliOpen);
      return;
    }
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    if (e.key === "?" && tag !== "input" && tag !== "textarea" && tag !== "select") {
      e.preventDefault();
      if (coachOpen) closeGuideCoach();
      else openGuideCoach();
      return;
    }
    if (e.key === "Escape") {
      if (coachOpen) closeGuideCoach();
      ["guide-modal", "ai-settings-modal", "inspector-modal"].forEach((mid) => {
        const el = document.getElementById(mid);
        if (el && !el.classList.contains("hidden")) {
          el.classList.add("hidden");
        }
      });
    }
  });

  // GenUI Studio controls
  document.getElementById("btn-genui-mode-new").addEventListener("click", () => {
    genuiMode = "generate";
    document.getElementById("btn-genui-mode-new").classList.add("active");
    document.getElementById("btn-genui-mode-refine").classList.remove("active");
  });
  document.getElementById("btn-genui-mode-refine").addEventListener("click", () => {
    genuiMode = "refine";
    document.getElementById("btn-genui-mode-refine").classList.add("active");
    document.getElementById("btn-genui-mode-new").classList.remove("active");
  });
  document.getElementById("genui-compose-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = document.getElementById("genui-prompt-input");
    const val = inp.value.trim();
    if (!val) return;
    await composeGenUI(val, genuiMode);
    inp.value = "";
  });

  document.getElementById("btn-genui-undo").addEventListener("click", async () => {
    await apiPost("/api/v1/genui/undo");
    await refreshState();
  });
  document.getElementById("btn-genui-redo").addEventListener("click", async () => {
    await apiPost("/api/v1/genui/redo");
    await refreshState();
  });
  document.getElementById("btn-genui-save").addEventListener("click", async () => {
    const name = window.prompt("Save current generated workspace as:", currentState?.blueprint?.name || "Custom View");
    if (!name || !name.trim()) return;
    const res = await apiPost("/api/v1/genui/workspaces/save", { name: name.trim() });
    if (!res.ok) window.alert(res.error || "Could not save workspace");
    await refreshState();
  });
  document.getElementById("sel-saved-workspaces").addEventListener("change", async (e) => {
    const wid = e.target.value;
    document.getElementById("btn-delete-workspace").classList.toggle("hidden", !wid);
    if (!wid) return;
    await apiPost("/api/v1/genui/workspaces/load", { id: wid });
    await refreshState();
  });
  document.getElementById("btn-delete-workspace").addEventListener("click", async () => {
    const wid = document.getElementById("sel-saved-workspaces").value;
    if (!wid) return;
    await apiMutate("DELETE", `/api/v1/genui/workspaces/${encodeURIComponent(wid)}`);
    document.getElementById("sel-saved-workspaces").value = "";
    await refreshState();
  });

  // Built-in HUD Quick User's Guide Modal & Sticky Interactive Coach Drawer
  const guideModal = document.getElementById("guide-modal");
  document.getElementById("btn-open-guide")?.addEventListener("click", () => {
    guideModal?.classList.remove("hidden");
  });
  document.getElementById("btn-guide-modal-open-coach")?.addEventListener("click", () => {
    guideModal?.classList.add("hidden");
    openGuideCoach();
  });
  document.getElementById("btn-close-guide")?.addEventListener("click", () => {
    guideModal?.classList.add("hidden");
  });
  guideModal?.addEventListener("click", (e) => {
    if (e.target === guideModal) guideModal.classList.add("hidden");
  });
  document.querySelectorAll("[data-guide-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.guideTab;
      document.querySelectorAll("[data-guide-tab]").forEach((b) => b.classList.toggle("active", b.dataset.guideTab === tab));
      document.querySelectorAll("[data-guide-pane]").forEach((p) => p.classList.toggle("hidden", p.dataset.guidePane !== tab));
    });
  });

  document.getElementById("btn-sticky-guide-coach")?.addEventListener("click", () => {
    if (coachOpen) closeGuideCoach();
    else openGuideCoach();
  });
  document.getElementById("btn-sticky-guide-pin")?.addEventListener("click", () => {
    manifestGuideSection(coachRecommended.section_id);
  });
  document.getElementById("btn-close-coach-drawer")?.addEventListener("click", closeGuideCoach);
  document.getElementById("btn-coach-pin-section")?.addEventListener("click", () => {
    manifestGuideSection(coachActiveSectionId);
  });
  document.getElementById("coach-search-input")?.addEventListener("input", (e) => {
    clearTimeout(coachSearchDebounce);
    const val = e.target.value || "";
    coachSearchDebounce = setTimeout(() => runCoachSearch(val), 120);
  });
  document.getElementById("coach-ask-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = document.getElementById("coach-ask-input");
    const replyBox = document.getElementById("coach-ask-reply");
    const q = (inp?.value || "").trim();
    if (!q || !replyBox) return;
    inp.value = "";
    replyBox.classList.remove("hidden");
    replyBox.innerHTML = '<div class="muted">Consulting User&rsquo;s Guide &amp; Unity AI&hellip;</div>';
    const provider = document.getElementById("sel-ai-provider")?.value || "deterministic";
    const res = await apiPost("/api/v1/ai/ask", { prompt: q, provider, target_node: "local" });
    const actsHtml = (res && Array.isArray(res.suggested_actions) && res.suggested_actions.length)
      ? `<div class="btn-row">${res.suggested_actions.map((a) => renderActionButton(a)).join("")}</div>`
      : "";
    replyBox.innerHTML = `
      <div><strong>AI Coach:</strong> ${esc(res?.reply || res?.error || "Done")}</div>
      ${actsHtml}
    `;
    replyBox.querySelectorAll("[data-gen-action]").forEach((btn) => {
      btn.addEventListener("click", () => executeGenAction(JSON.parse(btn.dataset.genAction)));
    });
    if (res && res.guide_section) {
      loadCoachSection(res.guide_section);
    }
    await refreshState();
  });

  // Blueprint JSON Inspector Modal
  const modal = document.getElementById("inspector-modal");
  const inspText = document.getElementById("inspector-textarea");
  const inspErr = document.getElementById("inspector-error");
  document.getElementById("btn-open-inspector").addEventListener("click", () => {
    inspErr.textContent = "";
    inspText.value = JSON.stringify(currentState?.blueprint || {}, null, 2);
    modal.classList.remove("hidden");
  });
  document.getElementById("btn-close-inspector").addEventListener("click", () => modal.classList.add("hidden"));
  document.getElementById("btn-inspector-format").addEventListener("click", () => {
    try {
      inspText.value = JSON.stringify(JSON.parse(inspText.value), null, 2);
      inspErr.textContent = "";
    } catch (err) {
      inspErr.textContent = `JSON syntax error: ${err.message}`;
    }
  });
  document.getElementById("btn-inspector-apply").addEventListener("click", async () => {
    try {
      const parsed = JSON.parse(inspText.value);
      const res = await apiPost("/api/v1/genui/blueprint", { blueprint: parsed });
      if (!res.ok) {
        inspErr.textContent = res.error || "Blueprint validation failed.";
        return;
      }
      modal.classList.add("hidden");
      await refreshState();
    } catch (err) {
      inspErr.textContent = `JSON error: ${err.message}`;
    }
  });

  // Stage, Chat Room, Engine, Role, Pipeline & Presets
  const stageInput = document.getElementById("ai-prompt");
  const stageSuggest = document.getElementById("stage-suggest");
  function hideStageSuggest() {
    if (stageSuggest) {
      stageSuggest.classList.add("hidden");
      stageSuggest.innerHTML = "";
    }
  }
  stageInput?.addEventListener("input", async () => {
    const val = stageInput.value || "";
    if (!val.startsWith("/")) {
      hideStageSuggest();
      return;
    }
    try {
      const res = await apiPost("/api/v1/cli/complete", { input: val });
      const items = res.suggestions || [];
      if (!items.length) {
        hideStageSuggest();
        return;
      }
      stageSuggest.innerHTML = items.map((s) => `
        <div class="cli-suggest-item" data-stage-pick="${esc(s.value)}">
          <span class="s-val">${esc(s.value)}</span>
          <span class="s-desc">${esc(s.desc || "")}</span>
        </div>`).join("");
      stageSuggest.classList.remove("hidden");
      stageSuggest.querySelectorAll("[data-stage-pick]").forEach((el) => {
        el.addEventListener("click", () => {
          stageInput.value = `${el.dataset.stagePick} `;
          hideStageSuggest();
          stageInput.focus();
        });
      });
    } catch (_e) {
      hideStageSuggest();
    }
  });
  stageInput?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") hideStageSuggest();
  });

  document.getElementById("ai-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    hideStageSuggest();
    const val = stageInput.value.trim();
    if (!val) return;
    await submitPrompt(val);
    stageInput.value = "";
  });

  function setHudPage(page) {
    activeHudPage = page === "comms" ? "comms" : "deck";
    const isComms = activeHudPage === "comms";
    const shell = document.querySelector("main.shell");
    const chatPanel = document.getElementById("fleet-chat-panel");
    const keepIds = new Set(["auth-banner", "fleet-chat-panel", "live-vitals-bar", "approvals-section", "remote-sessions-section"]);
    if (shell && chatPanel) {
      Array.from(shell.children).forEach((el) => {
        if (keepIds.has(el.id)) {
          el.classList.remove("hidden-page");
          el.style.display = "";
        } else {
          el.style.display = isComms ? "none" : "";
        }
      });
      chatPanel.classList.toggle("full-page", isComms);
    }
    const deckBtn = document.getElementById("btn-page-deck");
    const commsBtn = document.getElementById("btn-page-comms");
    deckBtn?.classList.toggle("active", !isComms);
    commsBtn?.classList.toggle("active", isComms);
    deckBtn?.setAttribute("aria-selected", String(!isComms));
    commsBtn?.setAttribute("aria-selected", String(isComms));
    if (isComms && window.location.hash !== "#comms") {
      history.replaceState(null, "", "#comms");
    } else if (!isComms && window.location.hash === "#comms") {
      history.replaceState(null, "", "#deck");
    }
    if (currentState) syncStickyCoach(currentState);
  }

  document.getElementById("btn-page-deck")?.addEventListener("click", () => setHudPage("deck"));
  document.getElementById("btn-page-comms")?.addEventListener("click", () => setHudPage("comms"));
  if (window.location.hash === "#comms") {
    setHudPage("comms");
  }

  document.getElementById("chat-search")?.addEventListener("input", () => {
    if (currentState) {
      renderChatRoom(lastChatData || currentState.chat_room, currentState.journal, currentState.fleet);
    }
  });

  document.querySelectorAll(".chat-filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      chatFilter = btn.dataset.chatFilter || "all";
      document.querySelectorAll(".chat-filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
      if (currentState) {
        renderChatRoom(lastChatData || currentState.chat_room, currentState.journal, currentState.fleet);
      }
    });
  });

  document.getElementById("chat-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = document.getElementById("chat-input");
    const text = (inp?.value || "").trim();
    if (!text) return;
    inp.value = "";
    const res = await apiPost("/api/v1/chat/post", { room: "fleet", text, user: "operator" });
    if (!res.ok) {
      window.alert(res.error || "Failed to send chat message");
      return;
    }
    const chatRes = await apiGet("/api/v1/chat/room?room=fleet&since=0").catch(() => null);
    if (chatRes && chatRes.ok) {
      lastChatData = chatRes;
      renderChatRoom(chatRes, currentState?.journal || [], currentState?.fleet);
    }
  });
  document.getElementById("sel-ai-provider").addEventListener("change", async (e) => {
    await apiPost("/api/v1/ai/engine", { provider: e.target.value });
    await refreshState();
  });

  async function openAiSettingsModal() {
    const modal = document.getElementById("ai-settings-modal");
    if (!modal) return;
    modal.classList.remove("hidden");
    const eng = currentState?.ai_engine || {};
    document.getElementById("modal-ai-provider").value = eng.provider || "deterministic";
    document.getElementById("modal-ollama-custom").value = eng.ollama_model || "";
    document.getElementById("modal-cloud-model").value = eng.cloud_model || "gemini-flash-lite-latest";
    document.getElementById("modal-cloud-key").value = "";
    document.getElementById("ai-settings-msg").textContent = "";
    const ck = eng.cloud_key || {};
    const cp = (eng.cloud_providers && eng.cloud_providers.providers) ? eng.cloud_providers.providers : {};
    const vendorSel = document.getElementById("modal-cloud-vendor");
    if (vendorSel) {
      if (eng.provider === "cloud_claude") vendorSel.value = "claude";
      else if (eng.provider === "cloud_openai") vendorSel.value = "openai";
      else vendorSel.value = "gemini";
    }
    const configuredSummary = Object.entries(cp)
      .filter(([, st]) => st && st.configured)
      .map(([p, st]) => `${p}(${st.fingerprint || "set"})`);
    document.getElementById("modal-cloud-key-status").textContent = configuredSummary.length
      ? `Configured 0600 BYOK keys: ${configuredSummary.join(", ")}`
      : (ck.configured
        ? `Cloud key configured (${ck.source}, ${ck.fingerprint || "hidden"})`
        : "Cloud keys: none configured (100% optional — Gemini, Claude & OpenAI supported)");

    try {
      const mres = await apiGet("/api/v1/ai/models");
      const presetSel = document.getElementById("modal-ollama-preset");
      const statusEl = document.getElementById("modal-ollama-status");
      if (mres && mres.ok && presetSel) {
        const seen = new Set();
        const opts = ['<option value="">-- Choose a detected or recommended model --</option>'];
        (mres.installed_models || []).forEach((m) => {
          seen.add(m);
          opts.push(`<option value="${esc(m)}">${esc(m)} (Installed locally)</option>`);
        });
        (mres.recommended_models || []).forEach((rec) => {
          if (!seen.has(rec.id)) {
            opts.push(`<option value="${esc(rec.id)}">${esc(rec.id)} — ${esc(rec.tier)}</option>`);
          }
        });
        presetSel.innerHTML = opts.join("");
        if (eng.ollama_model) presetSel.value = eng.ollama_model;
        if (statusEl) {
          statusEl.textContent = mres.ollama_reachable
            ? `FritShield Sniper runtime online (127.0.0.1:11434) — ${(mres.installed_models || []).length} local model(s) ready.`
            : "Local Sniper AI runtime not currently running on 127.0.0.1 (you can still pre-select a model or use Deterministic 0MB mode).";
        }
      }
    } catch (_err) {
      // ignore offline probe
    }
  }

  document.getElementById("btn-ai-settings")?.addEventListener("click", openAiSettingsModal);
  document.getElementById("btn-close-ai-settings")?.addEventListener("click", () => {
    document.getElementById("ai-settings-modal")?.classList.add("hidden");
  });
  document.getElementById("modal-ollama-preset")?.addEventListener("change", (e) => {
    if (e.target.value) {
      document.getElementById("modal-ollama-custom").value = e.target.value;
    }
  });
  document.getElementById("modal-cloud-vendor")?.addEventListener("change", (e) => {
    const v = e.target.value;
    const cmInput = document.getElementById("modal-cloud-model");
    if (!cmInput) return;
    if (v === "claude" && (!cmInput.value || cmInput.value.startsWith("gemini") || cmInput.value.startsWith("gpt-"))) {
      cmInput.value = "claude-sonnet-4-5";
    } else if (v === "openai" && (!cmInput.value || cmInput.value.startsWith("gemini") || cmInput.value.startsWith("claude"))) {
      cmInput.value = "gpt-4.1-mini";
    } else if (v === "gemini" && (!cmInput.value || cmInput.value.startsWith("claude") || cmInput.value.startsWith("gpt-"))) {
      cmInput.value = "gemini-flash-lite-latest";
    }
  });
  document.getElementById("btn-modal-clear-cloud-key")?.addEventListener("click", async () => {
    const vendor = document.getElementById("modal-cloud-vendor")?.value || "gemini";
    const res = await apiMutate("DELETE", `/api/v1/ai/cloud-key?provider=${encodeURIComponent(vendor)}`);
    await refreshState();
    const statusEl = document.getElementById("modal-cloud-key-status");
    if (statusEl) {
      statusEl.textContent = res && res.ok ? `${vendor} cloud key cleared.` : (res?.error || `Could not clear ${vendor} key.`);
    }
  });
  document.getElementById("btn-save-ai-settings")?.addEventListener("click", async () => {
    const provider = document.getElementById("modal-ai-provider").value;
    const ollama_model = document.getElementById("modal-ollama-custom").value.trim();
    const cloud_model = document.getElementById("modal-cloud-model").value.trim();
    const vendor = document.getElementById("modal-cloud-vendor")?.value || "gemini";
    const apiKey = document.getElementById("modal-cloud-key").value.trim();
    const msgEl = document.getElementById("ai-settings-msg");
    if (apiKey) {
      const kres = await apiPost("/api/v1/ai/cloud-key", { api_key: apiKey, provider: vendor });
      if (!kres.ok) {
        msgEl.textContent = kres.error || "Invalid API key.";
        return;
      }
    }
    const res = await apiPost("/api/v1/ai/engine", { provider, ollama_model, cloud_model });
    if (!res.ok) {
      msgEl.textContent = res.error || "Failed to update AI settings.";
      return;
    }
    await refreshState();
    document.getElementById("ai-settings-modal")?.classList.add("hidden");
  });
  document.getElementById("btn-clear-stage").addEventListener("click", async () => {
    await apiPost("/api/v1/stage/clear");
    await refreshState();
  });
  document.getElementById("btn-role-host").addEventListener("click", async () => {
    await apiPost("/api/v1/sandbox/role", { role: "host" });
    await refreshState();
  });
  document.getElementById("btn-role-node").addEventListener("click", async () => {
    await apiPost("/api/v1/sandbox/role", { role: "node" });
    await refreshState();
  });
  document.getElementById("btn-stage-next").addEventListener("click", async () => {
    await apiPost("/api/v1/pipeline/next");
    await refreshState();
  });
  document.getElementById("btn-stage-reset").addEventListener("click", async () => {
    await apiPost("/api/v1/pipeline/reset");
    await refreshState();
  });
  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await apiPost("/api/v1/genui/preset", { preset: btn.dataset.preset });
      await refreshState();
    });
  });
  document.getElementById("skill-filter-input").addEventListener("input", (e) => {
    skillSearchQuery = e.target.value || "";
    if (currentState) renderSkills(currentState.skills);
  });

  document.getElementById("btn-spawn-monitor")?.addEventListener("click", () => {
    composeGenUI("build a live system monitor with CPU, RAM sparklines & journal", "generate");
  });

  refreshState();
  setInterval(pollTelemetryQuietly, 2500);
})();
