/* Hyperglass Shield — cliente del panel */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const state = {
  route: "panel",
  overview: null,
  traffic: null,
  loadTestJob: null,
};

/* --------------------------------------------------------------- utilidades */

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let msg = `Error ${res.status}`;
    try { msg = (await res.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
  }
  return res.json();
}

function toast(text, kind = "") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = text;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function fmtAgo(ts) {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return `hace ${s}s`;
  if (s < 3600) return `hace ${Math.floor(s / 60)}m`;
  return `hace ${Math.floor(s / 3600)}h`;
}

function pill(status) {
  const map = {
    mitigando: ["warn", "mitigando"],
    mitigado: ["ok", "mitigado"],
    auto: ["neutral", "auto"],
  };
  const [cls, label] = map[status] || ["neutral", status];
  return `<span class="pill ${cls}">${label}</span>`;
}

/* ------------------------------------------------------------------- router */

const TITLES = {
  panel: "Panel de operaciones",
  ataques: "Ataques DDoS",
  reglas: "Reglas de mitigación",
  auditoria: "Auditoría de seguridad web",
};

function route() {
  const hash = location.hash.replace("#/", "") || "panel";
  state.route = TITLES[hash] ? hash : "panel";
  $$(".nav a").forEach(a => a.classList.toggle("active", a.dataset.route === state.route));
  $$(".view").forEach(v => v.classList.toggle("active", v.id === `view-${state.route}`));
  $("#pageTitle").textContent = TITLES[state.route];
  if (state.route === "ataques") refreshAttacks();
  if (state.route === "reglas") refreshRules();
  if (state.route === "auditoria") refreshAuditHistory();
}

/* ------------------------------------------------------------------- gráfico */

const chart = {
  canvas: null, ctx: null, data: null,

  init() {
    this.canvas = $("#trafficChart");
    this.ctx = this.canvas.getContext("2d");
    const ro = new ResizeObserver(() => this.draw());
    ro.observe(this.canvas);
  },

  setData(series) { this.data = series; this.draw(); },

  draw() {
    if (!this.data || !this.canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight;
    if (this.canvas.width !== w * dpr) { this.canvas.width = w * dpr; this.canvas.height = h * dpr; }
    const ctx = this.ctx;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const { bps, legit, timestamps } = this.data;
    if (!timestamps.length) return;
    const max = Math.max(...bps, 1.2);
    const pad = { l: 44, r: 10, t: 10, b: 22 };
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const x = i => pad.l + (i / Math.max(timestamps.length - 1, 1)) * iw;
    const y = v => pad.t + ih - (v / max) * ih;

    // retícula
    ctx.strokeStyle = "rgba(148,163,184,0.08)";
    ctx.fillStyle = "rgba(139,152,173,0.7)";
    ctx.font = "10.5px 'JetBrains Mono', monospace";
    ctx.lineWidth = 1;
    for (let g = 0; g <= 4; g++) {
      const gy = pad.t + (g / 4) * ih;
      ctx.beginPath(); ctx.moveTo(pad.l, gy); ctx.lineTo(w - pad.r, gy); ctx.stroke();
      ctx.fillText(`${(max * (1 - g / 4)).toFixed(1)}`, 6, gy + 3);
    }
    // etiqueta de tiempo
    const first = new Date(timestamps[0] * 1000), last = new Date(timestamps[timestamps.length - 1] * 1000);
    ctx.fillText(first.toLocaleTimeString(), pad.l, h - 6);
    ctx.fillText(last.toLocaleTimeString(), w - pad.r - 64, h - 6);

    const line = (values, stroke, fill) => {
      ctx.beginPath();
      values.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v)));
      ctx.strokeStyle = stroke; ctx.lineWidth = 2; ctx.stroke();
      ctx.lineTo(x(values.length - 1), pad.t + ih); ctx.lineTo(x(0), pad.t + ih); ctx.closePath();
      const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ih);
      grad.addColorStop(0, fill); grad.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = grad; ctx.fill();
    };
    line(bps, "rgba(34,211,238,0.9)", "rgba(34,211,238,0.16)");
    line(legit, "rgba(52,211,153,0.85)", "rgba(52,211,153,0.10)");
  },
};

/* --------------------------------------------------------------- renderizado */

function renderOverview() {
  const o = state.overview;
  if (!o) return;
  const t = o.traffic;
  $("#stGbps").textContent = t.gbps.toFixed(2);
  $("#stMpps").textContent = `${t.mpps.toFixed(2)} Mp/s · ${Math.floor(t.uptime_s / 60)} min arriba`;
  $("#stAttack").textContent = t.attack_gbps.toFixed(2);
  $("#stPeak").textContent = `pico ${t.peak_gbps.toFixed(2)} Gb/s`;
  $("#stAttacks").textContent = o.stats.active_attacks;
  $("#stMitigated").textContent = `${o.stats.mitigated_today} mitigados hoy`;
  $("#stRules").textContent = o.stats.active_rules;
  $("#stBlocked").textContent = `${o.stats.blocked_ips} IPs/bloques`;

  // ataques en curso (panel)
  const wrap = $("#panelAttacks");
  if (!o.attacks.length) {
    wrap.innerHTML = `<div class="empty">Sin ataques activos. La red está dentro de la línea base.</div>`;
  } else {
    wrap.innerHTML = o.attacks.map(a => attackCard(a)).join("");
    bindMitigate(wrap);
  }

  // reglas recientes
  const tbody = $("#panelRules tbody");
  const rules = o.rules.slice(0, 5);
  tbody.innerHTML = rules.length
    ? rules.map(r => `<tr><td>${r.label}</td><td class="mono">${r.target}</td><td>${pill(r.auto ? "auto" : "mitigado")}</td></tr>`).join("")
    : `<tr><td colspan="3" class="empty">Aún no hay reglas.</td></tr>`;
}

function attackCard(a) {
  return `
  <div class="attack-item" data-id="${a.id}">
    <div class="attack-top">
      <span class="attack-kind">${a.kind} <span class="pill neutral">${a.layer}</span></span>
      ${pill(a.status)}
    </div>
    <div class="attack-meta">${a.source} → ${a.target} · ${fmtAgo(a.started)}</div>
    <div class="attack-vol mono">${a.gbps} Gb/s · ${a.mpps} Mp/s</div>
    <div class="attack-meta">${a.mitigation}</div>
    ${a.status === "mitigando" ? `<div class="attack-actions"><button class="btn small primary" data-mitigate="${a.id}">Mitigar ahora</button></div>` : ""}
  </div>`;
}

function bindMitigate(root) {
  $$("[data-mitigate]", root).forEach(btn => {
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await api(`/api/attacks/${btn.dataset.mitigate}/mitigate`, { method: "POST" });
        toast("Mitigación aplicada al ataque", "ok");
        refreshOverview();
      } catch (e) { toast(e.message, "err"); btn.disabled = false; }
    };
  });
}

function refreshOverview() {
  api("/api/overview").then(o => { state.overview = o; renderOverview(); })
    .catch(() => { $("#liveDot").style.color = "var(--danger)"; });
}

function refreshTraffic() {
  api("/api/traffic?points=90").then(d => chart.setData(d.series)).catch(() => {});
}

function refreshAttacks() {
  api("/api/attacks").then(d => {
    const active = $("#attacksActive");
    active.innerHTML = d.active.length
      ? d.active.map(a => attackCard(a)).join("")
      : `<div class="empty">Sin ataques activos.</div>`;
    bindMitigate(active);
    $("#attacksHistory tbody").innerHTML = d.history.length
      ? d.history.map(a => `<tr>
          <td>${a.kind} <span class="pill neutral">${a.layer}</span></td>
          <td class="mono">${a.target}</td>
          <td class="mono">${a.duration_s}s</td><td>${pill("mitigado")}</td></tr>`).join("")
      : `<tr><td colspan="4" class="empty">Sin historial todavía.</td></tr>`;
  }).catch(() => {});
}

/* --------------------------------------------------------------------- reglas */

function refreshRules() {
  api("/api/rules").then(d => {
    $("#rulesTable tbody").innerHTML = d.rules.length
      ? d.rules.map(r => `<tr>
          <td>${r.label}</td>
          <td class="mono">${r.target}</td>
          <td class="dim">${r.reason || "—"}</td>
          <td class="mono">${r.rate ? r.rate + "/s" : "—"}</td>
          <td style="text-align:right">
            <button class="btn small danger" data-del-rule="${r.id}">Eliminar</button>
          </td></tr>`).join("")
      : `<tr><td colspan="5" class="empty">Sin reglas configuradas.</td></tr>`;
    $$("[data-del-rule]").forEach(btn => {
      btn.onclick = async () => {
        try {
          await api(`/api/rules/${btn.dataset.delRule}`, { method: "DELETE" });
          toast("Regla eliminada", "ok");
          refreshRules(); refreshOverview();
        } catch (e) { toast(e.message, "err"); }
      };
    });
  }).catch(() => {});
}

function initSimulate() {
  const btn = $("#btnSimulate");
  btn.onclick = async () => {
    btn.disabled = true;
    try {
      await api("/api/attacks/simulate", { method: "POST" });
      toast("Ataque sintético generado", "ok");
      refreshAttacks(); refreshOverview();
    } catch (e) { toast(e.message, "err"); }
    btn.disabled = false;
  };
}

function renderLoadTestJob(job) {
  const progress = $("#loadTestProgress");
  const stop = $("#loadTestStop");
  if (!job) {
    progress.classList.add("hidden");
    $("#loadTestSummary").textContent = "";
    $("#loadTestStart").disabled = false;
    return;
  }

  progress.classList.remove("hidden");
  $("#loadTestSummary").textContent =
    `${job.status} · ${job.attempted}/${job.requested} solicitudes · ` +
    `${job.responses} respuestas · ${job.errors} errores` +
    (job.last_status ? ` · último HTTP ${job.last_status}` : "") +
    (job.last_error ? ` · ${job.last_error}` : "");
  const running = job.status === "running";
  stop.classList.toggle("hidden", !running);
  $("#loadTestStart").disabled = running;
  if (!running) state.loadTestJob = null;
}

async function refreshLoadTest() {
  if (!state.loadTestJob) return;
  try {
    const data = await api(`/api/load-test/${state.loadTestJob.id}`);
    renderLoadTestJob(data.job);
  } catch (e) {
    toast(e.message, "err");
    state.loadTestJob = null;
    renderLoadTestJob(null);
  }
}

function initLoadTest() {
  api("/api/load-test/config").then(config => {
    $("#loadTestTargets").textContent = config.allowed_hosts.join(", ");
    $("#loadTestRequests").max = config.max_requests;
  }).catch(e => {
    $("#loadTestTargets").textContent = "No disponible";
    toast(e.message, "err");
  });

  $("#loadTestForm").onsubmit = async e => {
    e.preventDefault();
    const button = $("#loadTestStart");
    button.disabled = true;
    try {
      const data = await api("/api/load-test", {
        method: "POST",
        body: JSON.stringify({
          url: $("#loadTestUrl").value.trim(),
          requests: Number($("#loadTestRequests").value),
          authorized: $("#loadTestAuthorized").checked,
        }),
      });
      state.loadTestJob = data.job;
      renderLoadTestJob(data.job);
    } catch (err) {
      button.disabled = false;
      toast(err.message, "err");
    }
  };

  $("#loadTestStop").onclick = async () => {
    if (!state.loadTestJob) return;
    $("#loadTestStop").disabled = true;
    try {
      const data = await api(`/api/load-test/${state.loadTestJob.id}/stop`, { method: "POST" });
      renderLoadTestJob(data.job);
      toast("Prueba detenida", "ok");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      $("#loadTestStop").disabled = false;
    }
  };
}

function initRuleForm() {
  const typeSel = $("#ruleType");
  typeSel.onchange = () => $("#rateWrap").classList.toggle("hidden", typeSel.value !== "rate_limit");
  $("#ruleForm").onsubmit = async e => {
    e.preventDefault();
    const body = {
      type: typeSel.value,
      target: $("#ruleTarget").value.trim(),
      reason: $("#ruleReason").value.trim(),
      rate: typeSel.value === "rate_limit" ? +$("#ruleRate").value : null,
    };
    try {
      await api("/api/rules", { method: "POST", body: JSON.stringify(body) });
      toast("Regla aplicada", "ok");
      e.target.reset();
      refreshRules(); refreshOverview();
    } catch (err) { toast(err.message, "err"); }
  };
}

/* ------------------------------------------------------------------ auditoría */

const GRADE_COLORS = { A: "#34d399", B: "#22d3ee", C: "#fbbf24", D: "#fb923c", F: "#fb7185" };

function gradeRing(score, grade) {
  const r = 52, c = 2 * Math.PI * r;
  const off = c * (1 - score / 100);
  const color = GRADE_COLORS[grade];
  return `
  <div class="grade-ring">
    <svg width="120" height="120">
      <circle class="track" cx="60" cy="60" r="${r}" fill="none" stroke-width="9"/>
      <circle class="fill" cx="60" cy="60" r="${r}" fill="none" stroke="${color}"
        stroke-width="9" stroke-dasharray="${c}" stroke-dashoffset="${off}"/>
    </svg>
    <div class="grade-letter" style="color:${color}">${grade}</div>
  </div>`;
}

function renderAuditResult(r) {
  const findingsHtml = r.findings.length
    ? r.findings.map(f => `
      <div class="finding ${f.severity}">
        <div class="finding-title">${f.title}<span class="pill ${f.severity === "alta" ? "danger" : f.severity === "media" ? "warn" : "neutral"}">${f.severity}</span></div>
        <div class="finding-fix">${f.fix}</div>
      </div>`).join("")
    : `<div class="empty">Sin hallazgos. Excelente postura de seguridad.</div>`;

  const portsHtml = r.ports.length
    ? `<div class="ports">${r.ports.map(p => `<span class="port-chip open">${p.port} abierto</span>`).join("")}</div>`
    : `<div class="empty mono" style="text-align:left">No se detectaron puertos abiertos del listado habitual.</div>`;

  $("#auditResult").innerHTML = `
  <div class="card">
    <div class="audit-hero">
      ${gradeRing(r.score, r.grade)}
      <div>
        <div class="audit-host">${r.host}</div>
        <div class="audit-score-line mono">nota ${r.score}/100 · ${r.finished_at}</div>
        <div class="audit-score-line mono">TLS: ${r.tls.version || "n/d"} · cert: ${r.tls.valid_cert ? "válido" : r.tls.cert_issue}</div>
      </div>
    </div>
  </div>
  <div class="two-col">
    <div class="card">
      <div class="card-head"><h2>Comprobaciones (${r.checks.filter(c => c.ok).length}/${r.checks.length} superadas)</h2></div>
      <div class="checks">
        ${r.checks.map(c => `<div class="check-item"><span class="dot ${c.ok ? "ok" : "fail"}"></span>${c.label}<span class="detail">${c.detail}</span></div>`).join("")}
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>Hallazgos (${r.findings.length})</h2></div>
      ${findingsHtml}
    </div>
  </div>
  <div class="card">
    <div class="card-head"><h2>Puertos comunes</h2></div>
    ${portsHtml}
  </div>`;
  $("#auditResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function refreshAuditHistory() {
  api("/api/audit/history").then(d => {
    $("#auditHistory tbody").innerHTML = d.history.length
      ? d.history.map(h => `<tr>
          <td class="mono">${h.host}</td><td class="mono dim">${h.finished_at}</td>
          <td><span class="pill ${h.score >= 80 ? "ok" : h.score >= 60 ? "warn" : "danger"}">${h.grade} · ${h.score}</span></td></tr>`).join("")
      : `<tr><td colspan="3" class="empty">Sin auditorías todavía.</td></tr>`;
  }).catch(() => {});
}

function initAuditForm() {
  $("#auditForm").onsubmit = async e => {
    e.preventDefault();
    const btn = $("#auditBtn");
    btn.disabled = true;
    $("#auditProgress").classList.remove("hidden");
    try {
      const r = await api("/api/audit", {
        method: "POST",
        body: JSON.stringify({ url: $("#auditUrl").value.trim(), ports: $("#auditPorts").checked }),
      });
      renderAuditResult(r);
      refreshAuditHistory();
      toast(`Auditoría completada: nota ${r.grade} (${r.score}/100)`, r.score >= 80 ? "ok" : "err");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      btn.disabled = false;
      $("#auditProgress").classList.add("hidden");
    }
  };
}

/* ---------------------------------------------------------------------- init */

function tickClock() {
  $("#clock").textContent = new Date().toLocaleTimeString("es-ES");
}

window.addEventListener("hashchange", route);

document.addEventListener("DOMContentLoaded", () => {
  route();
  chart.init();
  initRuleForm();
  initSimulate();
  initLoadTest();
  initAuditForm();
  refreshOverview();
  refreshTraffic();
  refreshAuditHistory();
  setInterval(refreshOverview, 2500);
  setInterval(refreshTraffic, 1200);
  setInterval(refreshLoadTest, 1000);
  setInterval(() => { if (state.route === "ataques") refreshAttacks(); }, 2500);
  setInterval(() => { if (state.route === "reglas") refreshRules(); }, 4000);
  setInterval(tickClock, 1000);
  tickClock();
});
