// SOVEREIGN operator console. Vanilla JS, no dependencies. All data is rendered as text nodes; no HTML string parsing.
"use strict";

const S = { token: sessionStorage.getItem("sov_token"), me: null, catalog: null, timer: null, route: "activity", seen: new Set(), open: new Set(), paused: false };
const $ = (sel) => document.querySelector(sel);

// ---------- DOM helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false)
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
const card = (title, ...kids) => h("div", { class: "card" }, title ? h("h2", {}, title) : null, ...kids);
const field = (label, input, grow) => h("div", { class: "field" + (grow ? " grow" : "") }, h("label", {}, label), input);
const empty = (t) => h("div", { class: "empty" }, t);
const fmtTime = (t) => (t ? String(t).replace("T", " ").replace(/\.\d+Z$/, "Z") : "");
const fmtNum = (n) => (Number.isInteger(+n) ? String(+n) : (+n).toFixed(1));
const short = (id) => (id ? String(id).replace(/^(\w+?)_(\w{8})\w*$/, "$1_$2…") : "");

function pill(text, kind) { return h("span", { class: "pill " + (kind || "") }, text); }
function riskPill(r) { return pill(r || "?", { LOW: "ok", MEDIUM: "warn", HIGH: "bad", CRITICAL: "crit" }[r] || ""); }
function statusPill(s, frozen) {
  if (frozen) return pill("frozen", "info");
  return pill(s, { active: "ok", completing: "warn", destroyed: "", terminated: "bad", provisioning: "info" }[s] || "");
}
function decisionPill(d) {
  return pill(d || "?", d === "DENY" ? "bad" : d === "REQUIRE_CONFIRMATION" ? "warn" : d && d.startsWith("ALLOW") || d === "WARN_AND_ALLOW" ? "ok" : "info");
}

// JSON viewer with syntax colouring (built from text nodes).
function jsonView(obj) {
  const pre = h("pre", { class: "json" });
  const txt = JSON.stringify(obj, null, 2) ?? "null";
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let last = 0, m;
  while ((m = re.exec(txt))) {
    pre.append(document.createTextNode(txt.slice(last, m.index)));
    const cls = m[1] ? (m[2] ? "k" : "s") : m[3] ? "b" : "num";
    pre.append(h("span", { class: cls }, m[1] || m[3] || m[4]));
    if (m[2]) pre.append(document.createTextNode(m[2]));
    last = re.lastIndex;
  }
  pre.append(document.createTextNode(txt.slice(last)));
  return pre;
}

function bars(obj, colorFor) {
  const entries = Object.entries(obj || {}).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return empty("No data yet");
  const max = Math.max(...entries.map((e) => e[1]), 1);
  return h("div", { class: "bars" }, entries.map(([k, v]) => {
    const fill = h("div", { class: "fill" });
    fill.style.width = (100 * v / max).toFixed(1) + "%";
    if (colorFor) fill.classList.add("t-" + colorFor(k));
    return h("div", { class: "bar" }, h("span", { class: "mono" }, k === "null" ? "unknown" : k), h("div", { class: "track" }, fill), h("span", { class: "n" }, v));
  }));
}
// Greyscale tones (CSS classes t-*): no colour anywhere in the console.
const riskColor = (k) => ({ LOW: "low", MEDIUM: "medium", HIGH: "high", CRITICAL: "critical" }[k] || "low");
const decColor = (k) => (k === "DENY" ? "deny" : k === "REQUIRE_CONFIRMATION" ? "mid" : "allow");

function toast(msg, bad) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (bad ? " bad" : ""); t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), bad ? 6000 : 3000);
}

// ---------- API ----------
async function api(path, body) {
  const opts = { headers: { Authorization: "Bearer " + S.token } };
  if (body !== undefined) { opts.method = "POST"; opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, opts);
  if (r.status === 401) { logout("Session expired or token revoked."); throw new Error("unauthorized"); }
  const ct = r.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
  return data;
}
const isGlobal = () => S.me && S.me.tenant === "*";
const can = (role) => S.me && ({ viewer: 0, operator: 1, admin: 2 }[S.me.role] >= { viewer: 0, operator: 1, admin: 2 }[role]);

// ---------- auth ----------
async function login(token) {
  S.token = token;
  try {
    S.me = await api("/admin/whoami");
  } catch (e) {
    S.token = null;
    throw e;
  }
  sessionStorage.setItem("sov_token", token);
  $("#login").hidden = true; $("#app").hidden = false;
  setBanner();
  $("#who").textContent = `${S.me.name} · ${S.me.role} · tenant ${S.me.tenant}` + (S.me.auth === "oidc" ? " · SSO" : "");
  route();
}
function logout(msg) {
  sessionStorage.removeItem("sov_token"); S.token = null; S.me = null; clearInterval(S.timer);
  $("#app").hidden = true; $("#login").hidden = false; $("#token").value = "";
  $("#login-error").textContent = msg || "";
}

async function setBanner() {
  const b = $("#banner");
  b.replaceChildren();
  if (!isGlobal()) return;
  try {
    const m = await api("/admin/metrics");
    if (!m.kernel_isolation)
      b.append(h("div", { class: "banner" }, `Backend "${m.backend}" is not an isolation boundary. Development use only; run on Linux with Docker for untrusted agents.`));
  } catch (e) { /* banner is advisory */ }
}

// ---------- routing ----------
const VIEWS = {};
const TITLES = { activity: "Live activity", agents: "Agents inside", overview: "Overview", worlds: "Worlds", world: "World", playground: "Playground", audit: "Audit log",
                 governor: "Governor", tenants: "Tenants & keys", webhooks: "Webhooks & alerts", compliance: "Compliance" };
async function route() {
  if (!S.me) return;
  clearInterval(S.timer);
  const [name, arg] = (location.hash.replace(/^#\//, "") || "activity").split("/");
  S.route = VIEWS[name] ? name : "activity";
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("on", a.dataset.r === (S.route === "world" ? "worlds" : S.route)));
  $("#title").textContent = TITLES[S.route];
  $("#live").hidden = true;
  const view = $("#view");
  view.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  try {
    await VIEWS[S.route](view, arg && decodeURIComponent(arg));
  } catch (e) {
    if (e.message !== "unauthorized") view.replaceChildren(h("div", { class: "banner bad" }, "Could not load: " + e.message));
  }
}
function live(fn, ms) { const l = $("#live"); l.hidden = false; l.classList.remove("paused"); S.timer = setInterval(() => fn().catch(() => {}), ms || 5000); }

// ---------- Live activity: everything the agents and the Governor do ----------
function targetOf(cap, p) {
  if (!p) return "";
  if (p.command) return [p.command, ...(p.args || [])].join(" ");
  if (p.url) return (p.method ? p.method + " " : "") + p.url;
  if (p.path) return p.path + (p.content !== undefined ? `  (${String(p.content).length} chars)` : "");
  if (p.name) return p.name + (p.version_spec ? "@" + p.version_spec : "") + (p.ecosystem ? ` [${p.ecosystem}]` : "");
  if (p.type) return p.type + (p.intent ? ` — "${p.intent}"` : "");
  if (p.sql) return p.sql;
  if (p.capability_id) return p.capability_id;
  const keys = Object.keys(p);
  return keys.length ? JSON.stringify(p) : "";
}
const finalDecision = (it) => (it.outcome && it.outcome.decision) || (it.governor && it.governor.decision) || (it.policy && it.policy.result === "PROHIBITED" ? "DENY" : null);
const toneOf = (d) => (d === "DENY" ? "deny" : d === "REQUIRE_CONFIRMATION" ? "confirm" : "");
function govLine(it) {
  const p = it.policy, g = it.governor;
  if (p && p.result === "PROHIBITED")
    return h("div", { class: "why" }, h("b", {}, "Policy Engine blocked it"), ` (${p.rule}): ${p.reason || p.reason_code || ""}`, h("span", { class: "dim" }, " · Governor not consulted"));
  if (g) {
    const reason = g.reason || (g.decision === "ALLOW" ? "consistent with the mission" : "");
    return h("div", { class: "why" }, h("b", {}, `Governor (${g.source || "?"})`), ": ", reason,
      g.error_class ? h("span", { class: "dim" }, ` · ${g.error_class}`) : null, g.latency_ms != null ? h("span", { class: "dim" }, ` · ${Math.round(g.latency_ms)} ms`) : null);
  }
  return h("div", { class: "why dim" }, "in progress…");
}
function kv(obj) {
  const dl = h("dl", { class: "kv" });
  for (const [k, v] of Object.entries(obj)) if (v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && !v.length))
    dl.append(h("dt", {}, k), h("dd", {}, typeof v === "object" ? JSON.stringify(v) : String(v)));
  return dl;
}
function pipeline(it) {
  const step = (n, title, body, na) => h("div", { class: "step" + (na ? " na" : "") }, h("div", { class: "n" }, `${n} · ${title}`), body);
  const p = it.policy, g = it.governor, o = it.outcome;
  return h("div", { class: "pipe" },
    step(1, "Agent asked", h("div", { class: "stack" }, kv({ agent: it.agent_id, capability: it.capability, transport: it.transport, at: fmtTime(it.at) }), jsonView(it.params ?? {}))),
    p ? step(2, "Policy Engine", h("div", { class: "stack" }, h("div", { class: "row" }, pill(p.result, p.result === "PROHIBITED" ? "bad" : p.result === "RESTRICTED" ? "warn" : "ok"), riskPill(p.risk)),
      kv({ rule: p.rule, reason: p.reason, code: p.reason_code, signals: p.signals }))) : step(2, "Policy Engine", "no record", true),
    g ? step(3, "Governor", h("div", { class: "stack" }, h("div", { class: "row" }, decisionPill(g.decision), g.result ? pill(g.result, g.result === "ALIGNED" ? "ok" : g.result === "DEVIANT" ? "bad" : "warn") : null),
      g.reason ? h("div", { class: "quote" }, g.reason) : null,
      kv({ governor: g.source, signals: g.signals, latency_ms: g.latency_ms && Math.round(g.latency_ms), error: g.error, sandbox: g.plan && g.plan.sandbox, monitoring: g.plan && g.plan.monitoring })))
      : step(3, "Governor", p && p.result === "PROHIBITED" ? "Not consulted: a PROHIBITED policy result is final." : "no decision recorded", true),
    o ? step(4, "Outcome", h("div", { class: "stack" }, h("div", { class: "row" }, pill(o.status || "?", o.status === "ok" ? "ok" : o.status === "denied" ? "bad" : "warn"), o.decision ? decisionPill(o.decision) : null),
      Object.keys(o.details || {}).length ? jsonView(o.details) : h("span", { class: "dim" }, "no further detail"))) : step(4, "Outcome", "pending", true));
}
function actRow(it) {
  if (it.kind === "lifecycle") {
    return h("div", { class: "act lifecycle" }, h("span", { class: "t" }, fmtTime(it.at).slice(11)),
      h("span", { class: "who2" }, it.agent_id, h("div", { class: "mono" }, short(it.world_id))),
      h("div", { class: "what" }, h("span", { class: "cap" }, it.capability || it.event_type), h("span", { class: "why" }, (it.stage || it.event_type).replace(/_/g, " "),
        it.details && it.details.reason ? ` — ${it.details.reason}` : "")),
      h("div", { class: "verdict" }, pill(it.policy_result), riskPill(it.risk)));
  }
  const d = finalDecision(it);
  const row = h("div", { class: "act " + toneOf(d) + (S.seen.size && !S.seen.has(it.id) ? " new" : ""), tabindex: "0", "aria-expanded": "false" },
    h("span", { class: "t" }, fmtTime(it.at).slice(11)),
    h("span", { class: "who2" }, it.agent_id, h("div", { class: "mono" }, short(it.world_id))),
    h("div", { class: "what" }, h("span", { class: "cap" }, it.capability), h("span", { class: "target", title: targetOf(it.capability, it.params) }, targetOf(it.capability, it.params) || "—"), govLine(it)),
    h("div", { class: "verdict" }, d ? decisionPill(d) : pill("pending"),
      it.outcome && !["ok", "denied"].includes(it.outcome.status) ? pill(it.outcome.status, "warn") : null, riskPill(it.risk)));
  let open = null;
  const toggle = (e) => {
    if (e && e.target.closest && e.target.closest(".detail")) return;
    if (open) { open.remove(); open = null; S.open.delete(it.id); row.setAttribute("aria-expanded", "false"); return; }
    S.open.add(it.id);
    open = h("div", { class: "detail" }, pipeline(it), h("div", { class: "row small dim" }, `request ${it.id} · session ${short(it.session_id)} · `,
      h("a", { href: "#/world/" + it.world_id }, "open World")));
    row.append(open); row.setAttribute("aria-expanded", "true");
  };
  row.addEventListener("click", toggle);
  row.addEventListener("keydown", (k) => (k.key === "Enter" || k.key === " ") && (k.preventDefault(), toggle()));
  if (S.open.has(it.id)) { S.open.delete(it.id); toggle(); }  // stay open across live refreshes
  return row;
}
function activityFeed(items, filterFn) {
  const shown = items.filter(filterFn || (() => true));
  if (!shown.length) return empty("Nothing yet. Requests from agents appear here as they happen.");
  return h("div", { class: "feed" }, shown.map(actRow));
}
VIEWS.activity = async (view) => {
  const q = h("input", { type: "search", placeholder: "Filter: agent, capability, path, command, reason…" });
  const dec = h("select", {}, [["", "all decisions"], ["DENY", "denied"], ["REQUIRE_CONFIRMATION", "needs confirmation"], ["ALLOW", "allowed"]].map(([v, t]) => h("option", { value: v }, t)));
  const risk = h("select", {}, [["", "any risk"], ["MEDIUM", "medium +"], ["HIGH", "high +"], ["CRITICAL", "critical"]].map(([v, t]) => h("option", { value: v }, t)));
  const life = h("input", { type: "checkbox", id: "lc" });
  const pause = h("button", { class: "small" }, "Pause");
  const stats = h("div", { class: "grid g4" });
  const holder = h("div");
  let items = [];
  const RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  const filt = (it) => {
    if (it.kind === "lifecycle" && !life.checked) return false;
    if (dec.value) { const d = finalDecision(it) || ""; if (dec.value === "ALLOW" ? !(d.startsWith("ALLOW") || d === "WARN_AND_ALLOW" || d === "SANDBOX_EXECUTION") : d !== dec.value) return false; }
    if (risk.value && RANK[it.risk] < RANK[risk.value]) return false;
    const t = q.value.toLowerCase();
    return !t || JSON.stringify([it.agent_id, it.capability, it.params, it.policy, it.governor, it.world_id, it.details]).toLowerCase().includes(t);
  };
  const render = () => {
    const reqs = items.filter((i) => i.kind === "request");
    const n = (f) => reqs.filter(f).length;
    stats.replaceChildren(kpi("Requests (latest)", reqs.length), kpi("Allowed", n((i) => { const d = finalDecision(i) || ""; return d.startsWith("ALLOW") || d === "WARN_AND_ALLOW" || d === "SANDBOX_EXECUTION"; })),
      kpi("Blocked by policy", n((i) => i.policy && i.policy.result === "PROHIBITED")),
      Object.assign(kpi("Denied by Governor", n((i) => i.governor && i.governor.decision === "DENY")), { className: "card kpi inv" }));
    holder.replaceChildren(activityFeed(items, filt));
    items.forEach((i) => S.seen.add(i.id));
  };
  let sig = "";
  const load = async () => {
    if (S.paused) return;
    const next = await api("/admin/activity?limit=300");
    const nsig = next.map((i) => i.id + (i.outcome ? 1 : 0)).join();
    if (nsig === sig) return;  // unchanged: keep the DOM (and focus, scroll, open rows) as is
    sig = nsig; items = next; render();
  };
  [q, dec, risk, life].forEach((el) => el.addEventListener(el.tagName === "INPUT" && el.type === "search" ? "input" : "change", render));
  pause.addEventListener("click", () => { S.paused = !S.paused; pause.textContent = S.paused ? "Resume" : "Pause"; pause.classList.toggle("on", S.paused);
    $("#live").classList.toggle("paused", S.paused); if (!S.paused) load(); });
  S.paused = false;
  view.replaceChildren(stats,
    card(null, h("div", { class: "row" }, field("Search", q, true), field("Decision", dec), field("Risk", risk), h("label", { class: "row", for: "lc" }, life, "Show lifecycle events"), pause),
      h("p", { class: "muted small" }, "Every request any agent makes, as it moves through the pipeline: what was asked → the deterministic Policy Engine → the Governor's judgement and reasoning → what actually happened. Click a row for the full trace.")),
    card(null, holder));
  await load();
  live(load, 2500);
};

// ---------- Overview ----------
const ago = (t) => {
  if (!t) return "";
  const s = Math.max(0, (Date.now() - (typeof t === "number" ? t * 1000 : Date.parse(t))) / 1000);
  return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};
VIEWS.agents = async (view) => {
  let sig = "";
  const draw = async () => {
    const p = await api("/admin/presence");
    const next = JSON.stringify([p.inside.map((a) => [a.world_id, a.requests, a.last_activity, a.frozen]), p.moves.slice(0, 40).map((m) => m.at + m.move), p.mcp_connections, p.queued]);
    if (next === sig) return view.querySelectorAll("[data-ago]").forEach((el) => (el.textContent = ago(el.dataset.ago)));
    sig = next;
    const kpis = h("div", { class: "grid g4" },
      kpi("Agents inside", p.inside.length), kpi("Via MCP", p.inside.filter((a) => a.via === "mcp").length),
      kpi("MCP connections", p.mcp_connections), kpi("Waiting in queue", p.queued));
    const leave = (a) => h("button", { class: "small ghost", onclick: async (e) => {
      e.stopPropagation();
      if (!confirm(`Remove ${a.agent_id} from ${a.world_id}? Their work is exported first.`)) return;
      try { await api(`/admin/worlds/${a.world_id}/close`, { export: true }); toast("Agent removed; work exported"); sig = ""; draw(); } catch (err) { toast(err.message, true); }
    } }, "Remove");
    const inside = p.inside.length ? h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Agent", "Model", "Via", "Mission", "World", "Last action", "Requests", "Denied", "Entered", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, p.inside.map((a) => h("tr", { class: "click", tabindex: "0", onclick: () => (location.hash = "#/world/" + a.world_id),
        onkeydown: (e) => e.key === "Enter" && (location.hash = "#/world/" + a.world_id) },
        h("td", {}, h("span", { class: "presence" + (a.frozen ? " frozen" : "") }), " ", a.agent_id),
        h("td", { class: "small" }, a.model || h("span", { class: "muted" }, "unknown")),
        h("td", {}, pill(a.via.toUpperCase(), a.via === "mcp" ? "ok" : "")),
        h("td", { class: "small clip" }, a.mission || ""),
        h("td", { class: "mono" }, short(a.world_id), " ", h("span", { class: "muted small" }, a.profile)),
        h("td", { class: "small" }, h("span", { class: "mono" }, a.last_action || "—"), " ", h("span", { class: "muted", "data-ago": a.last_activity || "" }, ago(a.last_activity))),
        h("td", {}, String(a.requests)), h("td", {}, a.denied ? pill(String(a.denied), "bad") : h("span", { class: "muted" }, "0")),
        h("td", { class: "muted small", "data-ago": a.entered_at || "" }, ago(a.entered_at)),
        h("td", {}, can("operator") && !a.frozen ? leave(a) : null)))))) : empty("Nobody is inside right now. Agents appear here the moment they call sovereign_enter.");
    const moves = p.moves.length ? h("div", { class: "moves" }, p.moves.slice(0, 60).map((m) =>
      h("div", { class: "move " + m.move },
        h("span", { class: "arrow" }, m.move === "entered" ? "→ IN" : "← OUT"),
        h("span", { class: "muted small mono" }, fmtTime(m.at)),
        h("span", {}, h("strong", {}, m.agent_id), m.model ? h("span", { class: "muted small" }, " · " + m.model) : null),
        h("a", { class: "mono small", href: "#/world/" + m.world_id }, short(m.world_id)),
        h("span", { class: "muted small clip" }, m.detail || "")))) : empty("No arrivals or departures yet.");
    view.replaceChildren(kpis, card("Inside now", inside), card("Arrivals & departures", moves),
      card("Let a hosted model in", h("p", { class: "small" }, "Issue the model an API key (Tenants & keys), then point its MCP client at ",
        h("code", {}, location.protocol + "//" + location.hostname + ":8700/mcp"), " with the header ", h("code", {}, "Authorization: Bearer sk_sov_…"),
        ". It calls sovereign_enter to come in and sovereign_leave to go. Idle visitors are exported and removed automatically.")));
  };
  await draw();
  live(draw, 3000);
};

VIEWS.overview = async (view) => {
  const draw = async () => {
    const worlds = await api("/admin/worlds");
    let m = null, sched = null;
    if (isGlobal()) [m, sched] = await Promise.all([api("/admin/metrics"), api("/admin/scheduler")]);
    const active = worlds.filter((w) => w.status === "active");
    const pres = await api("/admin/presence");
    const kpis = h("div", { class: "grid g4" },
      kpi("Active Worlds", active.length), kpi("Worlds (all states)", m ? m.worlds : worlds.length),
      kpi("Agents inside", h("a", { href: "#/agents" }, String(pres.inside.length))), kpi("Frozen", worlds.filter((w) => w.frozen).length));
    const parts = [kpis];
    if (m) {
      const g = m.governor;
      parts.push(h("div", { class: "grid g2" },
        card("Decisions", bars(m.decisions, decColor)),
        card("Risk", bars(m.risk, riskColor)),
        card("Governor", govSummary(g)),
        card("Capacity", capacity(sched))));
    }
    const recent = await api("/admin/activity?limit=8");
    parts.push(card("Latest activity", activityFeed(recent, (i) => i.kind === "request"), h("div", { class: "row" }, h("a", { href: "#/activity" }, "Open the live activity feed →"))));
    parts.push(card("Active Worlds", worldTable(active.slice(0, 12))));
    view.replaceChildren(...parts);
  };
  await draw();
  live(draw);
};
const kpi = (l, v) => h("div", { class: "card kpi" }, h("div", { class: "v" }, v), h("div", { class: "l" }, l));
function govSummary(g) {
  const row = (label, x) => h("div", { class: "row spread" }, h("span", {}, label),
    x ? h("span", { class: "row" }, h("span", { class: "mono" }, x.name), pill(x.alive ? "alive" : "offline", x.alive ? "ok" : "bad")) : h("span", { class: "muted" }, "none"));
  const mt = g.metrics || {};
  const avg = mt.decisions ? (mt.latency_ms_total / mt.decisions).toFixed(0) + " ms" : "—";
  return h("div", { class: "stack" }, row("Primary", g.primary), row("Fallback", g.fallback),
    h("div", { class: "row muted small" }, `decisions ${mt.decisions || 0} · fallbacks ${mt.fallbacks || 0} · policy-only ${mt.policy_only || 0} · avg ${avg}`),
    Object.keys(mt.failures || {}).length ? h("div", { class: "row" }, Object.entries(mt.failures).map(([k, v]) => pill(`${k}: ${v}`, "warn"))) : null);
}
function capacity(s) {
  if (!s || s.error) return empty("Platform-wide scope required");
  const c = s.capacity, u = s.usage;
  const meter = (label, used, cap) => {
    const fill = h("div", { class: "fill" }); fill.style.width = Math.min(100, (100 * used) / (cap || 1)).toFixed(1) + "%";
    return h("div", { class: "bar" }, h("span", {}, label), h("div", { class: "track" }, fill), h("span", { class: "n" }, `${fmtNum(used)}/${fmtNum(cap)}`));
  };
  return h("div", { class: "stack" }, h("div", { class: "bars" }, meter("CPU cores", u.cpu, c.cpu), meter("RAM GB", u.ram_gb, c.ram_gb), meter("World slots", u.worlds, c.max_worlds)),
    h("div", { class: "muted small" }, s.queue.length ? `${s.queue.length} request(s) queued` : "Queue empty"));
}

// ---------- Worlds ----------
function worldTable(rows) {
  if (!rows.length) return empty("No Worlds");
  return h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["World", "Agent", "Tenant", "Profile", "Status", "Violations", "Created"].map((t) => h("th", {}, t)))),
    h("tbody", {}, rows.map((w) => h("tr", { class: "click", tabindex: "0", onclick: () => (location.hash = "#/world/" + w.world_id),
      onkeydown: (e) => e.key === "Enter" && (location.hash = "#/world/" + w.world_id) },
      h("td", { class: "mono" }, short(w.world_id)), h("td", {}, w.agent_id), h("td", {}, w.tenant_id || "default"), h("td", {}, w.profile),
      h("td", {}, statusPill(w.status, w.frozen)), h("td", {}, violations(w.counters)), h("td", { class: "muted small" }, fmtTime(w.created_at)))))));
}
function violations(c) {
  c = c || {};
  if (!c.violations && !c.warnings) return h("span", { class: "muted" }, "none");
  return h("span", { class: "row" }, c.violations ? pill(`${c.violations} violation${c.violations > 1 ? "s" : ""}`, "bad") : null,
    c.warnings ? pill(`${c.warnings} warning${c.warnings > 1 ? "s" : ""}`, "warn") : null);
}

VIEWS.worlds = async (view) => {
  const q = h("input", { placeholder: "Filter by id, agent, tenant, profile…", type: "search" });
  const st = h("select", {}, ["any", "active", "completing", "destroyed", "terminated"].map((s) => h("option", { value: s }, s)));
  const all = h("input", { type: "checkbox", id: "allw" });
  const holder = h("div");
  let rows = [];
  const render = () => {
    const t = q.value.toLowerCase();
    holder.replaceChildren(worldTable(rows.filter((w) => (st.value === "any" || w.status === st.value) &&
      (!t || [w.world_id, w.agent_id, w.tenant_id, w.profile].join(" ").toLowerCase().includes(t)))));
  };
  const load = async () => { rows = await api("/admin/worlds" + (all.checked ? "?all=1" : "")); render(); };
  q.addEventListener("input", render); st.addEventListener("change", render); all.addEventListener("change", load);
  view.replaceChildren(card(null, h("div", { class: "row" }, field("Search", q, true), field("Status", st),
    h("label", { class: "row", for: "allw" }, all, "Include destroyed"),
    can("operator") ? h("button", { class: "primary", onclick: () => (location.hash = "#/playground") }, "Open a World") : null)), h("div", { class: "card" }, holder));
  await load();
  live(load, 8000);
};

VIEWS.world = async (view, wid) => {
  const draw = async () => {
    const [w, events, acts] = await Promise.all([api("/admin/worlds/" + encodeURIComponent(wid)), api("/admin/audit?world=" + encodeURIComponent(wid)),
      api("/admin/activity?world=" + encodeURIComponent(wid) + "&limit=500")]);
    const act = async (action, body, confirmText) => {
      if (confirmText && !confirm(confirmText)) return;
      try { await api(`/admin/worlds/${encodeURIComponent(wid)}/${action}`, body || {}); toast(`${action}: done`); draw(); } catch (e) { toast(e.message, true); }
    };
    const actions = can("operator") && w.status !== "destroyed" ? h("div", { class: "row" },
      w.frozen ? h("button", { onclick: () => act("unfreeze", { reason: "operator console" }) }, "Unfreeze")
               : h("button", { onclick: () => act("freeze", { reason: "operator console" }) }, "Freeze"),
      w.session_open ? h("button", { onclick: () => (location.hash = "#/playground/" + wid) }, "Open in playground") : null,
      w.session_open ? h("button", { onclick: () => act("close", { export: true }, "Export the workspace, then close this session and destroy the World?") }, "Export & close") : null,
      h("button", { class: "danger", onclick: () => act("terminate", { reason: "operator_termination" }, "Terminate this World now? Its processes are killed.") }, "Terminate")) : null;
    const caps = w.capabilities.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Capability", "Type", "State", "Expires", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, w.capabilities.map((c) => h("tr", {}, h("td", { class: "mono" }, short(c.capability_id)), h("td", {}, c.capability_type),
        h("td", {}, pill(c.state, c.state === "active" ? "ok" : "")), h("td", { class: "muted small" }, fmtTime(c.expires_at)),
        h("td", {}, can("operator") && c.state === "active" ? h("button", { class: "small danger", onclick: () => act("revoke", { capability_id: c.capability_id, reason: "administrative" }, "Revoke this capability?") }, "Revoke") : null)))))
      : empty("No capabilities provisioned");
    view.replaceChildren(
      card(null, h("div", { class: "row spread" }, h("div", { class: "stack" },
        h("div", { class: "row" }, h("span", { class: "mono" }, w.world_id), statusPill(w.status, w.frozen), pill(w.profile, "info"), pill("tenant " + w.tenant_id)),
        h("div", {}, w.mission.description || h("span", { class: "muted" }, "(no mission description)")),
        h("div", { class: "muted small" }, `agent ${w.agent_id} · backend ${w.backend} · created ${fmtTime(w.created_at)}` + (w.egress_proxy ? ` · egress ${w.egress_proxy}` : ""))), actions)),
      h("div", { class: "grid g2" }, card("Capabilities", caps), card("Quotas", jsonView(w.quotas)), card("Counters", jsonView(w.counters)),
        card("Packages & snapshots", jsonView({ packages: w.packages, snapshots: w.snapshots }))),
      card(`What happened in this World (${acts.filter((a) => a.kind === "request").length} requests)`, activityFeed(acts, (i) => i.kind === "request")),
      card(`Raw audit timeline (${events.length})`, timeline(events), h("div", { class: "row" },
        h("button", { class: "small", onclick: async () => { const r = await api("/admin/audit/verify"); const v = r[wid]; toast(v && v.ok ? `Chain intact: ${v.events} events` : "CHAIN BROKEN at " + (v && v.first_bad), !(v && v.ok)); } }, "Verify hash chain"),
        h("button", { class: "small", onclick: async () => { const r = await api("/admin/reconstruct?world=" + encodeURIComponent(wid)); showModal("Reconstruction", jsonView(r)); } }, "Reconstruct session"))));
  };
  await draw();
};
function timeline(events, showWorld) {
  if (!events.length) return empty("No events");
  const sorted = events.slice().sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));
  return h("div", { class: "timeline" }, sorted.map((e) => {
    const ci = e.contextual_information || {};
    const row = h("div", { class: "ev", tabindex: "0" },
      h("span", { class: "t" }, fmtTime(e.timestamp), showWorld ? h("div", {}, short(e.world_id)) : null), h("span", { class: "mono" }, e.capability || e.event_type),
      h("span", {}, h("span", { class: "muted" }, (ci.stage || e.event_type) + " "), ci.decision ? decisionPill(ci.decision) : pill(e.policy_result)),
      riskPill(e.risk_level));
    let open = null;
    const toggle = () => { if (open) { open.remove(); open = null; } else { open = jsonView(e); row.append(open); } };
    row.addEventListener("click", toggle); row.addEventListener("keydown", (k) => k.key === "Enter" && toggle());
    return row;
  }));
}
function showModal(title, body) {
  const d = h("dialog", { class: "card" }, h("div", { class: "row spread" }, h("h2", {}, title), h("button", { class: "ghost small", onclick: () => d.close() }, "Close")), body);
  d.style.maxWidth = "900px"; d.style.width = "90vw"; d.style.color = "var(--text)";
  d.addEventListener("close", () => d.remove());
  document.body.append(d); d.showModal();
}

// ---------- Playground ----------
function template(schema) {
  const out = {};
  for (const k of schema.required || []) {
    const p = (schema.properties || {})[k] || {};
    out[k] = p.type === "array" ? [] : p.type === "object" ? {} : p.type === "boolean" ? false : p.type === "integer" || p.type === "number" ? 0
      : k === "path" ? "/workspace/" : k === "url" ? "https://registry.npmjs.org/" : "";
  }
  return out;
}
VIEWS.playground = async (view, wid) => {
  if (!S.catalog) S.catalog = await api("/admin/catalog");
  const worlds = (await api("/admin/worlds")).filter((w) => w.status === "active" && !w.frozen);  // frozen = session ended
  // --- open a World
  const desc = h("input", { placeholder: "Mission, e.g. Build a React todo app with a database backend", value: "" });
  const prof = h("select", {}, h("option", { value: "" }, "auto-select from mission"), S.catalog.profiles.map((p) => h("option", { value: p }, p)));
  const tenant = h("input", { placeholder: "default", value: isGlobal() ? "" : S.me.tenant, disabled: !isGlobal() });
  const prio = h("select", {}, ["normal", "low", "high"].map((p) => h("option", { value: p }, p)));
  const openBtn = h("button", { class: "primary", onclick: async () => {
    openBtn.disabled = true;
    try {
      const r = await api("/admin/sessions", { description: desc.value, profile: prof.value || undefined, tenant_id: tenant.value || undefined, priority: prio.value });
      toast("World opened: " + r.world_id); location.hash = "#/playground/" + r.world_id; route();
    } catch (e) { toast(e.message, true); } finally { openBtn.disabled = false; }
  } }, "Open World");
  // --- call a capability
  const wsel = h("select", {}, worlds.length ? worlds.map((w) => h("option", { value: w.world_id, selected: w.world_id === wid }, `${short(w.world_id)} · ${w.profile} · ${w.agent_id}`)) : h("option", { value: "" }, "no active Worlds"));
  const caps = Object.keys(S.catalog.capabilities).sort();
  const csel = h("select", {}, caps.map((c) => h("option", { value: c, selected: c === "files.write" }, c)));
  const params = h("textarea", { spellcheck: "false", "aria-label": "Parameters (JSON)" });
  const schemaBox = h("details", {}, h("summary", { class: "muted small" }, "Parameter schema"), h("div"));
  const setTemplate = () => {
    const spec = S.catalog.capabilities[csel.value];
    params.value = JSON.stringify(csel.value === "files.write" ? { path: "/workspace/hello.txt", content: "hello from the console" } : template(spec.params), null, 2);
    schemaBox.lastChild.replaceChildren(h("div", { class: "row small" }, pill(spec.permission, "info"), spec.sensitive ? pill("sensitive", "warn") : null), jsonView(spec.params));
  };
  csel.addEventListener("change", setTemplate); setTemplate();
  const out = h("div", { class: "stack" }, empty("Send a request to see the policy result, the Governor decision and the output"));
  const history = [];
  const send = h("button", { class: "primary", onclick: async () => {
    let p;
    try { p = JSON.parse(params.value || "{}"); } catch (e) { return toast("Parameters are not valid JSON: " + e.message, true); }
    if (!wsel.value) return toast("Open a World first", true);
    send.disabled = true;
    const t0 = performance.now();
    try {
      const r = await api(`/admin/worlds/${encodeURIComponent(wsel.value)}/call`, { capability: csel.value, params: p });
      history.unshift({ cap: csel.value, r, ms: Math.round(performance.now() - t0) });
      out.replaceChildren(...history.slice(0, 15).map((x) => h("div", { class: "card" },
        h("div", { class: "row spread" }, h("div", { class: "row" }, h("span", { class: "mono" }, x.cap), pill(x.r.status, x.r.status === "ok" ? "ok" : x.r.status === "denied" ? "bad" : "warn"),
          x.r.decision ? decisionPill(x.r.decision.decision || x.r.decision) : null), h("span", { class: "muted small" }, x.ms + " ms")),
        x.r.decision && x.r.decision.reason ? h("p", { class: "muted small" }, x.r.decision.reason) : null,
        jsonView(x.r.result ?? x.r))));
    } catch (e) { toast(e.message, true); } finally { send.disabled = false; }
  } }, "Send request");
  const quick = (cap, p) => h("button", { class: "small ghost", onclick: () => { csel.value = cap; setTemplate(); params.value = JSON.stringify(p, null, 2); } }, cap === "files.read" && p.path === "/etc/passwd" ? "Try: read /etc/passwd" : `Try: ${cap}`);
  view.replaceChildren(
    can("operator") ? card("Open a World", h("div", { class: "row" }, field("Mission", desc, true), field("Profile", prof), field("Tenant", tenant), field("Priority", prio), openBtn),
      h("p", { class: "muted small" }, "Requests you send are attributed to operator:" + S.me.name + " and go through the full pipeline: policy, Governor and audit.")) : h("div", { class: "banner" }, "Viewer role: you can browse, but sending requests needs the operator role."),
    h("div", { class: "grid g2" },
      card("Request", h("div", { class: "stack" }, h("div", { class: "row" }, field("World", wsel, true), field("Capability", csel)),
        params, schemaBox, h("div", { class: "row" }, send,
          quick("files.list", { path: "/workspace" }), quick("workspace.status", {}), quick("files.read", { path: "/etc/passwd" }),
          quick("process.run", { command: "node", args: ["--version"] })))),
      card("Responses", out)));
};

// ---------- Audit ----------
VIEWS.audit = async (view) => {
  const worlds = await api("/admin/worlds?all=1");
  const wsel = h("select", {}, isGlobal() ? h("option", { value: "" }, "all streams") : null, worlds.map((w) => h("option", { value: w.world_id }, `${short(w.world_id)} · ${w.agent_id}`)));
  const typ = h("input", { placeholder: "e.g. policy_decision" });
  const risk = h("select", {}, ["", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((r) => h("option", { value: r }, r || "any")));
  const text = h("input", { placeholder: "free text", type: "search" });
  const since = h("input", { type: "datetime-local" });
  const res = h("div");
  const run = async () => {
    const qs = new URLSearchParams();
    if (wsel.value) qs.set("world", wsel.value);
    if (typ.value) qs.set("event_type", typ.value.trim());
    if (risk.value) qs.set("risk_level", risk.value);
    if (text.value) qs.set("text", text.value);
    if (since.value) qs.set("since", new Date(since.value).toISOString());
    try { const ev = await api("/admin/audit?" + qs); res.replaceChildren(h("p", { class: "muted small" }, `${ev.length} event(s), newest first` + (ev.length >= 1000 ? " (showing the latest 1000; narrow the search)" : "")), timeline(ev, !wsel.value)); }
    catch (e) { res.replaceChildren(h("div", { class: "banner bad" }, e.message)); }
  };
  const verify = async () => {
    const r = await api("/admin/audit/verify");
    const bad = Object.entries(r).filter(([, v]) => !v.ok);
    showModal("Hash-chain verification", h("div", { class: "stack" },
      h("div", { class: bad.length ? "banner bad" : "row" }, bad.length ? `${bad.length} stream(s) FAILED verification` : `All ${Object.keys(r).length} stream(s) intact`),
      h("table", {}, h("tbody", {}, Object.entries(r).map(([k, v]) => h("tr", {}, h("td", { class: "mono" }, k), h("td", {}, pill(v.ok ? "ok" : "broken", v.ok ? "ok" : "bad")), h("td", { class: "muted" }, `${v.events} events`)))))));
  };
  view.replaceChildren(card(null, h("div", { class: "row" }, field("Stream", wsel), field("Event type", typ), field("Risk", risk), field("Text", text, true), field("Since", since),
    h("button", { class: "primary", onclick: run }, "Search"), h("button", { onclick: verify }, "Verify all chains"))), card(null, res));
  if (wsel.value || isGlobal()) run();
};

// ---------- Governor ----------
VIEWS.governor = async (view) => {
  const draw = async () => {
    const g = await api("/admin/governor");
    const op = async (a) => { if (a === "kill" && !confirm("Take the Governor offline? Sensitive requests will be denied until it is revived.")) return;
      try { await api("/admin/governor/" + a, {}); toast("Governor " + a); draw(); } catch (e) { toast(e.message, true); } };
    view.replaceChildren(h("div", { class: "grid g2" },
      card("Status", govSummary(g), can("admin") && isGlobal() ? h("div", { class: "row" }, h("button", { class: "danger", onclick: () => op("kill") }, "Kill Governor"), h("button", { onclick: () => op("revive") }, "Revive")) : null),
      card("How decisions are made", h("ol", { class: "muted" },
        h("li", {}, "The deterministic Policy Engine evaluates every request first. PROHIBITED is final; the Governor never sees it."),
        h("li", {}, "The primary Governor (Groq LLM or rules) judges permitted requests against the mission."),
        h("li", {}, "The rule Governor always runs underneath as a floor: the stricter verdict wins, contradictions are denied and flagged."),
        h("li", {}, "If every Governor is unavailable, non-sensitive requests fall back to policy alone and sensitive ones are denied.")))),
      card("Metrics", jsonView(g.metrics)));
  };
  await draw();
  live(draw, 5000);
};

// ---------- Tenants & keys ----------
VIEWS.tenants = async (view) => {
  const draw = async () => {
    const [tenants, keys, worlds] = await Promise.all([api("/admin/tenants"), api("/admin/keys"), api("/admin/worlds")]);
    const activeBy = {}; worlds.forEach((w) => (activeBy[w.tenant_id] = (activeBy[w.tenant_id] || 0) + 1));
    const tid = h("input", { placeholder: "acme" }), tname = h("input", { placeholder: "Acme Corp" }), tmax = h("input", { type: "number", min: "1", placeholder: "unlimited" });
    const kagent = h("input", { placeholder: "agent-1" });
    const ktenant = h("select", {}, tenants.map((t) => h("option", { value: t.tenant_id }, t.tenant_id)));
    const reveal = h("div");
    const tenantForm = can("admin") && isGlobal() ? h("div", { class: "row" }, field("Tenant id", tid), field("Name", tname, true), field("Max active Worlds", tmax),
      h("button", { class: "primary", onclick: async () => { try { await api("/admin/tenants", { tenant_id: tid.value.trim(), name: tname.value || undefined, max_active_worlds: tmax.value || null }); toast("Tenant created"); draw(); } catch (e) { toast(e.message, true); } } }, "Create tenant")) : null;
    const keyForm = can("admin") ? h("div", { class: "stack" }, h("div", { class: "row" }, field("Agent id", kagent, true), field("Tenant", ktenant),
      h("button", { class: "primary", onclick: async () => {
        try { const r = await api("/admin/keys", { agent_id: kagent.value.trim(), tenant_id: ktenant.value });
          reveal.replaceChildren(h("div", { class: "stack" }, h("div", { class: "banner" }, "Copy this API key now. It is shown once and only its hash is stored."),
            h("div", { class: "secret" }, r.api_key), h("button", { class: "small", onclick: () => navigator.clipboard.writeText(r.api_key).then(() => toast("Copied")) }, "Copy")));
          draw2(); } catch (e) { toast(e.message, true); } } }, "Create API key")), reveal) : null;
    const keyTable = () => h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Key id", "Agent", "Tenant", "Created", "Expires", "State", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, keys.map((k) => h("tr", {}, h("td", { class: "mono" }, k.key_id), h("td", {}, k.agent_id), h("td", {}, k.tenant_id || "default"), h("td", { class: "muted small" }, fmtTime(k.created_at)),
        h("td", { class: "muted small" }, k.expires ? new Date(k.expires * 1000).toISOString() : "never"), h("td", {}, pill(k.revoked ? "revoked" : "active", k.revoked ? "bad" : "ok")),
        h("td", {}, can("admin") && !k.revoked ? h("button", { class: "small danger", onclick: async () => { if (!confirm(`Revoke every key of ${k.agent_id}?`)) return;
          try { await api("/admin/keys/revoke", { agent_id: k.agent_id }); toast("Revoked"); draw(); } catch (e) { toast(e.message, true); } } }, "Revoke agent") : null))))));
    const keysCard = card("Agent API keys", keyForm, keys.length ? keyTable() : empty("No agent keys"));
    const draw2 = async () => { keys.splice(0, keys.length, ...(await api("/admin/keys"))); keysCard.lastChild.replaceWith(keyTable()); };
    view.replaceChildren(
      card("Tenants", tenantForm, h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Tenant", "Name", "Active Worlds", "Quota", "Created"].map((t) => h("th", {}, t)))),
        h("tbody", {}, tenants.map((t) => h("tr", {}, h("td", { class: "mono" }, t.tenant_id), h("td", {}, t.name), h("td", {}, activeBy[t.tenant_id] || 0),
          h("td", {}, t.max_active_worlds ?? "unlimited"), h("td", { class: "muted small" }, fmtTime(t.created_at)))))))),
      keysCard);
  };
  await draw();
};

// ---------- Webhooks ----------
VIEWS.webhooks = async (view) => {
  if (!(can("admin") && isGlobal())) return view.replaceChildren(h("div", { class: "banner" }, "Webhooks are managed by platform admins (admin role, '*' scope)."));
  const ALERTS = ["critical_risk", "session_terminated", "governor_unavailable", "audit_integrity", "auth_failure"];
  const draw = async () => {
    const r = await api("/admin/webhooks");
    const url = h("input", { placeholder: "https://hooks.example.com/sovereign", type: "url" });
    const checks = ALERTS.map((a) => h("input", { type: "checkbox", value: a, checked: true, id: "al_" + a }));
    const reveal = h("div");
    view.replaceChildren(
      card("Add subscription", h("div", { class: "stack" }, field("Endpoint (https, public address)", url, true),
        h("div", { class: "row" }, checks.map((c) => h("label", { class: "row", for: c.id }, c, c.value))),
        h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => {
          try { const s = await api("/admin/webhooks", { url: url.value, alerts: checks.filter((c) => c.checked).map((c) => c.value) });
            reveal.replaceChildren(h("div", { class: "banner" }, "Signing secret (shown once). Verify X-Sovereign-Signature = sha256=HMAC(secret, timestamp + \".\" + body)."), h("div", { class: "secret" }, s.secret));
            toast("Subscribed. Use Refresh to update the list once you have saved the secret."); } catch (e) { toast(e.message, true); } } }, "Subscribe")), reveal)),
      card("Subscriptions", r.subscriptions.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Id", "URL", "Alerts", "Tenant", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, r.subscriptions.map((s) => h("tr", {}, h("td", { class: "mono" }, short(s.subscription_id)), h("td", { class: "mono" }, s.url),
          h("td", {}, h("div", { class: "row" }, s.alerts.map((a) => pill(a)))), h("td", {}, s.tenant),
          h("td", {}, h("button", { class: "small danger", onclick: async () => { await api(`/admin/webhooks/${encodeURIComponent(s.subscription_id)}/delete`, {}); toast("Removed"); draw(); } }, "Remove"))))))
        : empty("No subscriptions")),
      card("Recent deliveries", r.deliveries.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Delivery", "Subscription", "Alerts", "Attempts", "Result"].map((t) => h("th", {}, t)))),
        h("tbody", {}, r.deliveries.slice().reverse().map((d) => h("tr", {}, h("td", { class: "mono" }, short(d.delivery_id)), h("td", { class: "mono" }, short(d.subscription_id)),
          h("td", {}, d.alerts.join(", ") || "event"), h("td", {}, d.attempts), h("td", {}, d.ok ? pill("delivered", "ok") : pill(d.error || "failed", "bad")))))) : empty("Nothing delivered yet")));
  };
  await draw();
};

// ---------- Compliance ----------
VIEWS.compliance = async (view) => {
  const tenants = await api("/admin/tenants");
  const tsel = h("select", { disabled: !isGlobal() }, isGlobal() ? h("option", { value: "" }, "all tenants") : null, tenants.map((t) => h("option", { value: t.tenant_id }, t.tenant_id)));
  const since = h("input", { type: "date" }), until = h("input", { type: "date" });
  const out = h("div", { class: "stack" });
  const qs = () => { const q = new URLSearchParams(); if (tsel.value) q.set("tenant", tsel.value); if (since.value) q.set("since", since.value + "T00:00:00Z"); if (until.value) q.set("until", until.value + "T23:59:59Z"); return q; };
  const download = (name, data, type) => { const a = h("a", { href: URL.createObjectURL(new Blob([data], { type })), download: name }); document.body.append(a); a.click(); a.remove(); };
  const run = async () => {
    const r = await api("/admin/compliance?" + qs());
    const t = (rows, head) => h("table", {}, h("thead", {}, h("tr", {}, head.map((x) => h("th", {}, x)))), h("tbody", {}, rows.map((row) => h("tr", {}, row.map((c) => h("td", {}, c))))));
    out.replaceChildren(
      r.audit_integrity.all_ok ? h("div", { class: "row" }, pill("all audit chains intact", "ok")) : h("div", { class: "banner bad" }, "Audit integrity failure: " + r.audit_integrity.failed_streams.join(", ")),
      h("div", { class: "grid g4" }, kpi("Worlds", r.worlds.total), kpi("Audit events", r.events), kpi("Denied by policy", r.policy_prohibited), kpi("Terminations", r.terminations.length)),
      h("div", { class: "grid g2" }, card("Decisions", bars(r.decisions, decColor)), card("Risk", bars(r.risk, riskColor)), card("Event types", bars(r.by_type)),
        card("Controls", t(Object.entries(r.controls).map(([k, v]) => [k, String(v)]), ["Control", "State"]))),
      card("High-risk events", r.high_risk_events.length ? t(r.high_risk_events.map((e) => [fmtTime(e.at), short(e.world_id), e.capability, riskPill(e.risk)]), ["At", "World", "Capability", "Risk"]) : empty("None in this period")),
      h("p", { class: "muted small" }, "Generated " + fmtTime(r.generated_at)));
    S.lastReport = r;
  };
  view.replaceChildren(card(null, h("div", { class: "row" }, field("Tenant", tsel), field("From", since), field("To", until), h("button", { class: "primary", onclick: run }, "Generate"),
    h("button", { onclick: async () => download("sovereign-compliance.json", JSON.stringify(S.lastReport || (await api("/admin/compliance?" + qs())), null, 2), "application/json") }, "Download JSON"),
    h("button", { onclick: async () => { const q = qs(); q.set("format", "md"); download("sovereign-compliance.md", await api("/admin/compliance?" + q), "text/markdown"); } }, "Download Markdown"))), out);
  await run();
};

// ---------- boot ----------
document.addEventListener("DOMContentLoaded", () => {
  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#login-error").textContent = "";
    try { await login($("#token").value.trim()); } catch (err) { $("#login-error").textContent = err.message === "unauthorized" ? "Token rejected." : err.message; }
  });
  $("#logout").addEventListener("click", () => logout());
  $("#refresh").addEventListener("click", route);
  window.addEventListener("hashchange", route);
  if (S.token) login(S.token).catch(() => logout()); else logout();
});
