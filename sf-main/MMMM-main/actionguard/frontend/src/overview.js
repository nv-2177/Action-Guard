/** Tab 1: Overview (KPIs, trend chart, policy bars, sessions, recent alerts). */
import { chip, emptyState, table } from './components.js';
import { alertEvents, buildRecentAlert, openAlert } from './data.js';
import { $, FONT_MONO, clear, el, fmtMs, pct, relTime, setText, svg, text } from './dom.js';
import { RISK_TEXT, paint } from './palette.js';
import { AUDIT_LIMIT, S } from './state.js';

// ============================================================================================
// 1. Overview
// ============================================================================================
/** The total-calls tile: count, last-hour delta (when the audit window covers the hour) and latency. */
export function totalKpis(stats, audit, now) {
    const total = stats.total_events || 0;
    const lat = stats.latency_ms || {};
    const oldest = audit.length ? Math.min(...audit.map((e) => e.ts || now)) : now;
    const coversHour = audit.length < AUDIT_LIMIT || oldest <= now - 3600;   // otherwise the delta isn't computable
    const lastHour = audit.filter((e) => (e.ts || 0) > now - 3600).length;
    return {
        total: String(total),
        totalBadge: coversHour && lastHour ? `+${lastHour} last hour` : '',
        totalSub: lat.samples ? `Avg inspection latency ${fmtMs(lat.avg)}, p95 ${fmtMs(lat.p95)}` : 'No decisions yet',
    };
}

/** The threats, blocked and pending-approval tiles. */
export function decisionKpis(stats) {
    const d = { BLOCK: 0, CONTAIN: 0, ESCALATE: 0, ...stats.by_decision };
    const block = d.BLOCK || 0, contain = d.CONTAIN || 0, pending = stats.pending_approvals || 0;
    return {
        threats: String(block + contain),
        threatsBadge: `${stats.tainted || 0} tainted`,
        threatsSub: `${contain} contained, ${block} blocked`,
        blocked: String(block),
        blockedBadge: `${pct(block, stats.total_events || 0)} of calls`,
        blockedSub: `${d.ESCALATE || 0} escalated to a human`,
        pending: String(pending),
        pendingBadge: pending ? 'Action needed' : 'None waiting',
    };
}

/** The recovery tile: tasks rolled back and events pruned. */
export function recoverKpis(stats, audit) {
    const recovered = new Set(audit.filter((e) => e.decision === 'RECOVER').map((e) => e.task_id));
    return {
        recover: String(recovered.size),
        recoverBadge: `${(stats.by_decision || {}).RECOVER || 0} events pruned`,
        recoverSub: recovered.size ? 'Tasks rolled back to their last verified checkpoint' : 'No recovery run yet',
    };
}

function canarySub(planted, tripped) {
    if (planted === null) return 'Canaries unavailable';
    return planted ? `Planted decoys, ${tripped} alert(s)` : 'No canary planted';
}

/** The canary tile (unavailable when /canaries did not answer). */
export function canaryKpis(canaries) {
    const planted = canaries ? (canaries.canaries || []).length : null;
    const tripped = canaries ? (canaries.alerts || []).length : 0;
    return {
        canary: planted === null ? '-' : String(planted),
        canaryBadge: tripped ? `${tripped} tripped` : '',
        canarySub: canarySub(planted, tripped),
    };
}

/**
 * KPI values from /stats (+ /audit for the last-hour delta and recoveries, /canaries for the canary tile).
 * @param {?object} stats GET /stats.
 * @param {object[]} audit The latest audit events.
 * @param {number} [now] The current time (seconds).
 * @param {?object} [canaries] GET /canaries.
 * @returns {?object} Text per tile field, or null without stats.
 */
export function computeKpis(stats, audit, now = Date.now() / 1000, canaries = null) {
    if (!stats) return null;
    return { ...totalKpis(stats, audit, now), ...decisionKpis(stats), ...recoverKpis(stats, audit), ...canaryKpis(canaries) };
}

/** Render the KPI tiles. */
export function renderKpis() {
    const k = computeKpis(S.stats, S.audit, Date.now() / 1000, S.canaries);
    if (!k) return;
    for (const key of ['total', 'totalBadge', 'totalSub', 'threats', 'threatsBadge', 'threatsSub', 'blocked', 'blockedBadge',
        'blockedSub', 'pending', 'pendingBadge', 'recover', 'recoverBadge', 'recoverSub', 'canary', 'canaryBadge', 'canarySub']) {
        setText(`kpi-${key.replace(/([A-Z])/g, '-$1').toLowerCase()}`, k[key]);   // totalBadge -> kpi-total-badge
    }
}

/** All, tainted and blocked/contained calls per time bucket, from the audit events given. */
export function bucketTrend(events) {
    const ts = events.map((e) => e.ts).filter(Boolean);
    if (!ts.length) return null;
    const min = Math.min(...ts), max = Math.max(...ts), span = Math.max(max - min, 1);
    const size = [10, 30, 60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800].find((s) => span / s < 12) || 604800;
    const start = Math.floor(min / size) * size;
    const n = Math.floor((max - start) / size) + 1;
    const buckets = Array.from({ length: n }, (_, i) => ({ t: start + i * size, tainted: 0, blocked: 0, total: 0 }));
    for (const e of events) {
        if (!e.ts) continue;
        const b = buckets[Math.min(n - 1, Math.floor((e.ts - start) / size))];
        b.total += 1;
        if (e.taint) b.tainted += 1;
        if (e.decision === 'BLOCK' || e.decision === 'CONTAIN') b.blocked += 1;
    }
    return { size, buckets };
}

/** The axis label of a time bucket. */
export function bucketLabel(t, size) {
    const d = new Date(t * 1000);
    if (size >= 86400) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    return d.toLocaleTimeString([], size < 60 ? { hour: '2-digit', minute: '2-digit', second: '2-digit' } : { hour: '2-digit', minute: '2-digit' });
}

/** A bucket size in words ("5-minute"). */
export const sizeLabel = (s) => (s < 60 ? `${s}-second` : s < 3600 ? `${s / 60}-minute` : s < 86400 ? `${s / 3600}-hour` : `${s / 86400}-day`);
export const SERIES = [['total', 'brand', 'all calls'], ['tainted', 'high', 'tainted'], ['blocked', 'danger', 'blocked or contained']];

export const PLOT = { X0: 55, X1: 695, Y0: 190, Y1: 25 };

/** The chart's scales: bucket index to x, value to y, and the y-axis maximum. */
export function trendScale(buckets) {
    const maxY = Math.ceil(Math.max(1, ...buckets.map((b) => b.total)) / 4) * 4;
    const x = (i) => (buckets.length === 1 ? (PLOT.X0 + PLOT.X1) / 2 : PLOT.X0 + (i * (PLOT.X1 - PLOT.X0)) / (buckets.length - 1));
    const y = (v) => PLOT.Y0 - (v / maxY) * (PLOT.Y0 - PLOT.Y1);
    return { x, y, maxY };
}

/** The chart's text alternative: bucket count and totals. */
export function trendSummary(buckets, size) {
    const sum = (k) => buckets.reduce((s, b) => s + b[k], 0);
    return `Trend over ${buckets.length} ${sizeLabel(size)} buckets: ${sum('total')} calls, ${sum('tainted')} tainted, ${sum('blocked')} blocked or contained.`;
}

const AXIS_LABEL = { 'font-size': 10, 'font-family': FONT_MONO, style: `fill:${paint('slate-600')}` };

function trendGrid(scale) {
    const grid = svg('g', { style: `stroke:${paint('slate-200')}`, 'stroke-width': 1, 'stroke-dasharray': '3 3' });
    const yLabels = svg('g', { ...AXIS_LABEL, 'text-anchor': 'end' });
    for (let k = 4; k >= 0; k -= 1) {
        const v = (scale.maxY * k) / 4, yy = scale.y(v);
        grid.append(svg('line', { x1: 45, y1: yy, x2: 700, y2: yy, 'stroke-dasharray': k === 0 ? 'none' : undefined }));
        yLabels.append(svg('text', { x: 38, y: yy + 4, text: String(Math.round(v)) }));
    }
    return [grid, yLabels];
}

function trendXLabels(buckets, size, scale) {
    const step = Math.ceil(buckets.length / 12);
    return svg('g', { ...AXIS_LABEL, 'text-anchor': 'middle' },
        buckets.map((b, i) => (i % step === 0 || i === buckets.length - 1 ? svg('text', { x: scale.x(i), y: 208, text: bucketLabel(b.t, size) }) : null)));
}

function trendSeries([key, token, name], buckets, size, scale) {
    const { x, y } = scale;
    const pts = buckets.map((b, i) => `${x(i)},${y(b[key])}`);
    const lines = buckets.length > 1 ? [
        svg('path', { d: `M${pts.join(' L')} L${x(buckets.length - 1)},${PLOT.Y0} L${x(0)},${PLOT.Y0} Z`, fill: `url(#area-${key})` }),
        svg('polyline', { fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': key === 'total' ? 2 : 2.4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', points: pts.join(' ') }),
    ] : [];
    const dots = svg('g', { style: `fill:#FFFFFF;stroke:${paint(token)}`, 'stroke-width': 2 },
        buckets.map((b, i) => svg('circle', { cx: x(i), cy: y(b[key]), r: 3.5 },
            svg('title', { text: `${bucketLabel(b.t, size)}: ${b[key]} ${name}` }))));
    return [...lines, dots];
}

function trendTable(buckets, size) {
    const rows = buckets.filter((b) => b.total).map((b) => el('tr', {},
        el('td', { class: 'py-1 pr-3 font-mono', text: bucketLabel(b.t, size) }), el('td', { text: String(b.total) }),
        el('td', { text: String(b.tainted) }), el('td', { text: String(b.blocked) })));
    return el('details', { class: 'mt-2 text-xs text-slate-600' }, el('summary', { class: 'cursor-pointer', text: 'Show chart data as a table' }),
        table(['Time', 'All calls', 'Tainted', 'Blocked or contained'], rows, { table: 'mt-2 w-full text-left', head: '', th: 'py-1 pr-3 font-semibold' }));
}

/**
 * The trend chart (SVG) with its data as a table.
 * @param {object[]} events The audit events.
 * @returns {Element[]} The chart and the table, or an empty state.
 */
export function buildTrendChart(events) {
    const data = bucketTrend(events);
    if (!data) return [emptyState('No tool calls yet. Run the live PDF attack from the Attack Trail tab to generate traffic.')];
    const { size, buckets } = data;
    const scale = trendScale(buckets);
    const chart = svg('svg', { viewBox: '0 0 720 220', class: 'w-full h-56 select-none', role: 'img', 'aria-label': trendSummary(buckets, size) },
        svg('defs', {}, SERIES.map(([key, token]) => svg('linearGradient', { id: `area-${key}`, x1: 0, y1: 0, x2: 0, y2: 1 },
            svg('stop', { offset: '0%', style: `stop-color:${paint(token)};stop-opacity:0.14` }),
            svg('stop', { offset: '100%', style: `stop-color:${paint(token)};stop-opacity:0` })))));
    chart.append(...trendGrid(scale), trendXLabels(buckets, size, scale));
    for (const series of SERIES) chart.append(...trendSeries(series, buckets, size, scale));
    return [chart, trendTable(buckets, size)];
}

export const POLICY_ROWS = [
    ['ALLOW', 'Allowed', 'bg-ok'],
    ['ESCALATE', 'Escalated to approval', 'bg-caution'],
    ['BLOCK', 'Blocked by policy', 'bg-danger'],
    ['CONTAIN', 'Contained (agent read-only)', 'bg-high'],
    ['RECOVER', 'Pruned by recovery', 'bg-brand'],
];

/** Bars of how many calls each decision got. */
export function buildPolicyBars(stats) {
    if (!stats || !stats.total_events) return [emptyState('No decisions yet.')];
    const d = stats.by_decision || {}, total = stats.total_events;
    return POLICY_ROWS.filter(([k]) => k !== 'RECOVER' || d[k]).map(([k, label, bar]) => {
        const n = d[k] || 0;
        return el('div', {},
            el('div', { class: 'flex justify-between text-xs mb-1' },
                el('span', { class: 'font-medium text-slate-700', text: `${k}: ${label}` }),
                el('span', { class: 'font-mono font-semibold text-ink', text: pct(n, total) })),
            el('div', { class: 'w-full h-2.5 bg-slate-100 rounded-full overflow-hidden', 'aria-hidden': 'true' },
                el('div', { class: `h-full rounded-full ${bar}`, style: `width: ${total ? (100 * n) / total : 0}%` })),
            el('div', { class: 'text-[11px] text-slate-600 mt-0.5', text: `${n} ${k} decision${n === 1 ? '' : 's'}` }));
    });
}

export const RISK_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

/** Add one audit event to an agent's session summary. */
export function addSessionEvent(a, e) {
    a.calls += 1;
    const ts = e.ts || 0;
    if (ts >= a.last) Object.assign(a, { last: ts, lastTask: e.task_id, lastTool: e.tool });
    a.decisions[e.decision] = (a.decisions[e.decision] || 0) + 1;
    a.maxScore = Math.max(a.maxScore, Number(e.risk_score) || 0);
    if ((RISK_RANK[e.risk_level] || 0) > (RISK_RANK[a.maxLevel] || 0)) a.maxLevel = e.risk_level;
    return a;
}

/**
 * One summary per agent (recovery entries excluded), most recently active first.
 * @param {object[]} events The audit events.
 * @returns {object[]} {id, calls, maxScore, maxLevel, last, lastTask, lastTool, decisions}.
 */
export function agentSessions(events) {
    const agents = new Map();
    for (const e of events) {
        if (!e.agent_id || e.tool === 'recover') continue;
        const a = agents.get(e.agent_id) || { id: e.agent_id, calls: 0, maxScore: 0, maxLevel: 'LOW', last: 0, lastTask: null, lastTool: null, decisions: {} };
        agents.set(e.agent_id, addSessionEvent(a, e));
    }
    return [...agents.values()].sort((x, y) => y.last - x.last);
}

/** Contained if in /containment, Approval Wait if it has a pending approval, Clean otherwise. */
export function sessionStatus(agentId, containment, approvals, audit) {
    if (containment.some((c) => c.agent_id === agentId || c.target === agentId)) return 'Contained';
    const byId = new Map(audit.map((e) => [e.id, e]));
    if (approvals.some((a) => (byId.get(a.event_id) || {}).agent_id === agentId)) return 'Approval Wait';
    return 'Clean';
}

export const STATUS_TONE = { Contained: 'high', 'Approval Wait': 'caution', Clean: 'ok' };

/** One agent session: calls, decisions, max risk and status. */
export function buildSessionCard(a, status) {
    const counts = Object.entries(a.decisions).map(([k, v]) => `${v} ${k}`).join(', ');
    return el('li', { class: 'p-4 flex items-center justify-between gap-4 hover:bg-slate-50' },
        el('div', { class: 'min-w-0' },
            el('div', { class: 'flex items-center gap-2 flex-wrap' },
                el('span', { class: 'font-semibold text-sm text-ink break-all', text: text(a.id) }),
                a.lastTask ? el('span', { class: 'font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600', text: text(a.lastTask) }) : null),
            el('p', { class: 'text-xs text-slate-600 truncate mt-0.5', text: `${a.calls} call(s): ${counts}; last ${text(a.lastTool)} ${relTime(a.last)}` })),
        el('div', { class: 'flex items-center gap-3 shrink-0' },
            el('div', { class: 'text-right' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Max Risk' }),
                el('div', { class: `font-mono text-xs font-semibold ${RISK_TEXT[a.maxLevel] || 'text-slate-700'}`, text: `${String(Math.round(a.maxScore)).padStart(2, '0')} / 100` })),
            chip(STATUS_TONE[status] || 'neutral', String(status).toUpperCase())));
}

/** Render the Overview tab. */
export function renderOverview() {
    renderKpis();
    const agents = agentSessions(S.audit);
    const contained = agents.filter((a) => sessionStatus(a.id, S.containment, [], []) === 'Contained').length;
    setText('overview-subtitle', S.stats
        ? `Provenance tracking, tool call interception and recovery across ${agents.length} AI agent(s) in the latest ${S.audit.length} audit events (${contained} contained).`
        : 'Statistics unavailable: the API did not answer.');
    clear($('trend-chart'), buildTrendChart(S.audit));
    setText('trend-subtitle', S.audit.length ? `All, tainted and stopped tool calls per time bucket (latest ${S.audit.length} audit events)` : 'No tool calls yet');
    clear($('policy-bars'), buildPolicyBars(S.stats));
    const status = $('engine-status');
    status.textContent = S.statsOk ? 'ONLINE' : 'OFFLINE';
    status.setAttribute('class', `font-mono font-semibold ${S.statsOk ? 'text-ok-text' : 'text-danger-text'}`);
    clear($('session-list'), agents.length
        ? agents.slice(0, 6).map((a) => buildSessionCard(a, sessionStatus(a.id, S.containment, S.approvals, S.audit)))
        : emptyState('No agent activity yet.', 'li'));
    const alerts = alertEvents().slice(0, 5);
    clear($('recent-alerts'), alerts.length ? alerts.map((e) => buildRecentAlert(e, openAlert)) : emptyState('No security alerts yet.', 'li'));
}
