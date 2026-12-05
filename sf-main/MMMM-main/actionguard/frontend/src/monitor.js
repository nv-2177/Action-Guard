/** Tab 2: Live Monitor (filterable decision feed, detail drawer, simulate a call). */
import { chip, decisionBadge, emptyState, intentBadge, riskBadge, showToast, table } from './components.js';
import { api } from './api.js';
import { refreshAll, renderHeader } from './data.js';
import { $, actionOf, clear, el, fmtMs, fmtTime, parseJSON, setText, targetOf, text, truncate } from './dom.js';
import { H4, TONE } from './palette.js';
import { AUDIT_LIMIT, S, announceNewDecisions, reportError } from './state.js';

// ============================================================================================
// 2. Live Monitor
// ============================================================================================
/** Whether an event matches a free-text query. */
export function matchesSearch(e, q) {
    if (!q) return true;
    return [e.id, e.agent_id, e.user_id, e.role, e.tool, e.task_id, targetOf(e.params), e.reason, e.decision, e.chain_hash]
        .some((v) => String(v || '').toLowerCase().includes(q));
}

/** One live-monitor table row. */
export function buildMonitorRow(e, onInspect) {
    const open = (ev) => onInspect && onInspect(e, ev && ev.currentTarget);
    return el('tr', { class: 'hover:bg-brand-tint cursor-pointer', onclick: (ev) => { if (!ev.target.closest || !ev.target.closest('button')) open(); } },
        el('td', { class: 'py-3 px-4 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtTime(e.ts) }),
        el('td', { class: 'py-3 px-4 font-semibold text-ink' }, el('span', { class: 'block truncate max-w-[12rem]', title: text(e.agent_id), text: text(e.agent_id) })),
        el('td', { class: 'py-3 px-4 text-slate-600 whitespace-nowrap', text: text(e.tool) }),
        el('td', { class: 'py-3 px-4 font-mono text-xs text-brand' }, el('span', { class: 'block truncate max-w-[15rem]', title: actionOf(e.tool, e.params), text: actionOf(e.tool, e.params) })),
        el('td', { class: 'py-3 px-4 font-mono text-xs text-slate-700' }, el('span', { class: 'block truncate max-w-[11rem]', title: text(targetOf(e.params)), text: text(targetOf(e.params)) })),
        el('td', { class: 'py-3 px-4 whitespace-nowrap' }, riskBadge(e.risk_level, e.risk_score)),
        el('td', { class: 'py-3 px-4 whitespace-nowrap' }, decisionBadge(e.decision)),
        el('td', { class: 'py-3 px-4 text-right whitespace-nowrap' },
            el('button', { type: 'button', class: 'text-xs font-medium text-brand hover:underline', text: 'Inspect',
                'aria-label': `Inspect ${text(e.tool)} call ${text(e.id)}`, onclick: open })));
}

/** One label/value fact of the detail card. */
export function fact(label, value) {
    return el('div', { class: 'flex justify-between gap-2' }, el('span', { class: 'text-slate-600', text: label }), el('span', { class: 'text-right break-all' }, value));
}

/** Facts beside the payload: decision, intent (null -> NOT EVALUATED), risk, taint, who, latency. */
export function buildDetailFacts(ev) {
    return [
        fact('Decision', decisionBadge(ev.decision)),
        fact('Intent', intentBadge(ev.intent_result)),
        fact('Risk', riskBadge(ev.risk_level, ev.risk_score)),
        fact('Taint', ev.taint ? chip('high', 'TAINTED') : chip('ok', 'CLEAN')),
        fact('Role / user', el('span', { class: 'font-mono', text: `${text(ev.role)} / ${text(ev.user_id)}` })),
        fact('Guard latency', el('span', { class: 'font-mono', text: fmtMs(ev.latency_ms) })),
    ];
}

/** The JSON payload shown on the detail card. */
export function detailPayload(ev, extra = {}) {
    return JSON.stringify({
        event_id: ev.id, task_id: ev.task_id, agent_id: ev.agent_id, user_id: ev.user_id, role: ev.role === undefined ? null : ev.role,
        tool: ev.tool, params: parseJSON(ev.params, ev.params), inputs: ev.inputs || [], taint: Boolean(ev.taint),
        intent_result: ev.intent_result === undefined ? null : ev.intent_result,
        risk: { level: ev.risk_level, score: ev.risk_score }, decision: ev.decision,
        ...(extra.result !== undefined && extra.result !== null ? { result: extra.result } : {}),
    }, null, 2);
}

// ---------------- "Why this decision" (F3 ii): from the stored risk factors and decision trace ----------------
/** The decision trace of an event ({} when none is stored). */
export const traceOf = (ev) => (ev.trace && typeof ev.trace === 'object' ? ev.trace : {});
/** A value when it is an array, else []. */
export const listOf = (value) => (Array.isArray(value) ? value : []);

/** Where untrusted input came from, in words. */
export function taintSource(t, ev) {
    const sources = listOf(t.taint_sources);
    if (sources.length) return sources.join(', ');
    return ev.taint ? 'marked tainted by the caller' : 'none: no untrusted input';
}

function scoreSummary(ev, t) {
    const th = t.thresholds || {};
    const sum = listOf(ev.risk_factors).reduce((s, f) => s + (Number(f.weight) || 0), 0);
    return `${Math.round(Number(ev.risk_score) || 0)}/100 (${text(ev.risk_level)}) from factors adding up to ${sum}; escalate at ${text(th.escalate_at)}, block at ${text(th.block_at)}`;
}

function filterSummary(sanitized) {
    if (!sanitized) return 'nothing removed';
    return `${sanitized.rejected ? 'REJECTED' : 'SANITIZED'}: ${sanitized.explanation}`;
}

function chainSummary(t) {
    const chains = listOf(t.chains);
    return chains.length ? chains.map((c) => c.rule).join('; ') : 'none';
}

/**
 * "Why this decision": the stored risk factors and decision trace as labelled facts.
 * @param {object} ev The audit event.
 * @returns {object} stage, total, floor, intent, taint, chain, canary and filter.
 */
export function whyFacts(ev) {
    const t = traceOf(ev);
    return {
        stage: t.stage || null,
        total: scoreSummary(ev, t),
        floor: t.floor_rule || 'none fired',
        intent: t.intent ? `${t.intent.result}: ${t.intent.reason}` : 'not evaluated: the call was stopped before the intent check',
        taint: taintSource(t, ev),
        chain: chainSummary(t),
        canary: t.canary || 'none touched',
        filter: filterSummary(t.sanitized),
    };
}

function factorRow(x) {
    return el('tr', { class: 'border-t border-slate-100' },
        el('td', { class: 'py-1 pr-2 font-mono text-slate-800', text: text(x.name) }),
        el('td', { class: 'py-1 pr-2 font-mono font-semibold text-ink', text: `+${Math.round(Number(x.weight) || 0)}` }),
        el('td', { class: 'py-1 text-slate-700 break-words', text: text(x.note) }));
}

function factorTable(factors) {
    if (!factors.length) return el('p', { class: 'text-slate-600', text: 'No risk factor applied.' });
    return table(['Factor', 'Weight', 'Why'], factors.map(factorRow), { table: 'w-full text-left', head: 'text-[11px] text-slate-600', th: 'py-1 pr-2 font-semibold' });
}

function whySentences(why, ev) {
    return why.length ? el('ol', { class: 'list-decimal pl-5 space-y-1 text-slate-800' }, why.map((s) => el('li', { class: 'break-words', text: s })))
        : el('p', { class: 'text-slate-600', text: text(ev.reason) });
}

function factList(f) {
    const row = (label, value) => el('div', { class: 'flex gap-3 py-1 border-b border-slate-100' },
        el('dt', { class: 'w-28 shrink-0 text-slate-600', text: label }), el('dd', { class: 'text-slate-800 break-words', text: value }));
    return el('dl', {},
        row('Total vs budget', f.total), row('Decided at', text(f.stage)), row('Floor rule', f.floor), row('Intent', f.intent),
        row('Taint source', f.taint), row('Chain rule', f.chain), row('Canary', f.canary), row('Input filter', f.filter));
}

/**
 * The "Why this decision" panel of the detail card.
 * @param {?object} ev The audit event.
 * @returns {HTMLElement[]} The panel or an empty state.
 */
export function buildWhyPanel(ev) {
    if (!ev) return [emptyState('Select a tool call to see why it was decided.')];
    const why = listOf(traceOf(ev).why);
    const factors = listOf(ev.risk_factors);
    if (!why.length && !factors.length) {
        return [emptyState(`No decision trace is stored for this event (logged before traces were recorded). Its reason: ${truncate(ev.reason, 240)}`)];
    }
    return [el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-5 text-xs' },
        el('div', {}, el('h3', { class: H4, text: 'In plain sentences' }), whySentences(why, ev)),
        el('div', { class: 'space-y-3' },
            el('div', {}, el('h3', { class: H4, text: 'Risk factors and weights' }), factorTable(factors)),
            factList(whyFacts(ev))))];
}

/** The provenance line of the detail card. */
export function provenanceLine(ev) {
    const inputs = ev.inputs || [];
    if (ev.taint) return `Tainted: inherits untrusted data from ${inputs.length ? inputs.join(', ') : 'its inputs'}`;
    return `Clean: ${inputs.length ? `inputs ${inputs.join(', ')}` : 'no untrusted inputs'}, task ${text(ev.task_id)}`;
}

/**
 * Open the detail card for an event.
 * @param {object} ev The audit event.
 * @param {object} [extra] Extra payload fields (the tool result).
 * @param {?Element} [trigger] The control focus returns to on close.
 */
export function showDetail(ev, extra = {}, trigger = null) {
    S.detailTrigger = trigger || (typeof document !== 'undefined' ? document.activeElement : null);
    setText('detail-id', truncate(ev.id, 24));
    setText('detail-title', `${text(ev.agent_id)}: ${actionOf(ev.tool, ev.params)}`);
    setText('detail-provenance', provenanceLine(ev));
    setText('detail-reason', text(ev.reason));
    clear($('detail-facts'), buildDetailFacts(ev));
    clear($('detail-why'), buildWhyPanel(ev));
    setText('detail-payload', detailPayload(ev, extra));
    const detail = $('monitor-detail');
    detail.hidden = false;
    detail.focus();
}

/** Fill a tool filter with every known tool (keeping the selection). */
export function fillToolFilter(select, allLabel) {
    const current = select.value;
    const tools = [...new Set([...S.tools.map((t) => t.name), ...S.audit.map((e) => e.tool)])].filter(Boolean).sort();
    clear(select, el('option', { value: '', text: allLabel }), tools.map((t) => el('option', { value: t, text: t })));
    select.value = tools.includes(current) ? current : '';
}

/** The audit events that pass the monitor filters. */
export function monitorRows() {
    const risk = $('f-risk').value, tool = $('f-tool').value, decision = $('f-decision').value, q = $('f-search').value.trim().toLowerCase();
    return S.audit.filter((e) => (!risk || e.risk_level === risk) && (!tool || e.tool === tool)
        && (!decision || e.decision === decision) && matchesSearch(e, q));
}

/** Render the live monitor table. */
export function renderMonitor() {
    if (document.activeElement !== $('f-tool')) fillToolFilter($('f-tool'), 'All Tools');
    const rows = monitorRows().slice(0, 200);
    clear($('monitor-body'), rows.length ? rows.map((e) => buildMonitorRow(e, (x) => showDetail(x)))
        : el('tr', {}, el('td', { colspan: 8 }, emptyState(S.audit.length ? 'No intercepted tool calls match the current filters.'
            : 'No tool calls yet. Run the live PDF attack or simulate a call.'))));
}

/** Poll the audit log for the live stream. */
export async function refreshLive() {
    if ((typeof document !== 'undefined' && document.hidden) || S.activeTab !== 'monitor') return;
    try {
        S.audit = await api('GET', `/audit?limit=${AUDIT_LIMIT}`);
        announceNewDecisions(S.audit);
        renderMonitor();
        renderHeader();
    } catch (err) { reportError('Live stream', err); }
}

/** Start or pause the live stream. */
export function setLive(on) {
    S.live = on;
    clearInterval(S.liveTimer);
    S.liveTimer = on ? setInterval(refreshLive, 2000) : null;
    const btn = $('live-stream-btn');
    btn.setAttribute('aria-pressed', String(on));
    btn.setAttribute('class', `inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold border ${on ? TONE.ok : TONE.neutral}`);
    $('live-stream-dot').setAttribute('class', on ? 'w-2 h-2 rounded-full bg-ok animate-pulse' : 'w-2 h-2 rounded-full bg-slate-400');
    $('live-tab-dot').setAttribute('class', `w-1.5 h-1.5 rounded-full ${on ? 'bg-ok' : 'bg-slate-400'}`);
    setText('live-stream-label', on ? 'Live Stream: ON' : 'Live Stream: PAUSED');
}

export const PARAM_TEMPLATES = {
    read_file: { path: 'docs/client_feedback.pdf' },
    send_email: { to: 'team@company.com', subject: 'Summary', body: 'Here is the summary.' },
    http_get: { url: 'https://example.com/status' },
};

/** Fill the simulator tool list and scope checkboxes. */
export function renderSimulateTools() {
    const names = S.tools.length ? S.tools.map((t) => t.name) : Object.keys(PARAM_TEMPLATES);
    const checked = new Set([...document.querySelectorAll('#sim-scope-tools input:checked')].map((i) => i.value));
    if (!checked.size) checked.add('read_file');
    clear($('sim-scope-tools'), names.map((n) => el('span', { class: 'flex items-center gap-1.5' },
        el('input', { type: 'checkbox', id: `scope-${n}`, value: n, checked: checked.has(n), class: 'rounded border-slate-300' }),
        el('label', { for: `scope-${n}`, class: 'font-mono text-xs text-slate-700', text: n }))));
    const sel = $('sim-tool');
    const current = sel.value;
    clear(sel, names.map((n) => el('option', { value: n, text: n })));
    if (names.includes(current)) sel.value = current;
}

/** Split comma-separated text into trimmed, non-empty items. */
export const splitList = (v) => v.split(',').map((s) => s.trim()).filter(Boolean);

/** Show or hide the simulator form, moving focus accordingly. */
export function toggleSimForm(open) {
    $('sim-form').hidden = !open;
    $('simulate-btn').setAttribute('aria-expanded', String(open));
    if (open) $('sim-task').focus(); else $('simulate-btn').focus();
}

/**
 * The simulator's parameters as a JSON object (an error toast and null when invalid).
 * @returns {?object} The parameters.
 */
export function readSimParams() {
    try {
        const params = JSON.parse($('sim-params').value || '{}');
        if (!params || typeof params !== 'object' || Array.isArray(params)) throw new Error('must be a JSON object');
        return params;
    } catch (err) {
        showToast('Invalid parameters', err.message, 'error');
        $('sim-params').focus();
        return null;
    }
}

/** The simulator's task id, starting a task with the form's prompt and scope when it is empty. */
async function simTask(agent) {
    const existing = $('sim-task').value.trim();
    if (existing) return existing;
    const scope = {
        allowed_tools: [...document.querySelectorAll('#sim-scope-tools input:checked')].map((i) => i.value),
        allowed_paths: splitList($('sim-paths').value), allowed_domains: splitList($('sim-domains').value),
        allowed_recipients: splitList($('sim-recipients').value),
    };
    const t = await api('POST', '/task/start', { agent_id: agent, prompt: $('sim-prompt').value, scope });
    $('sim-task').value = t.task_id;
    return t.task_id;
}

async function runSimulation(call) {
    const taskId = await simTask(call.agent);
    const r = await api('POST', '/tool-call', { task_id: taskId, agent_id: call.agent, tool: call.tool, params: call.params,
        inputs: splitList($('sim-inputs').value), taint: $('sim-taint').checked });
    await refreshAll();
    const logged = S.audit.find((x) => x.id === r.event_id) || {};
    const ev = { ...logged, id: r.event_id, decision: r.decision, reason: r.reason, intent_result: r.intent_result,
        risk_level: r.risk.level, risk_score: r.risk.score, tool: call.tool, params: call.params, task_id: taskId, agent_id: call.agent };
    showToast(`${r.decision}: ${call.tool}`, truncate(r.reason, 160), r.decision === 'ALLOW' ? 'success' : 'warn');
    showDetail(ev, { result: r.result });
}

/**
 * Submit the simulator form: start a task if needed, send the tool call, show its decision.
 * @param {Event} e The submit event.
 */
export async function simulate(e) {
    e.preventDefault();
    const params = readSimParams();
    if (!params) return;
    const call = { agent: $('sim-agent').value.trim() || 'agent-sim', tool: $('sim-tool').value, params };
    try {
        await runSimulation(call);
    } catch (err) {
        showToast('Simulated call failed', err.message, 'error');
    }
}
