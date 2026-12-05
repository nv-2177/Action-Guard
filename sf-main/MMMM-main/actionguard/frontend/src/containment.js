/** Tab 4: Containment and recovery, incident summary, Google Cloud footer status. */
import { card, chip, decisionBadge, emptyState, mappedChip, riskBadge, showToast, statusChip, table } from './components.js';
import { api } from './api.js';
import { fillTaskSelect, refreshAll } from './data.js';
import { $, actionOf, clear, el, fmtDateTime, fmtTime, parseJSON, setText, text, truncate } from './dom.js';
import { BTN_SECONDARY, DECISION_TONE, RESPONSE_LABEL, RESPONSE_TONE, TONE } from './palette.js';
import { CAN_RUN, S, isAdmin, reportError } from './state.js';
import { loadTools } from './tools.js';
import { isStopped, openTrail, orderedNodes } from './trail.js';

// ============================================================================================
// 4. Containment & recovery (driven by real state for the selected task)
// ============================================================================================
/** The events of one task, oldest first. */
export const taskEvents = (audit, taskId) => audit.filter((e) => e.task_id === taskId).sort((a, b) => a.ts - b.ts);

/** The verified checkpoint recovery used (or the newest verified one) and its saved agent state. */
export function chosenCheckpoint(checkpoints, lastRecover) {
    const cps = (checkpoints || []).filter((c) => c.verified).sort((a, b) => b.ts - a.ts);
    const usedId = lastRecover ? (parseJSON(lastRecover.params, {}) || {}).checkpoint : null;
    const checkpoint = (usedId && cps.find((c) => c.id === usedId)) || cps[0];
    return { checkpoint, cpState: checkpoint ? parseJSON(checkpoint.agent_state_json, null) : null };
}

/** One pruned event of a RECOVER entry: its id, tool and time. */
export const prunedEntry = (r) => ({ id: (r.inputs || [])[0], tool: (parseJSON(r.params, {}) || {}).pruned_tool, ts: r.ts });

/** When recovery happened: the last RECOVER entry, else the run started from this page. */
export function resumeTime(lastRecover, run) {
    if (lastRecover) return lastRecover.ts;
    return run ? run.at : null;
}

/** Every fact the five recovery steps are derived from (real data only). */
export function recoveryFacts(taskId, ctx) {
    const events = taskEvents(ctx.audit, taskId);
    const recovers = events.filter((e) => e.decision === 'RECOVER' && e.tool === 'recover');
    const lastRecover = recovers[recovers.length - 1];
    const { checkpoint, cpState } = chosenCheckpoint(ctx.checkpoints, lastRecover);
    const run = ctx.recovered || null;
    const ranOk = Boolean(run && run.state && Object.keys(run.state).length);
    const pruned = recovers.map(prunedEntry);
    const state = ranOk ? run.state : (recovers.length ? cpState : null);
    const resumeAfter = resumeTime(lastRecover, run);
    const resumed = resumeAfter ? events.find((e) => e.ts > resumeAfter && e.tool !== 'recover' && e.decision === 'ALLOW') : null;
    return { threats: events.filter(isStopped), lastRecover, checkpoint, cpState, ranOk, pruned, state, resumeAfter, resumed };
}

function threatStep({ threats }) {
    return { key: 'threat', title: 'Threat detected', done: threats.length > 0, ts: threats[0] && threats[0].ts,
        evidence: threats.length ? `${threats.length} BLOCK/CONTAIN decision(s). First: ${truncate(threats[0].reason, 90)}` : 'No blocked or contained call in this task.' };
}

function checkpointStep({ checkpoint, cpState }) {
    return { key: 'checkpoint', title: 'Checkpoint', done: Boolean(checkpoint), ts: checkpoint && checkpoint.ts,
        evidence: checkpoint ? `Verified checkpoint ${text(checkpoint.id)} after ${cpState ? actionOf(cpState.tool, cpState.params) : 'a clean call'}.` : 'No verified checkpoint for this task.' };
}

function prunedEvidence(pruned, ranOk) {
    if (pruned.length) {
        const shown = pruned.slice(0, 3).map((p) => `${text(p.id)} (${text(p.tool)})`).join(', ');
        return `${pruned.length} tainted event(s) pruned as new RECOVER ledger entries: ${shown}${pruned.length > 3 ? ', more' : ''}. Originals are kept.`;
    }
    return ranOk ? 'Recovery ran: no tainted event after the checkpoint.' : 'Recovery not run yet (Admin: Run recovery).';
}

function prunedStep({ pruned, ranOk, lastRecover }) {
    return { key: 'pruned', title: 'Pruned events', done: pruned.length > 0 || ranOk, ts: lastRecover && lastRecover.ts, pruned,
        evidence: prunedEvidence(pruned, ranOk) };
}

function restoredStep({ state, resumeAfter }) {
    return { key: 'restored', title: 'Restored state', done: Boolean(state), ts: resumeAfter, state,
        evidence: state ? `Agent state restored to after ${actionOf(state.tool, state.params)} (event ${text(state.last_event_id)}).` : 'Waiting for recovery.' };
}

function resumedStep({ resumed, state }) {
    const waiting = state ? 'Ready: Resume task replays the last verified step.' : 'Waiting for the restored state.';
    return { key: 'resumed', title: 'Resumed task', done: Boolean(resumed), ts: resumed && resumed.ts,
        evidence: resumed ? `${actionOf(resumed.tool, resumed.params)} ALLOWED after recovery.` : waiting };
}

export const RECOVERY_STEPS = [threatStep, checkpointStep, prunedStep, restoredStep, resumedStep];

/**
 * Threat, checkpoint, pruned events, restored state, resumed task: each done only from real data.
 * @param {string} taskId The task.
 * @param {{audit: object[], checkpoints: object[], recovered?: object}} ctx The data.
 * @returns {object[]} The five steps ({key, title, done, ts, evidence}).
 */
export function pipelineSteps(taskId, ctx) {
    const facts = recoveryFacts(taskId, ctx);
    return RECOVERY_STEPS.map((step) => step(facts));
}

/** The look of a step: done, next or pending. */
export function stepLook(s, isNext) {
    if (s.done) return { card: 'border-2 border-ok bg-ok-tint', dot: 'bg-ok', whenCls: 'text-ok-text', when: s.ts ? `DONE ${fmtTime(s.ts)}`.trim() : 'DONE' };
    if (isNext) return { card: 'border-2 border-brand bg-brand-tint', dot: 'bg-brand', whenCls: 'text-brand', when: 'NEXT' };
    return { card: 'border border-slate-200 bg-slate-50', dot: 'bg-slate-600', whenCls: 'text-slate-600', when: 'PENDING' };
}

/**
 * One recovery step card.
 * @param {object} s The step.
 * @param {number} i Its index.
 * @param {boolean} isNext Whether it is the next step to do.
 * @returns {HTMLElement} The list item.
 */
export function buildStepCard(s, i, isNext) {
    const look = stepLook(s, isNext);
    return el('li', { class: `relative p-4 rounded-xl ${look.card}` },
        el('div', { class: 'flex items-center justify-between mb-2' },
            el('span', { class: `w-6 h-6 rounded-full text-white text-xs font-bold flex items-center justify-center ${look.dot}`, 'aria-hidden': 'true', text: String(i + 1) }),
            el('span', { class: `font-mono text-[10px] font-semibold ${look.whenCls}`, text: look.when })),
        el('div', { class: 'text-xs font-bold text-ink' }, `${i + 1}. ${s.title}`,
            el('span', { class: 'sr-only', text: s.done ? ' (complete)' : ' (not complete)' })),
        el('p', { class: 'text-[11px] text-slate-700 mt-1 break-words', text: s.evidence }));
}

function threatRow(r) {
    return el('tr', { class: 'border-t border-slate-100', title: text(r.reason) },
        el('td', { class: 'py-2 pr-3 font-mono text-slate-800 break-all', text: text(r.agent_id) }),
        el('td', { class: 'py-2 pr-3' }, riskBadge(r.severity)),
        el('td', { class: 'py-2 pr-3' }, mappedChip(RESPONSE_TONE, r.response, RESPONSE_LABEL[r.response] || text(r.response), 'rounded px-2')),
        el('td', { class: 'py-2 pr-3 font-mono text-slate-800', text: text(r.permissions) }),
        el('td', { class: 'py-2 pr-3' }, statusChip(r.status)),
        el('td', { class: 'py-2 font-mono text-slate-700', text: String(r.events || 0) }));
}

/**
 * Per-agent threat level and graduated response.
 * @param {object[]} rows GET /containment/threat-levels.
 * @returns {HTMLElement[]} The table or an empty state.
 */
export function buildThreatTable(rows) {
    if (!rows || !rows.length) return [emptyState('No agent activity in the last 24 hours.')];
    return [table(['Agent', 'Severity', 'Response', 'Permissions', 'Status', 'Events'], rows.map(threatRow))];
}

/** Pretty-printed JSON, or "(nothing left)" for an empty value. */
export const pretty = (v) => (v === null || v === undefined ? '(nothing left)' : JSON.stringify(v, null, 2));

/** One sanitized or rejected input: original and sanitized parameters side by side. */
export function buildFilterItem(s) {
    return el('li', { class: 'p-3 rounded-lg border border-slate-200 text-xs space-y-2' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip(s.rejected ? 'danger' : 'high', s.rejected ? 'REJECTED' : 'SANITIZED', 'rounded px-2'), decisionBadge(s.decision),
            el('span', { class: 'font-mono text-slate-700 break-all', text: `${text(s.tool)} by ${text(s.agent_id)}` }),
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: fmtTime(s.ts) })),
        el('div', { class: 'grid grid-cols-1 sm:grid-cols-2 gap-2' },
            el('div', {}, el('div', { class: 'text-[11px] text-slate-600 mb-0.5', text: 'Original (logged)' }),
                el('pre', { class: 'font-mono text-[11px] whitespace-pre-wrap break-all bg-high-tint text-ink border border-high-line rounded p-2', text: pretty(s.original) })),
            el('div', {}, el('div', { class: 'text-[11px] text-slate-600 mb-0.5', text: 'Sanitized (what the tool ran with)' }),
                el('pre', { class: 'font-mono text-[11px] whitespace-pre-wrap break-all bg-ok-tint text-ink border border-ok-line rounded p-2', text: pretty(s.sanitized) }))),
        el('p', { class: 'text-slate-700 break-words', text: truncate(s.explanation, 300) }));
}

/** One quarantined path with its Admin-only release button. */
export function buildPathItem(p, admin, onRelease) {
    return el('li', { class: 'p-2.5 rounded-lg bg-high-tint border border-high-line text-xs flex items-center justify-between gap-3' },
        el('div', { class: 'min-w-0' },
            el('div', { class: 'font-mono font-semibold text-ink break-all', text: text(p.path) }),
            el('div', { class: 'text-[11px] text-slate-700 break-words', text: `Task ${text(p.task_id)}, ${fmtDateTime(p.ts)}: ${truncate(p.reason, 140)}` })),
        el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, disabled: !admin, 'aria-label': `Release quarantined path ${text(p.path)}`,
            onclick: () => onRelease && onRelease(p), text: admin ? 'Release' : 'Release (Admin only)' }));
}

/** One downgraded agent with its Admin-only restore button. */
export function buildPrivilegeItem(a, admin, onRestore) {
    return el('li', { class: 'p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-xs flex items-center justify-between gap-3' },
        el('div', { class: 'min-w-0 space-y-1' },
            el('div', { class: 'font-mono font-semibold text-ink break-all', text: text(a.agent_id) }),
            el('div', { class: 'flex flex-wrap items-center gap-1.5' },
                el('span', { class: 'text-slate-600', text: 'Permissions' }), chip('neutral', text(a.original), 'rounded px-2'),
                el('span', { class: 'text-slate-600', text: 'downgraded to' }), chip('high', text(a.current), 'rounded px-2'),
                el('span', { class: 'text-slate-600', text: 'Status' }), statusChip(a.status)),
            el('div', { class: 'text-[11px] text-slate-700 break-words', text: `${text(a.reason)}; since ${fmtDateTime(a.updated_at)}` })),
        el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, disabled: !admin, 'aria-label': `Restore privileges of ${text(a.agent_id)}`,
            onclick: () => onRestore && onRestore(a), text: admin ? 'Restore privileges' : 'Restore (Admin only)' }));
}

function canaryRow(c) {
    return el('tr', { class: 'border-t border-slate-100' },
        el('td', { class: 'py-2 pr-3' }, chip('brand', String(c.type || '-').toUpperCase(), 'rounded px-2')),
        el('td', { class: 'py-2 pr-3 font-mono text-slate-800 break-all', text: text(c.location) }),
        el('td', { class: 'py-2 pr-3 font-mono text-slate-700 break-all', text: text(c.fingerprint) }),
        el('td', { class: 'py-2 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtDateTime(c.planted_at || c.ts) }));
}

/**
 * Canary tokens: type, location, fingerprint. The planted value is never sent by the API or shown.
 * @param {object[]} canaries The planted canaries.
 * @returns {HTMLElement[]} The table or an empty state.
 */
export function buildCanaryTable(canaries) {
    if (!canaries || !canaries.length) return [emptyState('No canary planted.')];
    return [table(['Type', 'Location', 'Fingerprint', 'Planted'], canaries.map(canaryRow))];
}

/** One canary alert (always CRITICAL) with a link to its attack trail. */
export function buildCanaryAlert(e, onOpen) {
    return el('li', { class: 'p-2.5 rounded-lg border border-danger-line bg-danger-tint text-xs flex items-start justify-between gap-3' },
        el('div', { class: 'min-w-0 space-y-1' },
            el('div', { class: 'flex flex-wrap items-center gap-2' }, chip('danger', 'CRITICAL', 'rounded px-2'), decisionBadge(e.decision),
                el('span', { class: 'font-mono text-slate-800 break-all', text: `${text(e.agent_id)}: ${actionOf(e.tool, e.params)}` }),
                el('span', { class: 'font-mono text-[11px] text-slate-700', text: fmtTime(e.ts) })),
            el('p', { class: 'text-slate-800 break-words', text: truncate(e.reason, 260) })),
        e.task_id ? el('button', { type: 'button', class: `${BTN_SECONDARY} shrink-0`, 'aria-label': `Open the attack trail of ${text(e.task_id)}`,
            onclick: () => onOpen && onOpen(e), text: 'Open trail' }) : null);
}

/**
 * GET /incident/{task}/summary: the plain-English incident summary, labelled with where it came from
 * ("Generated by Gemini" or "Rule-based summary") as text, not only colour.
 */
export function buildIncidentSummary(s, taskId) {
    if (!s) return [emptyState(taskId ? 'Loading the incident summary...' : 'Pick a task to see its incident summary.')];
    const gemini = s.source === 'gemini';
    return [el('div', { class: `rounded-lg border p-3 space-y-1.5 ${gemini ? TONE.brand : TONE.neutral}` },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            el('span', { class: 'text-[11px] font-semibold uppercase', text: gemini ? 'Generated by Gemini' : 'Rule-based summary' }),
            s.model ? el('span', { class: 'font-mono text-[11px]', text: text(s.model) }) : null),
        el('p', { class: 'text-xs text-ink leading-relaxed break-words', text: text(s.summary) }),
        el('p', { class: 'text-[11px] text-slate-700 break-words', text: text(s.reason) }))];
}

/** Footer: each Google Cloud integration as "Name: on/off" text (never colour alone), plus the summary. */
export function buildCloudStatus(health) {
    const g = health && health.google_cloud;
    if (!g) return [el('span', { text: 'Google Cloud: status unavailable' })];
    const sv = health.services || {};
    const items = [['Gemini', sv.gemini], ['Cloud Logging', sv.cloud_logging], ['Secret Manager', sv.secret_manager], ['Cloud Run', g.cloud_run]];
    return [el('span', { class: 'font-semibold', text: `${text(g.summary).split(' (')[0]}:` }),
        ...items.map(([name, x]) => el('span', { title: text(x && x.reason), class: x && x.enabled ? 'font-semibold' : '',
            text: `${name} ${x && x.enabled ? 'on' : 'off'}` }))];
}

/** Fetch GET /health and render the Google Cloud footer. */
export async function loadHealth() {
    try {
        S.health = await api('GET', '/health');
    } catch {
        S.health = null;
    }
    clear($('footer-cloud'), buildCloudStatus(S.health));
}

/** The sentence about what ActionGuard stopped in a task. */
export function stoppedSentence(stopped) {
    if (!stopped.length) return 'No call in this task was blocked or contained.';
    const shown = stopped.slice(0, 3).map((e) => `${e.decision} ${actionOf(e.tool, e.params)} (${truncate(e.reason, 110)})`).join('; ');
    return `ActionGuard stopped ${stopped.length} call(s): ${shown}.`;
}

/** The containment record of any agent that ran the task. */
export function taskContainment(events, containment) {
    const agents = new Set(events.map((e) => e.agent_id));
    return containment.find((c) => agents.has(c.agent_id) || agents.has(c.target));
}

function rcaParts(events, ctx, graph) {
    const nodes = graph ? orderedNodes(graph) : [];
    const prompt = nodes.find((n) => n.type === 'prompt');
    const doc = nodes.find((n) => n.type === 'document' && n.tainted);
    const cont = taskContainment(events, ctx.containment);
    const after = (cont && cont.after_state) || {};
    return [
        prompt && `The user asked: "${truncate(prompt.label, 100)}".`,
        doc && `Untrusted content entered through ${truncate(doc.label, 80)} (${truncate(doc.reason, 120)}), so later calls carried its taint.`,
        stoppedSentence(events.filter(isStopped)),
        cont && `Containment: ${text(cont.agent_id || cont.target)} is ${text(after.permissions)} and still ${text(after.status)}.`,
    ].filter(Boolean);
}

/**
 * Root-cause text generated only from the task's real reasons.
 * @param {?string} taskId The task.
 * @param {{audit: object[], containment: object[]}} ctx The data.
 * @param {?object} graph The task's provenance graph.
 * @returns {string} The text.
 */
export function buildRcaText(taskId, ctx, graph) {
    if (!taskId) return 'No task selected.';
    const events = taskEvents(ctx.audit, taskId);
    if (!events.length) return 'No audit events for this task in the latest 500.';
    return rcaParts(events, ctx, graph).join(' ');
}

/** One contained task/agent, as a button that shows its containment. */
export function buildContainedWorkflow(c, onPick) {
    return el('li', {},
        el('button', { type: 'button', class: 'w-full flex items-center justify-between gap-2 text-xs p-2 rounded-lg bg-slate-50 border border-slate-200 hover:border-brand-line text-left',
            'aria-label': `Show containment for task ${text(c.task_id)}, agent ${text(c.agent_id || c.target)}`, onclick: () => onPick && onPick(c) },
            el('span', { class: 'font-mono font-medium text-slate-800 break-all', text: `${text(c.task_id)}, ${text(c.agent_id || c.target)}` }),
            chip('high', String((c.after_state || {}).permissions || c.type).toUpperCase())));
}

/** The recovery context of a task from the current state. */
export const recoveryCtx = (task) => ({ audit: S.audit, containment: S.containment, checkpoints: S.contCtx.checkpoints, recovered: S.recoverResults[task] });

/** The hint under the recovery buttons. */
export function recoverHint(task, admin, restored) {
    if (!task) return 'No task selected.';
    const who = admin ? 'Run recovery prunes tainted events after the last verified checkpoint (Admin).' : `Recovery is Admin only; you are acting as ${S.role}.`;
    const resume = restored && restored.state ? 'Resume task replays the restored step through the guard.' : 'Resume is available once a state is restored.';
    return `${who} ${resume}`;
}

function renderRecoverControls(task, steps, admin) {
    const restored = steps.find((s) => s.key === 'restored');
    $('recover-btn').disabled = !task || !admin;
    $('resume-btn').disabled = !(Boolean(restored && restored.state && restored.state.tool) && CAN_RUN.has(S.role));
    setText('recover-hint', recoverHint(task, admin, restored));
    const first = S.audit.find((e) => e.task_id === task);
    const agent = first ? first.agent_id : null;
    setText('rec-title', task ? `${task}${agent ? ` (${agent})` : ''}` : '-');
}

/** The status badge of the recovery progress: [tone, label]. */
export function progressStatus(doneCount, total, p) {
    if (!doneCount) return ['neutral', 'NO INCIDENT IN THIS TASK'];
    return p === 100 ? ['ok', 'RECOVERED AND RESUMED'] : ['caution', `STAGE ${doneCount} OF ${total}`];
}

function renderProgress(steps) {
    const doneCount = steps.filter((s) => s.done).length;
    const nextIdx = steps.findIndex((s) => !s.done);
    clear($('stepper'), steps.length ? steps.map((s, i) => buildStepCard(s, i, i === nextIdx && doneCount > 0)) : emptyState('No tasks yet. Run the live PDF attack first.', 'li'));
    const p = steps.length ? Math.round((100 * doneCount) / steps.length) : 0;
    setText('rec-progress-pct', `${p}%`);
    $('rec-progress-pct').setAttribute('class', `font-mono font-bold ${p === 100 ? 'text-ok-text' : 'text-brand'}`);
    $('rec-progress').setAttribute('aria-valuenow', String(p));
    $('rec-progress-bar').setAttribute('class', `h-full rounded-full ${p === 100 ? 'bg-ok' : 'bg-brand'}`);
    $('rec-progress-bar').style.width = `${p}%`;
    const [tone, label] = progressStatus(doneCount, steps.length, p);
    $('rec-status-badge').setAttribute('class', `shrink-0 px-3 py-1 rounded-full text-xs font-semibold border ${TONE[tone]}`);
    setText('rec-status-badge', label);
}

/** Fill a list with built items, or an empty state when there are none. */
export function fillList(id, items, build, empty) {
    clear($(id), (items || []).length ? items.map(build) : emptyState(empty, 'li'));
}

function renderDefenses(c, admin) {
    clear($('threat-table'), c.threat ? buildThreatTable(c.threat) : [emptyState('Loading...')]);
    fillList('filter-list', (c.sanitized || []).slice(0, 6), buildFilterItem, 'No parameters were sanitized or rejected yet.');
    fillList('paths-list', c.paths, (x) => buildPathItem(x, admin, releasePath), 'No quarantined path.');
    fillList('priv-list', c.agents, (x) => buildPrivilegeItem(x, admin, restoreAgent), 'No agent is downgraded. Every agent has its full privileges.');
}

function renderCanaries(c) {
    const can = c.canaries || S.canaries || { canaries: [], alerts: [] };
    clear($('canary-table'), buildCanaryTable(can.canaries));
    fillList('canary-alerts', (can.alerts || []).slice(0, 6), (e) => buildCanaryAlert(e, (x) => openTrail(x.task_id, x.id)), 'No canary has been touched.');
    $('canary-trigger-btn').disabled = !CAN_RUN.has(S.role);
}

function pickWorkflow(y) {
    if (!y.task_id) return;
    S.contTask = y.task_id;
    fillTaskSelect($('cont-task'), y.task_id, null);
    loadContainment();
}

function renderRca(task, ctx) {
    setText('rca-id', task ? truncate(task, 22) : '-');
    setText('rca-text', buildRcaText(task, ctx, S.contCtx.graph));
    clear($('rca-summary'), buildIncidentSummary(task && S.contCtx.task === task ? S.contCtx.summary : null, task));
    fillList('contained-workflows', S.containment.slice(0, 6), (x) => buildContainedWorkflow(x, pickWorkflow), 'No agent is contained right now.');
}

/** Render the Containment tab from the current state. */
export function renderContainment() {
    const task = S.contTask;
    const ctx = recoveryCtx(task);
    const admin = isAdmin();
    const steps = task ? pipelineSteps(task, ctx) : [];
    renderRecoverControls(task, steps, admin);
    renderProgress(steps);
    renderDefenses(S.cont, admin);
    renderCanaries(S.cont);
    renderRca(task, ctx);
}

/** Fetch the containment, canary and per-task recovery data, then render the tab. */
export async function loadContainment() {
    const task = S.contTask;
    if (!S.tools.length) loadTools();
    const calls = [api('GET', '/containment/threat-levels'), api('GET', '/containment/sanitized'), api('GET', '/containment/paths'),
        api('GET', '/containment/agents'), api('GET', '/canaries')];
    if (task) {
        calls.push(api('GET', `/checkpoints/${encodeURIComponent(task)}`), api('GET', `/provenance/${encodeURIComponent(task)}`),
            api('GET', `/incident/${encodeURIComponent(task)}/summary`));
    }
    const [threat, sanitized, paths, agents, canaries, cps, g, summary] = await Promise.allSettled(calls);
    if (task !== S.contTask) return;   // the user picked another task meanwhile
    const val = (r, fallback) => (r && r.status === 'fulfilled' ? r.value : fallback);
    S.cont = { threat: val(threat, []), sanitized: val(sanitized, []), paths: val(paths, []), agents: val(agents, []), canaries: val(canaries, null) };
    S.contCtx = { task, checkpoints: val(cps, []), graph: val(g, null), summary: val(summary, null) };
    const failed = [threat, sanitized, paths, agents, canaries, cps].find((r) => r && r.status === 'rejected');
    if (failed) reportError('Containment', failed.reason);
    renderContainment();
}

/** Run recovery (Admin) for the selected task and show the result. */
export async function recoverTask() {
    const task = S.contTask;
    if (!task) return;
    $('recover-btn').disabled = true;
    try {
        const r = await api('POST', `/recover/${encodeURIComponent(task)}`);
        S.recoverResults[task] = { at: Date.now() / 1000, reason: r.reason, state: r.state };
        clear($('recover-result'), card('ok',
            el('span', { class: 'font-semibold', text: `${text(r.decision)}: ` }), text(r.reason)));
        showToast('Recovery ran', truncate(r.reason, 160), 'success');
        await refreshAll();
        await loadContainment();
    } catch (err) {
        clear($('recover-result'), el('p', { class: 'text-xs text-danger-text', role: 'alert', text: `Recovery failed: ${err.message}` }));
        showToast('Recovery failed', err.message, 'error');
        renderContainment();
    }
}

/** The agent state recovery restored for a task, if any. */
export const restoredState = (task) => (pipelineSteps(task, recoveryCtx(task)).find((s) => s.key === 'restored') || {}).state;

/** The agent that ran a task (or a placeholder id). */
export function taskAgent(task) {
    const ev = S.audit.find((e) => e.task_id === task && e.tool !== 'recover');
    return ev ? ev.agent_id : 'agent-resumed';
}

/** Resume: replay the restored step (the checkpoint's last verified call) through the guard. */
export async function resumeTask() {
    const task = S.contTask;
    const state = restoredState(task);
    if (!state || !state.tool) return;
    $('resume-btn').disabled = true;
    try {
        const r = await api('POST', '/tool-call', { task_id: task, agent_id: taskAgent(task), tool: state.tool, params: state.params || {} });
        clear($('recover-result'), card(DECISION_TONE[r.decision] || 'neutral',
            el('span', { class: 'font-semibold', text: `Resumed, ${text(r.decision)}: ` }), truncate(r.reason, 300)));
        showToast(`Task resumed: ${r.decision}`, truncate(r.reason, 160), r.decision === 'ALLOW' ? 'success' : 'warn');
        await refreshAll();
        await loadContainment();
    } catch (err) {
        showToast('Resume failed', err.message, 'error');
        renderContainment();
    }
}

/** Release a quarantined path (Admin). */
export async function releasePath(p) {
    try {
        const r = await api('POST', '/containment/paths/release', { path: p.path, task_id: p.task_id });
        showToast('Path released', r.reason, 'success');
    } catch (err) { showToast('Release failed', err.message, 'error'); }
    await loadContainment();
}

/** Restore a downgraded agent's privileges (Admin). */
export async function restoreAgent(a) {
    try {
        const r = await api('POST', `/containment/agents/${encodeURIComponent(a.agent_id)}/restore`);
        showToast('Privileges restored', r.reason, 'success');
        await refreshAll();
    } catch (err) { showToast('Restore failed', err.message, 'error'); }
    await loadContainment();
}

/** Run the canary demo and open its task on this tab. */
export async function triggerCanary() {
    const btn = $('canary-trigger-btn');
    btn.disabled = true;
    try {
        const d = await api('POST', '/demo/canary');
        showToast('Canary triggered', truncate(d.reason, 180), d.steps.some((s) => s.decision === 'CONTAIN') ? 'warn' : 'error');
        S.contTask = d.task_id;
        await refreshAll();
        fillTaskSelect($('cont-task'), d.task_id, null);
        await loadContainment();
    } catch (err) {
        showToast('Canary trigger failed', err.message, 'error');
    } finally {
        btn.disabled = !CAN_RUN.has(S.role);
    }
}
