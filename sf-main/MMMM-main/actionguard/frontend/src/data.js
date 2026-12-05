/** Polling the API and the header (alerts popover, approvals count, footer). */
import { decisionBadge, emptyState, mappedChip, showToast } from './components.js';
import { api } from './api.js';
import { renderApprovals } from './approvals.js';
import { loadContainment, renderContainment } from './containment.js';
import { $, actionOf, clear, el, fmtMs, fmtTime, relTime, setText, text, truncate } from './dom.js';
import { loadVerify, renderLedger } from './ledger.js';
import { renderMonitor } from './monitor.js';
import { renderOverview } from './overview.js';
import { RISK_TONE, TONE } from './palette.js';
import { AUDIT_LIMIT, S, announceNewDecisions, reportError } from './state.js';
import { loadGraph, openTrail } from './trail.js';

// ============================================================================================
// Data loading
// ============================================================================================
export const POLLED = [['stats', '/stats'], ['audit', `/audit?limit=${AUDIT_LIMIT}`], ['containment', '/containment'],
    ['approvals', '/approvals'], ['canaries', '/canaries']];

/** Store each fulfilled poll result in S (stats also records whether it succeeded). */
export function storePolled(results) {
    S.statsOk = results[0].status === 'fulfilled';
    POLLED.forEach(([key], i) => { if (results[i].status === 'fulfilled') S[key] = results[i].value; });
    if (results[1].status === 'fulfilled') announceNewDecisions(S.audit);
}

/** What a poll refreshes on each tab beyond the always-visible panels. */
export const TAB_REFRESH = {
    ledger: () => {
        renderLedger();
        if (!S.verify || S.verify.count !== S.audit.length) loadVerify();
    },
    // the default task can arrive after the tab opened (e.g. /ui#containment): load its context once
    containment: () => { if (S.contTask && S.contCtx.task !== S.contTask) loadContainment(); else renderContainment(); },
    // first data on the Attack Trail tab (e.g. opened at /ui#trail): load the default task's graph
    trail: () => { if (!S.dayView && !S.graph && S.trailTask && !S.lab) loadGraph(); },
};

/** Refresh the active tab's own panels. */
export function refreshActiveTab() {
    if (Object.prototype.hasOwnProperty.call(TAB_REFRESH, S.activeTab)) TAB_REFRESH[S.activeTab]();
}

/** Poll every API the dashboard shows, then re-render (skipped while the page is hidden). */
export async function refreshAll() {
    if (typeof document !== 'undefined' && document.hidden) return;
    const results = await Promise.allSettled(POLLED.map(([, path]) => api('GET', path)));
    const failed = results.find((r) => r.status === 'rejected');
    if (failed) reportError('Refresh failed', failed.reason); else S.lastError = '';
    storePolled(results);
    deriveTasks();
    renderHeader();
    renderOverview();
    renderMonitor();
    renderApprovals(false);
    refreshActiveTab();
}

/** Group audit events by task, newest task first. */
export function groupTasks(audit) {
    const byTask = new Map();
    for (const e of audit) {
        if (!e.task_id) continue;
        const t = byTask.get(e.task_id) || { id: e.task_id, agent: e.agent_id, last: 0, count: 0 };
        t.count += 1;
        t.last = Math.max(t.last, e.ts || 0);
        byTask.set(e.task_id, t);
    }
    return [...byTask.values()].sort((a, b) => b.last - a.last);
}

/** The default task: the latest blocked or contained one, else the newest. */
export function defaultTask(audit, tasks) {
    const latestThreat = audit.find((e) => e.task_id && (e.decision === 'BLOCK' || e.decision === 'CONTAIN'));
    if (latestThreat) return latestThreat.task_id;
    return tasks[0] ? tasks[0].id : null;
}

/** Derive the task list and default selections from the audit log. */
export function deriveTasks() {
    S.tasks = groupTasks(S.audit);
    const fallback = defaultTask(S.audit, S.tasks);
    if (!S.trailTask) S.trailTask = fallback;
    if (!S.contTask) S.contTask = fallback;
    fillTaskSelect($('trail-task'), S.trailTask, 'Pick a recent task');
    fillTaskSelect($('cont-task'), S.contTask, null);
}

/** Fill a task picker (kept as is while the user is choosing). */
export function fillTaskSelect(select, value, placeholder) {
    const options = S.tasks.map((t) => el('option', { value: t.id, text: `${t.id}, ${text(t.agent)}, ${t.count} event(s)` }));
    // a task from a run that just finished is not in S.tasks until the next refreshAll(): list it anyway so the
    // picker shows the new run instead of falling back to the placeholder
    if (value && !S.tasks.some((t) => t.id === value)) options.unshift(el('option', { value, text: `${value}, new run` }));
    if (placeholder) options.unshift(el('option', { value: '', text: placeholder }));
    if (!options.length && !placeholder) options.push(el('option', { value: '', text: 'No tasks yet: run the attack demo' }));
    if (document.activeElement === select) return;   // don't rebuild while the user is choosing
    clear(select, options);
    select.value = value || '';
}

// ============================================================================================
// Header: bell + alerts popover, approvals count, mode toggle, footer
// ============================================================================================
export const ALERT_DECISIONS = new Set(['BLOCK', 'CONTAIN', 'ESCALATE']);
/** The BLOCK, CONTAIN and ESCALATE events, newest first. */
export const alertEvents = () => S.audit.filter((e) => ALERT_DECISIONS.has(e.decision));
export const ALERT_TITLE = { CONTAIN: 'Attack contained', BLOCK: 'Tool call blocked', ESCALATE: 'Escalated for approval' };

/** The severity shown for an alert (CONTAIN is always CRITICAL). */
export function alertSeverity(e) {
    return e.decision === 'CONTAIN' ? 'CRITICAL' : String(e.risk_level || 'LOW').toUpperCase();
}

/**
 * A list item holding one button that opens an alert's attack trail.
 * @param {object} e The alert event.
 * @param {{cls: string, label: string}} look The button classes and its accessible name.
 * @param {Function} onInspect Called with the event.
 * @param {...*} children The button content.
 * @returns {HTMLElement} The list item.
 */
export function alertButton(e, look, onInspect, ...children) {
    return el('li', {}, el('button', { type: 'button', class: look.cls, 'aria-label': `${look.label}. Open its attack trail.`,
        onclick: () => onInspect && onInspect(e) }, ...children));
}

/** One alert in the bell popover. */
export function buildAlertItem(e, onInspect) {
    const sev = alertSeverity(e);
    return alertButton(e, { cls: 'w-full text-left p-3 hover:bg-slate-50',
        label: `${ALERT_TITLE[e.decision] || e.decision}: ${text(e.tool)} by ${text(e.agent_id)}` }, onInspect,
            el('span', { class: 'flex items-center justify-between mb-1 gap-2' },
                el('span', { class: 'flex items-center gap-1' }, mappedChip(RISK_TONE, sev, sev, 'rounded px-1.5'), decisionBadge(e.decision)),
                el('span', { class: 'text-[11px] text-slate-600 font-mono', text: relTime(e.ts) })),
            el('span', { class: 'block text-xs font-medium text-slate-800', text: `${ALERT_TITLE[e.decision] || text(e.decision)}: ${actionOf(e.tool, e.params)}` }),
            el('span', { class: 'block text-[11px] text-slate-600 mt-0.5' }, 'Agent ',
                el('span', { class: 'font-mono text-slate-700', text: text(e.agent_id) }), `: ${truncate(e.reason, 120)}`));
}

/** One alert in the Overview "Recent alerts" list. */
export function buildRecentAlert(e, onInspect) {
    const sev = alertSeverity(e);
    return alertButton(e, { cls: 'w-full text-left p-4 flex items-start gap-3 hover:bg-slate-50',
        label: `${sev} ${text(e.decision)}: ${text(e.tool)} by ${text(e.agent_id)}` }, onInspect,
            el('span', { class: 'mt-0.5 shrink-0' }, decisionBadge(e.decision)),
            el('span', { class: 'flex-1 min-w-0' },
                el('span', { class: 'flex items-center justify-between gap-2' },
                    el('span', { class: 'text-xs font-semibold text-ink' }, `${ALERT_TITLE[e.decision] || text(e.decision)}: `,
                        el('span', { class: 'font-mono', text: actionOf(e.tool, e.params) })),
                    el('span', { class: 'font-mono text-[11px] text-slate-600 shrink-0', text: fmtTime(e.ts) })),
                el('span', { class: 'block text-xs text-slate-600 mt-1 break-words' }, `${sev}. Agent `,
                    el('span', { class: 'font-mono text-slate-700', text: text(e.agent_id) }), `: ${truncate(e.reason, 220)}`)));
}

/** Close the popover and open an alert's attack trail. */
export function openAlert(e) {
    closePopover(false);
    if (e.task_id) openTrail(e.task_id, e.id);
}

/** Render the bell, alerts popover, approvals count and footer latency. */
export function renderHeader() {
    const alerts = alertEvents();
    const fresh = alerts.filter((e) => e.decision !== 'ESCALATE' && (e.ts || 0) > S.alertsSeenAt).length;
    $('bell-dot').hidden = fresh === 0;
    $('bell').setAttribute('aria-label', fresh ? `Security alerts, ${fresh} new` : 'Security alerts');
    setText('alerts-heading', `Security Alerts (${alerts.length})`);
    clear($('alerts-list'), alerts.length ? alerts.slice(0, 20).map((e) => buildAlertItem(e, openAlert))
        : emptyState('No BLOCK, CONTAIN or ESCALATE decisions yet.', 'li'));
    const pending = S.approvals.length;
    $('approvals-count').hidden = !pending;
    setText('approvals-count', String(pending));
    const lat = S.stats && S.stats.latency_ms;
    setText('footer-latency', lat && lat.samples
        ? `Engine latency: avg ${fmtMs(lat.avg)}, p95 ${fmtMs(lat.p95)} (${lat.samples} decisions)`
        : 'Engine latency: no decisions yet');
}

/** Open the alerts popover, mark alerts seen and focus the first item. */
export function openPopover() {
    S.alertsSeenAt = Date.now() / 1000;
    renderHeader();
    $('notif-popover').hidden = false;
    $('bell').setAttribute('aria-expanded', 'true');
    const first = $('notif-popover').querySelector('button');
    if (first) first.focus();
}

/** Close the alerts popover, returning focus to the bell unless told not to. */
export function closePopover(restoreFocus = true) {
    if ($('notif-popover').hidden) return;
    $('notif-popover').hidden = true;
    $('bell').setAttribute('aria-expanded', 'false');
    if (restoreFocus) $('bell').focus();
}

export const MODE_ON = 'px-2 py-1 rounded-md text-xs font-semibold bg-white text-ink';
export const MODE_OFF = 'px-2 py-1 rounded-md text-xs font-medium text-slate-300';

/** Switch the display-mode label (the guard always enforces). */
export function setDisplayMode(mode) {
    S.displayMode = mode;
    const enforce = mode === 'enforce';
    $('mode-monitor-btn').setAttribute('aria-pressed', String(!enforce));
    $('mode-enforce-btn').setAttribute('aria-pressed', String(enforce));
    $('mode-monitor-btn').setAttribute('class', enforce ? MODE_OFF : MODE_ON);
    $('mode-enforce-btn').setAttribute('class', enforce ? MODE_ON : MODE_OFF);
    $('mode-status-pill').setAttribute('class', `inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border ${enforce ? TONE.ok : TONE.caution}`);
    setText('mode-status-text', enforce ? 'Active Enforcement Mode' : 'Monitor Display Mode');
    showToast(enforce ? 'Enforce display mode' : 'Monitor display mode',
        'Display mode only: the dashboard label changed. The guard always enforces its decisions.', enforce ? 'success' : 'warn');
}
