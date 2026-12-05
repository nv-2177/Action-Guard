/** Tab 6: Tools, the access-control matrix and the risk budget. */
import { chip, emptyState, showToast } from './components.js';
import { api } from './api.js';
import { $, clear, el, relTime, setText, text, truncate } from './dom.js';
import { renderMonitor, renderSimulateTools } from './monitor.js';
import { H4 } from './palette.js';
import { ROLES, S, isAdmin, reportError } from './state.js';

// ============================================================================================
// 6. Tools, Access Control matrix (GET /rbac) and Risk Budget (GET/PUT /policy/risk-budget)
// ============================================================================================
const scopeChip = (label, tone) => chip(tone, label, 'rounded px-2 font-mono');

/** The capability scopes a tool enforces: allowed roles, blocked roles and gates. */
export function toolScopes(t) {
    const roles = t.roles || [];
    return [
        roles.map((r) => scopeChip(`role:${r}`, 'neutral')),
        ROLES.filter((r) => !roles.includes(r)).map((r) => scopeChip(`BLOCKED: ${r}`, 'danger')),
        t.egress ? scopeChip('GATED: outbound (tainted call is blocked)', 'caution') : null,
        t.sensitive ? scopeChip('GATED: sensitive paths need scope', 'caution') : null,
    ];
}

/** When a tool was last called in the given events (0 when never). */
export const lastToolUse = (audit, name) => audit.filter((e) => e.tool === name).reduce((m, e) => Math.max(m, e.ts || 0), 0);

function toolFooter(t, role, last) {
    const mayCall = (t.roles || []).includes(role);
    return el('div', { class: 'pt-3 border-t border-slate-100 space-y-1.5 text-xs' },
        el('div', { class: 'flex items-start justify-between gap-3' }, el('span', { class: 'text-slate-600 shrink-0', text: 'Runtime guardrail' }),
            el('span', { class: 'font-medium text-slate-800 text-right break-words', text: truncate(t.reason, 140) })),
        el('div', { class: 'flex items-center justify-between gap-3' }, el('span', { class: 'text-slate-600', text: `Your role (${role})` }),
            chip(mayCall ? 'ok' : 'danger', mayCall ? 'MAY CALL' : 'BLOCKED BY RBAC', 'rounded px-2')),
        el('div', { class: 'flex items-center justify-between gap-3' }, el('span', { class: 'text-slate-600', text: 'Last tool activity' }),
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: last ? relTime(last) : 'No calls yet' })));
}

/**
 * One guarded tool: signature, scopes, guardrail and whether the current role may call it.
 * @param {object} t The tool (GET /tools).
 * @param {string} role The current role.
 * @param {object[]} [audit] Audit events, for the last activity.
 * @returns {HTMLElement} The card.
 */
export function buildToolCard(t, role, audit = []) {
    return el('article', { class: 'bg-white rounded-xl border border-slate-200 p-5 flex flex-col justify-between space-y-4', 'aria-label': `Tool ${text(t.name)}` },
        el('div', {},
            el('div', { class: 'flex items-start justify-between gap-2' },
                el('div', { class: 'min-w-0' },
                    el('h2', { class: 'text-sm font-bold text-ink break-all', text: text(t.name) }),
                    el('p', { class: 'font-mono text-[11px] text-slate-600 mt-0.5 break-all', text: `${text(t.name)}(${(t.params || []).join(', ')})` })),
                chip('ok', 'GUARDED')),
            el('div', { class: 'mt-4' },
                el('h3', { class: H4, text: 'Enforced capability scopes' }),
                el('div', { class: 'flex flex-wrap gap-1.5' }, toolScopes(t)))),
        toolFooter(t, role, lastToolUse(audit, t.name)));
}

/** The role x tool/action access matrix. */
export function buildRbacMatrix(rbac, role) {
    if (!rbac || !(rbac.roles || []).length) return [emptyState('Access control matrix unavailable.')];
    return [el('table', { class: 'w-full text-left text-xs' },
        el('caption', { class: 'sr-only', text: 'Access control: which role may call each tool or perform each action' }),
        el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600' },
            el('th', { scope: 'col', class: 'py-1.5 pr-3 font-semibold uppercase', text: 'Role' }),
            rbac.columns.map((c) => el('th', { scope: 'col', class: `py-1.5 pr-3 font-semibold ${c.kind === 'tool' ? 'font-mono' : ''}`, title: text(c.label),
                text: c.kind === 'tool' ? c.label : c.key })))),
        el('tbody', {}, rbac.roles.map((r) => el('tr', { class: `border-t border-slate-100 ${r === role ? 'bg-brand-tint' : ''}` },
            el('th', { scope: 'row', class: 'py-2 pr-3 font-semibold text-ink whitespace-nowrap', text: r === role ? `${r} (you)` : r }),
            rbac.columns.map((c) => {
                const yes = Boolean((rbac.matrix[r] || {})[c.key]);
                return el('td', { class: 'py-2 pr-3' }, chip(yes ? 'ok' : 'neutral', yes ? 'YES' : 'NO', 'rounded px-1.5'));
            })))))];
}

/** The current risk budget, in words. */
export function budgetStatus(b) {
    if (!b) return 'Risk budget unavailable.';
    return `Now: escalate at ${b.escalate_at}, block at ${b.block_at}. ${b.updated_by ? `Set by ${b.updated_by} ${relTime(b.ts)}.` : 'Defaults.'}`;
}

/** Render the Tools tab: tool cards, RBAC matrix and risk budget. */
export function renderTools() {
    clear($('tools-grid'), S.tools.length ? S.tools.map((t) => buildToolCard(t, S.role, S.audit)) : emptyState('No tools registered.'));
    setText('tools-count', `${S.tools.length} Tool${S.tools.length === 1 ? '' : 's'} Guarded`);
    clear($('rbac-table'), buildRbacMatrix(S.rbac, S.role));
    if (S.rbac) setText('rbac-sub', text(S.rbac.reason));
    renderBudget(isAdmin());
}

/** The risk-budget form: values (unless being edited), Admin-only controls and status. */
export function renderBudget(admin) {
    const editing = [$('budget-escalate'), $('budget-block')].includes(document.activeElement);
    if (S.budget && !editing) {
        $('budget-escalate').value = S.budget.escalate_at;
        $('budget-block').value = S.budget.block_at;
    }
    for (const id of ['budget-escalate', 'budget-block', 'budget-save']) $(id).disabled = !admin;
    setText('budget-status', `${budgetStatus(S.budget)}${admin ? '' : ` Changing it is Admin only; you are ${S.role}.`}`);
}

/** Fetch tools, RBAC and the risk budget, then render. */
export async function loadTools() {
    const [tools, rbac, budget] = await Promise.allSettled([api('GET', '/tools'), api('GET', '/rbac'), api('GET', '/policy/risk-budget')]);
    if (tools.status === 'fulfilled') S.tools = tools.value;
    if (rbac.status === 'fulfilled') S.rbac = rbac.value;
    if (budget.status === 'fulfilled') S.budget = budget.value;
    const failed = [tools, rbac, budget].find((r) => r.status === 'rejected');
    if (failed) reportError('Tools', failed.reason);
    renderTools();
    renderSimulateTools();
    renderMonitor();
}

export const LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

/** Save the risk budget (Admin). */
export async function saveBudget(e) {
    e.preventDefault();
    const body = { escalate_at: $('budget-escalate').value, block_at: $('budget-block').value };
    if (LEVELS.indexOf(body.escalate_at) > LEVELS.indexOf(body.block_at)) {
        setText('budget-status', 'Escalate at must not be above block at.');
        $('budget-escalate').focus();
        return;
    }
    try {
        S.budget = await api('PUT', '/policy/risk-budget', body);
        showToast('Risk budget saved', text(S.budget.reason), 'success');
    } catch (err) {
        showToast('Risk budget not saved', err.message, 'error');
    }
    renderTools();
}
