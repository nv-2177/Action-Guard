/** Tab 5: Human-in-the-loop approvals. */
import { chip, riskBadge, showToast } from './components.js';
import { api } from './api.js';
import { refreshAll } from './data.js';
import { $, actionOf, clear, el, parseJSON, setText, targetOf, text, truncate } from './dom.js';
import { S } from './state.js';

// ============================================================================================
// 5. Approvals
// ============================================================================================
/** Time left before an approval expires, as text. */
export function countdownText(expiresAt) {
    const left = Math.round(expiresAt - Date.now() / 1000);
    if (left <= 0) return 'Expired';
    return `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
}

/** Refresh every approval countdown on the page (runs each second). */
export function updateCountdowns() {
    document.querySelectorAll('[data-expires]').forEach((node) => { node.textContent = countdownText(Number(node.getAttribute('data-expires'))); });
}

/** One label/value row of an approval card. */
export function approvalRow(label, value, valueCls) {
    return el('div', { class: 'flex justify-between gap-3 py-1.5 border-b border-slate-100' },
        el('span', { class: 'text-slate-600 shrink-0', text: label }), el('span', { class: `text-right break-all ${valueCls}`, text: value }));
}

export const DECIDE_ERROR_TITLE = { 403: 'Not allowed', 409: 'Too late', 422: 'Invalid' };

/** Approve or reject one request with the typed reason; errors stay on the card. */
async function decideApproval(a, form, approve, btn) {
    const { reason, error } = form;
    error.textContent = '';
    if (!reason.value.trim()) { error.textContent = 'A reason is required.'; reason.focus(); return; }
    btn.disabled = true;
    try {
        const r = await api('POST', `/approvals/${encodeURIComponent(a.id)}`, { approve, reason: reason.value.trim() });
        showToast(approve ? 'Action approved' : 'Action rejected and blocked', `${text(r.status)}: ${truncate(r.reason, 140)}`, approve ? 'success' : 'warn');
        S.approvalsKey = null;
        await refreshAll();
    } catch (err) {
        const title = DECIDE_ERROR_TITLE[err.status] || 'Failed';
        error.textContent = `${title}: ${err.message}`;
        showToast(title, err.message, 'error');
        btn.disabled = false;
    }
}

function approvalHeader(a, params) {
    return el('div', { class: 'flex items-start justify-between gap-3' },
        el('div', { class: 'min-w-0' },
            el('div', { class: 'flex items-center gap-2 flex-wrap' },
                chip('caution', 'PENDING', 'rounded px-2'),
                el('span', { class: 'font-mono text-xs font-semibold text-brand break-all', text: text(a.id) }),
                el('span', { class: 'text-xs text-slate-600', 'data-expires': String(a.expires_at), text: countdownText(a.expires_at) })),
            el('h2', { class: 'text-sm font-bold text-ink mt-1 break-all', text: `Tool call: ${actionOf(a.tool, params)}` })),
        riskBadge(a.risk_level));
}

function approvalFacts(a, params, ev) {
    return el('div', { class: 'mt-4 space-y-2.5 text-xs' },
        approvalRow('Requesting AI Agent', text(ev.agent_id), 'font-mono font-semibold text-slate-800'),
        approvalRow('Requested by', `${text(ev.user_id)} (${text(ev.role)})`, 'font-mono text-slate-800'),
        approvalRow('Target Resource', text(targetOf(params)), 'font-mono text-slate-800'),
        approvalRow('Parameters', truncate(params, 160), 'font-mono text-slate-800'),
        approvalRow('Task', text(a.task_id), 'font-mono text-slate-800'),
        el('div', { class: 'bg-caution-tint border border-caution-line rounded-lg p-3 text-slate-800 mt-2 break-words' },
            el('span', { class: 'font-semibold text-caution-text', text: 'Escalation reason: ' }), truncate(a.event_reason, 400)));
}

/** The id of an approval's reason field (its label points at it). */
export const reasonIdOf = (a) => `apr-reason-${a.id}`;

function approvalForm(a) {
    const errId = `apr-err-${a.id}`;
    const error = el('p', { class: 'text-xs text-danger-text', id: errId, role: 'alert' });
    const reason = el('textarea', { id: reasonIdOf(a), rows: 2, required: true, 'aria-describedby': errId,
        class: 'w-full text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-slate-800' });
    return { reason, error };
}

function approvalButtons(a, form) {
    return el('div', { class: 'pt-2 flex items-center gap-3' },
        el('button', { type: 'button', class: 'flex-1 py-2 px-3 rounded-lg text-xs font-semibold bg-ok text-white hover:bg-ink',
            'aria-label': `Approve ${text(a.tool)} request ${text(a.id)}`, onclick: (e) => decideApproval(a, form, true, e.currentTarget), text: 'Approve and execute' }),
        el('button', { type: 'button', class: 'flex-1 py-2 px-3 rounded-lg text-xs font-semibold bg-white text-danger-text border border-danger-line hover:bg-danger-tint',
            'aria-label': `Reject ${text(a.tool)} request ${text(a.id)}`, onclick: (e) => decideApproval(a, form, false, e.currentTarget), text: 'Reject and block' }));
}

/**
 * One pending approval: the call, who asked, why it escalated, and approve/reject with a required reason.
 * @param {object} a The approval.
 * @param {Map<string, object>} [eventsById] Audit events by id (for the requesting agent and user).
 * @returns {HTMLElement} The card.
 */
export function buildApprovalCard(a, eventsById = new Map()) {
    const params = parseJSON(a.params, {});
    const form = approvalForm(a);
    const reasonId = reasonIdOf(a);
    return el('article', { class: 'bg-white rounded-xl border border-slate-200 p-5 flex flex-col justify-between space-y-4', 'aria-label': `Approval request ${a.id}` },
        el('div', {}, approvalHeader(a, params), approvalFacts(a, params, eventsById.get(a.event_id) || {})),
        el('div', { class: 'space-y-1' },
            el('label', { for: reasonId, class: 'block text-[11px] font-medium text-slate-600', text: 'Reason for your decision (required)' }), form.reason, form.error),
        approvalButtons(a, form));
}

/** Render the Approvals tab; cards are rebuilt only when the pending set changes (typed reasons survive polls). */
export function renderApprovals(force) {
    setText('approval-header-count', String(S.approvals.length));
    const key = S.approvals.map((a) => a.id).join(',');
    if (!force && key === S.approvalsKey) { updateCountdowns(); return; }   // keep typed reasons intact
    S.approvalsKey = key;
    const byId = new Map(S.audit.map((e) => [e.id, e]));
    clear($('approvals-grid'), S.approvals.length ? S.approvals.map((a) => buildApprovalCard(a, byId))
        : el('div', { class: 'col-span-full bg-white rounded-xl border border-slate-200 p-10 text-center' },
            el('h2', { class: 'text-sm font-bold text-ink', text: 'No pending approvals' }),
            el('p', { class: 'text-xs text-slate-600 mt-1', text: 'ESCALATE decisions wait here for 5 minutes. None are waiting right now.' })));
}
