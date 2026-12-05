/** Shared state, error toasts and live-region announcements. */
import { showToast } from './components.js';
import { $, text, truncate } from './dom.js';

// ============================================================================================
// Shared state
// ============================================================================================
export const AUDIT_LIMIT = 500;
export const S = {
    role: 'Operator', user: 'dashboard-user', displayMode: 'enforce',
    audit: [], stats: null, statsOk: false, containment: [], approvals: [], tools: [], verify: null, canaries: null,
    tasks: [], trailTask: null, dayView: false, graph: null, intent: null, selectedNode: null,
    day: null, daySelected: null, contTask: null,
    contCtx: { checkpoints: [], graph: null }, cont: {}, recoverResults: {}, rbac: null, budget: null,
    seen: new Set(), seeded: false, alertsSeenAt: Date.now() / 1000, approvalsKey: null,
    lab: null, replaying: false, lastError: '', live: true, liveTimer: null, activeTab: 'overview', pendingFocus: null,
};
export const ROLES = ['Admin', 'Operator', 'Analyst', 'Auditor'];
export const CAN_RUN = new Set(['Admin', 'Operator', 'Analyst']);
/** Whether the dashboard is acting as Admin. */
export const isAdmin = () => S.role === 'Admin';

// ============================================================================================
// Errors and live regions
// ============================================================================================
/** Toast an error once, not on every poll while it persists. */
export function reportError(context, err) {
    const msg = `${context}: ${err.message}`;
    if (msg !== S.lastError) showToast(context, err.message, 'error');
    S.lastError = msg;
}

/** New BLOCK / CONTAIN events since the last poll go to the assertive live region (not the initial backlog). */
export function announceNewDecisions(events) {
    const fresh = events.filter((e) => e.id && !S.seen.has(e.id));
    fresh.forEach((e) => S.seen.add(e.id));
    if (!S.seeded) { S.seeded = true; return; }
    const serious = fresh.filter((e) => e.decision === 'BLOCK' || e.decision === 'CONTAIN');
    if (!serious.length) return;
    const first = serious[0];
    const more = serious.length > 1 ? ` and ${serious.length - 1} more` : '';
    $('decision-announcer').textContent =
        `${first.decision}: ${text(first.tool)} by ${text(first.agent_id)} was stopped. ${truncate(first.reason, 160)}${more}`;
}
