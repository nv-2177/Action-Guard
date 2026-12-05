/** Shared UI components: badges, empty states, cards, tables and the toast. Text only, never HTML. */
import { $, el, setText } from './dom.js';
import { DECISION_TONE, INTENT_TONE, RISK_TONE, TONE, has } from './palette.js';

// ============================================================================================
// Badges: plain uppercase text, so colour is never the only signal
// ============================================================================================
/**
 * A pill with a palette tone.
 * @param {string} tone A TONE key (unknown keys are neutral).
 * @param {string} label The text.
 * @param {string} [shape] Rounding and padding classes.
 * @returns {HTMLElement} The span.
 */
export function chip(tone, label, shape = 'rounded-full px-2.5') {
    return el('span', { class: `inline-flex items-center ${shape} py-0.5 text-[11px] font-semibold border whitespace-nowrap ${TONE[tone] || TONE.neutral}`, text: label });
}

/**
 * A chip whose tone is looked up in a tone map (neutral for unknown keys).
 * @param {object} map Key to TONE key.
 * @param {string} key The value to look up.
 * @param {string} label The text.
 * @param {string} [shape] Rounding and padding classes.
 * @returns {HTMLElement} The span.
 */
export function mappedChip(map, key, label, shape) {
    return chip(has(map, key) ? map[key] : 'neutral', label, shape);
}

/**
 * A guard decision (ALLOW, ESCALATE, BLOCK, CONTAIN, RECOVER).
 * @param {string} decision The decision.
 * @returns {HTMLElement} The badge.
 */
export function decisionBadge(decision) {
    const d = String(decision || 'UNKNOWN').toUpperCase();
    return mappedChip(DECISION_TONE, d, d);
}

/**
 * A risk level, with the score when there is one.
 * @param {string} level LOW, MEDIUM, HIGH or CRITICAL.
 * @param {number} [score] The 0-100 score.
 * @returns {HTMLElement} The badge.
 */
export function riskBadge(level, score) {
    const l = String(level || 'LOW').toUpperCase();
    const label = score === undefined || score === null ? l : `${l} ${Math.round(Number(score))}`;
    return mappedChip(RISK_TONE, l, label, 'rounded px-2');
}

/**
 * The intent check result (null when the guard stopped the call before the intent check).
 * @param {?string} intent MATCH, DRIFT or VIOLATION.
 * @returns {HTMLElement} The badge.
 */
export function intentBadge(intent) {
    return intent ? mappedChip(INTENT_TONE, intent, String(intent).toUpperCase(), 'rounded px-2')
        : chip('neutral', 'NOT EVALUATED', 'rounded px-2');
}

/**
 * An agent status: RUNNING is ok, anything else danger.
 * @param {string} status The status.
 * @returns {HTMLElement} The badge.
 */
export const statusChip = (status) => chip(String(status).toUpperCase() === 'RUNNING' ? 'ok' : 'danger', String(status || 'UNKNOWN').toUpperCase());

// ============================================================================================
// Containers
// ============================================================================================
/**
 * The placeholder shown when a list or panel has no data.
 * @param {string} message What is missing.
 * @param {string} [tag] The element (li inside lists).
 * @returns {HTMLElement} The element.
 */
export function emptyState(message, tag = 'p') {
    return el(tag, { class: 'py-6 px-4 text-center text-xs text-slate-600', text: message });
}

/**
 * A toned result card announced to screen readers.
 * @param {string} tone A TONE key.
 * @param {...*} children The content.
 * @returns {HTMLElement} The div.
 */
export function card(tone, ...children) {
    return el('div', { class: `p-3 rounded-lg border text-xs ${TONE[tone] || TONE.neutral}`, role: 'status' }, ...children);
}

/**
 * A data table with a header row of column scopes.
 * @param {string[]} headers The column titles.
 * @param {HTMLElement[]} rows The body rows.
 * @param {{table?: string, head?: string, th?: string}} [cls] Class overrides.
 * @returns {HTMLElement} The table.
 */
export function table(headers, rows, cls = {}) {
    const th = cls.th || 'py-1.5 pr-3 font-semibold';
    return el('table', { class: cls.table || 'w-full text-left text-xs' },
        el('thead', {}, el('tr', cls.head === undefined ? { class: 'text-[11px] text-slate-600 uppercase' } : (cls.head ? { class: cls.head } : {}),
            headers.map((h) => el('th', { scope: 'col', class: th, text: h })))),
        el('tbody', {}, rows));
}

// ============================================================================================
// Toast
// ============================================================================================
export const TOAST_DOT = { error: 'bg-danger', warn: 'bg-caution', success: 'bg-ok' };
export const toast = { timer: undefined };

/**
 * Show the toast banner (errors stay 8 s, others 4 s).
 * @param {string} title The heading.
 * @param {string} msg The message.
 * @param {'success'|'warn'|'error'} [kind] The tone.
 */
export function showToast(title, msg, kind = 'success') {
    setText('toast-title', title);
    setText('toast-msg', msg);
    $('toast-indicator').setAttribute('class', `w-2.5 h-2.5 rounded-full shrink-0 ${TOAST_DOT[kind] || TOAST_DOT.success}`);
    $('toast-banner').hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { $('toast-banner').hidden = true; }, kind === 'error' ? 8000 : 4000);
}
