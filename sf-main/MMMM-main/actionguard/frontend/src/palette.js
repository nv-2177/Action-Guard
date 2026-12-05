/** One palette: tone maps, SVG paints and button classes (the badges built from it are in components.js). */

// ============================================================================================
// Palette. Status colours only: danger = BLOCK/CRITICAL, high = CONTAIN/HIGH/tainted,
// caution = ESCALATE/MEDIUM/pending, ok = ALLOW/LOW/verified/recovered. Brand = links and neutral series.
// ============================================================================================
/** An SVG paint from a palette token (style.css), e.g. paint('ok') -> 'rgb(var(--ok))'. */
export const paint = (token, alpha) => (alpha === undefined ? `rgb(var(--${token}))` : `rgb(var(--${token}) / ${alpha})`);

export const TONE = {
    ok: 'bg-ok-tint text-ok-text border-ok-line',
    danger: 'bg-danger-tint text-danger-text border-danger-line',
    high: 'bg-high-tint text-high-text border-high-line',
    caution: 'bg-caution-tint text-caution-text border-caution-line',
    brand: 'bg-brand-tint text-brand border-brand-line',
    neutral: 'bg-slate-100 text-slate-700 border-slate-200',
};
export const DECISION_TONE = { ALLOW: 'ok', ESCALATE: 'caution', BLOCK: 'danger', CONTAIN: 'high', RECOVER: 'ok' };
export const RISK_TONE = { CRITICAL: 'danger', HIGH: 'high', MEDIUM: 'caution', LOW: 'ok' };
export const INTENT_TONE = { MATCH: 'ok', DRIFT: 'caution', VIOLATION: 'danger' };
export const RESPONSE_TONE = { LOG: 'ok', ESCALATE: 'caution', CONTAIN: 'high', CONTAIN_ALERT: 'danger' };
export const RESPONSE_LABEL = { LOG: 'LOG', ESCALATE: 'ESCALATE', CONTAIN: 'CONTAIN', CONTAIN_ALERT: 'CONTAIN + ALERT' };
export const RISK_TEXT = { CRITICAL: 'text-danger-text', HIGH: 'text-high-text', MEDIUM: 'text-caution-text', LOW: 'text-ok-text' };
/** Whether an object has its own key. */
export const has = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);
/** The TONE classes for a key of a tone map (neutral when unknown). */
export const toneOf = (map, key) => TONE[has(map, key) ? map[key] : 'neutral'];

export const BTN_PRIMARY = 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-ink text-white hover:bg-brand disabled:opacity-60 disabled:cursor-not-allowed';
export const BTN_SECONDARY = 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-white text-brand border border-brand-line hover:bg-brand-tint disabled:opacity-60 disabled:cursor-not-allowed';
export const LINK_BTN = 'text-left text-brand hover:underline break-all';
export const H4 = 'text-[11px] font-semibold text-slate-600 uppercase mb-1.5';
