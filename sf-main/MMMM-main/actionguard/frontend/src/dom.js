/** DOM helpers: el(), svg() and text helpers (safe by construction: textContent only). */

// ============================================================================================
// DOM helpers (safe by construction)
// ============================================================================================
export const SVG_NS = 'http://www.w3.org/2000/svg';
export const FONT_SANS = 'system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif';   // system fonts: no font CDN
export const FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

/** How each special attribute key is applied; anything else becomes a plain attribute. */
export const ATTR_SETTERS = {
    text: (node, value) => { node.textContent = String(value); },
    class: (node, value) => node.setAttribute('class', value),
    style: (node, value) => { node.style.cssText = String(value); },      // CSSOM: allowed by the CSP
};

function applyAttr(node, key, value, isSvg) {
    if (Object.prototype.hasOwnProperty.call(ATTR_SETTERS, key)) ATTR_SETTERS[key](node, value);
    else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
    else if (!isSvg && key === 'value') node.value = String(value);
    else node.setAttribute(key, value === true ? '' : String(value));
}

/**
 * Set attributes, text, styles and listeners on a node (undefined, null and false are skipped).
 * @param {Element} node The element.
 * @param {object} attrs The attributes.
 * @param {boolean} isSvg Whether `value` is a plain attribute (SVG) rather than a property.
 */
export function applyAttrs(node, attrs, isSvg) {
    for (const [key, value] of Object.entries(attrs || {})) {
        if (value === undefined || value === null || value === false) continue;
        applyAttr(node, key, value, isSvg);
    }
}

/** Append children (nested arrays flattened; primitives become text nodes). */
export function appendKids(node, children) {
    for (const child of children.flat(Infinity)) {
        if (child === undefined || child === null || child === false) continue;
        node.append(typeof child === 'object' ? child : document.createTextNode(String(child)));
    }
    return node;
}

/** Create an HTML element with attributes and children (text only, never HTML). */
export function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    applyAttrs(node, attrs, false);
    return appendKids(node, children);
}

/** Create an SVG element with attributes and children. */
export function svg(tag, attrs = {}, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    applyAttrs(node, attrs, true);
    return appendKids(node, children);
}

export const $ = (id) => document.getElementById(id);
/** Replace a node's children. */
export const clear = (node, ...kids) => { node.replaceChildren(...kids.flat(Infinity).filter(Boolean)); return node; };
/** Set an element's text by id. */
export const setText = (id, value) => { $(id).textContent = value; };

/** Any value as display text: objects as JSON, null/undefined/empty as a dash. */
export function text(value) {
    if (value === undefined || value === null || value === '') return '-';
    return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

/** Text of a value, cut to n characters with "...". */
export function truncate(value, n) {
    const s = text(value);
    return s.length > n ? `${s.slice(0, n - 3)}...` : s;
}

/** Parse JSON text (objects pass through; invalid text gives the fallback). */
export function parseJSON(value, fallback) {
    if (value && typeof value === 'object') return value;
    try { return JSON.parse(value); } catch { return fallback; }
}

/** The target of a tool call: path, URL, recipient or pruned event. */
export function targetOf(params) {
    const p = parseJSON(params, {}) || {};
    return p.path || p.url || p.to || p.pruned_event || '';
}

/** 'read_file("docs/x.pdf")': the tool plus its main parameter. */
export function actionOf(tool, params) {
    const t = targetOf(params);
    return t ? `${text(tool)}("${truncate(t, 48)}")` : `${text(tool)}()`;
}

/** A timestamp as a local time of day. */
export const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString() : '-');
/** A timestamp as a local date and time. */
export const fmtDateTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '-');
/** A timestamp as UTC "YYYY-MM-DD HH:MM:SS". */
export const fmtUTC = (ts) => (ts ? new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19) : '-');
/** Milliseconds as text. */
export const fmtMs = (v) => (v === null || v === undefined ? '-' : `${Number(v).toFixed(1)}ms`);
/** n as a percentage of total. */
export const pct = (n, total) => (total ? `${((100 * n) / total).toFixed(1)}%` : '0%');

/** A timestamp relative to now ("5 min ago"). */
export function relTime(ts, now = Date.now() / 1000) {
    if (!ts) return '-';
    const s = Math.max(0, Math.round(now - ts));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
}

/**
 * Make an SVG node act as a button (click, Enter or Space).
 * @param {Element} node The node (role=button, tabindex=0).
 * @param {Function} onActivate The action.
 * @returns {Element} The node.
 */
export function asButton(node, onActivate) {
    node.addEventListener('click', onActivate);
    node.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onActivate(); } });
    return node;
}
