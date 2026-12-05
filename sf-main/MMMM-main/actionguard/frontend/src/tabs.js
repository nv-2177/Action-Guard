/** WAI-ARIA tabs: roving tabindex, arrow keys, Home/End; #tab deep links. */
import { $ } from './dom.js';
import { renderApprovals } from './approvals.js';
import { loadContainment } from './containment.js';
import { loadVerify, renderLedger } from './ledger.js';
import { S } from './state.js';
import { loadTools } from './tools.js';
import { loadTrail } from './trail.js';

// ============================================================================================
// Tabs (WAI-ARIA tabs pattern: roving tabindex, arrow keys, Home/End). Each tablist names its own
// selected / unselected classes in data-on / data-off.
// ============================================================================================
/** The class names listed in a tablist data attribute. */
export const classList = (list, attr) => (list.getAttribute(attr) || '').split(/\s+/).filter(Boolean);

/** Select a tab and show its panel (roving tabindex). */
export function markTab(tab) {
    const list = tab.closest('[role="tablist"]');
    const on = classList(list, 'data-on'), off = classList(list, 'data-off');
    for (const t of list.querySelectorAll('[role="tab"]')) {
        const sel = t === tab;
        t.setAttribute('aria-selected', String(sel));
        t.tabIndex = sel ? 0 : -1;
        t.classList.remove(...(sel ? off : on));
        t.classList.add(...(sel ? on : off));
        $(t.getAttribute('aria-controls')).hidden = !sel;
    }
}

/** Select a tab, update the URL hash and load its data. */
export function activateTab(tab, { focus = false } = {}) {
    markTab(tab);
    if (focus) tab.focus();
    const list = tab.closest('[role="tablist"]');
    if (list.id === 'main-tabs') {
        S.activeTab = tab.id.replace(/^t-/, '');
        try { history.replaceState(null, '', `#${S.activeTab}`); } catch { /* file:// or sandboxed */ }
        onTabShown(S.activeTab);
    } else if (list.id === 'trail-tabs') {
        S.dayView = tab.id === 'tt-day';
        loadTrail();
    }
}

/** Wire a tablist: click, arrow keys, Home and End. */
export function setupTablist(list) {
    const tabs = () => Array.from(list.querySelectorAll('[role="tab"]'));
    list.addEventListener('click', (e) => { const t = e.target.closest('[role="tab"]'); if (t) activateTab(t); });
    list.addEventListener('keydown', (e) => {
        const all = tabs();
        const i = all.indexOf(document.activeElement);
        if (i < 0) return;
        const next = { ArrowRight: (i + 1) % all.length, ArrowLeft: (i - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
        if (next === undefined) return;
        e.preventDefault();
        activateTab(all[next], { focus: true });
    });
}

/** Show a main tab by name. */
export const showTab = (name) => activateTab($(`t-${name}`));

/** Load what a tab needs when it is shown. */
export function onTabShown(name) {
    if (name === 'trail') { const focusId = S.pendingFocus; S.pendingFocus = null; loadTrail(focusId); }
    if (name === 'containment') loadContainment();
    if (name === 'tools') loadTools();
    if (name === 'ledger') { renderLedger(); loadVerify(); }
    if (name === 'approvals') renderApprovals(true);
}
