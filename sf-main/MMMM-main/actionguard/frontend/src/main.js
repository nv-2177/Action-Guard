/*
 * ActionGuard dashboard, served at /ui. ES modules in src/, one per tab or concern.
 * Every figure comes from the live API (relative paths, same origin). Nothing is invented: when there is
 * no data the page shows an empty state.
 * Security: server data (tool params, reasons, paths, emails) is attacker-controlled, so it is only ever
 * inserted as text: el()/svg() use textContent and createElement(NS), never HTML parsing.
 * Colour: only the palette tokens defined once in style.css (Tailwind names in HTML classes, rgb(var(--x))
 * in SVG). Badges are plain uppercase text, so colour is never the only signal.
 * CSP: no inline script or style. Dynamic styles are set through the CSSOM (node.style), which a
 * `style-src 'self'` policy allows, never through style attributes.
 *
 * Built with esbuild (npm run build:js) into app.min.js; index.html loads only that file.
 */
/** Startup: wires every control, then polls. Entry point bundled by esbuild into app.min.js. */
import { showToast } from './components.js';
import { forgetToken } from './api.js';
import { updateCountdowns } from './approvals.js';
import { loadContainment, loadHealth, recoverTask, resumeTask, triggerCanary } from './containment.js';
import { alertEvents, closePopover, fillTaskSelect, openPopover, refreshAll, setDisplayMode } from './data.js';
import { $, clear, setText } from './dom.js';
import { exportLedger, renderLedger } from './ledger.js';
import { PARAM_TEMPLATES, renderMonitor, renderSimulateTools, setLive, simulate, toggleSimForm } from './monitor.js';
import { ROLES, S } from './state.js';
import { onTabShown, setupTablist, showTab } from './tabs.js';
import { loadTools, saveBudget } from './tools.js';
import { LAB_SCENARIOS, buildScenarioButtons, buildTimeline, loadGraph, openTrail, runCustomScenario, runScenario, savePasscode } from './trail.js';

// ============================================================================================
// Startup
// ============================================================================================
/**
 * Act as a role and user id (sanitised as the server requires) and drop the old token.
 * @param {string} role One of ROLES (anything else is Operator).
 * @param {string} user The user id.
 */
export function setIdentity(role, user) {
    S.role = ROLES.includes(role) ? role : 'Operator';
    S.user = (user || '').trim().replace(/[^A-Za-z0-9_.@:-]/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 128) || 'dashboard-user';
    forgetToken();                                  // the next request signs in as the new role / user
    try { localStorage.setItem('actionguard.role', S.role); localStorage.setItem('actionguard.user', S.user); } catch { /* private mode */ }
    setText('avatar', S.role.slice(0, 2).toUpperCase());
}

/**
 * Listen for an event on an element by id.
 * @param {string} id The element id.
 * @param {string} event The event name.
 * @param {Function} handler The listener.
 */
export function on(id, event, handler) {
    $(id).addEventListener(event, handler);
}

/** Open the attack trail of the latest alert (or the trail tab when there is none). */
export function inspectLatestAlert() {
    const e = alertEvents().find((x) => x.task_id);
    if (e) openTrail(e.task_id, e.id); else showTab('trail');
}

function restoreIdentity() {
    let savedRole = 'Operator', savedUser = 'dashboard-user';
    try { savedRole = localStorage.getItem('actionguard.role') || savedRole; savedUser = localStorage.getItem('actionguard.user') || savedUser; } catch { /* ignore */ }
    setIdentity(savedRole, savedUser);
    $('role-select').value = S.role;
    $('user-input').value = S.user;
}

function setupTabs() {
    setupTablist($('main-tabs'));
    setupTablist($('trail-tabs'));
    const deepLink = (location.hash || '').slice(1);       // /ui#trail opens the Attack Trail tab
    if (/^[a-z]+$/.test(deepLink) && $(`t-${deepLink}`) && deepLink !== 'overview') showTab(deepLink);
}

function wireIdentity() {
    on('role-select', 'change', (e) => {
        setIdentity(e.target.value, S.user);
        showToast(`Acting as ${S.role}`, `Signed in as ${S.user} with a ${S.role} token.`);
        S.approvalsKey = null;
        refreshAll().then(() => onTabShown(S.activeTab));
    });
    on('user-input', 'change', (e) => { setIdentity(S.role, e.target.value); $('user-input').value = S.user; showToast('User id changed', `The next token is issued to ${S.user}.`); });
    on('mode-monitor-btn', 'click', () => setDisplayMode('monitor'));
    on('mode-enforce-btn', 'click', () => setDisplayMode('enforce'));
}

/** Whether a node lies outside the open alerts popover and its bell. */
const outsidePopover = (node) => !$('notif-popover').hidden && !$('notif-popover').contains(node) && node !== $('bell');

function onEscape(e) {
    if (e.key !== 'Escape') return;
    if (!$('notif-popover').hidden) closePopover();
    else if (!$('monitor-detail').hidden && $('monitor-detail').contains(document.activeElement)) $('detail-close').click();
}

function wirePopover() {
    on('bell', 'click', () => { if ($('notif-popover').hidden) openPopover(); else closePopover(); });
    on('alerts-inspect', 'click', () => { closePopover(false); inspectLatestAlert(); });
    document.addEventListener('click', (e) => { if (outsidePopover(e.target) && !$('bell').contains(e.target)) closePopover(false); });
    on('notif-popover', 'focusout', (e) => { if (e.relatedTarget && outsidePopover(e.relatedTarget)) closePopover(false); });
    document.addEventListener('keydown', onEscape);
}

function wireOverview() {
    on('inspect-latest-btn', 'click', inspectLatestAlert);
    on('kpi-pending-card', 'click', () => showTab('approvals'));
    on('kpi-recover-card', 'click', () => showTab('containment'));
    on('kpi-canary-card', 'click', () => showTab('containment'));
    on('view-live-feed', 'click', () => showTab('monitor'));
    on('open-ledger', 'click', () => showTab('ledger'));
}

function closeDetail() {
    $('monitor-detail').hidden = true;
    const b = (S.detailTrigger && S.detailTrigger.isConnected ? S.detailTrigger : null) || $('monitor-body').querySelector('button');
    S.detailTrigger = null;
    if (b) b.focus();
}

function wireMonitor() {
    on('monitor-filters', 'input', renderMonitor);
    on('monitor-filters', 'submit', (e) => e.preventDefault());
    on('live-stream-btn', 'click', () => setLive(!S.live));
    on('simulate-btn', 'click', () => toggleSimForm($('sim-form').hidden));
    on('sim-cancel', 'click', () => toggleSimForm(false));
    on('sim-form', 'submit', simulate);
    on('sim-tool', 'change', (e) => { $('sim-params').value = JSON.stringify(PARAM_TEMPLATES[e.target.value] || {}); });
    on('detail-close', 'click', closeDetail);
}

function wireTrail() {
    clear($('lab-buttons'), buildScenarioButtons(LAB_SCENARIOS, (id) => runScenario(id)));
    clear($('lab-timeline'), buildTimeline([], null));
    on('lab-form', 'submit', runCustomScenario);
    on('passcode-form', 'submit', savePasscode);
    on('trail-task', 'change', (e) => { if (!e.target.value) return; S.trailTask = e.target.value; S.selectedNode = null; loadGraph(); });
    on('to-containment', 'click', () => { if (S.trailTask) S.contTask = S.trailTask; fillTaskSelect($('cont-task'), S.contTask, null); showTab('containment'); });
}

function wireContainmentAndLedger() {
    on('cont-task', 'change', (e) => { S.contTask = e.target.value || null; clear($('recover-result')); loadContainment(); });
    on('recover-btn', 'click', recoverTask);
    on('resume-btn', 'click', resumeTask);
    on('canary-trigger-btn', 'click', triggerCanary);
    on('budget-form', 'submit', saveBudget);
    on('audit-search', 'input', renderLedger);
    on('export-btn', 'click', exportLedger);
}

function startPolling() {
    renderSimulateTools();
    setLive(true);
    loadTools();
    refreshAll();
    loadHealth();
    setInterval(refreshAll, 5000);
    setInterval(loadHealth, 60000);
    setInterval(updateCountdowns, 1000);
}

/** Startup: restore the identity, wire every control, then poll. */
export function init() {
    restoreIdentity();
    setupTabs();
    wireIdentity();
    wirePopover();
    wireOverview();
    wireMonitor();
    wireTrail();
    wireContainmentAndLedger();
    startPolling();
}

if (typeof window !== 'undefined' && window.document) {
    document.addEventListener('DOMContentLoaded', init);
}

// Every builder, for tests/frontend_xss_check.js (Node imports this module; the browser bundle ignores it).
export * from './api.js';
export * from './approvals.js';
export * from './components.js';
export * from './containment.js';
export * from './data.js';
export * from './day.js';
export * from './dom.js';
export * from './ledger.js';
export * from './monitor.js';
export * from './overview.js';
export * from './palette.js';
export * from './state.js';
export * from './tabs.js';
export * from './tools.js';
export * from './trail.js';
