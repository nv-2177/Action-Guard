/** Tab 7: the tamper-evident audit ledger. */
import { chip, decisionBadge, emptyState, showToast } from './components.js';
import { api } from './api.js';
import { $, clear, el, fmtUTC, setText, targetOf, text, truncate } from './dom.js';
import { matchesSearch } from './monitor.js';
import { TONE } from './palette.js';
import { S, reportError } from './state.js';

// ============================================================================================
// 7. Audit ledger (hash chain from GET /audit/verify): role / user on every decision
// ============================================================================================
/** The ledger events matching the search box. */
export function ledgerRows() {
    const q = $('audit-search').value.trim().toLowerCase();
    return S.audit.filter((e) => matchesSearch(e, q));
}

/** A shortened hash with the full value in its title. */
export function hashChip(e, verify) {
    if (!e.chain_hash) return chip('neutral', 'UNSEALED', 'rounded px-2');
    const short = e.chain_hash.slice(0, 8);
    if (verify && !verify.valid && verify.first_invalid === e.id) return chip('danger', `BROKEN ${short}`, 'rounded px-2 font-mono');
    if (verify && verify.valid) return chip('ok', `OK ${short}`, 'rounded px-2 font-mono');
    return chip('neutral', short, 'rounded px-2 font-mono');
}

/** One ledger table row. */
export function buildLedgerRow(e, verify) {
    return el('tr', { class: 'hover:bg-slate-50' },
        el('td', { class: 'py-3 px-3 font-mono text-xs font-semibold text-ink whitespace-nowrap', text: text(e.id) }),
        el('td', { class: 'py-3 px-3 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtUTC(e.ts) }),
        el('td', { class: 'py-3 px-3 whitespace-nowrap' }, chip('neutral', text(e.role), 'rounded px-2'),
            el('span', { class: 'block font-mono text-[11px] text-slate-700 mt-0.5', text: text(e.user_id) })),
        el('td', { class: 'py-3 px-3 font-mono text-[11px] text-slate-700' }, el('span', { class: 'block truncate max-w-[8rem]', title: text(e.agent_id), text: text(e.agent_id) })),
        el('td', { class: 'py-3 px-3 font-mono text-xs text-brand whitespace-nowrap', text: text(e.tool) }),
        el('td', { class: 'py-3 px-3 font-mono text-xs text-slate-700' }, el('span', { class: 'block truncate max-w-[10rem]', title: text(targetOf(e.params)), text: text(targetOf(e.params)) })),
        el('td', { class: 'py-3 px-3 whitespace-nowrap' }, decisionBadge(e.decision)),
        el('td', { class: 'py-3 px-3 text-slate-600' }, el('span', { class: 'block truncate max-w-[9rem]', title: truncate(e.reason, 600), text: text(e.reason) })),
        el('td', { class: 'py-3 px-3 whitespace-nowrap', title: text(e.chain_hash) }, hashChip(e, verify)));
}

/** Render the ledger table and its count. */
export function renderLedger() {
    const rows = ledgerRows().slice(0, 300);
    clear($('ledger-body'), rows.length ? rows.map((e) => buildLedgerRow(e, S.verify))
        : el('tr', {}, el('td', { colspan: 9 }, emptyState(S.audit.length ? 'No events match this search.' : 'The ledger is empty.'))));
}

/** The chain-verification status as {tone, label}. */
export function verifyBadge(v) {
    if (!v) return { tone: 'neutral', label: 'VERIFYING' };
    return v.valid
        ? { tone: 'ok', label: `CHAIN VALID: ${v.count} events, head ${text(v.head_hash).slice(0, 12)}` }
        : { tone: 'danger', label: `CHAIN BROKEN at ${text(v.first_invalid)}` };
}

/** Render the chain-verification result. */
export function renderVerify() {
    const b = verifyBadge(S.verify);
    const node = $('ledger-verify');
    node.setAttribute('class', `inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border ${TONE[b.tone]}`);
    node.textContent = b.label;
    setText('ledger-sub', S.verify ? text(S.verify.reason) : 'SHA-256 hash-chained ledger of every tool request and firewall verdict.');
}

/** Fetch GET /audit/verify and render it. */
export async function loadVerify() {
    try {
        S.verify = await api('GET', '/audit/verify');
    } catch (err) {
        S.verify = null;
        reportError('Ledger verification', err);
    }
    renderVerify();
    renderLedger();
}

/** Download the filtered ledger and its verification as JSON. */
export function exportLedger() {
    const payload = {
        exported_at: new Date().toISOString(), exported_by: { role: S.role, user: S.user },
        search: $('audit-search').value, verification: S.verify, events: ledgerRows(),
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
    const a = el('a', { href: url, download: `actionguard-ledger-${Date.now()}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Audit ledger exported', `${payload.events.length} event(s) plus the verification result, as JSON.`, 'success');
}
