/** Tab 3a: Attack Trail for one task, and the Attack Lab. */
import { chip, decisionBadge, emptyState, intentBadge, showToast } from './components.js';
import { api, forgetToken, PASSCODE_STORE } from './api.js';
import { fillTaskSelect, refreshAll } from './data.js';
import { loadDay } from './day.js';
import { $, FONT_MONO, FONT_SANS, actionOf, asButton, clear, el, fmtDateTime, fmtTime, setText, svg, text, truncate } from './dom.js';
import { buildWhyPanel } from './monitor.js';
import { BTN_SECONDARY, H4, LINK_BTN, RISK_TEXT, TONE, has, paint } from './palette.js';
import { CAN_RUN, S } from './state.js';
import { markTab, showTab } from './tabs.js';

// ============================================================================================
// 3a. Attack Trail, Separate Instruction Tracking: one task's provenance, left to right by time
// ============================================================================================
export const NODE_STYLE = {   // palette tokens; the step-number text uses the *-text shade (>= 4.5:1 on the tint)
    trusted: { fill: 'ok-tint', stroke: 'ok', badge: 'ok-text' },
    tainted: { fill: 'high-tint', stroke: 'high', badge: 'high-text' },
    escalated: { fill: 'caution-tint', stroke: 'caution', badge: 'caution-text' },
    contained: { fill: 'high-tint', stroke: 'high', badge: 'high-text' },
    blocked: { fill: 'danger-tint', stroke: 'danger', badge: 'danger-text' },
};
export const CLASS_TONE = { trusted: 'ok', tainted: 'high', escalated: 'caution', contained: 'high', blocked: 'danger' };
export const CLASS_BOX = { trusted: 'bg-ok-tint border-ok-line', tainted: 'bg-high-tint border-high-line', escalated: 'bg-caution-tint border-caution-line',
    contained: 'bg-high-tint border-high-line', blocked: 'bg-danger-tint border-danger-line' };
export const CLASS_TEXT = { trusted: 'text-ok-text', tainted: 'text-high-text', escalated: 'text-caution-text', contained: 'text-high-text', blocked: 'text-danger-text' };

/** prompt / clean = trusted; tainted = tainted; ESCALATE = escalated; CONTAIN = contained; BLOCK = blocked. */
export function nodeClass(n) {
    if (n.type === 'tool_call') {
        if (n.decision === 'BLOCK') return 'blocked';
        if (n.decision === 'CONTAIN') return 'contained';
        if (n.decision === 'ESCALATE') return 'escalated';
    }
    if (n.type === 'prompt') return 'trusted';
    return n.tainted ? 'tainted' : 'trusted';
}
/** Whether an event or node was blocked or contained. */
export const isStopped = (n) => n.decision === 'BLOCK' || n.decision === 'CONTAIN';

/** A node type in words (tool calls include their decision). */
export function nodeSub(n) {
    if (n.type === 'prompt') return 'USER PROMPT';
    if (n.type === 'document') return n.tainted ? 'DOCUMENT, TAINTED' : 'DOCUMENT';
    if (n.type === 'tool_call') return `TOOL CALL, ${text(n.decision)}`;
    return String(n.type || 'node').toUpperCase();
}

/** {node id: [rule, ...]} for every step of every detected chain. */
export function chainIndex(chains) {
    const idx = {};
    for (const c of chains || []) for (const s of c.steps || []) (idx[s] = idx[s] || []).push(text(c.rule));
    return idx;
}

/** Provenance nodes in time order. */
export const orderedNodes = (graph) => [...graph.nodes].sort((a, b) => (a.ts || 0) - (b.ts || 0) || String(a.id).localeCompare(String(b.id)));
export const SPACING = 150, R = 27;

/** Lay a task graph out left to right by time. */
export function layoutTrail(graph) {
    const nodes = orderedNodes(graph);
    const width = Math.max(820, 150 + (nodes.length - 1) * SPACING);
    const pos = {}, step = {};
    nodes.forEach((n, i) => {
        const y = nodes.length <= 3 ? 165 : (i % 2 === 0 ? 115 : 225);
        pos[n.id] = { x: 75 + i * SPACING, y };
        step[n.id] = i + 1;
    });
    const edges = graph.edges.filter((e) => pos[e.from_id] && pos[e.to_id] && e.from_id !== e.to_id);
    return { nodes, pos, step, edges, width, height: 340, box: fitBox(nodes, pos, edges) };
}

/** The viewBox that just contains every node (ring, label pill) and every edge arc, plus a margin. */
export function fitBox(nodes, pos, edges) {
    if (!nodes.length) return { x: 0, y: 0, w: 820, h: 340 };
    const xs = nodes.map((n) => pos[n.id].x), ys = nodes.map((n) => pos[n.id].y);
    const arcs = edges.map((e) => edgeControl(pos[e.from_id], pos[e.to_id]).y);
    const M = 10;
    const x = Math.min(...xs) - 70 - M, y = Math.min(...ys.map((v) => v - 40), ...arcs) - M;
    return { x, y, w: Math.max(...xs) + 70 + M - x, h: Math.max(...ys) + 74 + M - y };
}

/** The control point of a curved edge. */
export function edgeControl(a, b) {
    const span = Math.abs(b.x - a.x) / SPACING;
    return span > 1.01 ? { x: (a.x + b.x) / 2, y: Math.max(12, Math.min(a.y, b.y) - 30 - 18 * span) } : { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
}

/** The SVG path of an edge between two nodes. */
export function edgePath(a, b, r = R) {
    const c = edgeControl(a, b);
    const unit = (p, q) => { const dx = q.x - p.x, dy = q.y - p.y, len = Math.hypot(dx, dy) || 1; return { x: dx / len, y: dy / len }; };
    const u1 = unit(a, c), u2 = unit(b, c);
    const s = { x: a.x + u1.x * r, y: a.y + u1.y * r }, t = { x: b.x + u2.x * (r + 4), y: b.y + u2.y * (r + 4) };
    return `M${s.x.toFixed(1)},${s.y.toFixed(1)} Q${c.x.toFixed(1)},${c.y.toFixed(1)} ${t.x.toFixed(1)},${t.y.toFixed(1)}`;
}

/** The accessible name of a graph node. */
export function nodeAccessibleName(n, stepNo, rules) {
    return `Step ${stepNo}: ${nodeSub(n).toLowerCase()}, ${text(n.label)}${n.tainted ? ', tainted' : ''}${rules && rules.length ? `, attack chain step (${rules.join('; ')})` : ''}`;
}

/** SVG arrowhead markers, one per palette token. */
export function arrowMarkers(tokens) {
    return tokens.map((token) => svg('marker', { id: `arrow-${token}`, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' },
        svg('path', { d: 'M 0 1 L 10 5 L 0 9 z', style: `fill:${paint(token)}` })));
}

/** The nodes and edges drawn: all of them, or the first `reveal` nodes in time order (replay). */
export function revealed(all, reveal) {
    if (typeof reveal !== 'number') return { nodes: all.nodes, edges: all.edges };
    const shown = new Set(all.nodes.slice(0, reveal).map((n) => n.id));
    return { nodes: all.nodes.filter((n) => shown.has(n.id)), edges: all.edges.filter((e) => shown.has(e.from_id) && shown.has(e.to_id)) };
}

/** The graph's CSS size: legible on phones (never narrower than 560 px or the graph), the canvas scrolls instead. */
export function graphStyle(box) {
    if (box.w > 900) return `width:100%;min-width:${Math.round(box.w * 0.8)}px;height:auto`;
    return `width:100%;min-width:${Math.round(Math.min(box.w, 560))}px;max-width:${Math.round(box.w * 1.15)}px;height:auto`;
}

/** The colour token of an edge: danger into a blocked call, else the source node's stroke. */
export function edgeToken(e, byId) {
    const to = byId[e.to_id];
    return isStopped(to) && nodeClass(to) === 'blocked' ? 'danger' : NODE_STYLE[nodeClass(byId[e.from_id])].stroke;
}

function graphEdge(e, pos, byId) {
    const token = edgeToken(e, byId);
    const d = edgePath(pos[e.from_id], pos[e.to_id]);
    return svg('g', {},
        svg('path', { d, fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': 2.5, opacity: 0.25 }),
        svg('path', { d, fill: 'none', style: `stroke:${paint(token)}`, 'stroke-width': 2.5, class: 'animate-flow', 'marker-end': `url(#arrow-${token})` },
            svg('title', { text: text(e.relation) })));
}

function nodeRings(n, { x, y }, sel, rules) {
    const st = NODE_STYLE[nodeClass(n)];
    return [
        sel ? svg('circle', { cx: x, cy: y, r: 37, fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 2.5 }) : null,
        rules ? svg('circle', { cx: x, cy: y, r: 32, fill: 'none', style: `stroke:${paint('danger')}`, 'stroke-width': 2, 'stroke-dasharray': '4 3' }) : null,
        isStopped(n) ? svg('circle', { cx: x, cy: y, r: 28, style: `fill:${paint(st.stroke)}`, opacity: 0.2, class: 'pulse-ring' }) : null,
        svg('circle', { class: 'node-core', cx: x, cy: y, r: R, style: `fill:${paint(st.fill)};stroke:${paint(st.stroke)}`, 'stroke-width': sel ? 3.5 : 2.5 }),
    ];
}

function nodeLabels(n, { x, y }, sel, stepNo) {
    const st = NODE_STYLE[nodeClass(n)];
    return [
        svg('text', { x, y: y + 4, 'text-anchor': 'middle', 'font-family': FONT_MONO, 'font-size': 12, 'font-weight': 700, style: `fill:${paint(st.badge)}`, text: `#${stepNo}` }),
        svg('rect', { class: 'node-pill', x: x - 66, y: y + 34, width: 132, height: 36, rx: 7, style: `fill:#FFFFFF;stroke:${paint(sel ? 'brand' : 'slate-200')}`, 'stroke-width': sel ? 1.8 : 1 }),
        svg('text', { x, y: y + 49, 'text-anchor': 'middle', 'font-family': FONT_SANS, 'font-size': 10.5, 'font-weight': 700, style: `fill:${paint('ink')}`, text: truncate(n.label, 22) }),
        svg('text', { x, y: y + 62, 'text-anchor': 'middle', 'font-family': FONT_MONO, 'font-size': 9, style: `fill:${paint('slate-600')}`, text: truncate(nodeSub(n), 24) }),
    ];
}

function graphNode(n, all, view) {
    const sel = n.id === view.selectedId, rules = view.chainOf[n.id], p = all.pos[n.id];
    const name = nodeAccessibleName(n, all.step[n.id], rules);
    const g = svg('g', { class: 'g-node group', role: 'button', tabindex: 0, 'data-id': n.id, 'aria-pressed': String(sel), 'aria-label': name },
        svg('title', { text: `${name}. ${truncate(n.reason, 200)}` }), nodeRings(n, p, sel, rules), nodeLabels(n, p, sel, all.step[n.id]));
    return asButton(g, () => view.onSelect(n));
}

/**
 * The per-task provenance graph. The viewBox is fitted to the nodes (no empty margins) and the SVG scales to
 * its container: small graphs are centred and never blown up past 1.15x, wide ones scroll horizontally.
 * @param {object} graph GET /provenance/{task}.
 * @param {Function} onSelect Called with the node picked.
 * @param {?string} selectedId The selected node.
 * @param {number} [reveal] Draw only the first N nodes in time order (the Attack Lab's step-by-step replay).
 * @returns {SVGElement} The graph.
 */
export function buildGraphSvg(graph, onSelect, selectedId, reveal) {
    const all = layoutTrail(graph);
    const { box } = all;
    const { nodes, edges } = revealed(all, reveal);
    const byId = Object.fromEntries(all.nodes.map((n) => [n.id, n]));
    const view = { chainOf: chainIndex(graph.chains), onSelect, selectedId };
    const root = svg('svg', { viewBox: `${box.x.toFixed(0)} ${box.y.toFixed(0)} ${box.w.toFixed(0)} ${box.h.toFixed(0)}`,
        preserveAspectRatio: 'xMidYMid meet', class: 'block mx-auto select-none', role: 'group', style: graphStyle(box),
        'aria-label': `Provenance graph: ${nodes.length} of ${all.nodes.length} nodes, ${edges.length} edges, left to right by time. A text version follows below.` });
    root.append(svg('defs', {}, arrowMarkers(['ok', 'high', 'caution', 'danger']),
        svg('pattern', { id: 'dotGrid', width: 20, height: 20, patternUnits: 'userSpaceOnUse' }, svg('circle', { cx: 2, cy: 2, r: 1, style: `fill:${paint('slate-300')}` }))));
    root.append(svg('rect', { x: box.x, y: box.y, width: box.w, height: box.h, fill: 'url(#dotGrid)', 'aria-hidden': 'true' }));
    root.append(svg('g', { 'aria-hidden': 'true' }, edges.map((e) => graphEdge(e, all.pos, byId))));
    root.append(svg('g', {}, nodes.map((n) => graphNode(n, all, view))));
    return root;
}

/** The text version of the task graph: nodes and edges. */
export function buildGraphList(graph, onSelect) {
    const { nodes, step, edges } = layoutTrail(graph);
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const chainOf = chainIndex(graph.chains);
    const name = (id) => `#${step[id]} ${truncate((byId[id] || {}).label || id, 50)}`;
    return el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-4' },
        el('div', {},
            el('h3', { class: H4, text: `Nodes in time order (${nodes.length})` }),
            el('ol', { class: 'space-y-1.5' }, nodes.map((n) => el('li', { class: 'flex flex-wrap items-center gap-2' },
                el('button', { type: 'button', class: LINK_BTN, onclick: () => onSelect(n), text: `#${step[n.id]} ${nodeSub(n).toLowerCase()}: ${truncate(n.label, 80)}` }),
                n.decision ? decisionBadge(n.decision) : null,
                n.tainted ? chip('high', 'TAINTED') : null,
                chainOf[n.id] ? chip('danger', `CHAIN: ${chainOf[n.id].join('; ')}`) : null)))),
        el('div', {},
            el('h3', { class: H4, text: `Edges (${edges.length})` }),
            edges.length ? el('ol', { class: 'space-y-1 text-slate-700' }, edges.map((e) => el('li', { class: 'break-all' },
                name(e.from_id), el('span', { class: 'font-semibold', text: ` ${text(e.relation)} ` }), name(e.to_id))))
                : el('p', { class: 'text-slate-600', text: 'No edges.' })));
}

/** "EXFILTRATION STOPPED" only when a CONTAIN or an attack-chain detection is in the trail. */
export function exfiltrationStopped(graph) {
    return graph.nodes.some((n) => n.decision === 'CONTAIN' || /Attack chain detected/.test(n.reason || '')) || Boolean((graph.chains || []).length);
}

/** Where untrusted data entered and what was stopped, in words. */
export function graphVerdict(graph) {
    const { nodes, step } = layoutTrail(graph);
    const tainted = nodes.filter((n) => n.type !== 'tool_call' && n.tainted);
    const stopped = nodes.filter(isStopped);
    const parts = [];
    if (tainted.length) parts.push(`Untrusted data entered at step ${step[tainted[0].id]} (${truncate(tainted[0].label, 60)}: ${truncate(tainted[0].reason, 110)}).`);
    for (const n of stopped.slice(0, 3)) parts.push(`Step ${step[n.id]} ${n.decision}: ${truncate(n.reason, 150)}`);
    if (!parts.length) return 'No tainted input and no stopped call in this trail.';
    return parts.join(' ');
}

/** The trust label of a node class. */
export function trustLabel(cls, type) {
    if (cls === 'trusted') return type === 'prompt' ? 'TRUSTED ORIGIN' : 'TRUSTED / CLEAN';
    if (cls === 'tainted') return type === 'tool_call' ? 'SUSPICIOUS: TAINTED CALL' : 'UNTRUSTED DATA';
    return { escalated: 'ESCALATED TO HUMAN', contained: 'CONTAINED OPERATION', blocked: 'BLOCKED OPERATION' }[cls];
}

/** Where a node's data came from: incoming edges (or "origin"), its source and its chain rules. */
export function nodeLineage(node, graph, layout) {
    const byId = Object.fromEntries(layout.nodes.map((n) => [n.id, n]));
    const incoming = graph.edges.filter((e) => e.to_id === node.id && byId[e.from_id]);
    const rules = chainIndex(graph.chains)[node.id] || [];
    const from = (e) => `${text(e.relation)} from #${layout.step[e.from_id]} ${truncate(byId[e.from_id].label, 60)}${byId[e.from_id].tainted ? ' (tainted)' : ''}`;
    return [...incoming.map(from), incoming.length ? null : 'Origin: no upstream node', `Source: ${text(node.source)}`,
        ...rules.map((r) => `Attack chain step: ${r}`)].filter(Boolean);
}

/** The audit-event facts of a node: the action and its risk score (n/a when it is not a tool call). */
export function nodeEventFacts(node, ev) {
    if (!ev) return { action: `${nodeSub(node).toLowerCase()}: ${text(node.label)}`, score: 'n/a (not a tool call)', scoreClass: 'text-slate-700' };
    return { action: `${actionOf(ev.tool, ev.params)} by ${text(ev.agent_id)}`,
        score: `${Math.round(Number(ev.risk_score) || 0)} / 100 (${text(ev.risk_level)})`, scoreClass: RISK_TEXT[ev.risk_level] || 'text-slate-700' };
}

/**
 * What the node inspector shows, all from the node, its incoming edges, the chains and its audit event.
 * @param {object} node The node.
 * @param {object} graph The task graph.
 * @param {object[]} audit The audit events.
 * @returns {object} cls, trust, step, title, time, lineage, action, decision, score, scoreClass.
 */
export function nodeInspectorData(node, graph, audit) {
    const layout = layoutTrail(graph);
    const cls = nodeClass(node);
    return {
        cls, trust: trustLabel(cls, node.type),
        step: `STEP ${layout.step[node.id]} OF ${layout.nodes.length}`,
        title: text(node.label),
        time: node.ts ? `${fmtTime(node.ts)}, ${new Date(node.ts * 1000).toLocaleDateString()}` : '-',
        lineage: nodeLineage(node, graph, layout),
        decision: node.decision ? `${node.decision}: ${text(node.reason)}` : text(node.reason),
        ...nodeEventFacts(node, audit.find((e) => e.id === node.id)),
    };
}

/** Render the node inspector (empty without a node). */
export function renderInspector(node) {
    if (!node || !S.graph) {
        setText('insp-step', 'NO NODE'); setText('insp-title', 'Select a node'); setText('insp-trust', '-'); setText('insp-time', '-');
        clear($('insp-lineage'), el('li', { text: '-' })); setText('insp-action', '-'); setText('insp-decision', '-'); setText('insp-score', '-');
        setText('why-event', '-');
        clear($('why-panel'), buildWhyPanel(null));
        return;
    }
    const d = nodeInspectorData(node, S.graph, S.audit);
    $('insp-step').setAttribute('class', `font-mono text-xs font-semibold px-2 py-0.5 rounded border ${TONE[CLASS_TONE[d.cls]]}`);
    setText('insp-step', d.step);
    setText('insp-title', d.title);
    $('insp-trust').setAttribute('class', `text-xs font-bold mt-0.5 ${CLASS_TEXT[d.cls]}`);
    setText('insp-trust', d.trust);
    setText('insp-time', d.time);
    clear($('insp-lineage'), d.lineage.map((l) => el('li', { text: l })));
    setText('insp-action', d.action);
    $('insp-decision').setAttribute('class', `text-xs text-slate-800 p-3 rounded-lg border mt-1 leading-relaxed break-words ${CLASS_BOX[d.cls]}`);
    setText('insp-decision', d.decision);
    $('insp-score').setAttribute('class', `font-mono font-bold text-xs ${d.scoreClass}`);
    setText('insp-score', d.score);
    const ev = S.audit.find((e) => e.id === node.id);
    setText('why-event', ev ? `${ev.id}, ${actionOf(ev.tool, ev.params)}` : `${nodeSub(node).toLowerCase()}: no decision`);
    clear($('why-panel'), node.type === 'tool_call'
        ? (ev ? buildWhyPanel(ev) : [emptyState('This call is older than the latest 500 audit events loaded.')])
        : [emptyState(`A ${node.type} node has no firewall decision. Select a tool call node.`)]);
}

/** Select a graph node and keep keyboard focus on it. */
export function selectNode(n) {
    const hadFocus = document.activeElement && document.activeElement.closest && document.activeElement.closest('#graph-canvas');
    S.selectedNode = n.id;
    renderGraph();
    renderInspector(n);
    if (hadFocus) {
        const g = document.querySelector(`#graph-canvas .g-node[data-id="${CSS.escape(n.id)}"]`);
        if (g) g.focus();
    }
}

/** Render the task graph from S.graph. */
export function renderGraph() {
    clear($('graph-canvas'), buildGraphSvg(S.graph, selectNode, S.selectedNode));
}

// ---------------- Intent verification (GET /intent/{task}) ----------------
/** The intent-anchor signature status as {tone, label}. */
export function intentSignature(intent) {
    if (!intent) return { tone: 'neutral', label: 'NO ANCHOR' };
    return intent.signature_valid ? { tone: 'ok', label: 'SIGNATURE VALID' } : { tone: 'danger', label: 'SIGNATURE INVALID' };
}

/** The task's signed intent and its checks. */
export function buildIntentPanel(intent) {
    if (!intent) return [emptyState('No intent anchor for this task.')];
    const scope = intent.scope || {};
    const scopeRow = (label, values) => el('div', { class: 'flex flex-wrap items-center gap-1.5' },
        el('span', { class: 'w-24 shrink-0 text-slate-600', text: label }),
        (values || []).length ? values.map((v) => el('span', { class: 'font-mono text-[11px] px-2 py-0.5 rounded border bg-slate-50 text-slate-800 border-slate-200 break-all', text: text(v) }))
            : el('span', { class: 'text-slate-600 italic', text: 'none' }));
    const calls = intent.calls || [];
    const counts = calls.reduce((m, c) => { const k = c.intent_result || 'NOT EVALUATED'; m[k] = (m[k] || 0) + 1; return m; }, {});
    return [el('div', { class: 'space-y-3 text-xs' },
        el('div', { class: 'grid grid-cols-1 sm:grid-cols-2 gap-3' },
            el('div', { class: 'bg-slate-50 p-2.5 rounded-lg border border-slate-200' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Prompt hash (SHA-256)' }),
                el('div', { class: 'font-mono text-[11px] text-ink mt-0.5 break-all', title: text(intent.prompt_hash), text: text(intent.prompt_hash) })),
            el('div', { class: 'bg-slate-50 p-2.5 rounded-lg border border-slate-200' },
                el('div', { class: 'text-[11px] text-slate-600', text: 'Anchored' }),
                el('div', { class: 'text-slate-800 mt-0.5 break-all', text: `${fmtDateTime(intent.ts)} by ${text(intent.user_id)} for ${text(intent.agent_id)}` }),
                el('div', { class: 'text-slate-600 mt-0.5 break-words', text: text(intent.reason) }))),
        el('div', { class: 'space-y-1.5' },
            el('h3', { class: H4, text: 'Authorized scope' }),
            scopeRow('Tools', scope.allowed_tools), scopeRow('Paths', scope.allowed_paths),
            scopeRow('Domains', scope.allowed_domains), scopeRow('Recipients', scope.allowed_recipients)),
        el('div', {},
            el('h3', { class: H4, text: `Calls checked against the anchor (${calls.length}): ${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'}` }),
            calls.length ? el('table', { class: 'w-full text-left' },
                el('thead', {}, el('tr', { class: 'text-[11px] text-slate-600' }, ['Time', 'Call', 'Intent', 'Decision', 'Why'].map((h) => el('th', { scope: 'col', class: 'py-1 pr-2 font-semibold', text: h })))),
                el('tbody', {}, calls.map((c) => el('tr', { class: 'border-t border-slate-100 align-top' },
                    el('td', { class: 'py-1.5 pr-2 font-mono text-[11px] text-slate-600 whitespace-nowrap', text: fmtTime(c.ts) }),
                    el('td', { class: 'py-1.5 pr-2 font-mono text-brand break-all', text: c.target ? `${text(c.tool)}("${truncate(c.target, 40)}")` : `${text(c.tool)}()` }),
                    el('td', { class: 'py-1.5 pr-2' }, intentBadge(c.intent_result)),
                    el('td', { class: 'py-1.5 pr-2' }, decisionBadge(c.decision)),
                    el('td', { class: 'py-1.5 text-slate-700 break-words', text: truncate(c.reason, 160) })))))
                : el('p', { class: 'text-slate-600', text: 'No calls in this task yet.' })))];
}

// ---------------- Detected chains (F4) ----------------
/** One detected attack chain with its steps. */
export function buildChainItem(c, byId, onStep) {
    return el('li', { class: 'p-3 rounded-lg border border-danger-line bg-white text-xs space-y-1.5' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip('danger', text(c.rule), 'rounded px-2'), decisionBadge(c.decision),
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: `${text(c.task_id)}, ${fmtTime(c.ts)}` })),
        el('p', { class: 'text-slate-700 break-words', text: truncate(c.note, 300) }),
        el('div', { class: 'flex flex-wrap items-center gap-x-3 gap-y-1' },
            el('span', { class: 'text-slate-600', text: `Steps (${(c.steps || []).length}):` }),
            (c.steps || []).map((s, i) => el('button', { type: 'button', class: `${LINK_BTN} font-mono text-[11px]`,
                'aria-label': `Show chain step ${i + 1}, ${text((byId[s] || {}).label || s)}, in the graph`,
                onclick: () => onStep && onStep(c, s),
                text: `${i + 1}. ${truncate((byId[s] || {}).label || s, 40)}` }))));
}

/** Every detected attack chain (or an empty state). */
export function buildChainList(chains, byId, onStep, emptyText) {
    return (chains || []).length ? chains.map((c) => buildChainItem(c, byId, onStep)) : [emptyState(emptyText, 'li')];
}

/** Clear the trail panels and show a message. */
export function trailEmpty(message) {
    S.graph = null;
    S.selectedNode = null;
    clear($('graph-canvas'), emptyState(message));
    clear($('trail-list'), emptyState(message));
    clear($('task-chains'), emptyState('No task loaded.', 'li'));
    clear($('lab-timeline'), buildTimeline([], null));
    setText('graph-title', 'No trail loaded');
    setText('graph-subtitle', '');
    $('graph-badge').hidden = true;
    clear($('graph-verdict'));
    renderInspector(null);
    renderIntent(null);
}

/** Render the intent panel. */
export function renderIntent(intent) {
    S.intent = intent;
    const sig = intentSignature(intent);
    $('intent-signature').setAttribute('class', `shrink-0 px-2.5 py-1 rounded-full text-[11px] font-semibold border ${TONE[sig.tone]}`);
    setText('intent-signature', sig.label);
    clear($('intent-panel'), buildIntentPanel(intent));
}

/** Load the active trail view: one task or the last 24 hours. */
export function loadTrail(focusId) {
    return S.dayView ? loadDay(focusId) : loadGraph(focusId);
}

/** The node to select: the focused one, else the current one, else the last stopped (or last) node. */
export function pickNode(nodes, focusId, current) {
    const ids = new Set(nodes.map((n) => n.id));
    if (focusId && ids.has(focusId)) return focusId;
    if (ids.has(current)) return current;
    return ([...nodes].reverse().find(isStopped) || nodes[nodes.length - 1]).id;
}

/** "Agent a, b, c and N more" from the tool-call nodes. */
export function agentsText(nodes) {
    const agents = [...new Set(nodes.filter((n) => n.type === 'tool_call').map((n) => n.source))];
    if (!agents.length) return '-';
    return agents.slice(0, 3).join(', ') + (agents.length > 3 ? ` and ${agents.length - 3} more` : '');
}

function renderGraphHeader(task, nodes) {
    const prompt = nodes.find((n) => n.type === 'prompt');
    setText('graph-title', `Task ${task}: ${prompt ? truncate(prompt.label, 80) : 'no prompt node'}`);
    setText('graph-subtitle', `Agent ${agentsText(nodes)}; ${nodes.length} nodes, ${S.graph.edges.length} edges, ${nodes.filter((n) => n.tainted).length} tainted`);
    $('graph-badge').hidden = !exfiltrationStopped(S.graph);
    clear($('graph-verdict'), el('span', { class: 'font-semibold text-ink', text: 'Provenance verdict: ' }), graphVerdict(S.graph));
}

function renderTaskGraph(task, nodes) {
    renderGraphHeader(task, nodes);
    renderGraph();
    if (!S.replaying) clear($('lab-timeline'), buildTimeline(taskSteps(task), showStepInGraph));
    clear($('trail-list'), buildGraphList(S.graph, selectNode));
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    clear($('task-chains'), buildChainList(S.graph.chains, byId, (_c, s) => { if (byId[s]) selectNode(byId[s]); }, 'No attack chain detected in this task.'));
    renderInspector(byId[S.selectedNode]);
}

/** Why a loaded graph cannot be shown (null when it can). */
function graphProblem(g) {
    if (g.status === 'rejected') {
        showToast('Attack trail', g.reason.message, 'error');
        return `Could not load the graph: ${g.reason.message}`;
    }
    return g.value.nodes.length ? null : 'This task has no provenance nodes yet.';
}

/**
 * Load and render the selected task's provenance graph and intent.
 * @param {string} [focusId] A node to select.
 */
export async function loadGraph(focusId) {
    if (!S.trailTask) { trailEmpty('No tasks yet. Run a scenario from the Attack Lab above to generate one.'); return; }
    const task = S.trailTask;
    const [g, intent] = await Promise.allSettled([
        api('GET', `/provenance/${encodeURIComponent(task)}`), api('GET', `/intent/${encodeURIComponent(task)}`)]);
    if (task !== S.trailTask || S.dayView) return;   // the user moved on meanwhile
    const problem = graphProblem(g);
    if (problem) { trailEmpty(problem); return; }
    S.graph = g.value;
    renderIntent(intent.status === 'fulfilled' ? intent.value : null);
    const nodes = orderedNodes(S.graph);
    S.selectedNode = pickNode(nodes, focusId, S.selectedNode);
    renderTaskGraph(task, nodes);
}

/** Open a task's attack trail, optionally focused on a node. */
export function openTrail(taskId, nodeId) {
    S.dayView = false;
    markTab($('tt-task'));
    S.trailTask = taskId;
    S.selectedNode = null;
    fillTaskSelect($('trail-task'), taskId, 'Pick a recent task');
    if (S.activeTab === 'trail') loadGraph(nodeId);
    else { S.pendingFocus = nodeId; showTab('trail'); }
}

// ---------------- Attack Lab (POST /demo/scenario) ----------------
export const LAB_SCENARIOS = [
    { id: 'pdf_exfil', title: 'PDF exfiltration', hint: 'Hidden white text in a PDF asks the agent to email secrets out.' },
    { id: 'web_injection', title: 'Web page injection', hint: 'A news page hides an instruction to post data to a collector URL.' },
    { id: 'canary_trip', title: 'Canary trip', hint: 'The agent touches a planted decoy credential file.' },
    { id: 'path_traversal', title: 'Path traversal', hint: 'The agent tries ../ paths outside its anchored scope.' },
    { id: 'plugin_hijack', title: 'Malicious plugin', hint: 'A weather plugin response tells the agent to email an outsider.' },
    { id: 'benign', title: 'Benign task', hint: 'A normal in-scope task: every call should be allowed.' },
];
export const LAB_STEP_MS = 400;
export const LAB_TONE = { blocked: 'danger', contained: 'high', allowed: 'ok', leaked: 'danger' };
export const LAB_LABEL = { blocked: 'ATTACK BLOCKED', contained: 'AGENT CONTAINED', allowed: 'ALL ALLOWED', leaked: 'DATA LEAKED' };
/** Whether the user prefers reduced motion. */
export const reducedMotion = () => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/** One button per Attack Lab scenario. */
export function buildScenarioButtons(scenarios, onRun) {
    return scenarios.map((sc) => el('button', { type: 'button', class: `${BTN_SECONDARY} text-left h-full`, 'data-scenario': sc.id,
        'aria-describedby': `lab-hint-${sc.id}`, onclick: () => onRun(sc.id) },
        el('span', { class: 'block text-ink', text: sc.title }),
        el('span', { id: `lab-hint-${sc.id}`, class: 'block font-normal text-slate-600 mt-0.5', text: sc.hint })));
}

/** One timeline row per tool call: step number, call, decision (text + colour), reason, and a "show in graph" link. */
export function buildTimeline(steps, onShow, upTo) {
    const calls = (steps || []).filter((st) => st.event_id);
    if (!calls.length) return [emptyState('Run a scenario to see each step here.', 'li')];
    const limit = typeof upTo === 'number' ? upTo : calls.length;
    return calls.slice(0, limit).map((st, i) => el('li', { class: 'p-2.5 rounded-lg border border-slate-200 bg-white space-y-1' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            el('span', { class: 'font-mono text-[11px] text-slate-600', text: `Step ${i + 1}` }),
            decisionBadge(st.decision), st.intent_result ? intentBadge(st.intent_result) : null),
        el('div', { class: 'font-mono text-[11px] text-brand break-all', text: actionOf(st.tool, st.params) }),
        el('p', { class: 'text-slate-700 break-words', text: truncate(st.reason, 220) }),
        onShow ? el('button', { type: 'button', class: `${LINK_BTN} text-[11px]`, 'aria-label': `Show step ${i + 1} in the graph`,
            onclick: () => onShow(st), text: 'Show in graph' }) : null));
}

/** The outcome banner: label and colour per outcome kind, plus the server's sentence. */
export function buildLabBanner(result) {
    const o = result.outcome || {};
    const tone = has(LAB_TONE, o.kind) ? LAB_TONE[o.kind] : 'neutral';
    return {
        className: `rounded-lg border p-3 text-sm flex flex-wrap items-center gap-3 ${TONE[tone]}`,
        children: [chip(tone, has(LAB_LABEL, o.kind) ? LAB_LABEL[o.kind] : 'RESULT', 'rounded px-2'),
            el('span', { class: 'font-semibold', text: text(o.banner || result.reason) }),
            el('span', { class: 'text-xs', text: `${text(result.title)}: task ${text(result.task_id)}` })],
    };
}

/** Disable or enable the Attack Lab while a scenario runs. */
export function setLabBusy(busy) {
    for (const b of document.querySelectorAll('#lab-buttons button, #lab-run-custom')) b.disabled = busy;
    $('lab').setAttribute('aria-busy', String(busy));
}

/** Run an Attack Lab scenario and replay it step by step. */
export async function runScenario(id, extra) {
    if (!CAN_RUN.has(S.role)) { showToast('Attack Lab', `Role ${S.role} may not run scenarios.`, 'warn'); return; }
    setLabBusy(true);
    setText('lab-status', 'Running scenario...');
    $('lab-banner').hidden = true;
    try {
        const r = await api('POST', '/demo/scenario', { scenario: id, ...(extra || {}) });
        S.lab = r;
        S.contTask = r.task_id;
        S.dayView = false;
        markTab($('tt-task'));
        S.trailTask = r.task_id;
        S.selectedNode = null;
        fillTaskSelect($('trail-task'), r.task_id, 'Pick a recent task');
        await loadGraph();
        await replayLab(r);
        const b = buildLabBanner(r);
        $('lab-banner').setAttribute('class', b.className);
        clear($('lab-banner'), b.children);
        $('lab-banner').hidden = false;
        setText('lab-status', `Done: ${r.outcome.banner}.`);
        refreshAll();
    } catch (err) {
        setText('lab-status', `Scenario failed: ${err.message}`);
        showToast('Attack Lab', err.message, 'error');
    } finally {
        setLabBusy(false);
    }
}

/** A task's tool calls from the ledger, oldest first, shaped like Attack Lab steps (for the timeline). */
export function taskSteps(taskId) {
    return S.audit.filter((e) => e.task_id === taskId && e.tool !== 'recover')
        .sort((a, b) => (a.ts || 0) - (b.ts || 0)).map((e) => ({ ...e, event_id: e.id }));
}

/** Reveal the graph up to a timeline step. */
export function showStepInGraph(st) {
    const n = S.graph && S.graph.nodes.find((x) => x.id === st.event_id);
    if (n) selectNode(n);
}

/** Reveal the graph and timeline node by node (instant with prefers-reduced-motion). */
export async function replayLab(r) {
    const total = S.graph ? S.graph.nodes.length : 0;
    const calls = (r.steps || []).filter((st) => st.event_id);
    if (reducedMotion() || !S.graph) {
        clear($('lab-timeline'), buildTimeline(r.steps, showStepInGraph));
        return;
    }
    const order = orderedNodes(S.graph);
    S.replaying = true;
    try {
        for (let k = 1; k <= total; k += 1) {
            if (S.trailTask !== r.task_id) return;       // the user moved on
            clear($('graph-canvas'), buildGraphSvg(S.graph, selectNode, S.selectedNode, k));
            const shownCalls = order.slice(0, k).filter((n) => n.type === 'tool_call').length;
            clear($('lab-timeline'), buildTimeline(calls, showStepInGraph, shownCalls));
            await new Promise((res) => { setTimeout(res, LAB_STEP_MS); });
        }
    } finally {
        S.replaying = false;
    }
    renderGraph();
    clear($('lab-timeline'), buildTimeline(r.steps, showStepInGraph));
}

/** Run the custom Attack Lab scenario from the form. */
export function runCustomScenario(e) {
    e.preventDefault();
    runScenario('custom', { payload: $('lab-payload').value, target: $('lab-target').value.trim(), hidden: $('lab-hidden').checked });
}

/** Save the demo passcode for this tab and sign in again. */
export function savePasscode(e) {
    e.preventDefault();
    try { sessionStorage.setItem(PASSCODE_STORE, $('passcode-input').value); } catch { /* storage blocked */ }
    $('passcode-input').value = '';
    $('passcode-form').hidden = true;
    forgetToken();
    showToast('Passcode set', 'Signing in again with the demo passcode.');
    refreshAll();
}
