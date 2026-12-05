/** Tab 3b: Correlated Instructions (24h lanes, cross-task links, chains). */
import { chip, decisionBadge, emptyState, showToast } from './components.js';
import { api } from './api.js';
import { $, FONT_MONO, FONT_SANS, asButton, clear, el, fmtDateTime, setText, svg, text, truncate } from './dom.js';
import { BTN_SECONDARY, H4, LINK_BTN, paint } from './palette.js';
import { S } from './state.js';
import { CLASS_TONE, NODE_STYLE, arrowMarkers, buildChainList, chainIndex, nodeClass, nodeSub, openTrail, orderedNodes } from './trail.js';

// ============================================================================================
// 3b. Attack Trail, Correlated Instructions (24h): one lane per task, cross-task links, chains
// ============================================================================================
export const DAY = { LEFT: 210, STEP: 56, LANE: 78, TOP: 24, R: 11 };
export const TYPE_LETTER = { prompt: 'P', document: 'D', tool_call: 'C' };

/** Lay the 24-hour provenance out in one lane per task. */
export function layoutDay(g) {
    const order = orderedNodes(g);
    const lanes = (g.lanes && g.lanes.length ? g.lanes
        : [...new Set(order.map((n) => n.task_id))].map((t) => ({ task_id: t, label: t, agents: [] })));
    const laneIdx = Object.fromEntries(lanes.map((l, i) => [l.task_id, i]));
    const nodes = order.filter((n) => laneIdx[n.task_id] !== undefined);
    const pos = {};
    nodes.forEach((n, i) => { pos[n.id] = { x: DAY.LEFT + 30 + i * DAY.STEP, y: DAY.TOP + laneIdx[n.task_id] * DAY.LANE + DAY.LANE / 2 }; });
    const edges = g.edges.filter((e) => pos[e.from_id] && pos[e.to_id] && e.from_id !== e.to_id);
    const links = (g.cross_links || []).filter((l) => pos[l.from_id] && pos[l.to_id]);
    return { lanes, laneIdx, nodes, pos, edges, links,
        width: Math.max(820, DAY.LEFT + 60 + nodes.length * DAY.STEP), height: DAY.TOP * 2 + lanes.length * DAY.LANE };
}

/** The curved SVG path of a cross-task link. */
export function dayLinkPath(a, b) {
    const mx = (a.x + b.x) / 2, my = Math.min(a.y, b.y) + Math.abs(b.y - a.y) / 2;
    return `M${a.x},${a.y} Q${mx + 24},${my} ${b.x},${b.y}`;
}

function dayLane(l, i, width) {
    const y0 = DAY.TOP + i * DAY.LANE;
    return svg('g', { 'aria-hidden': 'true' },
        svg('rect', { x: 0, y: y0, width, height: DAY.LANE, style: `fill:${paint(i % 2 ? 'slate-50' : 'canvas')}` }),
        svg('line', { x1: 0, y1: y0 + DAY.LANE, x2: width, y2: y0 + DAY.LANE, style: `stroke:${paint('slate-200')}` }),
        svg('text', { x: 12, y: y0 + DAY.LANE / 2 - 3, 'font-size': 11, 'font-weight': 700, 'font-family': FONT_SANS, style: `fill:${paint('slate-700')}`, text: truncate(l.label, 30) }),
        svg('text', { x: 12, y: y0 + DAY.LANE / 2 + 12, 'font-size': 9.5, 'font-family': FONT_MONO, style: `fill:${paint('slate-600')}`, text: truncate(`${l.task_id} ${(l.agents || []).join(', ')}`, 34) }));
}

function dayEdges(edges, links, pos) {
    const layer = svg('g', { 'aria-hidden': 'true' });
    for (const e of edges) {
        const a = pos[e.from_id], b = pos[e.to_id];
        layer.append(svg('line', { x1: a.x, y1: a.y, x2: b.x - (b.x > a.x ? DAY.R + 3 : 0), y2: b.y, style: `stroke:${paint('slate-400')}`, 'stroke-width': 1.5, 'marker-end': 'url(#arrow-slate-400)' }));
    }
    for (const l of links) {
        layer.append(svg('path', { d: dayLinkPath(pos[l.from_id], pos[l.to_id]), fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 1.8, 'stroke-dasharray': '5 4' },
            svg('title', { text: `${text(l.relation)}: ${text(l.key)}` })));
    }
    return layer;
}

/** The accessible name of a node in the correlated view. */
export function dayNodeLabel(n, rules) {
    return `${text(n.task_id)}: ${nodeSub(n).toLowerCase()}, ${text(n.label)}${n.tainted ? ', tainted' : ''}${rules ? `, attack chain step (${rules.join('; ')})` : ''}`;
}

function dayNode(n, { x, y }, view) {
    const st = NODE_STYLE[nodeClass(n)], sel = n.id === view.selectedId, rules = view.chainOf[n.id];
    const label = dayNodeLabel(n, rules);
    const gnode = svg('g', { class: 'g-node', role: 'button', tabindex: 0, 'data-id': n.id, 'aria-pressed': String(sel), 'aria-label': label },
        svg('title', { text: `${label}. ${truncate(n.reason, 160)}` }),
        sel ? svg('circle', { cx: x, cy: y, r: DAY.R + 8, fill: 'none', style: `stroke:${paint('brand')}`, 'stroke-width': 2.5 }) : null,
        rules ? svg('circle', { cx: x, cy: y, r: DAY.R + 4, fill: 'none', style: `stroke:${paint('danger')}`, 'stroke-width': 2, 'stroke-dasharray': '3 2' }) : null,
        svg('circle', { class: 'node-core', cx: x, cy: y, r: DAY.R, style: `fill:${paint(st.fill)};stroke:${paint(st.stroke)}`, 'stroke-width': 2.2 }),
        svg('text', { x, y: y + 3.5, 'text-anchor': 'middle', 'font-size': 10, 'font-weight': 700, 'font-family': FONT_MONO, style: `fill:${paint(st.badge)}`, 'aria-hidden': 'true', text: TYPE_LETTER[n.type] || 'N' }));
    return asButton(gnode, () => view.onSelect(n));
}

/**
 * The correlated 24-hour view: one lane per task, cross-task links dashed.
 * @param {object} g GET /provenance/day.
 * @param {Function} onSelect Called with the node picked.
 * @param {?string} selectedId The selected node.
 * @returns {SVGElement} The chart.
 */
export function buildDaySvg(g, onSelect, selectedId) {
    const { lanes, nodes, pos, edges, links, width, height } = layoutDay(g);
    const view = { chainOf: chainIndex(g.chains), onSelect, selectedId };
    const root = svg('svg', { viewBox: `0 0 ${width} ${height}`, class: 'w-full select-none', role: 'group', style: `min-width:${width}px;height:${height}px`,
        'aria-label': `Correlated provenance: ${lanes.length} task lanes, ${nodes.length} nodes, ${links.length} cross-task links. A text version follows below.` });
    root.append(svg('defs', {}, arrowMarkers(['slate-400', 'brand'])));
    lanes.forEach((l, i) => root.append(dayLane(l, i, width)));
    root.append(dayEdges(edges, links, pos));
    root.append(svg('g', {}, nodes.map((n) => dayNode(n, pos[n.id], view))));
    return root;
}

export const RELATION_TEXT = { same_agent: 'same agent', same_document: 'same document', same_target: 'same target' };

/** The text version of the correlated view: lanes, nodes and cross-task links. */
export function buildDayList(g, onSelect) {
    const { lanes, nodes, links } = layoutDay(g);
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const chainOf = chainIndex(g.chains);
    const laneNo = Object.fromEntries(lanes.map((l, i) => [l.task_id, i + 1]));
    return el('div', { class: 'grid grid-cols-1 md:grid-cols-2 gap-4' },
        el('div', { class: 'space-y-3' }, lanes.map((l, i) => el('div', {},
            el('h3', { class: H4, text: `Lane ${i + 1}: ${truncate(l.label, 60)} (${l.task_id})` }),
            el('ol', { class: 'space-y-1' }, nodes.filter((n) => n.task_id === l.task_id).map((n) => el('li', { class: 'flex flex-wrap items-center gap-2' },
                el('button', { type: 'button', class: LINK_BTN, onclick: () => onSelect(n), text: `${nodeSub(n).toLowerCase()}: ${truncate(n.label, 70)}` }),
                n.decision ? decisionBadge(n.decision) : null, n.tainted ? chip('high', 'TAINTED') : null,
                chainOf[n.id] ? chip('danger', `CHAIN: ${chainOf[n.id].join('; ')}`) : null)))))),
        el('div', {},
            el('h3', { class: H4, text: `Cross-task links (${links.length})` }),
            links.length ? el('ol', { class: 'space-y-1 text-slate-700' }, links.map((l) => el('li', { class: 'break-all',
                text: `${RELATION_TEXT[l.relation] || text(l.relation)} (${truncate(l.key, 60)}): lane ${laneNo[l.from_task]} ${truncate((byId[l.from_id] || {}).label, 40)} links to lane ${laneNo[l.to_task]} ${truncate((byId[l.to_id] || {}).label, 40)}` })))
                : el('p', { class: 'text-slate-600', text: 'No two tasks share an agent, document or target.' })));
}

/** The text of a cross-task link, seen from one node. */
export function linkText(l, nodeId) {
    return `${RELATION_TEXT[l.relation] || text(l.relation)} (${truncate(l.key, 50)}) with task ${l.from_id === nodeId ? l.to_task : l.from_task}`;
}

function inspectorExtras(node, g) {
    const rules = chainIndex(g.chains)[node.id] || [];
    const links = (g.cross_links || []).filter((l) => l.from_id === node.id || l.to_id === node.id);
    return [
        rules.length ? el('p', { class: 'text-danger-text font-semibold break-words', text: `Attack chain step: ${rules.join('; ')}` }) : null,
        links.length ? el('ul', { class: 'space-y-0.5 text-slate-700' }, links.map((l) => el('li', { class: 'break-all', text: linkText(l, node.id) }))) : null,
    ];
}

/** The inspector of a node in the correlated view. */
export function buildDayInspector(node, g, onOpen) {
    if (!node) return [emptyState('Select a node in the lanes above.')];
    const lane = (g.lanes || []).find((l) => l.task_id === node.task_id);
    return [el('div', { class: 'space-y-2' },
        el('div', { class: 'flex flex-wrap items-center gap-2' },
            chip(CLASS_TONE[nodeClass(node)], nodeSub(node), 'rounded px-2'), node.decision ? decisionBadge(node.decision) : null),
        el('p', { class: 'text-sm font-bold text-ink break-words', text: text(node.label) }),
        el('p', { class: 'text-slate-600 break-all', text: `Task ${text(node.task_id)}${lane ? `: ${truncate(lane.label, 80)}` : ''}, ${fmtDateTime(node.ts)}` }),
        el('p', { class: 'text-slate-800 break-words', text: truncate(node.reason, 400) }),
        ...inspectorExtras(node, g),
        el('button', { type: 'button', class: BTN_SECONDARY, onclick: () => onOpen && onOpen(node), text: 'Open in Separate Instruction Tracking' }))];
}

/** Select a node in the correlated view and keep keyboard focus on it. */
export function selectDayNode(n) {
    S.daySelected = n.id;
    renderDay();
    const g = document.querySelector(`#day-canvas .g-node[data-id="${CSS.escape(n.id)}"]`);
    if (g) g.focus();
}

/** Render the correlated view from S.day. */
export function renderDay() {
    const g = S.day;
    if (!g) return;
    const byId = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
    clear($('day-canvas'), g.nodes.length ? buildDaySvg(g, selectDayNode, S.daySelected) : emptyState('No provenance in the last 24 hours.'));
    clear($('day-insp'), buildDayInspector(byId[S.daySelected], g, (n) => openTrail(n.task_id, n.id)));
}

/** The node selected by default: the first step of the first chain, else the first node. */
export function defaultDayNode(g, byId) {
    const firstStep = (g.chains || []).map((c) => (c.steps || [])[0]).find((s) => byId[s]);
    return firstStep || (g.nodes[0] && g.nodes[0].id) || null;
}

/** Fetch and render the correlated 24-hour view. */
export async function loadDay(focusId) {
    let g;
    try {
        g = await api('GET', '/provenance/day');
    } catch (err) {
        clear($('day-canvas'), emptyState(`Could not load the last 24 hours: ${err.message}`));
        showToast('Correlated view', err.message, 'error');
        return;
    }
    if (!S.dayView) return;
    S.day = g;
    if (focusId) S.daySelected = focusId;
    const byId = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
    if (!byId[S.daySelected]) S.daySelected = defaultDayNode(g, byId);
    setText('day-summary', text(g.reason));
    renderDay();
    clear($('day-chains'), buildChainList(g.chains, byId, (c, s) => { if (byId[s]) selectDayNode(byId[s]); else openTrail(c.task_id, s); },
        'No attack chain detected in the last 24 hours.'));
    clear($('day-list'), g.nodes.length ? buildDayList(g, selectDayNode) : emptyState('No provenance in the last 24 hours.'));
}
