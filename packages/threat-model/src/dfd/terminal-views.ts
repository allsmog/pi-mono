import type { DataFlow, TrustZone } from "../architecture.ts";
import type { FlowGraph } from "../flow-graph.ts";
import type { DfdRecords } from "./mermaid-compiler.ts";

export interface TerminalDfdOptions {
	scopeId: string;
	width: number;
	height: number;
	selectedId?: string;
	componentId?: string;
	/** If present, only these canonical flow records contribute to the view. */
	flowIds?: ReadonlySet<string>;
}

export interface TerminalDfdView {
	lines: string[];
	/** Unique canonical flow IDs, in visible row order. */
	selectableIds: string[];
	/** All unique canonical one-hop flow IDs incident to componentId, in row order. Set only for Ego. */
	egoFlowIds?: string[];
	selectedId?: string;
	/** Resolved one-hop anchor, set only for Ego. */
	componentId?: string;
	overflowSummary?: string;
}

type Edge = FlowGraph["edges"][number];
type Node = FlowGraph["nodes"][number];
type Confidence = "detected" | "inferred" | "mixed" | "unknown";

interface ComponentLink {
	source: string;
	target: string;
	confidence: Exclude<Confidence, "unknown">;
}

interface ContextFlow {
	flow: DataFlow;
	links: ComponentLink[];
	confidence: Confidence;
	unresolved: number;
}

interface Context {
	components: Map<string, Node>;
	scopeNodes: Set<string>;
	zones: Map<string, TrustZone>;
	flows: ContextFlow[];
}

interface Row {
	nodes: readonly string[];
	flows: readonly DataFlow[];
	link?: true;
	draw: (width: number, selected: boolean) => string;
}

interface ViewContent {
	title: string;
	empty: string;
	rows: Row[];
	counts: { nodes: number; flows: number; links: number };
	nodeType: "zones" | "components";
	linkType: "bundles" | "links";
}

const ZONE_LIMIT = 6;
const COMPONENT_LIMIT = 10;
const STRUCTURAL = new Set<Edge["kind"]>(["dependency", "call", "execute"]);
const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });
const PRINTABLE_ASCII = /^[\x20-\x7e]*$/u;
const ZERO_WIDTH_GRAPHEME = /^(?:\p{Default_Ignorable_Code_Point}|\p{Control}|\p{Format}|\p{Mark})+$/u;
const WIDE_GRAPHEME =
	/[\p{Extended_Pictographic}\u{1100}-\u{115F}\u{2329}\u{232A}\u{2E80}-\u{303E}\u{3040}-\u{A4CF}\u{A960}-\u{A97C}\u{AC00}-\u{D7A3}\u{F900}-\u{FAFF}\u{FE10}-\u{FE19}\u{FE30}-\u{FE6F}\u{FF01}-\u{FF60}\u{FFE0}-\u{FFE6}\u{1B000}-\u{1B2FF}\u{1F1E6}-\u{1F1FF}\u{1F200}-\u{1F2FF}\u{20000}-\u{3FFFD}]/u;

/** Bundle modeled zone relationships by their recorded direction, without asserting component links. */
export function renderLevel1ZoneDfd(
	graph: FlowGraph,
	records: DfdRecords,
	options: TerminalDfdOptions,
): TerminalDfdView {
	const context = projectContext(graph, records, options);
	if (!context) return notice("Level 1: scope unavailable", options);
	const crossing = new Map<string, number>();
	const volume = new Map<string, number>();
	const bundles = new Map<string, ContextFlow[]>();
	for (const item of context.flows) {
		const { sourceZoneId: source, targetZoneId: target } = item.flow;
		for (const id of new Set([source, target])) {
			bump(volume, id);
			if (source !== target) bump(crossing, id);
		}
		const key = JSON.stringify([source, target]);
		const bundle = bundles.get(key) ?? [];
		bundle.push(item);
		bundles.set(key, bundle);
	}
	const selectedFlow =
		options.selectedId === undefined
			? undefined
			: context.flows.find(({ flow }) => flow.id === options.selectedId)?.flow;
	const pinned = new Set(
		selectedFlow ? [selectedFlow.sourceZoneId, selectedFlow.targetZoneId].filter((id) => context.zones.has(id)) : [],
	);
	const sorted = [...context.zones.keys()].sort(
		(a, b) => score(crossing, b) - score(crossing, a) || score(volume, b) - score(volume, a) || compare(a, b),
	);
	const ranked = topWithPinned(sorted, ZONE_LIMIT, pinned);
	const labels = new Map(
		ranked.map((id, i) => [id, `Z${i + 1} ${label(context.zones.get(id)?.title, "Unknown zone")}`]),
	);
	const rows: Row[] = [];
	const used = new Set<string>();
	for (const [, bundle] of [...bundles].sort(([a, first], [b, second]) => {
		const isCrossing = ({ flow }: ContextFlow) => flow.sourceZoneId !== flow.targetZoneId;
		return (
			Number(isCrossing(second[0])) - Number(isCrossing(first[0])) || second.length - first.length || compare(a, b)
		);
	})) {
		const { sourceZoneId: source, targetZoneId: target } = bundle[0].flow;
		const from = labels.get(source);
		const to = labels.get(target);
		if (!from || !to) continue;
		used.add(source);
		used.add(target);
		const counts = { detected: 0, inferred: 0, mixed: 0, unknown: 0 };
		let unresolved = 0;
		for (const item of bundle) {
			counts[item.confidence]++;
			unresolved += item.unresolved;
		}
		const provenance = `${bundle.length} flow(s) D${counts.detected} I${counts.inferred} M${counts.mixed} U${counts.unknown}`;
		const suffix = unresolved ? `${provenance}; ${unresolved} unresolved ref(s)` : provenance;
		rows.push({
			nodes: [source, target],
			flows: bundle.map(({ flow }) => flow),
			link: true,
			draw: (width, selected) => arrow(width, selected, from, to, suffix),
		});
	}
	for (const [id, title] of labels) {
		if (!used.has(id)) rows.push({ nodes: [id], flows: [], draw: () => `  [${title}]` });
	}
	return frame(options, {
		title: "Level 1: zones | modeled flows (D detected, I inferred, M mixed, U unknown)",
		empty: "No zones in this scope",
		rows,
		counts: { nodes: context.zones.size, flows: context.flows.length, links: bundles.size },
		nodeType: "zones",
		linkType: "bundles",
	});
}

/** Rank components by unique incident flows, preferring cross-zone relationships. */
export function renderLevel2ScopeDfd(
	graph: FlowGraph,
	records: DfdRecords,
	options: TerminalDfdOptions,
): TerminalDfdView {
	const context = projectContext(graph, records, options);
	if (!context) return notice("Level 2: scope unavailable", options);
	const crossing = new Map<string, number>();
	const volume = new Map<string, number>();
	const candidates = new Set(context.scopeNodes);
	let linkCount = 0;
	for (const { flow, links } of context.flows) {
		linkCount += links.length;
		for (const id of new Set(links.flatMap(({ source, target }) => [source, target]))) {
			candidates.add(id);
			bump(volume, id);
			if (flow.sourceZoneId !== flow.targetZoneId) bump(crossing, id);
		}
	}
	const selectedItem =
		options.selectedId === undefined ? undefined : context.flows.find(({ flow }) => flow.id === options.selectedId);
	const pinned = new Set<string>();
	for (const { source, target } of selectedItem?.links ?? []) {
		const added = Number(!pinned.has(source)) + Number(target !== source && !pinned.has(target));
		if (pinned.size + added > COMPONENT_LIMIT) continue;
		pinned.add(source);
		pinned.add(target);
	}
	const sorted = [...candidates].sort(
		(a, b) =>
			score(crossing, b) - score(crossing, a) ||
			score(volume, b) - score(volume, a) ||
			Number(context.scopeNodes.has(b)) - Number(context.scopeNodes.has(a)) ||
			compare(a, b),
	);
	const ranked = topWithPinned(sorted, COMPONENT_LIMIT, pinned);
	const labels = new Map(
		ranked.map((id, i) => [id, `C${i + 1} ${label(context.components.get(id)?.label, "Component")}`]),
	);
	const orderedFlows = [...context.flows].sort(
		(a, b) =>
			Number(b.flow.sourceZoneId !== b.flow.targetZoneId) - Number(a.flow.sourceZoneId !== a.flow.targetZoneId) ||
			compare(a.flow.id, b.flow.id),
	);
	const rows: Row[] = [];
	const used = new Set<string>();
	for (const { flow, links, confidence } of orderedFlows) {
		for (const link of links) {
			const from = labels.get(link.source);
			const to = labels.get(link.target);
			if (!from || !to) continue;
			used.add(link.source);
			used.add(link.target);
			rows.push(componentRow(flow, link, from, to));
		}
		if (!links.length) {
			const reason = !flow.flowEdgeIds.length
				? "Zone only"
				: confidence === "unknown"
					? "Component link unknown"
					: "No component link in scope";
			rows.push({
				nodes: [],
				flows: [flow],
				draw: (_, selected) => `${marker(selected)}${reason}: ${label(flow.title, "Flow")}`,
			});
		}
	}
	for (const [id, title] of labels) {
		if (!used.has(id)) rows.push({ nodes: [id], flows: [], draw: () => `  [${title}]` });
	}
	return frame(options, {
		title: "Level 2: scope | ranked modeled components",
		empty: "No components or modeled flows in this scope",
		rows,
		counts: { nodes: candidates.size, flows: context.flows.length, links: linkCount },
		nodeType: "components",
		linkType: "links",
	});
}

/** Show only direct, direction-checked neighbors of a canonical component. */
export function renderEgoGraphDfd(graph: FlowGraph, records: DfdRecords, options: TerminalDfdOptions): TerminalDfdView {
	const context = projectContext(graph, records, options);
	if (!context) return notice("Ego unavailable: scope not found", options);
	const selected = context.flows.find(({ flow }) => flow.id === options.selectedId);
	const candidates = selected?.links ?? [];
	const sources = new Set(candidates.map(({ source }) => source).filter((id) => context.scopeNodes.has(id)));
	const targets = new Set(candidates.map(({ target }) => target).filter((id) => context.scopeNodes.has(id)));
	const anchor =
		options.componentId ?? (sources.size === 1 ? [...sources][0] : targets.size === 1 ? [...targets][0] : undefined);
	if (
		anchor === undefined ||
		(!context.scopeNodes.has(anchor) &&
			!context.flows.some(({ links }) => links.some(({ source, target }) => source === anchor || target === anchor)))
	) {
		return notice("Ego unavailable: select a flow with an unambiguous component", options);
	}
	const name = (id: string) => label(context.components.get(id)?.label, "Component");
	const incoming: Row[] = [];
	const outgoing: Row[] = [];
	const neighbors = new Set([anchor]);
	for (const { flow, links } of context.flows) {
		for (const link of links) {
			if (link.source !== anchor && link.target !== anchor) continue;
			const direction = link.source === link.target ? "self" : link.target === anchor ? "in" : "out";
			const group = direction === "in" ? incoming : outgoing;
			group.push(componentRow(flow, link, name(link.source), name(link.target), direction));
			neighbors.add(link.source);
			neighbors.add(link.target);
		}
	}
	const rows = [...incoming, ...outgoing];
	const egoFlowIds = [...new Set(rows.flatMap((row) => row.flows.map(({ id }) => id)))];
	return {
		...frame(options, {
			title: `Ego: ${name(anchor)} | one hop`,
			empty: "No confirmed component links in this view",
			rows,
			counts: { nodes: rows.length ? neighbors.size : 0, flows: egoFlowIds.length, links: rows.length },
			nodeType: "components",
			linkType: "links",
		}),
		egoFlowIds,
		componentId: anchor,
	};
}

function projectContext(
	graph: FlowGraph,
	records: DfdRecords,
	{ scopeId, flowIds }: TerminalDfdOptions,
): Context | undefined {
	const scopes = new Map(records.scopes.map((scope) => [scope.id, scope]));
	if (!scopes.has(scopeId)) return undefined;
	const children = new Map<string, string[]>();
	for (const { id, parentId } of scopes.values()) {
		if (parentId === undefined) continue;
		const siblings = children.get(parentId) ?? [];
		siblings.push(id);
		children.set(parentId, siblings);
	}
	const scopeIds = new Set([scopeId]);
	const components = new Map(graph.nodes.map((node) => [node.id, node]));
	const scopeNodes = new Set<string>();
	for (const id of scopeIds) {
		for (const child of children.get(id) ?? []) scopeIds.add(child);
		for (const node of scopes.get(id)?.flowNodeIds ?? []) if (components.has(node)) scopeNodes.add(node);
	}
	const ancestors = new Set<string>();
	for (let id = scopes.get(scopeId)?.parentId; id !== undefined && !ancestors.has(id); id = scopes.get(id)?.parentId) {
		ancestors.add(id);
	}
	const zonesById = new Map(records.trustZones.map((zone) => [zone.id, zone]));
	const zones = new Map<string, TrustZone>();
	for (const zone of zonesById.values()) {
		if (scopeIds.has(zone.scopeId) || zone.flowNodeIds.some((node) => scopeNodes.has(node))) zones.set(zone.id, zone);
	}
	const members = new Map([...zonesById].map(([id, zone]) => [id, new Set(zone.flowNodeIds)]));
	const edges = new Map(graph.edges.map((edge) => [edge.id, edge]));
	const flows: ContextFlow[] = [];
	for (const flow of [...records.dataFlows].sort((a, b) => compare(a.id, b.id))) {
		const local = scopeIds.has(flow.scopeId);
		const sourceZone = zonesById.get(flow.sourceZoneId);
		const targetZone = zonesById.get(flow.targetZoneId);
		if (flowIds) {
			// When the caller supplies an authoritative flow set (e.g. scope context or active filter), honor it.
			if (!flowIds.has(flow.id)) continue;
		} else {
			const touchingZone =
				(sourceZone && scopeIds.has(sourceZone.scopeId)) || (targetZone && scopeIds.has(targetZone.scopeId));
			if (
				!local &&
				!ancestors.has(flow.scopeId) &&
				!touchingZone &&
				!flow.flowEdgeIds.some((id) => {
					const edge = edges.get(id);
					return edge && (scopeNodes.has(edge.source) || scopeNodes.has(edge.target));
				})
			) {
				continue;
			}
		}
		const refs = flowLinks(flow, edges, components, members);
		const links = local
			? refs.links
			: refs.links.filter(({ source, target }) => scopeNodes.has(source) || scopeNodes.has(target));
		if (sourceZone) zones.set(sourceZone.id, sourceZone);
		if (targetZone) zones.set(targetZone.id, targetZone);
		flows.push({ flow, links, confidence: refs.confidence, unresolved: refs.unresolved });
	}
	return { components, scopeNodes, zones, flows };
}

function flowLinks(
	flow: DataFlow,
	edges: ReadonlyMap<string, Edge>,
	components: ReadonlyMap<string, Node>,
	members: ReadonlyMap<string, Set<string>>,
): Pick<ContextFlow, "links" | "confidence" | "unresolved"> {
	const sourceMembers = members.get(flow.sourceZoneId);
	const targetMembers = members.get(flow.targetZoneId);
	const pairs = new Map<string, ComponentLink>();
	const confidence = new Set<Edge["confidence"]>();
	let unresolved = 0;
	for (const id of new Set(flow.flowEdgeIds)) {
		const edge = edges.get(id);
		if (
			!edge ||
			STRUCTURAL.has(edge.kind) ||
			!components.has(edge.source) ||
			!components.has(edge.target) ||
			!sourceMembers?.has(edge.source) ||
			!targetMembers?.has(edge.target)
		) {
			unresolved++;
			continue;
		}
		const { source, target } = edge;
		const key = JSON.stringify([source, target]);
		const first = pairs.get(key);
		pairs.set(key, {
			source,
			target,
			confidence: first && first.confidence !== edge.confidence ? "mixed" : edge.confidence,
		});
		confidence.add(edge.confidence);
	}
	return {
		links: [...pairs.values()].sort((a, b) => compare(a.source, b.source) || compare(a.target, b.target)),
		confidence: confidence.size > 1 ? "mixed" : (confidence.values().next().value ?? "unknown"),
		unresolved,
	};
}

function componentRow(
	flow: DataFlow,
	link: ComponentLink,
	from: string,
	to: string,
	direction?: "in" | "out" | "self",
): Row {
	const note = `${direction ? `${direction}; ` : ""}${link.confidence}: ${label(flow.title, "Flow")}`;
	return {
		nodes: [link.source, link.target],
		flows: [flow],
		link: true,
		draw: (width, selected) => arrow(width, selected, from, to, note),
	};
}

function topWithPinned(sorted: readonly string[], limit: number, pinned: ReadonlySet<string>): string[] {
	if (sorted.length <= limit || pinned.size === 0) return sorted.slice(0, limit);
	const keptPinned = sorted.filter((id) => pinned.has(id)).slice(0, limit);
	const keptSet = new Set(keptPinned);
	const result: string[] = [];
	let nonPinnedBudget = limit - keptSet.size;
	for (const id of sorted) {
		if (keptSet.has(id)) {
			result.push(id);
		} else if (nonPinnedBudget > 0) {
			result.push(id);
			nonPinnedBudget--;
		}
	}
	return result;
}

function frame(options: TerminalDfdOptions, content: ViewContent): TerminalDfdView {
	const width = cells(options.width);
	const height = cells(options.height);
	const budget = width < 16 ? 0 : Math.max(0, height - 1);
	const requested = options.selectedId;
	const selectedRow =
		requested === undefined ? -1 : content.rows.findIndex((row) => row.flows.some(({ id }) => id === requested));
	const needsSelectionLine = selectedRow >= 0 && content.rows[selectedRow].flows.length > 1;
	// Scroll only when an explicit selection would otherwise fall below the viewport.
	const window = (size: number) => {
		const start = Math.max(0, selectedRow - size + 1);
		return content.rows.slice(start, start + size);
	};
	const omitted = (rows: readonly Row[]) => {
		const nodes = new Set(rows.flatMap((row) => row.nodes)).size;
		const flows = new Set(rows.flatMap((row) => row.flows.map(({ id }) => id))).size;
		const links = rows.filter((row) => row.link).length;
		const counts = content.counts;
		return [
			counts.nodes > nodes ? `${counts.nodes - nodes} ${content.nodeType}` : "",
			counts.flows > flows ? `${counts.flows - flows} flows` : "",
			counts.links > links ? `${counts.links - links} ${content.linkType}` : "",
		].filter(Boolean);
	};
	let rowBudget = budget;
	let visible = window(rowBudget);
	let hidden = omitted(visible);
	let showSelected =
		needsSelectionLine && visible.some((row) => row.flows.length > 1 && row.flows.some(({ id }) => id === requested));
	// Reserve footer lines for overflow and multi-flow bundle selection without exceeding height.
	for (;;) {
		const reservedOverflow = hidden.length > 0 ? 1 : 0;
		const reservedSelected = showSelected ? 1 : 0;
		const target = Math.max(0, budget - reservedOverflow - reservedSelected);
		if (target === rowBudget) break;
		// Only reserve a Selected line when at least one row remains visible to show the bundle.
		if (showSelected && target === 0) {
			showSelected = false;
			continue;
		}
		rowBudget = target;
		visible = window(rowBudget);
		hidden = omitted(visible);
		showSelected =
			showSelected && visible.some((row) => row.flows.length > 1 && row.flows.some(({ id }) => id === requested));
	}
	const overflowSummary = hidden.length ? `Hidden: ${hidden.join(", ")}` : undefined;
	const flows = new Map(visible.flatMap((row) => row.flows.map((flow) => [flow.id, flow] as const)));
	const selected = requested === undefined ? undefined : flows.get(requested);
	const lines = [content.title];
	for (const row of visible) lines.push(row.draw(width, selected !== undefined && row.flows.includes(selected)));
	if (showSelected && selected) lines.push(`Selected: ${label(selected.title, "Flow")}`);
	if (overflowSummary) lines.push(overflowSummary);
	else if (!content.rows.length) lines.push(content.empty);
	return {
		lines: width ? lines.slice(0, height).map((line) => clip(line, width)) : [],
		selectableIds: [...flows.keys()],
		...(selected === undefined ? {} : { selectedId: selected.id }),
		...(overflowSummary === undefined ? {} : { overflowSummary }),
	};
}

function notice(message: string, options: TerminalDfdOptions): TerminalDfdView {
	const width = cells(options.width);
	return { lines: width && cells(options.height) ? [clip(message, width)] : [], selectableIds: [] };
}

function arrow(width: number, selected: boolean, from: string, to: string, suffix: string): string {
	const labelsWidth = Math.max(0, width - 10);
	const suffixWidth = Math.min(Math.max(0, labelsWidth - 14), 4 + cellBound(suffix));
	const peerWidth = Math.max(0, Math.floor((labelsWidth - suffixWidth) / 2));
	const fromWidth = Math.max(0, labelsWidth - suffixWidth - peerWidth);
	return `${marker(selected)}[${clip(from, fromWidth)}] -> [${clip(to, peerWidth)}]${suffixWidth > 4 ? ` | ${clip(suffix, suffixWidth - 3)}` : ""}`;
}

function label(text: string | undefined, fallback: string): string {
	return text?.replace(/[\p{C}\s]+/gu, " ").trim() || fallback;
}

function clip(text: string, width: number): string {
	if (width <= 0) return "";
	if (cellBound(text) <= width) return text;
	const ellipsis = width < 4 ? "." : "...";
	let used = 0;
	let end = 0;
	for (const { segment, index } of graphemes.segment(text)) {
		used += graphemeCellWidth(segment);
		if (used > width - ellipsis.length) break;
		end = index + segment.length;
	}
	return `${text.slice(0, end)}${ellipsis}`;
}

function graphemeCellWidth(segment: string): number {
	if (segment.length === 1) {
		const code = segment.charCodeAt(0);
		if (code >= 0x20 && code <= 0x7e) return 1;
	}
	if (ZERO_WIDTH_GRAPHEME.test(segment)) return 0;
	return segment.includes("\uFE0F") || segment.includes("\u20E3") || WIDE_GRAPHEME.test(segment) ? 2 : 1;
}

function cellBound(text: string): number {
	if (PRINTABLE_ASCII.test(text)) return text.length;
	let width = 0;
	for (const { segment } of graphemes.segment(text)) width += graphemeCellWidth(segment);
	return width;
}

function cells(value: number): number {
	return Number.isFinite(value) ? Math.max(0, Math.floor(value)) : 0;
}

function marker(selected: boolean): string {
	return selected ? "> " : "  ";
}

function compare(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function score(counts: ReadonlyMap<string, number>, id: string): number {
	return counts.get(id) ?? 0;
}

function bump(counts: Map<string, number>, id: string): void {
	counts.set(id, score(counts, id) + 1);
}
