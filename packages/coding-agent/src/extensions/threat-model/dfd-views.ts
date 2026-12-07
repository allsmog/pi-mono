// Zones (Level 1) and Scope (Level 2) text DFD views shown in the threat-model inspector.

import { sliceByColumn, visibleWidth } from "@earendil-works/pi-tui";
import type { FlowGraph } from "../../flow/types.ts";
import type { DataFlow, TrustZone } from "../../threat-model/architecture.ts";
import type { DfdRecords } from "../../threat-model/dfd/mermaid-compiler.ts";

/**
 * Controls, format characters (bidi overrides included) and line separators, for `replace` only (the flag is global).
 * U+200D (zero-width joiner) is kept: it joins emoji sequences such as a family into one grapheme.
 */
export const terminalUnsafeChars = /(?!\u200d)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

export interface TerminalDfdOptions {
	scopeId: string;
	width: number;
	height: number;
	selectedId?: string;
	/** Canonical flow records that contribute to the view. */
	flowIds: ReadonlySet<string>;
}

export interface TerminalDfdView {
	lines: string[];
	/** Unique canonical flow IDs, in visible row order. */
	selectableIds: string[];
	selectedId?: string;
	overflowSummary?: string;
}

type Edge = FlowGraph["edges"][number];
type Confidence = Edge["confidence"] | "mixed" | "unknown";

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
	components: Map<string, string>;
	scopeNodes: Set<string>;
	zones: Map<string, TrustZone>;
	flows: ContextFlow[];
}

type Row = { nodes: readonly string[]; flows: readonly DataFlow[] } & (
	| { kind: "link"; from: string; to: string; note: string }
	| { kind: "text"; text: string }
);

interface ViewContent {
	title: string;
	empty: string;
	rows: Row[];
	/** Totals behind the overflow summary: nodes, flows, links, each with its noun. */
	totals: [number, string][];
}

const ZONE_LIMIT = 6;

/** Bundle modeled zone relationships by their recorded direction, without asserting component links. */
export function renderLevel1ZoneDfd(
	graph: FlowGraph,
	records: DfdRecords,
	options: TerminalDfdOptions,
): TerminalDfdView {
	const context = projectContext(graph, records, options);
	if (!context) return notice("Level 1: scope unavailable", options);
	const bundles = Map.groupBy(context.flows, ({ flow }) => JSON.stringify([flow.sourceZoneId, flow.targetZoneId]));
	const selected = context.flows.find(({ flow }) => flow.id === options.selectedId)?.flow;
	const pinned = new Set(selected ? [selected.sourceZoneId, selected.targetZoneId] : []);
	const ranked = rankNodes(
		context.zones.keys(),
		context.flows,
		({ flow }) => [flow.sourceZoneId, flow.targetZoneId],
		ZONE_LIMIT,
		pinned,
		new Set(),
	);
	const labels = new Map(
		ranked.map((id, i) => [id, `Z${i + 1} ${label(context.zones.get(id)?.title, "Unknown zone")}`]),
	);
	const sortedBundles = [...bundles].sort(
		([a, first], [b, second]) =>
			Number(crosses(second[0].flow)) - Number(crosses(first[0].flow)) ||
			second.length - first.length ||
			compare(a, b),
	);
	const rows: Row[] = [];
	for (const [, bundle] of sortedBundles) {
		const { sourceZoneId: source, targetZoneId: target } = bundle[0].flow;
		const from = labels.get(source);
		const to = labels.get(target);
		if (!from || !to) continue;
		const tally = (confidence: Confidence) => bundle.filter((item) => item.confidence === confidence).length;
		const unresolved = bundle.reduce((sum, item) => sum + item.unresolved, 0);
		const provenance = `${bundle.length} flow(s) D${tally("detected")} I${tally("inferred")} M${tally("mixed")} U${tally("unknown")}`;
		const note = unresolved ? `${provenance}; ${unresolved} unresolved ref(s)` : provenance;
		rows.push({ kind: "link", nodes: [source, target], flows: bundle.map(({ flow }) => flow), from, to, note });
	}
	return frame(options, {
		title: "Level 1: zones | modeled flows (D detected, I inferred, M mixed, U unknown)",
		empty: "No zones in this scope",
		rows: withIdleNodes(rows, labels),
		totals: [
			[context.zones.size, "zones"],
			[context.flows.length, "flows"],
			[bundles.size, "bundles"],
		],
	});
}

const COMPONENT_LIMIT = 10;

/** Rank components by unique incident flows, preferring cross-zone relationships. */
export function renderLevel2ScopeDfd(
	graph: FlowGraph,
	records: DfdRecords,
	options: TerminalDfdOptions,
): TerminalDfdView {
	const context = projectContext(graph, records, options);
	if (!context) return notice("Level 2: scope unavailable", options);
	const candidates = new Set(context.scopeNodes);
	for (const { links } of context.flows) for (const { source, target } of links) candidates.add(source).add(target);
	const selected = context.flows.find(({ flow }) => flow.id === options.selectedId);
	// Pin whole links of the selected flow so its rows stay drawable.
	const pinned = new Set<string>();
	for (const { source, target } of selected?.links ?? []) {
		const added = Number(!pinned.has(source)) + Number(target !== source && !pinned.has(target));
		if (pinned.size + added <= COMPONENT_LIMIT) pinned.add(source).add(target);
	}
	const ranked = rankNodes(
		candidates,
		context.flows,
		({ links }) => links.flatMap(({ source, target }) => [source, target]),
		COMPONENT_LIMIT,
		pinned,
		context.scopeNodes,
	);
	const labels = new Map(ranked.map((id, i) => [id, `C${i + 1} ${label(context.components.get(id), "Component")}`]));
	// Flows arrive sorted by ID; the stable sort keeps that order within each group.
	const ordered = [...context.flows].sort((a, b) => Number(crosses(b.flow)) - Number(crosses(a.flow)));
	const rows: Row[] = [];
	for (const { flow, links, confidence } of ordered) {
		const title = label(flow.title, "Flow");
		for (const { source, target, confidence: linkConfidence } of links) {
			const from = labels.get(source);
			const to = labels.get(target);
			if (from && to) {
				rows.push({
					kind: "link",
					nodes: [source, target],
					flows: [flow],
					from,
					to,
					note: `${linkConfidence}: ${title}`,
				});
			}
		}
		if (links.length) continue;
		const reason = !flow.flowEdgeIds.length
			? "Zone only"
			: confidence === "unknown"
				? "Component link unknown"
				: "No component link in scope";
		rows.push({ kind: "text", nodes: [], flows: [flow], text: `${reason}: ${title}` });
	}
	return frame(options, {
		title: "Level 2: scope | ranked modeled components",
		empty: "No components or modeled flows in this scope",
		rows: withIdleNodes(rows, labels),
		totals: [
			[candidates.size, "components"],
			[context.flows.length, "flows"],
			[context.flows.reduce((sum, { links }) => sum + links.length, 0), "links"],
		],
	});
}

function projectContext(
	graph: FlowGraph,
	records: DfdRecords,
	{ scopeId, flowIds }: TerminalDfdOptions,
): Context | undefined {
	const scopes = new Map(records.scopes.map((scope) => [scope.id, scope]));
	if (!scopes.has(scopeId)) return undefined;
	const children = Map.groupBy(records.scopes, ({ parentId }) => parentId);
	const components = new Map(graph.nodes.map((node) => [node.id, node.label]));
	const scopeIds = new Set([scopeId]);
	const scopeNodes = new Set<string>();
	for (const id of scopeIds) {
		for (const child of children.get(id) ?? []) scopeIds.add(child.id);
		for (const node of scopes.get(id)?.flowNodeIds ?? []) if (components.has(node)) scopeNodes.add(node);
	}
	const zonesById = new Map(records.trustZones.map((zone) => [zone.id, zone]));
	const zones = new Map(
		[...zonesById].filter(
			([, zone]) => scopeIds.has(zone.scopeId) || zone.flowNodeIds.some((node) => scopeNodes.has(node)),
		),
	);
	const members = new Map([...zonesById].map(([id, zone]) => [id, new Set(zone.flowNodeIds)]));
	const edges = new Map(graph.edges.map((edge) => [edge.id, edge]));
	const flows: ContextFlow[] = [];
	for (const flow of records.dataFlows.filter(({ id }) => flowIds.has(id)).sort((a, b) => compare(a.id, b.id))) {
		for (const id of [flow.sourceZoneId, flow.targetZoneId]) {
			const zone = zonesById.get(id);
			if (zone) zones.set(id, zone);
		}
		const refs = flowLinks(flow, edges, components, members);
		// Flows recorded outside this scope only show the links that touch it.
		const links = scopeIds.has(flow.scopeId)
			? refs.links
			: refs.links.filter(({ source, target }) => scopeNodes.has(source) || scopeNodes.has(target));
		flows.push({ ...refs, flow, links });
	}
	return { components, scopeNodes, zones, flows };
}

const STRUCTURAL = new Set<Edge["kind"]>(["dependency", "call", "execute"]);

function flowLinks(
	flow: DataFlow,
	edges: ReadonlyMap<string, Edge>,
	components: ReadonlyMap<string, string>,
	members: ReadonlyMap<string, Set<string>>,
): Omit<ContextFlow, "flow"> {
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
			!members.get(flow.sourceZoneId)?.has(edge.source) ||
			!members.get(flow.targetZoneId)?.has(edge.target)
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

/** Order nodes by cross-zone flows, then all flows, then `preferred`; keep pinned nodes within `limit`. */
function rankNodes(
	candidates: Iterable<string>,
	flows: readonly ContextFlow[],
	ends: (item: ContextFlow) => string[],
	limit: number,
	pinned: ReadonlySet<string>,
	preferred: ReadonlySet<string>,
): string[] {
	const crossing = new Map<string, number>();
	const volume = new Map<string, number>();
	for (const item of flows) {
		for (const id of new Set(ends(item))) {
			volume.set(id, (volume.get(id) ?? 0) + 1);
			if (crosses(item.flow)) crossing.set(id, (crossing.get(id) ?? 0) + 1);
		}
	}
	const score = (counts: ReadonlyMap<string, number>, id: string) => counts.get(id) ?? 0;
	const sorted = [...candidates].sort(
		(a, b) =>
			score(crossing, b) - score(crossing, a) ||
			score(volume, b) - score(volume, a) ||
			Number(preferred.has(b)) - Number(preferred.has(a)) ||
			compare(a, b),
	);
	const kept = new Set(sorted.filter((id) => pinned.has(id)).slice(0, limit));
	let rest = limit - kept.size;
	return sorted.filter((id) => kept.has(id) || rest-- > 0);
}

function withIdleNodes(rows: Row[], labels: ReadonlyMap<string, string>): Row[] {
	const used = new Set(rows.flatMap(({ nodes }) => nodes));
	for (const [id, title] of labels) {
		if (!used.has(id)) rows.push({ kind: "text", nodes: [id], flows: [], text: `[${title}]` });
	}
	return rows;
}

function frame(options: TerminalDfdOptions, content: ViewContent): TerminalDfdView {
	const width = Math.max(0, options.width);
	const height = Math.max(0, options.height);
	const budget = width < 16 ? 0 : Math.max(0, height - 1);
	const requested = options.selectedId;
	const selectedRow = content.rows.findIndex((row) => row.flows.some(({ id }) => id === requested));
	// Scroll only when an explicit selection would otherwise fall below the viewport.
	const window = (size: number) => {
		const start = Math.max(0, selectedRow - size + 1);
		return content.rows.slice(start, start + size);
	};
	const omitted = (rows: readonly Row[]) => {
		const shown = [
			new Set(rows.flatMap(({ nodes }) => nodes)).size,
			new Set(rows.flatMap((row) => row.flows.map(({ id }) => id))).size,
			rows.filter(({ kind }) => kind === "link").length,
		];
		return content.totals.flatMap(([total, noun], i) => (total > shown[i] ? [`${total - shown[i]} ${noun}`] : []));
	};
	// A selected multi-flow bundle gets a Selected line, but never at the cost of its own row.
	let selectedLine = budget > 0 && selectedRow >= 0 && content.rows[selectedRow].flows.length > 1;
	let size = budget;
	let visible = window(size);
	let hidden = omitted(visible);
	// Reserve footer lines for the overflow summary and the Selected line without exceeding height.
	for (;;) {
		const target = Math.max(0, budget - Number(hidden.length > 0) - Number(selectedLine));
		if (target === size) break;
		if (selectedLine && target === 0) {
			selectedLine = false;
			continue;
		}
		size = target;
		visible = window(size);
		hidden = omitted(visible);
	}
	const overflowSummary = hidden.length ? `Hidden: ${hidden.join(", ")}` : undefined;
	const flows = new Map(visible.flatMap((row) => row.flows.map((flow) => [flow.id, flow] as const)));
	const selected = requested === undefined ? undefined : flows.get(requested);
	const lines = [content.title];
	for (const row of visible) {
		const marker = selected && row.flows.includes(selected) ? "> " : "  ";
		lines.push(`${marker}${row.kind === "link" ? arrow(width, row.from, row.to, row.note) : row.text}`);
	}
	if (selectedLine && selected) lines.push(`Selected: ${label(selected.title, "Flow")}`);
	if (overflowSummary) lines.push(overflowSummary);
	else if (!content.rows.length) lines.push(content.empty);
	return {
		lines: width ? lines.slice(0, height).map((line) => clip(line, width)) : [],
		selectableIds: [...flows.keys()],
		...(selected ? { selectedId: selected.id } : {}),
		...(overflowSummary ? { overflowSummary } : {}),
	};
}

function notice(message: string, { width, height }: TerminalDfdOptions): TerminalDfdView {
	return { lines: width > 0 && height > 0 ? [clip(message, width)] : [], selectableIds: [] };
}

function arrow(width: number, from: string, to: string, note: string): string {
	const labelsWidth = Math.max(0, width - 10);
	const noteWidth = Math.min(Math.max(0, labelsWidth - 14), 4 + visibleWidth(note));
	const toWidth = Math.floor((labelsWidth - noteWidth) / 2);
	const fromWidth = labelsWidth - noteWidth - toWidth;
	return `[${clip(from, fromWidth)}] -> [${clip(to, toWidth)}]${noteWidth > 4 ? ` | ${clip(note, noteWidth - 3)}` : ""}`;
}

/** Collapse control, format and whitespace runs so a record title stays on one terminal line. */
function label(text: string | undefined, fallback: string): string {
	// Same exception as terminalUnsafeChars: U+200D stays so joined emoji keep one grapheme.
	return text?.replace(/(?:(?!\u200d)[\p{C}\s])+/gu, " ").trim() || fallback;
}

// Plain-text clip: the inspector styles whole lines, so mid-line ANSI resets would break its colours.
function clip(text: string, width: number): string {
	if (visibleWidth(text) <= width) return text;
	const ellipsis = width < 4 ? "." : "...";
	return `${sliceByColumn(text, 0, width - ellipsis.length, true)}${ellipsis}`;
}

function crosses(flow: DataFlow): boolean {
	return flow.sourceZoneId !== flow.targetZoneId;
}

function compare(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
