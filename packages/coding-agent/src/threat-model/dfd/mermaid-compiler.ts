import type { FlowGraph } from "../../flow/types.ts";
import type { DataFlow } from "../architecture.ts";
import { indexFlowGraph } from "../scope/flow-adapter.ts";
import type { ModelRecords } from "../workspace.ts";

export type DfdRecords = Pick<ModelRecords, "scopes" | "trustZones" | "dataFlows">;

export interface MermaidDfdShard {
	index: number;
	scopeId: string;
	componentIds: string[];
	dataFlowIds: string[];
	source: string;
}

interface DiagramNode {
	key: string;
	componentId?: string;
	label: string;
	zoneId?: string;
}

interface DiagramEdge {
	flowId: string;
	from: DiagramNode;
	to: DiagramNode;
	label: string;
}

const MAX_DIAGRAM_NODES = 20;
// Strictly below lovely-mermaid's MAX_EDGES = 512 so shards never trigger truncation warnings.
const MAX_SHARD_EDGES = 500;
const OVERFLOW_NODE = "continuation";
const STRUCTURAL_EDGE_KINDS = new Set<FlowGraph["edges"][number]["kind"]>(["dependency", "call", "execute"]);

/** Compile a selected scope and its descendants into bounded Mermaid diagrams; structural links are not DFD flows. */
export function compileMermaidDfd(graph: FlowGraph, records: DfdRecords, scopeId: string): MermaidDfdShard[] {
	const { nodes, edges } = indexFlowGraph(graph);
	const scopes = indexRecords(records.scopes, "scope");
	const zones = indexRecords(records.trustZones, "trust zone");
	const flows = indexRecords(records.dataFlows, "data flow");
	if (!scopes.has(scopeId)) throw new Error(`Unknown DFD scope: ${scopeId}`);
	const children = new Map<string | undefined, string[]>();
	for (const scope of scopes.values()) {
		if (scope.parentId !== undefined && !scopes.has(scope.parentId)) {
			throw new Error(`Scope ${scope.id} references an unknown parent: ${scope.parentId}`);
		}
		const siblings = children.get(scope.parentId) ?? [];
		siblings.push(scope.id);
		children.set(scope.parentId, siblings);
		for (const id of scope.flowNodeIds) {
			if (!nodes.has(id)) throw new Error(`Scope ${scope.id} references an unknown graph node: ${id}`);
		}
	}
	if (scopeTree(children, children.get(undefined) ?? []).size !== scopes.size) {
		throw new Error("Scope hierarchy contains a cycle.");
	}
	const visibleScopes = scopeTree(children, [scopeId]);
	const visibleIds = new Set(
		[...scopes.values()].filter((scope) => visibleScopes.has(scope.id)).flatMap((scope) => scope.flowNodeIds),
	);

	const zoneMembers = new Map<string, Set<string>>();
	const memberships = new Map<string, string[]>();
	for (const zone of zones.values()) {
		if (!scopes.has(zone.scopeId))
			throw new Error(`Trust zone ${zone.id} references an unknown scope: ${zone.scopeId}`);
		const members = new Set(zone.flowNodeIds);
		zoneMembers.set(zone.id, members);
		for (const id of members) {
			if (!nodes.has(id)) throw new Error(`Trust zone ${zone.id} references an unknown graph node: ${id}`);
			const list = memberships.get(id) ?? [];
			list.push(zone.id);
			memberships.set(id, list);
		}
	}

	const visible = new Map<string, DiagramNode>();
	const relationships: DiagramEdge[] = [];
	const component = (id: string, zoneId?: string): DiagramNode => ({
		key: `component:${id}`,
		componentId: id,
		label: nodes.get(id)?.label.trim() || "Component",
		zoneId,
	});
	for (const id of visibleIds) {
		const membership = memberships.get(id) ?? [];
		const relevant = membership.filter((id) => visibleScopes.has(zones.get(id)?.scopeId ?? ""));
		const zoneId = relevant.length === 1 ? relevant[0] : membership.length === 1 ? membership[0] : undefined;
		const item = component(id, zoneId);
		visible.set(item.key, item);
	}
	const intendedZones = new Map<string, Set<string>>();
	for (const flow of flows.values()) {
		if (!scopes.has(flow.scopeId))
			throw new Error(`Data flow ${flow.id} references an unknown scope: ${flow.scopeId}`);
		const source = zones.get(flow.sourceZoneId);
		const target = zones.get(flow.targetZoneId);
		if (!source || !target) throw new Error(`Data flow ${flow.id} references an unknown trust zone.`);
		const caption =
			source.id === target.id
				? flowCaption(flow)
				: `Trust crossing: ${source.title} to ${target.title} - ${flowCaption(flow)}`;
		let emitted = 0;
		for (const edgeId of [...new Set(flow.flowEdgeIds)].sort()) {
			const edge = edges.get(edgeId);
			// Tolerate unresolved or structural graph edges on read-only render instead of failing drifted snapshots.
			if (!edge || STRUCTURAL_EDGE_KINDS.has(edge.kind)) continue;
			// A saved zone relationship can outlive a matching static graph association.
			if (!zoneMembers.get(source.id)?.has(edge.source) || !zoneMembers.get(target.id)?.has(edge.target)) continue;
			if (!visibleIds.has(edge.source) && !visibleIds.has(edge.target)) continue;
			const from = component(edge.source, source.id);
			const to = component(edge.target, target.id);
			for (const endpoint of [from, to]) {
				if (!visible.has(endpoint.key) || endpoint.zoneId === undefined) continue;
				const candidates = intendedZones.get(endpoint.key) ?? new Set<string>();
				candidates.add(endpoint.zoneId);
				intendedZones.set(endpoint.key, candidates);
			}
			relationships.push({ flowId: flow.id, from, to, label: caption });
			emitted++;
		}
		if (emitted === 0 && visibleScopes.has(flow.scopeId)) {
			const from = { key: `zone-point:${source.id}`, label: `${source.title} (zone only)`, zoneId: source.id };
			const to = { key: `zone-point:${target.id}`, label: `${target.title} (zone only)`, zoneId: target.id };
			visible.set(from.key, from);
			visible.set(to.key, to);
			relationships.push({ flowId: flow.id, from, to, label: caption });
		}
	}
	for (const [key, candidates] of intendedZones) {
		const item = visible.get(key);
		if (item) item.zoneId = candidates.size === 1 ? [...candidates][0] : undefined;
	}

	const items = [...visible.values()].sort((a, b) => compareText(a.key, b.key));
	const needsContinuation = relationships.some((edge) => !visible.has(edge.from.key) || !visible.has(edge.to.key));
	const nodesPerShard =
		items.length + Number(needsContinuation) <= MAX_DIAGRAM_NODES ? MAX_DIAGRAM_NODES : MAX_DIAGRAM_NODES - 1;
	const pageCount = Math.max(1, Math.ceil(items.length / nodesPerShard));
	const pageByKey = new Map(items.map((item, i) => [item.key, Math.floor(i / nodesPerShard)]));
	const edgesByPage: DiagramEdge[][] = Array.from({ length: pageCount }, () => []);
	for (const edge of relationships) {
		const from = pageByKey.get(edge.from.key);
		const to = pageByKey.get(edge.to.key);
		if (from !== undefined) edgesByPage[from].push(edge);
		if (to !== undefined && from !== to) edgesByPage[to].push(edge);
	}
	const pageFirstShard: number[] = [];
	let nextShardIndex = 0;
	for (let page = 0; page < pageCount; page++) {
		pageFirstShard.push(nextShardIndex);
		nextShardIndex += Math.max(1, Math.ceil(edgesByPage[page].length / MAX_SHARD_EDGES));
	}
	const shardByKey = new Map(items.map((item, i) => [item.key, pageFirstShard[Math.floor(i / nodesPerShard)]]));
	const shards: MermaidDfdShard[] = [];
	for (let page = 0; page < pageCount; page++) {
		const itemsOnPage = items.slice(page * nodesPerShard, (page + 1) * nodesPerShard);
		const componentIds = itemsOnPage.flatMap((item) => (item.componentId === undefined ? [] : [item.componentId]));
		const pageEdges = edgesByPage[page];
		const chunkCount = Math.max(1, Math.ceil(pageEdges.length / MAX_SHARD_EDGES));
		for (let chunk = 0; chunk < chunkCount; chunk++) {
			const chunkEdges = pageEdges.slice(chunk * MAX_SHARD_EDGES, (chunk + 1) * MAX_SHARD_EDGES);
			shards.push({
				index: shards.length,
				scopeId,
				componentIds,
				dataFlowIds: [...new Set(chunkEdges.map((edge) => edge.flowId))].sort(),
				source: renderShard(itemsOnPage, chunkEdges, zones, shardByKey),
			});
		}
	}
	return shards;
}

function renderShard(
	items: DiagramNode[],
	edges: DiagramEdge[],
	zones: Map<string, DfdRecords["trustZones"][number]>,
	shardByKey: Map<string, number>,
): string {
	const lines = ["flowchart LR", "  %% Modeled data flows; not a runtime trace."];
	const mermaidIds = new Map(items.map((item, index) => [item.key, `n${index}`]));
	const grouped = new Map<string | undefined, DiagramNode[]>();
	for (const item of items) {
		const group = grouped.get(item.zoneId) ?? [];
		group.push(item);
		grouped.set(item.zoneId, group);
	}
	const groups = [...grouped.entries()].sort(([a], [b]) => compareText(a ?? "", b ?? ""));
	for (let i = 0; i < groups.length; i++) {
		const [zoneId, group] = groups[i];
		if (zoneId !== undefined)
			lines.push(`  subgraph z${i}["${escapeMermaidLabel(zones.get(zoneId)?.title ?? "Zone")}"]`);
		for (const item of group) {
			const indent = zoneId === undefined ? "  " : "    ";
			lines.push(`${indent}${mermaidIds.get(item.key)}["${escapeMermaidLabel(item.label)}"]`);
		}
		if (zoneId !== undefined) lines.push("  end");
	}
	if (edges.some((edge) => !mermaidIds.has(edge.from.key) || !mermaidIds.has(edge.to.key))) {
		lines.push(`  ${OVERFLOW_NODE}["Components in other views"]`);
	}
	for (const edge of edges) {
		const from = mermaidIds.get(edge.from.key);
		const to = mermaidIds.get(edge.to.key);
		const remote = from === undefined ? edge.from : to === undefined ? edge.to : undefined;
		const remoteShard = remote === undefined ? undefined : shardByKey.get(remote.key);
		const peer = remote
			? ` | ${from === undefined ? "from" : "to"} ${remote.label} (${remoteShard === undefined ? "outside scope" : `view ${remoteShard + 1}`})`
			: "";
		lines.push(
			`  ${from ?? OVERFLOW_NODE} -->|"${escapeMermaidLabel(`${edge.label}${peer}`)}"| ${to ?? OVERFLOW_NODE}`,
		);
	}
	return `${lines.join("\n")}\n`;
}

function flowCaption(flow: DataFlow): string {
	return flow.dataCategories.length ? `${flow.title}: ${flow.dataCategories.join(", ")}` : flow.title;
}

function escapeMermaidLabel(value: string): string {
	// Numeric Mermaid entities keep untrusted labels out of grammar and directives.
	return (
		value
			.replace(/\s+/gu, " ")
			.trim()
			.replace(/[^A-Za-z0-9 ,._:/-]/gu, (character) => `#${character.codePointAt(0)};`) || "Unnamed"
	);
}

function indexRecords<T extends { id: string }>(records: T[], kind: string): Map<string, T> {
	const index = new Map<string, T>();
	for (const record of [...records].sort((a, b) => compareText(a.id, b.id))) {
		if (!record.id.trim() || index.has(record.id)) throw new Error(`Empty or duplicate ${kind} ID: ${record.id}`);
		index.set(record.id, record);
	}
	return index;
}

function scopeTree(children: Map<string | undefined, string[]>, roots: string[]): Set<string> {
	const ids = new Set(roots);
	for (const id of ids) for (const child of children.get(id) ?? []) ids.add(child);
	return ids;
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
