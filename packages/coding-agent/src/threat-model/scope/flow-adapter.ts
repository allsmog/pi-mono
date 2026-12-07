import type { FlowGraph } from "../../flow/types.ts";
import type { DataFlow, Evidence, Scope, TrustZone } from "../architecture.ts";
import { readBoundedWorkspaceSource } from "../security/tool-guard.ts";
import type { ManifestScan } from "./manifest-scanner.ts";

type Node = FlowGraph["nodes"][number];
type Edge = FlowGraph["edges"][number];
type SourceAnchor = NonNullable<Node["references"]>[number];

export interface FlowRelationship {
	edgeId: string;
	classification: "structural" | "unconfirmed-data-movement" | "source-supported-data-movement";
	evidenceIds: string[];
}

export interface FlowArchitecture {
	rootScopeId: string;
	scopes: Scope[];
	trustZones: TrustZone[];
	dataFlows: DataFlow[];
	evidence: Evidence[];
	relationships: FlowRelationship[];
	warnings: string[];
}

export interface FlowAdapterOptions {
	/**
	 * Host-computed SHA-256 of the exact workspace file bytes the graph was built from, keyed by POSIX
	 * relative path. Source anchors in these files get a hash so later freshness checks can compare them.
	 */
	sourceHashes?: ReadonlyMap<string, string>;
}

const ROOT_SCOPE = "scope:root";
const SHA256 = /^[a-f0-9]{64}$/;
const IO_KINDS = new Set<Edge["kind"]>(["read", "write", "network", "input", "output", "event"]);
const ZONE_TITLES = { project: "Project components", host: "Host resources", network: "Network peers" };

/** Seed a review from a graph and optional static manifest inventory; no runtime behavior is asserted. */
export function adaptFlowGraph(
	graph: FlowGraph,
	manifests?: ManifestScan,
	options: FlowAdapterOptions = {},
): FlowArchitecture {
	const { nodes, edges, children } = indexFlowGraph(graph);
	// Manifest reads already hashed their files; explicit host hashes take precedence.
	const sourceHashes = new Map<string, string>();
	for (const { provenance } of manifests?.evidence ?? []) {
		if (provenance.kind === "source" && provenance.sha256 !== undefined) {
			sourceHashes.set(provenance.file, provenance.sha256);
		}
	}
	for (const [file, sha256] of options.sourceHashes ?? []) {
		if (SHA256.test(sha256)) sourceHashes.set(file, sha256);
	}
	const anchorSource = { revision: graph.project.gitCommit, sourceHashes };
	const evidence = new Map<string, Evidence>();
	const scopes = new Map<string, Scope>();
	const modules = new Map<string, string>([[".", ROOT_SCOPE]]);
	const nodeScopes = new Map<string, string>();
	const dataFlows: DataFlow[] = [];
	const relationships: FlowRelationship[] = [];
	const trustZones: TrustZone[] = [];
	const root: Scope = {
		id: ROOT_SCOPE,
		title: graph.project.name.trim() || "Workspace",
		description: "Architectural review of the workspace.",
		objectiveIds: [],
		flowNodeIds: [],
		evidenceIds: [],
	};
	scopes.set(root.id, root);

	for (const item of manifests?.evidence ?? []) {
		if (evidence.has(item.id)) throw new Error(`Duplicate manifest evidence: ${item.id}`);
		evidence.set(item.id, item);
	}
	for (const module of [...(manifests?.modules ?? [])].sort((a, b) => compareText(a.directory, b.directory))) {
		for (const id of module.evidenceIds) {
			if (!evidence.has(id))
				throw new Error(`Manifest module ${module.directory} references unknown evidence: ${id}`);
		}
		if (module.directory === ".") {
			root.evidenceIds = [...new Set([...root.evidenceIds, ...module.evidenceIds])].sort();
			continue;
		}
		if (!isRelativePath(module.directory) || modules.has(module.directory)) {
			throw new Error(`Invalid or duplicate manifest directory: ${module.directory}`);
		}
		const id = `scope:module:${module.directory}`;
		scopes.set(id, {
			id,
			parentId: modules.get(containingDirectory(module.directory, modules)) ?? ROOT_SCOPE,
			title: module.title.trim() || module.directory,
			description: "Submodule identified from workspace manifests; not a trust boundary.",
			objectiveIds: [],
			flowNodeIds: [],
			evidenceIds: [...module.evidenceIds].sort(),
		});
		modules.set(module.directory, id);
	}
	const attachedManifestEvidence = new Set([...scopes.values()].flatMap((scope) => scope.evidenceIds));
	for (const item of evidence.values()) {
		if (attachedManifestEvidence.has(item.id)) continue;
		// Standalone deployment and dependency manifests are evidence, not modules by themselves.
		const directory = item.provenance.kind === "source" ? containingDirectory(item.provenance.file, modules) : ".";
		const scope = scopes.get(modules.get(directory) ?? ROOT_SCOPE) ?? root;
		scope.evidenceIds.push(item.id);
	}

	const nodeModules = inferModuleMembership(graph, nodes, children, modules);
	const pending = (children.get(undefined) ?? []).map((node) => ({
		node,
		scopeId: modules.get(nodeModules.get(node.id) ?? ".") ?? ROOT_SCOPE,
	}));
	for (let i = 0; i < pending.length; i++) {
		const { node, scopeId } = pending[i];
		const descendants = children.get(node.id) ?? [];
		const ids = [
			graphEvidence(evidence, `node:${node.id}`, "Component and boundary label from the FlowGraph.", [node.id], []),
			...sourceEvidenceIds(evidence, node.references ?? [], anchorSource),
		];
		let owner = scopes.get(scopeId) ?? root;
		if (descendants.length) {
			owner = {
				id: `scope:component:${node.id}`,
				parentId: scopeId,
				title: node.label.trim() || "Component",
				description: "Nested component from the FlowGraph.",
				objectiveIds: [],
				flowNodeIds: [],
				evidenceIds: [],
			};
			scopes.set(owner.id, owner);
			for (const child of descendants) pending.push({ node: child, scopeId: owner.id });
		}
		owner.flowNodeIds.push(node.id);
		owner.evidenceIds.push(...ids);
		nodeScopes.set(node.id, owner.id);
	}

	const zoneNodes = new Map<Node["boundary"], string[]>();
	for (const node of nodes.values()) {
		const members = zoneNodes.get(node.boundary) ?? [];
		members.push(node.id);
		zoneNodes.set(node.boundary, members);
	}
	for (const boundary of [...zoneNodes.keys()].sort()) {
		const members = zoneNodes.get(boundary) ?? [];
		const id = `zone:${boundary}`;
		const basis = graphEvidence(
			evidence,
			`zone:${boundary}`,
			"FlowGraph nodes sharing a boundary label.",
			members,
			[],
		);
		trustZones.push({
			id,
			scopeId: root.id,
			title: ZONE_TITLES[boundary],
			flowNodeIds: members,
			trustAssumptions: [
				"Provisional grouping from FlowGraph boundary labels; deployment, shared privileges, and trust are unverified.",
			],
			evidenceIds: [
				basis,
				inferenceEvidence(evidence, id, "The FlowGraph boundary labels suggest this provisional trust zone.", [
					basis,
				]),
			],
		});
	}

	for (const edge of edges.values()) {
		const source = nodes.get(edge.source);
		const target = nodes.get(edge.target);
		if (!source || !target) throw new Error(`Invalid endpoints for graph edge: ${edge.id}`);
		const basis = graphEvidence(
			evidence,
			`edge:${edge.id}`,
			`FlowGraph ${edge.kind} relationship (${edge.confidence}).`,
			[source.id, target.id],
			[edge.id],
		);
		const anchors = sourceEvidenceIds(evidence, edge.evidence, anchorSource);
		const ids = [basis, ...anchors];
		const hasMovementAnchor = edge.evidence.some((anchor) => anchor.kind !== "definition" && isSourceAnchor(anchor));
		if (!IO_KINDS.has(edge.kind) || !hasMovementAnchor) {
			relationships.push({
				edgeId: edge.id,
				classification:
					IO_KINDS.has(edge.kind) || edge.kind === "flow" ? "unconfirmed-data-movement" : "structural",
				evidenceIds: ids,
			});
			continue;
		}
		const id = `data-flow:${edge.id}`;
		ids.push(
			inferenceEvidence(
				evidence,
				id,
				"Static source anchors support possible data movement; execution and data categories have not been established.",
				ids,
			),
		);
		relationships.push({ edgeId: edge.id, classification: "source-supported-data-movement", evidenceIds: ids });
		dataFlows.push({
			id,
			scopeId: commonScope(nodeScopes.get(source.id), nodeScopes.get(target.id), scopes),
			title: edge.label.trim() || `Possible ${edge.kind}`,
			sourceZoneId: `zone:${source.boundary}`,
			targetZoneId: `zone:${target.boundary}`,
			dataCategories: [],
			flowEdgeIds: [edge.id],
			evidenceIds: ids,
		});
	}

	for (const scope of scopes.values()) {
		scope.flowNodeIds.sort();
		scope.evidenceIds = [...new Set(scope.evidenceIds)].sort();
	}
	return {
		rootScopeId: root.id,
		scopes: [...scopes.values()],
		trustZones,
		dataFlows,
		evidence: [...evidence.values()].sort((a, b) => compareText(a.id, b.id)),
		relationships,
		warnings: [...new Set([...(manifests?.warnings ?? []), ...graph.warnings])].sort(),
	};
}

// Same budget as the freshness check, which rereads these files; each read keeps the scanner's 256 KiB file limit.
const maxHashedSources = 512;
const hashConcurrency = 16;

/**
 * Hash the workspace files that the graph's source anchors cite, for {@link FlowAdapterOptions.sourceHashes}. Reads use
 * the bounded workspace reader that freshness checks use, so an edited file later reports `source-hash-changed`.
 * Denied, unavailable, oversized, and over-budget files stay unhashed.
 */
export async function hashFlowGraphSources(
	root: string,
	graph: FlowGraph,
	signal?: AbortSignal,
): Promise<Map<string, string>> {
	const files = new Set<string>();
	for (const anchor of [
		...graph.nodes.flatMap(({ references }) => references ?? []),
		...graph.edges.flatMap(({ evidence }) => evidence),
	]) {
		if (files.size >= maxHashedSources) break;
		if (isSourceAnchor(anchor)) files.add(anchor.file);
	}
	const pending = [...files];
	const hashes = new Map<string, string>();
	let next = 0;
	await Promise.all(
		Array.from({ length: Math.min(hashConcurrency, pending.length) }, async () => {
			while (next < pending.length) {
				signal?.throwIfAborted();
				const file = pending[next++];
				const source = await readBoundedWorkspaceSource(root, file);
				if (source.ok) hashes.set(file, source.sha256);
			}
		}),
	);
	signal?.throwIfAborted();
	return hashes;
}

/** Check graph references and index them in a stable order for architecture projections. */
export function indexFlowGraph(graph: FlowGraph): {
	nodes: Map<string, Node>;
	edges: Map<string, Edge>;
	children: Map<string | undefined, Node[]>;
} {
	const nodes = new Map<string, Node>();
	const edges = new Map<string, Edge>();
	const children = new Map<string | undefined, Node[]>();
	for (const node of [...graph.nodes].sort((a, b) => compareText(a.id, b.id))) {
		if (!node.id.trim() || nodes.has(node.id)) throw new Error(`Empty or duplicate graph node ID: ${node.id}`);
		nodes.set(node.id, node);
		const siblings = children.get(node.parentId) ?? [];
		siblings.push(node);
		children.set(node.parentId, siblings);
	}
	for (const node of nodes.values()) {
		if (node.parentId !== undefined && !nodes.has(node.parentId)) {
			throw new Error(`Graph node ${node.id} references an unknown parent: ${node.parentId}`);
		}
	}
	const pending = [...(children.get(undefined) ?? [])];
	for (let i = 0; i < pending.length; i++) {
		for (const child of children.get(pending[i].id) ?? []) pending.push(child);
	}
	if (pending.length !== nodes.size) throw new Error("Graph node parent hierarchy contains a cycle.");
	for (const edge of [...graph.edges].sort((a, b) => compareText(a.id, b.id))) {
		if (!edge.id.trim() || edges.has(edge.id)) throw new Error(`Empty or duplicate graph edge ID: ${edge.id}`);
		if (!nodes.has(edge.source) || !nodes.has(edge.target)) {
			throw new Error(`Graph edge ${edge.id} references an unknown endpoint.`);
		}
		edges.set(edge.id, edge);
	}
	for (const file of graph.files) {
		// The v1 graph uses an empty owner for files not placed by the analyzer.
		if (file.componentId !== "" && !nodes.has(file.componentId)) {
			throw new Error(`Graph file ${file.path} references an unknown component: ${file.componentId}`);
		}
	}
	return { nodes, edges, children };
}

function inferModuleMembership(
	graph: FlowGraph,
	nodes: Map<string, Node>,
	children: Map<string | undefined, Node[]>,
	modules: Map<string, string>,
): Map<string, string> {
	const inferred = new Map<string, string>();
	if (modules.size === 1) return inferred;
	const claimPath = (nodeId: string, file: string): void => {
		if (nodes.get(nodeId)?.boundary !== "project" || !isRelativePath(file)) return;
		const owner = containingDirectory(file, modules);
		inferred.set(nodeId, commonDirectory(inferred.get(nodeId), owner, modules));
	};
	for (const node of nodes.values()) for (const file of node.files) claimPath(node.id, file);
	for (const file of graph.files) claimPath(file.componentId, file.path);
	const pending = [...(children.get(undefined) ?? [])];
	for (let i = 0; i < pending.length; i++) {
		for (const child of children.get(pending[i].id) ?? []) pending.push(child);
	}
	// Preserve the analyzed hierarchy; a group spanning modules goes in their closest common module.
	for (const node of pending.reverse()) {
		const owner = inferred.get(node.id);
		if (owner === undefined || node.parentId === undefined) continue;
		inferred.set(node.parentId, commonDirectory(inferred.get(node.parentId), owner, modules));
	}
	return inferred;
}

function commonDirectory(a: string | undefined, b: string, modules: Map<string, string>): string {
	if (a === undefined) return b;
	let candidate = a;
	while (candidate !== "." && b !== candidate && !b.startsWith(`${candidate}/`)) {
		candidate = containingDirectory(candidate, modules);
	}
	return candidate;
}

function containingDirectory(path: string, modules: Map<string, string>): string {
	let slash = path.lastIndexOf("/");
	while (slash !== -1) {
		const directory = path.slice(0, slash);
		if (modules.has(directory)) return directory;
		slash = directory.lastIndexOf("/");
	}
	return ".";
}

function commonScope(a: string | undefined, b: string | undefined, scopes: Map<string, Scope>): string {
	const ancestry = new Set<string>();
	for (let scope = a; scope !== undefined; scope = scopes.get(scope)?.parentId) ancestry.add(scope);
	for (let scope = b; scope !== undefined; scope = scopes.get(scope)?.parentId) if (ancestry.has(scope)) return scope;
	return ROOT_SCOPE;
}

function graphEvidence(
	evidence: Map<string, Evidence>,
	suffix: string,
	summary: string,
	nodes: string[],
	edges: string[],
): string {
	const id = `evidence:graph:${suffix}`;
	evidence.set(id, {
		id,
		summary,
		provenance: { kind: "flow-graph", nodeIds: [...new Set(nodes)].sort(), edgeIds: edges },
	});
	return id;
}

function isSourceAnchor({ file, line, endLine }: SourceAnchor): boolean {
	return (
		isRelativePath(file) &&
		Number.isSafeInteger(line) &&
		line >= 1 &&
		(endLine === undefined || (Number.isSafeInteger(endLine) && endLine >= line))
	);
}

function sourceEvidenceIds(
	evidence: Map<string, Evidence>,
	anchors: SourceAnchor[],
	{ revision, sourceHashes }: { revision?: string; sourceHashes: ReadonlyMap<string, string> },
): string[] {
	const ids = new Set<string>();
	for (const anchor of anchors) {
		if (!isSourceAnchor(anchor)) continue;
		const { file, line, endLine } = anchor;
		const sha256 = sourceHashes.get(file);
		const id = `evidence:graph-source:${JSON.stringify([file, line, endLine ?? line])}`;
		ids.add(id);
		evidence.set(id, {
			id,
			summary: "Source location reported by the FlowGraph; not independently verified by the adapter.",
			provenance: {
				kind: "source",
				file,
				line,
				...(endLine === undefined || endLine === line ? {} : { endLine }),
				...(revision ? { revision } : {}),
				...(sha256 ? { sha256 } : {}),
			},
		});
	}
	return [...ids].sort();
}

function inferenceEvidence(
	evidence: Map<string, Evidence>,
	suffix: string,
	summary: string,
	basisEvidenceIds: string[],
): string {
	const id = `evidence:inference:${suffix}`;
	evidence.set(id, { id, summary, provenance: { kind: "inference", basisEvidenceIds: [...basisEvidenceIds].sort() } });
	return id;
}

function isRelativePath(path: string): boolean {
	return (
		!/^[A-Za-z]:/.test(path) &&
		!path.includes("\\") &&
		!path.includes("\0") &&
		path.split("/").every((part) => part !== "" && part !== "." && part !== "..")
	);
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
