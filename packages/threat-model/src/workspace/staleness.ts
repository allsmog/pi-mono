import { createHash } from "node:crypto";
import { setImmediate } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import type { Evidence } from "../architecture.ts";
import type { FlowGraph } from "../flow-graph.ts";
import type { ModelRecordRef } from "../review.ts";
import { adaptFlowGraph, type FlowAdapterOptions, indexFlowGraph } from "../scope/flow-adapter.ts";
import type { ManifestScan } from "../scope/manifest-scanner.ts";
import { isWorkspaceSourcePath, readBoundedWorkspaceSource, type SourceReadFailure } from "../security/tool-guard.ts";
import type { ModelRecords, StageId, ThreatModelWorkspace } from "../workspace.ts";
import { withoutGraphExcerpts } from "./store.ts";

export interface WorkspaceFreshnessOptions {
	/** Host-selected source root; never taken from the graph. */
	root: string;
	/** Abort without publishing a partial report. */
	signal?: AbortSignal;
	/** A separately supplied current graph; omission does not establish graph freshness. */
	graph?: FlowGraph;
	/** Static inventory changes are scheduled from durable S1/S2 receipts instead of retained scaffold links. */
	surveyFingerprints?: ReadonlyMap<string, Record<"S1" | "S2", string>>;
}

type FreshnessStatus =
	| { status: "fresh"; reason: "matching-hash" | "matching-graph-references" }
	| {
			status: "stale";
			reason: "source-hash-changed" | "source-revision-changed" | "graph-reference-changed" | "stale-basis";
	  }
	| {
			status: "unavailable";
			reason:
				| SourceReadFailure
				| "invalid-range"
				| "missing-graph-reference"
				| "ambiguous-graph-reference"
				| "unavailable-basis"
				| "unresolved-basis";
	  }
	| {
			/** Not checked in this pass, with no sign of change; unlike "unavailable", it does not invalidate dependents. */
			status: "unverified";
			reason: "missing-source-hash" | "source-budget-exhausted" | "missing-current-graph" | "unverified-basis";
	  }
	| { status: "attributed" | "inference" };

export type EvidenceFreshness = { evidenceId: string } & FreshnessStatus;

export interface RegenerationTarget {
	scopeId: string;
	stage: StageId;
	/** S7 is an invitation to review, not to regenerate attributed audit records. */
	action: "regenerate" | "review";
	records: ModelRecordRef[];
	evidenceIds: string[];
	graphNodeIds: string[];
	graphEdgeIds: string[];
}

export interface WorkspaceFreshnessReport {
	evidence: EvidenceFreshness[];
	regenerationTargets: RegenerationTarget[];
}

const maxSourceReads = 512;
const sourceReadConcurrency = 16;
const indexBatchSize = 128;
const indexSliceMs = 8;
const scaffoldEvidencePattern = /^(?:manifest:|evidence:(?:graph:|graph-source:|inference:)|survey:[a-f0-9]{64}$)/;

// A macrotask (not just a resolved promise) gives terminal input and timers a turn. The same
// algorithm can still run synchronously for callers that need it, and requires no worker asset.
async function drainCooperatively<T>(work: Generator<void, T>, signal?: AbortSignal): Promise<T> {
	await setImmediate(undefined, { signal });
	let deadline = performance.now() + indexSliceMs;
	let next = work.next();
	while (!next.done) {
		if (performance.now() >= deadline) {
			await setImmediate(undefined, { signal });
			deadline = performance.now() + indexSliceMs;
		}
		next = work.next();
	}
	signal?.throwIfAborted();
	return next.value;
}
type SourceMetadata = { ok: true; sha256: string; lineCount: number } | { ok: false; reason: SourceReadFailure };
type GraphIndex = {
	nodes: Map<string, FlowGraph["nodes"][number] | null>;
	edges: Map<string, FlowGraph["edges"][number] | null>;
};
type ReferenceFreshness = "same" | "changed" | "missing" | "ambiguous";
type ReferenceComparator = {
	node: (id: string) => ReferenceFreshness;
	edge: (id: string) => ReferenceFreshness;
};

/** Compare a validated workspace's live provenance without changing it, scanning the checkout, or proving claim truth. */
export async function checkWorkspaceFreshness(
	workspace: ThreatModelWorkspace,
	options: WorkspaceFreshnessOptions,
): Promise<WorkspaceFreshnessReport> {
	const { signal } = options;
	signal?.throwIfAborted();
	const normalizedWorkspaceGraph = withoutGraphExcerpts(workspace.flowGraph);
	const normalizedGraph = options.graph && withoutGraphExcerpts(options.graph);
	const before = await drainCooperatively(indexGraph(normalizedWorkspaceGraph), signal);
	const current = normalizedGraph && (await drainCooperatively(indexGraph(normalizedGraph), signal));
	const sources = new Map<string, SourceMetadata>();
	await readSourcesBounded(workspace.records.evidence, options, sources);
	const compare = current ? createReferenceComparator(before, current) : undefined;
	const statuses = new Map<string, FreshnessStatus>();
	let ticks = 0;
	let deadline = performance.now() + indexSliceMs;
	for (const { id, provenance } of workspace.records.evidence) {
		if (++ticks % indexBatchSize === 0 && performance.now() >= deadline) {
			await setImmediate(undefined, { signal });
			deadline = performance.now() + indexSliceMs;
		}
		switch (provenance.kind) {
			case "source":
				statuses.set(id, compareSource(provenance, normalizedGraph?.project.gitCommit, sources));
				break;
			case "flow-graph":
				statuses.set(id, compareGraphEvidence(provenance, compare));
				break;
			case "documentation":
			case "stakeholder":
				statuses.set(id, { status: "attributed" });
				break;
		}
	}
	await drainCooperatively(settleInferences(workspace.records.evidence, statuses), signal);
	const regenerationTargets = await drainCooperatively(
		planRegeneration(workspace, statuses, compare, options.surveyFingerprints),
		signal,
	);
	return {
		evidence: workspace.records.evidence.map(
			({ id }): EvidenceFreshness => ({
				evidenceId: id,
				...(statuses.get(id) ?? { status: "unavailable", reason: "unresolved-basis" }),
			}),
		),
		regenerationTargets,
	};
}

type SurveyNode = FlowGraph["nodes"][number];
type SurveyEdge = FlowGraph["edges"][number];

function nodeIdentity(node: SurveyNode): Omit<SurveyNode, "files"> {
	const { files: _files, ...identity } = node;
	return identity;
}

function sameSurveyNode(a: SurveyNode, b: SurveyNode): boolean {
	return isDeepStrictEqual(nodeIdentity(a), nodeIdentity(b));
}

/** Keep unchanged analyzer IDs; assign new IDs when a node or edge would otherwise rebind an old citation. */
function* versionSurveyGraph(previous: FlowGraph, survey: FlowGraph) {
	const prior = yield* indexGraph(withoutGraphExcerpts(previous));
	const { children } = indexFlowGraph(survey);
	yield;
	const nodes = new Map<string, string>();
	const edges = new Map<string, string>();
	function resolve<T extends { id: string }>(
		record: T,
		history: ReadonlyMap<string, T | null>,
		equals: (a: T, b: T) => boolean,
		identity: (value: T) => { id: string },
	): T {
		const old = history.get(record.id);
		if (old === undefined || (old !== null && equals(old, record))) return record;
		// A stable, content-addressed ID also reuses a previous version after reopening or reverting a change.
		const id = surveyVersionId(identity(record));
		const version = { ...record, id };
		const reserved = history.get(id);
		if (reserved !== undefined && (reserved === null || !equals(reserved, version)))
			throw new Error("Conflicting survey anchor ID.");
		return version;
	}
	const ordered = [...(children.get(undefined) ?? [])];
	const versionedNodes = new Map<string, SurveyNode>();
	let ticks = 0;
	for (const node of ordered) {
		if (++ticks % indexBatchSize === 0) yield;
		const candidate = node.parentId === undefined ? node : { ...node, parentId: nodes.get(node.parentId)! };
		const version = resolve(candidate, prior.nodes, sameSurveyNode, nodeIdentity);
		nodes.set(node.id, version.id);
		versionedNodes.set(node.id, version);
		ordered.push(...(children.get(node.id) ?? []));
	}
	const versionedEdges: SurveyEdge[] = [];
	for (const edge of survey.edges) {
		if (++ticks % indexBatchSize === 0) yield;
		const version = resolve(
			{ ...edge, source: nodes.get(edge.source)!, target: nodes.get(edge.target)! },
			prior.edges,
			isDeepStrictEqual,
			(value) => value,
		);
		edges.set(edge.id, version.id);
		versionedEdges.push(version);
	}
	const versioned: FlowGraph = {
		...survey,
		// Preserve analyzer order after walking the hierarchy to resolve parent versions.
		nodes: survey.nodes.map(({ id }) => versionedNodes.get(id)!),
		edges: versionedEdges,
		files: survey.files.map((file) => ({ ...file, componentId: nodes.get(file.componentId) ?? "" })),
	};
	return { survey: versioned, nodes, edges };
}

function surveyVersionId({ id, ...record }: { id: string }): string {
	return `survey:${createHash("sha256")
		.update(JSON.stringify([id, record]))
		.digest("hex")}`;
}

type SurveyReconciliation = {
	workspace: ThreatModelWorkspace;
	survey: FlowGraph;
	fingerprints: Map<string, Record<SurveyStage, string>>;
	unchangedInventory: boolean;
};

/** Add current survey records without changing reviewed claims or rebinding historical IDs. */
export function reconcileWorkspaceSurvey(
	workspace: ThreatModelWorkspace,
	graph: FlowGraph,
	manifests: ManifestScan,
	signal?: undefined,
	options?: FlowAdapterOptions,
): SurveyReconciliation;
export function reconcileWorkspaceSurvey(
	workspace: ThreatModelWorkspace,
	graph: FlowGraph,
	manifests: ManifestScan,
	signal: AbortSignal,
	options?: FlowAdapterOptions,
): Promise<SurveyReconciliation>;
export function reconcileWorkspaceSurvey(
	workspace: ThreatModelWorkspace,
	graph: FlowGraph,
	manifests: ManifestScan,
	signal?: AbortSignal,
	options?: FlowAdapterOptions,
) {
	const work = reconcileSurvey(workspace, graph, manifests, options);
	if (signal) return drainCooperatively(work, signal);
	let result = work.next();
	while (!result.done) result = work.next();
	return result.value;
}

function* reconcileSurvey(
	workspace: ThreatModelWorkspace,
	rawGraph: FlowGraph,
	manifests: ManifestScan,
	options: FlowAdapterOptions | undefined,
): Generator<void, SurveyReconciliation> {
	const graph = withoutGraphExcerpts(rawGraph);
	// Adapt the raw survey first so a new version of a graph node does not create a second scope for it.
	const architecture = adaptFlowGraph(graph, manifests, options);
	yield;
	const { survey, nodes, edges } = yield* versionSurveyGraph(workspace.flowGraph, graph);
	let ticks = 0;
	const scopeId = (id: string) => (id === architecture.rootScopeId ? workspace.rootScopeId : id);
	const records = { ...workspace.records };
	const priorEvidence = new Map(records.evidence.map((item) => [item.id, item]));
	const evidenceIds = new Map<string, string>();
	const newEvidence: Evidence[] = [];
	const resolveEvidence = (item: Evidence): void => {
		const prior = priorEvidence.get(item.id);
		const id = prior && !isDeepStrictEqual(prior, item) ? surveyVersionId(item) : item.id;
		const version = { ...item, id };
		const reserved = priorEvidence.get(id);
		if (reserved && !isDeepStrictEqual(reserved, version)) throw new Error("Conflicting survey evidence ID.");
		evidenceIds.set(item.id, id);
		if (!reserved) {
			newEvidence.push(version);
			priorEvidence.set(id, version);
		}
	};
	const remap = (ids: string[], mapping: ReadonlyMap<string, string>) => ids.map((id) => mapping.get(id) ?? id);
	for (const item of architecture.evidence) {
		if (++ticks % indexBatchSize === 0) yield;
		const { provenance } = item;
		if (provenance.kind === "inference") continue;
		resolveEvidence(
			provenance.kind === "flow-graph"
				? {
						...item,
						provenance: {
							...provenance,
							nodeIds: remap(provenance.nodeIds, nodes),
							edgeIds: remap(provenance.edgeIds, edges),
						},
					}
				: item,
		);
	}
	for (const item of architecture.evidence) {
		if (++ticks % indexBatchSize === 0) yield;
		const { provenance } = item;
		// The adapter's inferences cite direct survey evidence only, resolved above.
		if (provenance.kind === "inference") {
			resolveEvidence({
				...item,
				provenance: { ...provenance, basisEvidenceIds: remap(provenance.basisEvidenceIds, evidenceIds) },
			});
		}
	}
	if (newEvidence.length) records.evidence = [...records.evidence, ...newEvidence];

	const reviews = [...records.contests, ...records.decisions];
	const protectedIdsFor = (kind: ModelRecordRef["kind"]) =>
		new Set(reviews.flatMap(({ target }) => (target.kind === kind ? [target.id] : [])));
	const protectedScopes = protectedIdsFor("scope");
	const protectedZones = protectedIdsFor("trust-zone");
	const protectedFlows = protectedIdsFor("data-flow");
	const newScopes = new Map(
		architecture.scopes.map((scope) => [
			scopeId(scope.id),
			{
				...scope,
				id: scopeId(scope.id),
				...(scope.parentId !== undefined && { parentId: scopeId(scope.parentId) }),
				flowNodeIds: remap(scope.flowNodeIds, nodes),
				evidenceIds: remap(scope.evidenceIds, evidenceIds),
			},
		]),
	);
	const currentScopes = new Map(newScopes);
	const union = (old: string[], current: string[]) => {
		const oldIds = new Set(old);
		return current.every((id) => oldIds.has(id)) ? old : [...new Set([...current, ...old])];
	};
	const mergeScaffoldEvidence = (oldIds: string[], currentIds: string[]) => {
		const nonScaffold = oldIds.filter((id) => !scaffoldEvidencePattern.test(id));
		const merged = [...new Set([...currentIds, ...nonScaffold])];
		return isDeepStrictEqual(oldIds, merged) ? oldIds : merged;
	};
	records.scopes = records.scopes.map((scope) => {
		const next = newScopes.get(scope.id);
		newScopes.delete(scope.id);
		if (!next || protectedScopes.has(scope.id)) return scope;
		const flowNodeIds = union(scope.flowNodeIds, next.flowNodeIds);
		const evidenceIds = union(scope.evidenceIds, next.evidenceIds);
		if (flowNodeIds === scope.flowNodeIds && evidenceIds === scope.evidenceIds) return scope;
		return { ...scope, flowNodeIds, evidenceIds };
	});
	for (const scope of newScopes.values()) {
		records.scopes.push(scope);
	}

	const existingZones = new Map(records.trustZones.map((zone) => [zone.id, zone]));
	const zoneIndexById = new Map(records.trustZones.map((zone, index) => [zone.id, index]));
	const zoneIds = new Map<string, string>();
	records.trustZones = [...records.trustZones];
	for (const zone of architecture.trustZones) {
		if (++ticks % indexBatchSize === 0) yield;
		const next = {
			...zone,
			scopeId: scopeId(zone.scopeId),
			flowNodeIds: remap(zone.flowNodeIds, nodes),
			evidenceIds: remap(zone.evidenceIds, evidenceIds),
		};
		const old = existingZones.get(zone.id);
		if (!old) {
			zoneIds.set(zone.id, zone.id);
			zoneIndexById.set(zone.id, records.trustZones.length);
			records.trustZones.push(next);
			existingZones.set(zone.id, next);
			continue;
		}
		if (!protectedZones.has(zone.id)) {
			// Update unreviewed provisional trust zones in place so file/node changes don't cascade-duplicate flows.
			zoneIds.set(zone.id, zone.id);
			const nextEvidence = mergeScaffoldEvidence(old.evidenceIds, next.evidenceIds);
			const sameZone =
				old.scopeId === next.scopeId &&
				isDeepStrictEqual(old.flowNodeIds, next.flowNodeIds) &&
				nextEvidence === old.evidenceIds;
			if (!sameZone) {
				const updated = { ...old, scopeId: next.scopeId, flowNodeIds: next.flowNodeIds, evidenceIds: nextEvidence };
				records.trustZones[zoneIndexById.get(zone.id)!] = updated;
				existingZones.set(zone.id, updated);
			}
			continue;
		}
		const changed =
			old.scopeId !== next.scopeId ||
			!isDeepStrictEqual(old.flowNodeIds, next.flowNodeIds) ||
			!next.evidenceIds.every((id) => old.evidenceIds.includes(id));
		const id = changed ? surveyVersionId(next) : zone.id;
		zoneIds.set(zone.id, id);
		if (existingZones.has(id)) continue;
		const pushed = { ...next, id };
		zoneIndexById.set(id, records.trustZones.length);
		records.trustZones.push(pushed);
		existingZones.set(id, pushed);
	}
	const existingFlows = new Map(records.dataFlows.map((flow) => [flow.id, flow]));
	const flowIndexById = new Map(records.dataFlows.map((flow, index) => [flow.id, index]));
	records.dataFlows = [...records.dataFlows];
	for (const flow of architecture.dataFlows) {
		if (++ticks % indexBatchSize === 0) yield;
		const next = {
			...flow,
			scopeId: scopeId(flow.scopeId),
			flowEdgeIds: remap(flow.flowEdgeIds, edges),
			evidenceIds: remap(flow.evidenceIds, evidenceIds),
			sourceZoneId: zoneIds.get(flow.sourceZoneId) ?? flow.sourceZoneId,
			targetZoneId: zoneIds.get(flow.targetZoneId) ?? flow.targetZoneId,
		};
		const old = existingFlows.get(flow.id);
		if (!old) {
			flowIndexById.set(flow.id, records.dataFlows.length);
			records.dataFlows.push(next);
			existingFlows.set(flow.id, next);
			continue;
		}
		if (!protectedFlows.has(flow.id)) {
			const nextEvidence = mergeScaffoldEvidence(old.evidenceIds, next.evidenceIds);
			const sameFlow =
				old.scopeId === next.scopeId &&
				old.sourceZoneId === next.sourceZoneId &&
				old.targetZoneId === next.targetZoneId &&
				isDeepStrictEqual(old.flowEdgeIds, next.flowEdgeIds) &&
				nextEvidence === old.evidenceIds;
			if (!sameFlow) {
				const updated = {
					...old,
					scopeId: next.scopeId,
					sourceZoneId: next.sourceZoneId,
					targetZoneId: next.targetZoneId,
					flowEdgeIds: next.flowEdgeIds,
					evidenceIds: nextEvidence,
				};
				records.dataFlows[flowIndexById.get(flow.id)!] = updated;
				existingFlows.set(flow.id, updated);
			}
			continue;
		}
		const id =
			old.scopeId !== next.scopeId ||
			!isDeepStrictEqual(old.flowEdgeIds, next.flowEdgeIds) ||
			!next.evidenceIds.every((id) => old.evidenceIds.includes(id)) ||
			old.sourceZoneId !== next.sourceZoneId ||
			old.targetZoneId !== next.targetZoneId
				? surveyVersionId(next)
				: flow.id;
		if (existingFlows.has(id)) continue;
		const pushed = { ...next, id };
		flowIndexById.set(id, records.dataFlows.length);
		records.dataFlows.push(pushed);
		existingFlows.set(id, pushed);
	}

	const { nodes: mergedNodes, edges: mergedEdges } = pruneSurveyGraph(
		workspace.flowGraph,
		survey,
		records,
		workspace.snapshots,
	);
	const { scannedAt, durationMs, gitBranch, gitCommit } = workspace.flowGraph.project;
	const preserveGit = survey.project.gitBranch === "Not inspected";
	const project: FlowGraph["project"] = {
		...survey.project,
		scannedAt,
		durationMs,
		...(preserveGit ? { gitBranch } : {}),
	};
	if (preserveGit) {
		if (gitCommit !== undefined) project.gitCommit = gitCommit;
		else delete project.gitCommit;
	}
	const flowGraph: FlowGraph = {
		...survey,
		project,
		nodes: mergedNodes,
		edges: mergedEdges,
		warnings: architecture.warnings,
	};
	const next = { ...workspace, flowGraph, records };
	const unchangedRecords = yield* sameRecords(workspace.records, records);
	const sameNodes = yield* sameRows(workspace.flowGraph.nodes, survey.nodes);
	const sameEdges = yield* sameRows(workspace.flowGraph.edges, survey.edges);
	const sameFiles = yield* sameRows(workspace.flowGraph.files, survey.files);
	const unchangedGraph =
		sameFiles &&
		(sameNodes || (yield* sameRows(workspace.flowGraph.nodes, flowGraph.nodes))) &&
		(sameEdges || (yield* sameRows(workspace.flowGraph.edges, flowGraph.edges))) &&
		isDeepStrictEqual(
			{ ...workspace.flowGraph, nodes: undefined, edges: undefined, files: undefined },
			{ ...flowGraph, nodes: undefined, edges: undefined, files: undefined },
		);
	return {
		workspace: unchangedRecords && unchangedGraph ? workspace : next,
		survey,
		fingerprints: yield* fingerprintSurvey(survey, records, currentScopes),
		// Only an unchanged legacy survey may establish an initial completed-stage baseline.
		unchangedInventory: sameNodes && sameEdges && sameFiles && unchangedRecords,
	};
}

function pruneSurveyGraph(
	previous: FlowGraph,
	survey: FlowGraph,
	liveRecords: ModelRecords,
	snapshots: ThreatModelWorkspace["snapshots"],
): { nodes: SurveyNode[]; edges: SurveyEdge[] } {
	const currentNodesById = new Map(survey.nodes.map((node) => [node.id, node]));
	const combinedNodes: SurveyNode[] = [];
	const seenNodes = new Set<string>();
	for (const node of previous.nodes) {
		seenNodes.add(node.id);
		// Refresh volatile file membership in place when a node kept its stable ID.
		combinedNodes.push(currentNodesById.get(node.id) ?? node);
	}
	for (const node of survey.nodes) {
		if (!seenNodes.has(node.id)) combinedNodes.push(node);
	}
	const seenEdges = new Set(previous.edges.map(({ id }) => id));
	const combinedEdges = [...previous.edges, ...survey.edges.filter(({ id }) => !seenEdges.has(id))];

	const citedNodes = new Set(survey.nodes.map(({ id }) => id));
	const citedEdges = new Set(survey.edges.map(({ id }) => id));
	const collectCitations = (records: ModelRecords): void => {
		for (const scope of records.scopes) {
			for (const id of scope.flowNodeIds) citedNodes.add(id);
		}
		for (const zone of records.trustZones) {
			for (const id of zone.flowNodeIds) citedNodes.add(id);
		}
		for (const flow of records.dataFlows) {
			for (const id of flow.flowEdgeIds) citedEdges.add(id);
		}
		for (const { provenance } of records.evidence) {
			if (provenance.kind !== "flow-graph") continue;
			for (const id of provenance.nodeIds) citedNodes.add(id);
			for (const id of provenance.edgeIds) citedEdges.add(id);
		}
	};
	collectCitations(liveRecords);
	for (const snapshot of snapshots) collectCitations(snapshot.records);

	// Keep the latest survey plus anything a record still cites, whether the ID came from the
	// analyzer or from survey versioning. Everything else is a removed or renamed component.
	const edges = combinedEdges.filter((edge) => citedEdges.has(edge.id));
	for (const edge of edges) {
		citedNodes.add(edge.source);
		citedNodes.add(edge.target);
	}
	const nodeById = new Map(combinedNodes.map((node) => [node.id, node]));
	for (const node of combinedNodes) {
		if (!citedNodes.has(node.id)) continue;
		let parentId = node.parentId;
		while (parentId !== undefined && !citedNodes.has(parentId)) {
			citedNodes.add(parentId);
			parentId = nodeById.get(parentId)?.parentId;
		}
	}
	const nodes = combinedNodes.filter((node) => citedNodes.has(node.id));
	return { nodes, edges };
}

function* sameRows<T>(before: readonly T[], after: readonly T[]): Generator<void, boolean> {
	if (before === after) return true;
	if (before.length !== after.length) return false;
	for (let i = 0; i < before.length; i++) {
		if (i % indexBatchSize === 0) yield;
		if (!isDeepStrictEqual(before[i], after[i])) return false;
	}
	return true;
}

function* sameRecords(before: ThreatModelWorkspace["records"], after: ThreatModelWorkspace["records"]) {
	// These are the only collections reconciliation can change; all other collections retain identity.
	return (
		(yield* sameRows(before.scopes, after.scopes)) &&
		(yield* sameRows(before.evidence, after.evidence)) &&
		(yield* sameRows(before.dataFlows, after.dataFlows)) &&
		(yield* sameRows(before.trustZones, after.trustZones))
	);
}

type SurveyStage = "S1" | "S2";
type ScopeFingerprintBucket = {
	parentId: string | undefined;
	children: Set<string>;
	localNodes: Set<string>;
	scopedNodes: Set<string>;
	io: Set<string>;
};

const surveyIOKinds = new Set<SurveyEdge["kind"]>(["read", "write", "network", "input", "output", "event"]);

function* fingerprintSurvey(
	survey: FlowGraph,
	records: ThreatModelWorkspace["records"],
	currentScopes: ReadonlyMap<string, ThreatModelWorkspace["records"]["scopes"][number]>,
) {
	const buckets = new Map<string, ScopeFingerprintBucket>(
		records.scopes.map(({ id, parentId }) => [
			id,
			{
				parentId,
				children: new Set<string>(),
				localNodes: new Set<string>(),
				scopedNodes: new Set<string>(),
				io: new Set<string>(),
			},
		]),
	);
	let ticks = 0;
	const owners = new Map<string, Set<string>>();
	const currentNodes = new Set(survey.nodes.map(({ id }) => id));
	for (const scope of records.scopes) {
		if (++ticks % indexBatchSize === 0) yield;
		const bucket = buckets.get(scope.id)!;
		const observed = currentScopes.get(scope.id);
		if (observed && scope.parentId !== undefined) buckets.get(scope.parentId)?.children.add(scope.id);
		for (const id of observed?.flowNodeIds ?? scope.flowNodeIds) {
			if (++ticks % indexBatchSize === 0) yield;
			if (!currentNodes.has(id)) continue;
			bucket.localNodes.add(id);
			const scopeOwners = owners.get(id) ?? new Set<string>();
			owners.set(id, scopeOwners);
			for (let owner: string | undefined = scope.id; owner !== undefined && !scopeOwners.has(owner); ) {
				scopeOwners.add(owner);
				const enclosing: ScopeFingerprintBucket | undefined = buckets.get(owner);
				if (!enclosing) break;
				enclosing.scopedNodes.add(id);
				owner = enclosing.parentId;
			}
		}
	}
	for (const edge of survey.edges) {
		if (++ticks % indexBatchSize === 0) yield;
		if (!surveyIOKinds.has(edge.kind)) continue;
		for (const endpoint of [edge.source, edge.target]) {
			for (const owner of owners.get(endpoint) ?? []) buckets.get(owner)?.io.add(edge.id);
		}
	}
	const digest = (input: string[][]) => createHash("sha256").update(JSON.stringify(input)).digest("hex");
	const fingerprints = new Map<string, Record<SurveyStage, string>>();
	for (const [id, bucket] of buckets) {
		if (++ticks % indexBatchSize === 0) yield;
		fingerprints.set(id, {
			S1: digest([
				[...bucket.children].sort(),
				[...bucket.localNodes].sort(),
				[...(currentScopes.get(id)?.evidenceIds ?? [])].sort(),
			]),
			S2: digest([[...bucket.scopedNodes].sort(), [...bucket.io].sort()]),
		});
	}
	return fingerprints;
}

async function readSourcesBounded(
	evidence: readonly Evidence[],
	options: WorkspaceFreshnessOptions,
	sources: Map<string, SourceMetadata>,
): Promise<void> {
	const filesToRead: string[] = [];
	const queued = new Set<string>();
	for (const { provenance } of evidence) {
		if (provenance.kind !== "source") continue;
		const { file, line, endLine = line, sha256 } = provenance;
		if (
			sha256 === undefined ||
			!isWorkspaceSourcePath(file) ||
			!Number.isSafeInteger(line) ||
			!Number.isSafeInteger(endLine) ||
			line < 1 ||
			endLine < line
		) {
			continue;
		}
		if (!queued.has(file) && filesToRead.length < maxSourceReads) {
			queued.add(file);
			filesToRead.push(file);
		}
	}
	if (!filesToRead.length) return;
	const { signal } = options;
	let nextIndex = 0;
	const workerCount = Math.min(sourceReadConcurrency, filesToRead.length);
	await Promise.all(
		Array.from({ length: workerCount }, async () => {
			while (nextIndex < filesToRead.length) {
				signal?.throwIfAborted();
				const file = filesToRead[nextIndex++];
				const read = await readBoundedWorkspaceSource(options.root, file);
				signal?.throwIfAborted();
				sources.set(file, read.ok ? { ok: true, sha256: read.sha256, lineCount: read.lines.length } : read);
			}
		}),
	);
}

function compareSource(
	provenance: Extract<Evidence["provenance"], { kind: "source" }>,
	currentRevision: string | undefined,
	sources: ReadonlyMap<string, SourceMetadata>,
): FreshnessStatus {
	const { file, line, endLine = line, revision, sha256 } = provenance;
	if (!isWorkspaceSourcePath(file)) return { status: "unavailable", reason: "path-denied" };
	if (!Number.isSafeInteger(line) || !Number.isSafeInteger(endLine) || line < 1 || endLine < line) {
		return { status: "unavailable", reason: "invalid-range" };
	}
	if (sha256 !== undefined) {
		const source = sources.get(file);
		if (!source) return { status: "unverified", reason: "source-budget-exhausted" };
		if (!source.ok) return { status: "unavailable", reason: source.reason };
		if (sha256 !== source.sha256) return { status: "stale", reason: "source-hash-changed" };
		if (endLine > source.lineCount) return { status: "unavailable", reason: "invalid-range" };
		return { status: "fresh", reason: "matching-hash" };
	}
	if (revision !== undefined && currentRevision !== undefined && revision !== currentRevision) {
		return { status: "stale", reason: "source-revision-changed" };
	}
	// A matching revision does not establish what is in the working tree, including uncommitted edits.
	return { status: "unverified", reason: "missing-source-hash" };
}

function* indexGraph(graph: FlowGraph): Generator<void, GraphIndex> {
	function* index<T extends { id: string }>(records: readonly T[]) {
		const result = new Map<string, T | null>();
		for (const [i, record] of records.entries()) {
			if (i % indexBatchSize === 0) yield;
			result.set(record.id, result.has(record.id) ? null : record);
		}
		return result;
	}
	return { nodes: yield* index(graph.nodes), edges: yield* index(graph.edges) };
}

function compareReference<T>(
	id: string,
	before: Map<string, T | null>,
	current: Map<string, T | null>,
	equals: (a: T, b: T) => boolean,
): ReferenceFreshness {
	const old = before.get(id);
	const next = current.get(id);
	if (old === null || next === null) return "ambiguous";
	if (old === undefined) return "missing";
	return next === undefined || !equals(old, next) ? "changed" : "same";
}

function createReferenceComparator(before: GraphIndex, current: GraphIndex): ReferenceComparator {
	const nodeCache = new Map<string, ReferenceFreshness>();
	const edgeCache = new Map<string, ReferenceFreshness>();
	return {
		node(id: string): ReferenceFreshness {
			const cached = nodeCache.get(id);
			if (cached !== undefined) return cached;
			const result = compareReference(id, before.nodes, current.nodes, sameSurveyNode);
			nodeCache.set(id, result);
			return result;
		},
		edge(id: string): ReferenceFreshness {
			const cached = edgeCache.get(id);
			if (cached !== undefined) return cached;
			const result = compareReference(id, before.edges, current.edges, isDeepStrictEqual);
			edgeCache.set(id, result);
			return result;
		},
	};
}

function compareGraphEvidence(
	provenance: Extract<Evidence["provenance"], { kind: "flow-graph" }>,
	compare: ReferenceComparator | undefined,
): FreshnessStatus {
	const { nodeIds, edgeIds } = provenance;
	if (!nodeIds.length && !edgeIds.length) return { status: "unavailable", reason: "missing-graph-reference" };
	if (!compare) return { status: "unverified", reason: "missing-current-graph" };
	const changes = [...nodeIds.map((id) => compare.node(id)), ...edgeIds.map((id) => compare.edge(id))];
	if (changes.includes("changed")) return { status: "stale", reason: "graph-reference-changed" };
	if (changes.includes("ambiguous")) return { status: "unavailable", reason: "ambiguous-graph-reference" };
	if (changes.includes("missing")) return { status: "unavailable", reason: "missing-graph-reference" };
	return { status: "fresh", reason: "matching-graph-references" };
}

function* settleInferences(evidence: readonly Evidence[], statuses: Map<string, FreshnessStatus>) {
	let ticks = 0;
	const known = new Set(evidence.map(({ id }) => id));
	const dependents = new Map<string, string[]>();
	const pending = new Map<string, { count: number; unavailable: boolean; unverified: boolean }>();
	for (const { id, provenance } of evidence) {
		if (provenance.kind !== "inference") continue;
		let count = 0;
		let unavailable = provenance.basisEvidenceIds.length === 0;
		for (const basis of provenance.basisEvidenceIds) {
			if (++ticks % indexBatchSize === 0) yield;
			if (!known.has(basis)) {
				unavailable = true;
				continue;
			}
			count++;
			const linked = dependents.get(basis);
			if (linked) linked.push(id);
			else dependents.set(basis, [id]);
		}
		if (count === 0) statuses.set(id, { status: "unavailable", reason: "unavailable-basis" });
		else pending.set(id, { count, unavailable, unverified: false });
	}
	// Process links once without recursion. A known stale basis takes precedence even across a cycle.
	const settled = [...statuses.keys()];
	for (const basis of settled) {
		const status = statuses.get(basis)?.status;
		for (const id of dependents.get(basis) ?? []) {
			if (++ticks % indexBatchSize === 0) yield;
			const next = pending.get(id);
			if (!next) continue;
			next.unavailable ||= status === "unavailable";
			next.unverified ||= status === "unverified";
			if (status === "stale") statuses.set(id, { status: "stale", reason: "stale-basis" });
			else if (--next.count === 0) {
				statuses.set(
					id,
					next.unavailable
						? { status: "unavailable", reason: "unavailable-basis" }
						: next.unverified
							? { status: "unverified", reason: "unverified-basis" }
							: { status: "inference" },
				);
			} else continue;
			pending.delete(id);
			settled.push(id);
		}
	}
	for (const id of pending.keys()) statuses.set(id, { status: "unavailable", reason: "unresolved-basis" });
}

interface Triggers {
	evidenceIds: Set<string>;
	graphNodeIds: Set<string>;
	graphEdgeIds: Set<string>;
}

function* planRegeneration(
	workspace: ThreatModelWorkspace,
	statuses: Map<string, FreshnessStatus>,
	compare: ReferenceComparator | undefined,
	surveyFingerprints: WorkspaceFreshnessOptions["surveyFingerprints"],
): Generator<void, RegenerationTarget[]> {
	const { records, rootScopeId } = workspace;
	let ticks = 0;
	type Target = Triggers & { records: Map<string, ModelRecordRef>; scopeId: string; stage: StageId };
	type ModelRefKind = ModelRecordRef["kind"];
	const targets = new Map<string, Target>();
	const affected = new Map<string, Triggers>();
	const savedSurvey = new Map(
		workspace.surveyFingerprints?.map(({ scopeId, stage, fingerprint }) => [
			JSON.stringify([scopeId, stage]),
			fingerprint,
		]),
	);
	const isScaffoldEvidence = (id: string) => scaffoldEvidencePattern.test(id);
	const scenarioScope = new Map(records.scenarios.map(({ id, scopeId }) => [id, scopeId]));
	const objectiveScopes = new Map<string, string[]>();
	for (const scope of records.scopes) {
		for (const id of scope.objectiveIds) {
			const scopes = objectiveScopes.get(id);
			if (scopes) scopes.push(scope.id);
			else objectiveScopes.set(id, [scope.id]);
		}
	}
	const emptyTriggers = (): Triggers => ({ evidenceIds: new Set(), graphNodeIds: new Set(), graphEdgeIds: new Set() });
	const key = (kind: ModelRefKind, id: string): string => JSON.stringify([kind, id]);
	const needsAttention = (status: FreshnessStatus | undefined): boolean =>
		status === undefined || status.status === "stale" || status.status === "unavailable";
	const merge = (into: Triggers, from: Triggers): void => {
		for (const id of from.evidenceIds) into.evidenceIds.add(id);
		for (const id of from.graphNodeIds) into.graphNodeIds.add(id);
		for (const id of from.graphEdgeIds) into.graphEdgeIds.add(id);
	};
	const add = (scopeId: string, stage: StageId, triggers: Triggers, ref?: ModelRecordRef): void => {
		if (!triggers.evidenceIds.size && !triggers.graphNodeIds.size && !triggers.graphEdgeIds.size) return;
		const targetKey = JSON.stringify([scopeId, stage]);
		let target = targets.get(targetKey);
		if (!target) {
			target = { scopeId, stage, records: new Map(), ...emptyTriggers() };
			targets.set(targetKey, target);
		}
		if (ref) target.records.set(key(ref.kind, ref.id), ref);
		merge(target, triggers);
	};
	const collect = (
		evidenceIds: readonly string[],
		dependencies: readonly (readonly [ModelRefKind, readonly string[]])[],
	) => {
		const result = emptyTriggers();
		for (const id of evidenceIds) if (needsAttention(statuses.get(id))) result.evidenceIds.add(id);
		for (const [kind, ids] of dependencies) {
			for (const id of ids) {
				const related = affected.get(key(kind, id));
				if (related) merge(result, related);
			}
		}
		return result;
	};
	const register = (
		kind: ModelRefKind,
		record: { id: string; evidenceIds: string[]; flowNodeIds?: string[]; flowEdgeIds?: string[] },
		stage: StageId,
		scopes: readonly string[],
		dependencies: readonly (readonly [ModelRefKind, readonly string[]])[] = [],
	): void => {
		const triggers = collect(record.evidenceIds, dependencies);
		if (compare) {
			for (const id of record.flowNodeIds ?? []) {
				if (compare.node(id) !== "same") triggers.graphNodeIds.add(id);
			}
			for (const id of record.flowEdgeIds ?? []) {
				if (compare.edge(id) !== "same") triggers.graphEdgeIds.add(id);
			}
		}
		const propagated = emptyTriggers();
		for (const scopeId of scopes) {
			const surveyed =
				kind === "scope" ||
				(kind === "trust-zone" && /^(?:zone:(?:project|host|network)$|survey:[a-f0-9]{64}$)/.test(record.id)) ||
				(kind === "data-flow" && /^(?:data-flow:|survey:[a-f0-9]{64}$)/.test(record.id));
			const stableSurvey =
				surveyed &&
				(stage === "S1" || stage === "S2") &&
				surveyFingerprints?.has(scopeId) &&
				surveyFingerprints.get(scopeId)?.[stage] === savedSurvey.get(JSON.stringify([scopeId, stage]));
			// Suppress unchanged static-scaffold anchors after the stage committed so they don't cascade into S3-S7.
			const scheduled = stableSurvey
				? {
						...emptyTriggers(),
						evidenceIds: new Set([...triggers.evidenceIds].filter((id) => !isScaffoldEvidence(id))),
					}
				: triggers;
			merge(propagated, scheduled);
			add(scopeId, stage, scheduled, { kind, id: record.id });
		}
		affected.set(key(kind, record.id), scopes.length ? propagated : triggers);
	};

	// Follow explicit links between model stages, not every record merely owned by the same scope.
	for (const record of records.objectives) {
		if (++ticks % indexBatchSize === 0) yield;
		register("objective", record, "S1", objectiveScopes.get(record.id) ?? [rootScopeId]);
	}
	for (const record of records.scopes) {
		if (++ticks % indexBatchSize === 0) yield;
		register("scope", record, "S1", [record.id]);
	}
	for (const record of records.trustZones) {
		if (++ticks % indexBatchSize === 0) yield;
		register("trust-zone", record, "S2", [record.scopeId]);
	}
	for (const record of records.dataFlows) {
		if (++ticks % indexBatchSize === 0) yield;
		register(
			"data-flow",
			record,
			"S2",
			[record.scopeId],
			[["trust-zone", [record.sourceZoneId, record.targetZoneId]]],
		);
	}
	for (const record of records.scenarios) {
		if (++ticks % indexBatchSize === 0) yield;
		register(
			"scenario",
			record,
			"S3",
			[record.scopeId],
			[
				["objective", record.objectiveIds],
				["trust-zone", record.trustZoneIds],
				["data-flow", record.dataFlowIds],
			],
		);
	}
	for (const record of records.controlObservations) {
		if (++ticks % indexBatchSize === 0) yield;
		register(
			"control-observation",
			record,
			"S4",
			[scenarioScope.get(record.scenarioId) ?? rootScopeId],
			[["scenario", [record.scenarioId]]],
		);
	}
	for (const record of records.impactAssessments) {
		if (++ticks % indexBatchSize === 0) yield;
		register(
			"impact-assessment",
			record,
			"S5",
			[scenarioScope.get(record.scenarioId) ?? rootScopeId],
			[
				["scenario", [record.scenarioId]],
				["objective", record.objectiveIds],
			],
		);
	}
	for (const record of records.mitigationPriorities) {
		if (++ticks % indexBatchSize === 0) yield;
		register(
			"mitigation-priority",
			record,
			"S6",
			[scenarioScope.get(record.scenarioId) ?? rootScopeId],
			[
				["scenario", [record.scenarioId]],
				["control-observation", record.controlObservationIds],
				["impact-assessment", record.impactAssessmentIds],
			],
		);
	}
	for (const { scopeId, evidenceIds, target } of [...records.contests, ...records.decisions]) {
		if (++ticks % indexBatchSize === 0) yield;
		const triggers = collect(evidenceIds, [[target.kind, [target.id]]]);
		if (target.kind === "evidence" && needsAttention(statuses.get(target.id))) triggers.evidenceIds.add(target.id);
		add(scopeId, "S7", triggers, target);
	}
	return [...targets.values()].map(({ scopeId, stage, records: refs, evidenceIds, graphNodeIds, graphEdgeIds }) => ({
		scopeId,
		stage,
		action: stage === "S7" ? "review" : "regenerate",
		records: [...refs.values()],
		evidenceIds: [...evidenceIds].sort(),
		graphNodeIds: [...graphNodeIds].sort(),
		graphEdgeIds: [...graphEdgeIds].sort(),
	}));
}
