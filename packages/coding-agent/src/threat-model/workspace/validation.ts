import { isDeepStrictEqual } from "node:util";
import { Compile } from "typebox/compile";
import { type ModelRecordRef, recordCollections } from "../review.ts";
import { indexFlowGraph } from "../scope/flow-adapter.ts";
import { type ModelRecords, type ThreatModelWorkspace, ThreatModelWorkspaceSchema } from "../workspace.ts";

const maxScopes = 1024;
const workspaceValidator = Compile(ThreatModelWorkspaceSchema);

export const confirmedEditEvidenceSummary = "A reviewer confirmed this model edit; this is not source verification.";

/** Recognize edit audit records in a trusted store; this does not authenticate imported history. */
export function listRecordedWorkspaceOverrides(workspace: ThreatModelWorkspace): ModelRecordRef[] {
	return recordedOverrides(workspace.records, workspace.records.decisions).map(({ target }) => ({ ...target }));
}

/** IDs of the decisions that record a confirmed reviewer edit, as opposed to a person's request for a revision. */
export function listRecordedOverrideDecisionIds(workspace: ThreatModelWorkspace): ReadonlySet<string> {
	return new Set(recordedOverrides(workspace.records, workspace.records.decisions).map(({ id }) => id));
}

/** Validate shape and internal references; this does not verify provenance or the contents of any evidence. */
export function assertValidWorkspace(value: unknown): asserts value is ThreatModelWorkspace {
	if (!workspaceValidator.Check(value)) throw new Error("Invalid threat-model workspace shape.");
	const liveIds = validateRecords(value.records, value.rootScopeId, indexFlowGraph(value.flowGraph));
	const { focus } = value;
	if (!focus) return;
	if (!liveIds.scopes.has(focus.scopeId)) throw new Error("Unknown focus scope.");
	if (focus.record && !liveIds[recordCollections[focus.record.kind]].has(focus.record.id)) {
		throw new Error("Unknown focus record.");
	}
}

/** Reject a save that rewrites completion receipts, review history, or a recorded reviewer edit. */
export function assertAppendOnly(before: ThreatModelWorkspace, after: ThreatModelWorkspace): void {
	if (before.rootScopeId !== after.rootScopeId) throw new Error("Cannot change the workspace root scope.");
	for (const [prior, next] of [
		[before.completions, after.completions],
		[before.records.contests, after.records.contests],
		[before.records.decisions, after.records.decisions],
	] as const) {
		if (prior.length > next.length || prior.some((record, index) => !isDeepStrictEqual(record, next[index]))) {
			throw new Error("Workspace stage completions and review history are append-only.");
		}
	}
	const newOverrides = recordedOverrides(
		after.records,
		after.records.decisions.slice(before.records.decisions.length),
	);
	const key = ({ kind, id }: ModelRecordRef) => `${kind}:${id}`;
	const replaced = new Set(newOverrides.map(({ target }) => key(target)));
	const previousEvidence = indexIds(before.records.evidence);
	const nextEvidence = indexIds(after.records.evidence);
	for (const { target, evidenceIds } of recordedOverrides(before.records, before.records.decisions)) {
		for (const id of evidenceIds) {
			if (!isDeepStrictEqual(previousEvidence.get(id), nextEvidence.get(id))) {
				throw new Error("Workspace edit attribution is append-only.");
			}
		}
		if (replaced.has(key(target))) continue;
		const collection = recordCollections[target.kind];
		const prior = before.records[collection].find(({ id }) => id === target.id);
		const next = after.records[collection].find(({ id }) => id === target.id);
		if (!isDeepStrictEqual(prior, next)) throw new Error("Workspace cannot overwrite a recorded reviewer edit.");
	}
}

function indexIds<T extends { id: string }>(records: readonly T[]): Map<string, T> {
	const result = new Map<string, T>();
	for (const record of records) {
		if (!record.id.trim() || result.has(record.id)) throw new Error("Workspace has an empty or duplicate record ID.");
		result.set(record.id, record);
	}
	return result;
}

function validateRecords(records: ModelRecords, rootScopeId: string, graph: ReturnType<typeof indexFlowGraph>) {
	const ids = {
		objectives: indexIds(records.objectives),
		scopes: indexIds(records.scopes),
		trustZones: indexIds(records.trustZones),
		dataFlows: indexIds(records.dataFlows),
		scenarios: indexIds(records.scenarios),
		controlObservations: indexIds(records.controlObservations),
		impactAssessments: indexIds(records.impactAssessments),
		mitigationPriorities: indexIds(records.mitigationPriorities),
		evidence: indexIds(records.evidence),
		contests: indexIds(records.contests),
		decisions: indexIds(records.decisions),
	};
	const root = ids.scopes.get(rootScopeId);
	if (!root || root.parentId !== undefined || ids.scopes.size > maxScopes)
		throw new Error("Invalid workspace root scope.");
	const children = new Map<string, string[]>();
	for (const scope of records.scopes) {
		if (scope.id !== rootScopeId) {
			if (scope.parentId === undefined || !ids.scopes.has(scope.parentId))
				throw new Error("Orphaned workspace scope.");
			const siblings = children.get(scope.parentId) ?? [];
			siblings.push(scope.id);
			children.set(scope.parentId, siblings);
		}
		requireIds(ids.objectives, scope.objectiveIds);
		requireIds(graph.nodes, scope.flowNodeIds);
	}
	const pending = [rootScopeId];
	for (const id of pending) for (const child of children.get(id) ?? []) pending.push(child);
	if (pending.length !== ids.scopes.size) throw new Error("Workspace scope hierarchy contains a cycle.");
	for (const zone of records.trustZones) {
		requireIds(ids.scopes, [zone.scopeId]);
		requireIds(graph.nodes, zone.flowNodeIds);
	}
	for (const flow of records.dataFlows) {
		requireIds(ids.scopes, [flow.scopeId]);
		requireIds(ids.trustZones, [flow.sourceZoneId, flow.targetZoneId]);
		requireIds(graph.edges, flow.flowEdgeIds);
	}
	for (const scenario of records.scenarios) {
		requireIds(ids.scopes, [scenario.scopeId]);
		requireIds(ids.objectives, scenario.objectiveIds);
		requireIds(ids.trustZones, scenario.trustZoneIds);
		requireIds(ids.dataFlows, scenario.dataFlowIds);
	}
	for (const { scenarioId } of records.controlObservations) requireIds(ids.scenarios, [scenarioId]);
	for (const { scenarioId, objectiveIds } of records.impactAssessments) {
		requireIds(ids.scenarios, [scenarioId]);
		requireIds(ids.objectives, objectiveIds);
	}
	for (const mitigation of records.mitigationPriorities) {
		requireIds(ids.scenarios, [mitigation.scenarioId]);
		if (
			mitigation.controlObservationIds.some(
				(id) => ids.controlObservations.get(id)?.scenarioId !== mitigation.scenarioId,
			) ||
			mitigation.impactAssessmentIds.some(
				(id) => ids.impactAssessments.get(id)?.scenarioId !== mitigation.scenarioId,
			)
		)
			throw new Error("Workspace mitigation links records from outside its scenario.");
	}
	for (const { provenance } of records.evidence) {
		if (provenance.kind === "inference") requireIds(ids.evidence, provenance.basisEvidenceIds);
		if (provenance.kind === "flow-graph") {
			requireIds(graph.nodes, provenance.nodeIds);
			requireIds(graph.edges, provenance.edgeIds);
		}
	}
	for (const review of [...records.contests, ...records.decisions]) {
		requireIds(ids.scopes, [review.scopeId]);
		requireIds(ids[recordCollections[review.target.kind]], [review.target.id]);
	}
	for (const decision of records.decisions) {
		if (decision.contestId === undefined) continue;
		const contest = ids.contests.get(decision.contestId);
		if (!contest || contest.scopeId !== decision.scopeId || !isDeepStrictEqual(contest.target, decision.target)) {
			throw new Error("Workspace decision does not match its contest.");
		}
	}
	for (const collection of Object.values(records)) {
		for (const record of collection) if ("evidenceIds" in record) requireIds(ids.evidence, record.evidenceIds);
	}
	return ids;
}

function requireIds(index: ReadonlyMap<string, unknown>, ids: readonly string[]): void {
	if (ids.some((id) => !index.has(id))) throw new Error("Workspace contains an unresolved record reference.");
}

function recordedOverrides(records: ModelRecords, decisions: ModelRecords["decisions"]): ModelRecords["decisions"] {
	const evidence = indexIds(records.evidence);
	return decisions.filter((decision) => {
		if (decision.outcome !== "revise" || decision.contestId !== undefined || decision.evidenceIds.length !== 1) {
			return false;
		}
		const reviewed = evidence.get(decision.evidenceIds[0]);
		const target = records[recordCollections[decision.target.kind]].find(({ id }) => id === decision.target.id);
		if (
			reviewed?.summary !== confirmedEditEvidenceSummary ||
			reviewed.provenance.kind !== "stakeholder" ||
			reviewed.provenance.attributedTo !== decision.decidedBy ||
			target === undefined
		) {
			return false;
		}
		// Evidence records do not carry an evidenceIds list; protect them via the revise decision itself.
		if (decision.target.kind === "evidence") return true;
		return "evidenceIds" in target && target.evidenceIds.includes(reviewed.id);
	});
}
