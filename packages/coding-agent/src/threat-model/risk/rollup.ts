import type { DataFlow, Scope, TrustZone } from "../architecture.ts";
import type { ContestRecord, DecisionRecord } from "../review.ts";
import type { MitigationPriority, ThreatScenario } from "../risk.ts";
import { type PrioritizedMitigation, summarizeContestReview } from "./prioritizer.ts";

type Priority = MitigationPriority["priority"];

export interface ScopeReviewRollupInput {
	rootScopeId: string;
	scopes: readonly Scope[];
	scenarios: readonly ThreatScenario[];
	trustZones: readonly TrustZone[];
	dataFlows: readonly DataFlow[];
	/** Results evaluated against the same review records supplied here. */
	prioritizedMitigations: readonly PrioritizedMitigation[];
	contests: readonly ContestRecord[];
	decisions: readonly DecisionRecord[];
	/** Scopes explicitly marked reviewed by the caller; records alone do not establish coverage. */
	reviewedScopeIds: readonly string[];
}

export interface ArchitecturalBoundaryRef {
	dataFlowId: string;
	sourceZoneId: string;
	targetZoneId: string;
	sourceScopeId: string;
	targetScopeId: string;
}

export interface ScopeReviewRollup {
	scopeId: string;
	childScopeIds: string[];
	coverage: "unreviewed" | "partial" | "reviewed";
	reviewedScopeIds: string[];
	unreviewedScopeIds: string[];
	scenarioIds: string[];
	scenariosWithoutMitigationIds: string[];
	mitigationIdsByPriority: Record<Priority, string[]>;
	/** Null means there is no ranked mitigation in the supplied records, not that the scope is safe. */
	highestKnownPriority: Exclude<Priority, "unranked"> | null;
	contestIds: string[];
	openContestIds: string[];
	boundaryReferences: ArchitecturalBoundaryRef[];
}

interface ScopeFacts {
	childScopeIds: string[];
	reviewedScopeIds: Set<string>;
	unreviewedScopeIds: Set<string>;
	scenarioIds: Set<string>;
	scenariosWithoutMitigationIds: Set<string>;
	mitigationIdsByPriority: Record<Priority, Set<string>>;
	contestIds: Set<string>;
	openContestIds: Set<string>;
	boundaryIds: Set<string>;
}

/** Summarize a subtree from its leaves up, counting each record ID once per ancestor. */
export function rollupScopeReviews(input: ScopeReviewRollupInput): ScopeReviewRollup[] {
	const scopes = indexById(input.scopes, "scope");
	if (!scopes.has(input.rootScopeId)) throw new Error(`Unknown root scope: ${input.rootScopeId}`);
	const reviewed = new Set(input.reviewedScopeIds);
	const facts = new Map<string, ScopeFacts>();
	for (const id of scopes.keys()) {
		facts.set(id, {
			childScopeIds: [],
			reviewedScopeIds: new Set(reviewed.has(id) ? [id] : []),
			unreviewedScopeIds: new Set(reviewed.has(id) ? [] : [id]),
			scenarioIds: new Set(),
			scenariosWithoutMitigationIds: new Set(),
			mitigationIdsByPriority: { now: new Set(), next: new Set(), later: new Set(), unranked: new Set() },
			contestIds: new Set(),
			openContestIds: new Set(),
			boundaryIds: new Set(),
		});
	}
	for (const id of reviewed) requireScope(facts, id);
	const forestRoots: string[] = [];
	for (const { id, parentId } of input.scopes) {
		if (parentId === undefined) forestRoots.push(id);
		else requireScope(facts, parentId).childScopeIds.push(id);
	}
	const reachable = traverse(facts, forestRoots);
	if (reachable.length !== scopes.size) throw new Error("Scope hierarchy contains a cycle");

	const boundaries = collectScopeFacts(input, facts);
	const orderedIds = traverse(facts, [input.rootScopeId]);
	const results: ScopeReviewRollup[] = [];
	for (const id of orderedIds.reverse()) {
		const current = requireScope(facts, id);
		results.push(summarizeScope(id, current, boundaries));
		const parentId = scopes.get(id)?.parentId;
		if (id !== input.rootScopeId && parentId !== undefined) {
			mergeScopeFacts(requireScope(facts, parentId), current);
		}
	}
	return results.reverse();
}

function collectScopeFacts(input: ScopeReviewRollupInput, facts: Map<string, ScopeFacts>) {
	const scenarios = indexById(input.scenarios, "scenario");
	const zones = indexById(input.trustZones, "trust zone");
	const flows = indexById(input.dataFlows, "data flow");
	const boundaries = new Map<string, ArchitecturalBoundaryRef>();
	for (const zone of zones.values()) requireScope(facts, zone.scopeId);
	for (const flow of flows.values()) {
		const owner = requireScope(facts, flow.scopeId);
		const source = zones.get(flow.sourceZoneId);
		const target = zones.get(flow.targetZoneId);
		if (!source || !target) throw new Error(`Unknown endpoint zone for data flow: ${flow.id}`);
		if (source.id === target.id) continue;
		boundaries.set(flow.id, {
			dataFlowId: flow.id,
			sourceZoneId: source.id,
			targetZoneId: target.id,
			sourceScopeId: source.scopeId,
			targetScopeId: target.scopeId,
		});
		owner.boundaryIds.add(flow.id);
		requireScope(facts, source.scopeId).boundaryIds.add(flow.id);
		requireScope(facts, target.scopeId).boundaryIds.add(flow.id);
	}
	for (const scenario of scenarios.values()) {
		const scope = requireScope(facts, scenario.scopeId);
		scope.scenarioIds.add(scenario.id);
		scope.scenariosWithoutMitigationIds.add(scenario.id);
		for (const id of scenario.dataFlowIds) {
			if (!flows.has(id)) throw new Error(`Unknown data flow reference: ${id}`);
			if (boundaries.has(id)) scope.boundaryIds.add(id);
		}
	}
	const mitigationIds = new Set<string>();
	for (const { mitigation, contestIds, openContestIds } of input.prioritizedMitigations) {
		if (mitigationIds.has(mitigation.id)) throw new Error(`Duplicate mitigation ID: ${mitigation.id}`);
		mitigationIds.add(mitigation.id);
		const scenario = scenarios.get(mitigation.scenarioId);
		if (!scenario) throw new Error(`Unknown scenario reference: ${mitigation.scenarioId}`);
		const scope = requireScope(facts, scenario.scopeId);
		scope.scenariosWithoutMitigationIds.delete(scenario.id);
		scope.mitigationIdsByPriority[mitigation.priority].add(mitigation.id);
		for (const id of contestIds) scope.contestIds.add(id);
		for (const id of openContestIds) scope.openContestIds.add(id);
	}
	const scopeByContestId = new Map(input.contests.map(({ id, scopeId }) => [id, requireScope(facts, scopeId)]));
	const { contestIds, openContestIds } = summarizeContestReview(input.contests, input.decisions);
	for (const id of contestIds) scopeByContestId.get(id)?.contestIds.add(id);
	for (const id of openContestIds) scopeByContestId.get(id)?.openContestIds.add(id);
	return boundaries;
}

function summarizeScope(
	scopeId: string,
	facts: ScopeFacts,
	boundaries: Map<string, ArchitecturalBoundaryRef>,
): ScopeReviewRollup {
	const { reviewedScopeIds, unreviewedScopeIds, mitigationIdsByPriority } = facts;
	return {
		scopeId,
		childScopeIds: [...facts.childScopeIds].sort(),
		coverage: reviewedScopeIds.size === 0 ? "unreviewed" : unreviewedScopeIds.size === 0 ? "reviewed" : "partial",
		reviewedScopeIds: [...reviewedScopeIds].sort(),
		unreviewedScopeIds: [...unreviewedScopeIds].sort(),
		scenarioIds: [...facts.scenarioIds].sort(),
		scenariosWithoutMitigationIds: [...facts.scenariosWithoutMitigationIds].sort(),
		mitigationIdsByPriority: {
			now: [...mitigationIdsByPriority.now].sort(),
			next: [...mitigationIdsByPriority.next].sort(),
			later: [...mitigationIdsByPriority.later].sort(),
			unranked: [...mitigationIdsByPriority.unranked].sort(),
		},
		highestKnownPriority:
			(["now", "next", "later"] as const).find((key) => mitigationIdsByPriority[key].size > 0) ?? null,
		contestIds: [...facts.contestIds].sort(),
		openContestIds: [...facts.openContestIds].sort(),
		boundaryReferences: [...facts.boundaryIds].sort().flatMap((id) => boundaries.get(id) ?? []),
	};
}

function mergeScopeFacts(parent: ScopeFacts, child: ScopeFacts): void {
	const factKeys = [
		"reviewedScopeIds",
		"unreviewedScopeIds",
		"scenarioIds",
		"scenariosWithoutMitigationIds",
		"contestIds",
		"openContestIds",
		"boundaryIds",
	] as const;
	for (const key of factKeys) {
		for (const id of child[key]) parent[key].add(id);
	}
	for (const priority of ["now", "next", "later", "unranked"] as const) {
		for (const id of child.mitigationIdsByPriority[priority]) parent.mitigationIdsByPriority[priority].add(id);
	}
}

function traverse(facts: Map<string, ScopeFacts>, roots: readonly string[]): string[] {
	const orderedIds: string[] = [];
	const stack = [...roots].sort().reverse();
	while (stack.length > 0) {
		const id = stack.pop();
		if (id === undefined) break;
		orderedIds.push(id);
		const children = [...requireScope(facts, id).childScopeIds].sort().reverse();
		for (const child of children) stack.push(child);
	}
	return orderedIds;
}

function indexById<T extends { id: string }>(records: readonly T[], kind: string): Map<string, T> {
	const index = new Map<string, T>();
	for (const record of records) {
		if (index.has(record.id)) throw new Error(`Duplicate ${kind} ID: ${record.id}`);
		index.set(record.id, record);
	}
	return index;
}

function requireScope(facts: Map<string, ScopeFacts>, id: string): ScopeFacts {
	const scope = facts.get(id);
	if (!scope) throw new Error(`Unknown scope reference: ${id}`);
	return scope;
}
