import { type Static, Type } from "typebox";
import { Check } from "typebox/value";
import { ClosedObject, type Evidence, type Scope } from "../architecture.ts";
import { type DecisionRecord, type ModelRecordRef, ModelRecordRefSchema } from "../review.ts";
import { prioritizeMitigation, summarizeContestReview } from "../risk/prioritizer.ts";
import { rollupScopeReviews } from "../risk/rollup.ts";
import type { MitigationPriority } from "../risk.ts";
import {
	type SanitizedToolResult,
	sanitizeToolResult,
	type ToolResultSanitizationOptions,
} from "../security/result-sanitizer.ts";
import type { ModelRecords, StageId, ThreatModelWorkspace } from "../workspace.ts";
import { getScopeContext, getScopePath } from "./hierarchy.ts";

const maxPageSize = 50;
const maxIdLength = 1024;
const maxTextLength = 1024;
const maxRecords = 5_000;
const maxRollupScopes = 1024;
const maxLinks = 50_000;
const maxRollupWork = 2_000_000;
const maxModelTextLength = 16 * 1024 * 1024;
const budgetedRecords = new WeakSet<ModelRecords>();
const budgetedCollections = new WeakSet<readonly unknown[]>();
const queryId = Type.String({ minLength: 1, maxLength: maxIdLength });
const scopeSelection = { scopeId: Type.Optional(queryId) };
const pagination = {
	offset: Type.Optional(Type.Integer({ minimum: 0, maximum: maxLinks })),
	limit: Type.Optional(Type.Integer({ minimum: 1, maximum: maxPageSize })),
};

/** Closed, model-facing arguments for read-only queries over live workspace records. */
export const WorkspaceQueryRequestSchema = Type.Union([
	Type.Object({ kind: Type.Literal("scope"), ...scopeSelection, ...pagination }, ClosedObject),
	Type.Object({ kind: Type.Literal("scenarios"), ...scopeSelection, ...pagination }, ClosedObject),
	Type.Object({ kind: Type.Literal("scenario"), scenarioId: queryId, ...pagination }, ClosedObject),
	Type.Object({ kind: Type.Literal("evidence"), evidenceId: queryId, ...pagination }, ClosedObject),
	Type.Object(
		{
			kind: Type.Literal("review"),
			...scopeSelection,
			target: Type.Optional(Type.Intersect([ModelRecordRefSchema, Type.Object({ id: queryId })])),
			...pagination,
		},
		ClosedObject,
	),
	Type.Object({ kind: Type.Literal("rollup"), ...scopeSelection, ...pagination }, ClosedObject),
]);
export type WorkspaceQueryRequest = Static<typeof WorkspaceQueryRequestSchema>;

/** "unverified" means not checked in that pass with no sign of change; it does not hold ranks. */
export type WorkspaceEvidenceFreshness =
	| "fresh"
	| "stale"
	| "unavailable"
	| "unverified"
	| "attributed"
	| "inference"
	| "unknown";

export interface WorkspaceQueryContext {
	/** Host-selected coverage; neither stored stage completions nor the request can supply it. */
	reviewedScopeIds?: readonly string[];
	/** Trust only host-confirmed overrides for this revision, not attribution in an imported model. */
	confirmedMitigationIds?: readonly string[];
	/** Only supply host-computed metadata for this workspace revision. Freshness is not claim verification. */
	evidenceFreshness?: readonly { evidenceId: string; status: WorkspaceEvidenceFreshness }[];
	/** Host-computed pending stages for this revision; apply only to the named scope. */
	pendingStages?: readonly { scopeId: string; stages: readonly StageId[] }[];
}

export interface RecordPostureSummary {
	openContestCount: number;
	latestContest?: { id: string; raisedBy: string; concern: string };
	latestDecision?: { id: string; outcome: DecisionRecord["outcome"]; decidedBy: string; rationale: string };
}

export interface ScopeCoverageSummary {
	pendingStages: StageId[];
	evidenceCounts: { fresh: number; stale: number; unavailable: number; unknown: number };
	unknownControlCount: number;
	warningCount: number;
}

interface QueryPage<T> {
	items: T[];
	total: number;
	nextOffset: number | null;
}

type QueryWindow = Pick<WorkspaceQueryRequest, "offset" | "limit">;

/** Host-only structured data. Model callers must use `renderWorkspaceQueryResult`. */
export type WorkspaceQueryResult =
	| { kind: "not-found"; recordKind: "scope" | "scenario" | "evidence" }
	| ReturnType<typeof queryScope>
	| ReturnType<typeof queryScenarios>
	| ReturnType<typeof queryScenario>
	| ReturnType<typeof queryEvidence>
	| ReturnType<typeof queryReview>
	| ReturnType<typeof queryRollup>;

/** Query an already validated workspace without resolving paths, reading sources, or modifying records. */
export function queryWorkspace(
	workspace: ThreatModelWorkspace,
	request: WorkspaceQueryRequest,
	context: WorkspaceQueryContext = {},
): WorkspaceQueryResult {
	// The tool request is a wire boundary even when its host caller is typed.
	if (!Check(WorkspaceQueryRequestSchema, request)) throw new TypeError("Invalid workspace query.");
	const { records, rootScopeId } = workspace;
	assertQueryBudget(records, context);
	switch (request.kind) {
		case "scenario": {
			const scenario = records.scenarios.find(({ id }) => id === request.scenarioId);
			return scenario
				? queryScenario(records, scenario, request, context)
				: { kind: "not-found", recordKind: "scenario" };
		}
		case "evidence": {
			const evidence = records.evidence.find(({ id }) => id === request.evidenceId);
			return evidence ? queryEvidence(evidence, request, context) : { kind: "not-found", recordKind: "evidence" };
		}
		default: {
			const scopeId = request.scopeId ?? rootScopeId;
			if (!records.scopes.some(({ id }) => id === scopeId)) return { kind: "not-found", recordKind: "scope" };
			switch (request.kind) {
				case "scope":
					return queryScope(workspace, scopeId, request);
				case "scenarios":
					return queryScenarios(records, scopeId, request);
				case "review":
					return queryReview(records, scopeId, request);
				case "rollup":
					return queryRollup(workspace, scopeId, request, context);
			}
		}
	}
}

/** Render data with the shared redactor and untrusted labels; never pass structured results to a model. */
export function renderWorkspaceQueryResult(
	result: WorkspaceQueryResult,
	options?: ToolResultSanitizationOptions,
): SanitizedToolResult {
	// Raw values reach the sanitizer before any escaping or slicing. Escaped secrets can evade literal redaction.
	const lines = ["Architectural model records, not verified findings or proof of safety."];
	const maxLength = 48 * 1024;
	let length = lines[0].length;
	function append(value: unknown, field: string): boolean {
		if (Array.isArray(value) && value.length === 0) {
			const line = `${field}: []`;
			if (length + line.length + 1 > maxLength) return false;
			lines.push(line);
			length += line.length + 1;
			return true;
		}
		if (value !== null && typeof value === "object") {
			for (const [key, child] of Object.entries(value)) {
				if (!append(child, field ? `${field}.${key}` : key)) return false;
			}
			return true;
		}
		const line = `${field}: ${String(value)}`;
		if (length + line.length + 1 > maxLength) return false;
		lines.push(line);
		length += line.length + 1;
		return true;
	}
	const complete = append(result, "");
	const sanitized = sanitizeToolResult(lines.join("\n"), options);
	return { ...sanitized, truncated: !complete || sanitized.truncated };
}

function queryScope(workspace: ThreatModelWorkspace, scopeId: string, window: QueryWindow) {
	const context = getScopeContext(workspace, scopeId);
	const describeScope = ({ id, title }: Scope) => ({ id, title: boundedText(title) });
	const describeFlow = ({
		id,
		title,
		scopeId,
		sourceZoneId,
		targetZoneId,
		dataCategories,
		evidenceIds,
	}: ModelRecords["dataFlows"][number]) => ({
		id,
		title: boundedText(title),
		scopeId,
		sourceZoneId,
		targetZoneId,
		dataCategories: page(dataCategories, {}, boundedText),
		evidenceIds: page(evidenceIds, {}),
	});
	return {
		kind: "scope" as const,
		scope: {
			...describeScope(context.scope),
			description: boundedText(context.scope.description),
			evidenceIds: page(context.scope.evidenceIds, window),
		},
		breadcrumbs: page(context.breadcrumbs, window, describeScope),
		children: recordPage(context.children, window, describeScope),
		objectives: recordPage(context.objectives, window, ({ id, title, description, evidenceIds }) => ({
			id,
			title: boundedText(title),
			description: boundedText(description),
			evidenceIds: page(evidenceIds, {}),
		})),
		trustZones: recordPage(context.trustZones, window, ({ id, title, scopeId, trustAssumptions, evidenceIds }) => ({
			id,
			title: boundedText(title),
			scopeId,
			trustAssumptions: page(trustAssumptions, {}, boundedText),
			evidenceIds: page(evidenceIds, {}),
		})),
		dataFlows: recordPage(context.dataFlows, window, describeFlow),
		boundaryFlows: recordPage(context.boundaryFlows, window, describeFlow),
	};
}

function queryScenarios(records: ModelRecords, scopeId: string, window: QueryWindow) {
	return {
		kind: "scenarios" as const,
		scopeId,
		scenarios: recordPage(
			records.scenarios.filter((scenario) => scenario.scopeId === scopeId),
			window,
			({ id, title }) => ({
				id,
				title: boundedText(title),
			}),
		),
	};
}

function queryScenario(
	records: ModelRecords,
	scenario: ModelRecords["scenarios"][number],
	window: QueryWindow,
	context: WorkspaceQueryContext,
) {
	const {
		id,
		scopeId,
		title,
		concern,
		architecturalAssumptions,
		objectiveIds,
		trustZoneIds,
		dataFlowIds,
		evidenceIds,
	} = scenario;
	const posture = collectRecordPosture(records, scopeId).get(`scenario:${id}`) ?? { openContestCount: 0 };
	const proposals = page(
		records.mitigationPriorities
			.filter(({ scenarioId }) => id === scenarioId)
			.sort((a, b) => compareText(a.id, b.id)),
		window,
	);
	const ranks = projectMitigationRanks(records, proposals.items, context);
	return {
		kind: "scenario" as const,
		scenario: {
			id,
			scopeId,
			title: boundedText(title),
			concern: boundedText(concern),
			posture,
			openContestCount: posture.openContestCount,
			...(posture.latestDecision && { latestDecisionOutcome: posture.latestDecision.outcome }),
			architecturalAssumptions: page(architecturalAssumptions, window, boundedText),
			objectiveIds: page(objectiveIds, window),
			trustZoneIds: page(trustZoneIds, window),
			dataFlowIds: page(dataFlowIds, window),
			evidenceIds: page(evidenceIds, window),
		},
		controlObservations: recordPage(
			records.controlObservations.filter(({ scenarioId }) => id === scenarioId),
			window,
			(record) => ({
				id: record.id,
				control: boundedText(record.control),
				recordedState: record.state,
				rationale: boundedText(record.rationale),
				evidenceIds: page(record.evidenceIds, {}),
			}),
		),
		impactAssessments: recordPage(
			records.impactAssessments.filter(({ scenarioId }) => id === scenarioId),
			window,
			(record) => ({
				id: record.id,
				recordedLevel: record.level,
				consequence: boundedText(record.consequence),
				objectiveIds: page(record.objectiveIds, {}),
				evidenceIds: page(record.evidenceIds, {}),
			}),
		),
		mitigationPriorities: {
			...proposals,
			items: proposals.items.map((record, index) => {
				const { appliedOverride, projectedPriority, held, unverified, openContestIds } = ranks[index];
				return {
					id: record.id,
					recordedPriority: record.priority,
					appliedOverride,
					projectedPriority,
					held,
					unverified,
					openContestCount: openContestIds.length,
					recommendation: boundedText(record.recommendation),
					rationale: boundedText(record.rationale),
					controlObservationIds: page(record.controlObservationIds, {}),
					impactAssessmentIds: page(record.impactAssessmentIds, {}),
					evidenceIds: page(record.evidenceIds, {}),
				};
			}),
		},
	};
}

function queryEvidence(evidence: Evidence, window: QueryWindow, context: WorkspaceQueryContext) {
	const { id, summary, provenance } = evidence;
	const reported = context.evidenceFreshness?.find(({ evidenceId }) => id === evidenceId)?.status;
	return {
		kind: "evidence" as const,
		id,
		summary: boundedText(summary),
		provenanceKind: provenance.kind,
		freshness: classifyEvidenceFreshness(provenance.kind, reported),
		...(provenance.kind === "inference" && { basisEvidenceIds: page(provenance.basisEvidenceIds, window) }),
	};
}

function classifyEvidenceFreshness(
	kind: Evidence["provenance"]["kind"],
	reported: WorkspaceEvidenceFreshness | undefined,
): WorkspaceEvidenceFreshness {
	// Attribution and inference are never promoted to a directly checked observation.
	if (kind === "documentation" || kind === "stakeholder") return "attributed";
	if (reported === "stale" || reported === "unavailable" || reported === "unverified") return reported;
	if (kind === "inference") return "inference";
	return reported === "fresh" ? reported : "unknown";
}

function queryReview(
	records: ModelRecords,
	scopeId: string,
	request: Extract<WorkspaceQueryRequest, { kind: "review" }>,
) {
	const { target } = request;
	const matches = (record: { scopeId: string; target: ModelRecordRef }) =>
		record.scopeId === scopeId && (!target || (record.target.kind === target.kind && record.target.id === target.id));
	const contests = records.contests.filter(matches);
	const decisions = records.decisions.filter(matches);
	const openIds = new Set(summarizeContestReview(contests, decisions).openContestIds);
	return {
		kind: "review" as const,
		scopeId,
		contests: recordPage(contests, request, (contest) => ({
			id: contest.id,
			target: structuredClone(contest.target),
			open: openIds.has(contest.id),
			concern: boundedText(contest.concern),
			raisedBy: boundedText(contest.raisedBy),
			raisedAt: boundedText(contest.raisedAt),
			evidenceIds: page(contest.evidenceIds, {}),
		})),
		decisions: recordPage(decisions, request, (decision) => ({
			id: decision.id,
			target: structuredClone(decision.target),
			...(decision.contestId !== undefined && { contestId: decision.contestId }),
			outcome: decision.outcome,
			rationale: boundedText(decision.rationale),
			decidedBy: boundedText(decision.decidedBy),
			decidedAt: boundedText(decision.decidedAt),
			evidenceIds: page(decision.evidenceIds, {}),
		})),
	};
}

/** Summarize attributed review records in one scope, with no impact on settlement or ranking. */
export function summarizeRecordPosture(records: ModelRecords, scopeId: string): Map<string, RecordPostureSummary> {
	assertQueryBudget(records, {});
	return collectRecordPosture(records, scopeId);
}

function collectRecordPosture(records: ModelRecords, scopeId: string): Map<string, RecordPostureSummary> {
	const contests = records.contests.filter((record) => record.scopeId === scopeId);
	const decisions = records.decisions.filter((record) => record.scopeId === scopeId);
	const openIds = new Set(summarizeContestReview(contests, decisions).openContestIds);
	const posture = new Map<string, RecordPostureSummary>();
	const getPosture = ({ kind, id }: ModelRecordRef): RecordPostureSummary => {
		const key = `${kind}:${id}`;
		const summary = posture.get(key) ?? { openContestCount: 0 };
		posture.set(key, summary);
		return summary;
	};
	// Match the report's display ordering; stored timestamp text does not resolve conflicting outcomes.
	for (const contest of contests.sort((a, b) => compareText(a.raisedAt, b.raisedAt) || compareText(a.id, b.id))) {
		if (!openIds.has(contest.id)) continue;
		const summary = getPosture(contest.target);
		summary.openContestCount++;
		summary.latestContest = {
			id: contest.id,
			raisedBy: boundedText(contest.raisedBy),
			concern: boundedText(contest.concern),
		};
	}
	for (const decision of decisions.sort((a, b) => compareText(a.decidedAt, b.decidedAt) || compareText(a.id, b.id))) {
		getPosture(decision.target).latestDecision = {
			id: decision.id,
			outcome: decision.outcome,
			decidedBy: boundedText(decision.decidedBy),
			rationale: boundedText(decision.rationale),
		};
	}
	return posture;
}

/** Project live ranks from validated records and host review metadata without reading evidence. */
export function projectLiveMitigationRanks(records: ModelRecords, context: WorkspaceQueryContext = {}) {
	assertQueryBudget(records, context);
	return projectMitigationRanks(records, records.mitigationPriorities, context);
}

function projectMitigationRanks(
	records: ModelRecords,
	proposals: readonly MitigationPriority[],
	context: WorkspaceQueryContext,
) {
	// The prioritizer checks the shared review history for each mitigation.
	const reviewWork = proposals.length * (records.contests.length + records.decisions.length);
	if (reviewWork > maxRollupWork) throw new RangeError("Workspace exceeds the rollup review limit.");
	if (proposals.length === 0) return [];
	const scenarios = new Map(records.scenarios.map((scenario) => [scenario.id, scenario]));
	const controls = new Map(records.controlObservations.map((control) => [control.id, control]));
	const impacts = new Map(records.impactAssessments.map((impact) => [impact.id, impact]));
	const requireLinked = <T>(index: Map<string, T>, id: string): T => {
		const record = index.get(id);
		if (!record) throw new Error("Missing model reference.");
		return record;
	};
	const outdated = new Set<string>();
	const unchecked = new Set<string>();
	for (const { evidenceId, status } of context.evidenceFreshness ?? []) {
		if (status === "stale" || status === "unavailable") outdated.add(evidenceId);
		else if (status === "unverified") unchecked.add(evidenceId);
	}
	const confirmed = new Set(context.confirmedMitigationIds ?? []);
	return proposals.map((proposal) => {
		const ranked = prioritizeMitigation({
			proposal,
			scenario: requireLinked(scenarios, proposal.scenarioId),
			controlObservations: proposal.controlObservationIds.map((id) => requireLinked(controls, id)),
			impactAssessments: proposal.impactAssessmentIds.map((id) => requireLinked(impacts, id)),
			contests: records.contests,
			decisions: records.decisions,
		});
		const projectedPriority = ranked.mitigation.priority;
		const linkedEvidenceIds = [...ranked.mitigation.evidenceIds, ...proposal.evidenceIds];
		const held = linkedEvidenceIds.some((id) => outdated.has(id));
		// Unchecked evidence keeps its rank; callers can flag it instead of hiding the priority.
		const unverified = !held && linkedEvidenceIds.some((id) => unchecked.has(id));
		const appliedOverride = !held && confirmed.has(proposal.id) && ranked.openContestIds.length === 0;
		if (held) {
			ranked.mitigation.priority = "unranked";
			ranked.mitigation.rationale = "Not ranked: linked evidence was stale or unavailable at the last check.";
		} else if (appliedOverride) {
			ranked.mitigation.priority = proposal.priority;
			ranked.mitigation.rationale = proposal.rationale;
		}
		return { ...ranked, appliedOverride, projectedPriority, held, unverified };
	});
}

/** Count directly cited evidence and unknown controls in the selected scope, without checking sources. */
export function summarizeScopeCoverage(
	workspace: ThreatModelWorkspace,
	scopeId: string,
	context: WorkspaceQueryContext = {},
): ScopeCoverageSummary {
	assertQueryBudget(workspace.records, context);
	return collectScopeCoverage(workspace, scopeId, context);
}

function collectScopeCoverage(
	workspace: ThreatModelWorkspace,
	scopeId: string,
	context: WorkspaceQueryContext,
): ScopeCoverageSummary {
	const { records } = workspace;
	const scope = records.scopes.find(({ id }) => id === scopeId);
	const objectiveIds = new Set(scope?.objectiveIds);
	const scenarios = records.scenarios.filter((record) => record.scopeId === scopeId);
	const scenarioIds = new Set(scenarios.map(({ id }) => id));
	const controls = records.controlObservations.filter(({ scenarioId }) => scenarioIds.has(scenarioId));
	const localRecords = [
		...(scope ? [scope] : []),
		...records.objectives.filter(({ id }) => objectiveIds.has(id)),
		...records.trustZones.filter((record) => record.scopeId === scopeId),
		...records.dataFlows.filter((record) => record.scopeId === scopeId),
		...scenarios,
		...controls,
		...records.impactAssessments.filter(({ scenarioId }) => scenarioIds.has(scenarioId)),
		...records.mitigationPriorities.filter(({ scenarioId }) => scenarioIds.has(scenarioId)),
		...records.contests.filter((record) => record.scopeId === scopeId),
		...records.decisions.filter((record) => record.scopeId === scopeId),
	];
	const evidenceIds = new Set(localRecords.flatMap((record) => record.evidenceIds));
	const reported = new Map<string, WorkspaceEvidenceFreshness>();
	for (const { evidenceId, status } of context.evidenceFreshness ?? []) {
		if (!reported.has(evidenceId)) reported.set(evidenceId, status);
	}
	const evidenceCounts = { fresh: 0, stale: 0, unavailable: 0, unknown: 0 };
	for (const { id, provenance } of records.evidence) {
		if (!evidenceIds.has(id)) continue;
		const freshness = classifyEvidenceFreshness(provenance.kind, reported.get(id));
		evidenceCounts[
			freshness === "attributed" || freshness === "inference" || freshness === "unverified" ? "unknown" : freshness
		]++;
	}
	const pendingStages = new Set<StageId>();
	for (const entry of context.pendingStages ?? []) {
		if (entry.scopeId !== scopeId) continue;
		for (const stage of entry.stages) pendingStages.add(stage);
	}
	return {
		pendingStages: [...pendingStages].sort(),
		evidenceCounts,
		unknownControlCount: controls.filter(({ state }) => state === "unknown").length,
		warningCount: workspace.flowGraph.warnings.length,
	};
}

function queryRollup(
	workspace: ThreatModelWorkspace,
	scopeId: string,
	window: QueryWindow,
	context: WorkspaceQueryContext,
) {
	const { records, rootScopeId } = workspace;
	if (records.scopes.length > maxRollupScopes) throw new RangeError("Workspace exceeds the rollup scope limit.");
	getScopePath(records, rootScopeId, scopeId);
	const prioritizedMitigations = projectMitigationRanks(records, records.mitigationPriorities, context);
	const [rollup] = rollupScopeReviews({
		...records,
		rootScopeId: scopeId,
		prioritizedMitigations,
		reviewedScopeIds: context.reviewedScopeIds ?? [],
	});
	const rollupMitigationIds = new Set(Object.values(rollup.mitigationIdsByPriority).flat());
	const overrides = prioritizedMitigations
		.filter(({ appliedOverride, mitigation }) => appliedOverride && rollupMitigationIds.has(mitigation.id))
		.map(({ mitigation, projectedPriority }) => ({
			id: mitigation.id,
			// The live projection uses the recorded priority unchanged when applying an override.
			recordedPriority: mitigation.priority,
			projectedPriority,
		}))
		.sort((a, b) => compareText(a.id, b.id));
	return {
		kind: "rollup" as const,
		scopeId: rollup.scopeId,
		coverage: rollup.coverage,
		highestKnownPriority: rollup.highestKnownPriority,
		childScopeIds: page(rollup.childScopeIds, window),
		reviewedScopeIds: page(rollup.reviewedScopeIds, window),
		unreviewedScopeIds: page(rollup.unreviewedScopeIds, window),
		scenarioIds: page(rollup.scenarioIds, window),
		scenariosWithoutMitigationIds: page(rollup.scenariosWithoutMitigationIds, window),
		mitigationIdsByPriority: {
			now: page(rollup.mitigationIdsByPriority.now, window),
			next: page(rollup.mitigationIdsByPriority.next, window),
			later: page(rollup.mitigationIdsByPriority.later, window),
			unranked: page(rollup.mitigationIdsByPriority.unranked, window),
		},
		appliedOverrideIds: page(overrides, window, ({ id }) => id),
		contestIds: page(rollup.contestIds, window),
		openContestIds: page(rollup.openContestIds, window),
		boundaryReferences: page(rollup.boundaryReferences, window),
		coverageSummary: collectScopeCoverage(workspace, scopeId, context),
		overriddenMitigations: page(overrides, window),
	};
}

function assertQueryBudget(records: ModelRecords, context: WorkspaceQueryContext): void {
	const collections = Object.values(records);
	if (
		collections.reduce((total, collection) => total + collection.length, 0) > maxRecords ||
		(context.reviewedScopeIds?.length ?? 0) > maxRecords ||
		(context.confirmedMitigationIds?.length ?? 0) > maxRecords ||
		(context.evidenceFreshness?.length ?? 0) > maxRecords ||
		(context.pendingStages?.length ?? 0) > maxRecords ||
		(context.pendingStages?.reduce((total, { stages }) => total + stages.length, 0) ?? 0) > maxRecords
	) {
		throw new RangeError("Workspace exceeds the query record limit.");
	}
	if (budgetedRecords.has(records) && collections.every((collection) => budgetedCollections.has(collection))) {
		return;
	}
	let links = 0;
	let textLength = 0;
	const countLink = (link: string) => {
		textLength += link.length;
	};
	const countLinks = (ids: readonly string[]) => {
		links += ids.length;
		if (links > maxLinks) throw new RangeError("Workspace exceeds the query link limit.");
		ids.forEach(countLink);
	};
	for (const collection of collections) {
		for (const record of collection) {
			if (record.id.length > maxIdLength) throw new RangeError("Workspace exceeds the query identifier limit.");
			const fields: unknown[] = Object.values(record);
			for (const field of fields) {
				if (typeof field === "string") textLength += field.length;
				// Model record list fields contain only strings. Bound their total before the hierarchy helper copies data.
				if (Array.isArray(field)) countLinks(field);
			}
		}
	}
	for (const { provenance } of records.evidence) {
		switch (provenance.kind) {
			case "source":
				textLength +=
					provenance.file.length + (provenance.revision?.length ?? 0) + (provenance.sha256?.length ?? 0);
				break;
			case "flow-graph":
				countLinks(provenance.nodeIds);
				countLinks(provenance.edgeIds);
				break;
			case "documentation":
				textLength += provenance.reference.length;
				break;
			case "stakeholder":
				textLength += provenance.attributedTo.length;
				break;
			case "inference":
				countLinks(provenance.basisEvidenceIds);
				break;
		}
	}
	if (textLength > maxModelTextLength) throw new RangeError("Workspace exceeds the query text limit.");
	budgetedRecords.add(records);
	for (const collection of collections) budgetedCollections.add(collection);
}

function boundedText(text: string): string {
	if (text.length <= maxTextLength) return text;
	// Omit, rather than clipping unredacted text and potentially leaving part of a credential.
	return "[omitted: text exceeds query field limit]";
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function recordPage<T extends { id: string }, U>(records: T[], window: QueryWindow, project: (record: T) => U) {
	return page(
		records.sort((a, b) => compareText(a.id, b.id)),
		window,
		project,
	);
}

function page<T>(items: readonly T[], window: QueryWindow): QueryPage<T>;
function page<T, U>(items: readonly T[], window: QueryWindow, project: (item: T) => U): QueryPage<U>;
function page<T, U>(items: readonly T[], { offset = 0, limit = 10 }: QueryWindow, project?: (item: T) => U) {
	const end = offset + limit;
	const selected = items.slice(offset, end);
	return {
		items: project ? selected.map(project) : selected,
		total: items.length,
		nextOffset: end < items.length ? end : null,
	};
}
