import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { type Static, Type } from "typebox";
import { Check } from "typebox/value";
import { ClosedObject, ScopeSchema } from "../architecture.ts";
import { type ModelRecordRef, ModelRecordRefSchema } from "../review.ts";
import { ControlStateSchema } from "../risk.ts";
import type { ModelRecords, StageId, ThreatModelWorkspace } from "../workspace.ts";
import { getScopeContext, getScopePath } from "./hierarchy.ts";
import { assertValidWorkspace, confirmedEditEvidenceSummary, recordCollections } from "./store.ts";

const text = Type.String({ minLength: 1, maxLength: 4000, pattern: "\\S" });
const id = Type.String({ minLength: 1, maxLength: 1024, pattern: "\\S" });
const texts = Type.Array(text, { maxItems: 16 });
const editFields = { scopeId: id, id, reason: text };
const reviewFields = {
	scopeId: id,
	target: Type.Intersect([ModelRecordRefSchema, Type.Object({ id })]),
	evidenceIds: Type.Optional(Type.Array(id, { maxItems: 32, uniqueItems: true })),
};

/** No repository paths, author identities, arbitrary patches, deletions, or evidence creation. */
export const WorkspaceEditProposalSchema = Type.Union([
	Type.Object({ kind: Type.Literal("objective"), ...editFields, title: text, description: text }, ClosedObject),
	Type.Object({ kind: Type.Literal("scope"), ...editFields, title: text, description: text }, ClosedObject),
	Type.Object({ kind: Type.Literal("trust-zone"), ...editFields, title: text, trustAssumptions: texts }, ClosedObject),
	Type.Object({ kind: Type.Literal("data-flow"), ...editFields, title: text, dataCategories: texts }, ClosedObject),
	Type.Object(
		{ kind: Type.Literal("scenario"), ...editFields, title: text, concern: text, architecturalAssumptions: texts },
		ClosedObject,
	),
	Type.Object(
		{ kind: Type.Literal("control-observation"), ...editFields, state: ControlStateSchema, rationale: text },
		ClosedObject,
	),
	Type.Object(
		{
			kind: Type.Literal("impact-assessment"),
			...editFields,
			level: Type.Union([
				Type.Literal("low"),
				Type.Literal("moderate"),
				Type.Literal("high"),
				Type.Literal("unknown"),
			]),
			consequence: text,
		},
		ClosedObject,
	),
	Type.Object(
		{
			kind: Type.Literal("mitigation-priority"),
			...editFields,
			recommendation: text,
			priority: Type.Union([
				Type.Literal("now"),
				Type.Literal("next"),
				Type.Literal("later"),
				Type.Literal("unranked"),
			]),
			rationale: text,
		},
		ClosedObject,
	),
	Type.Object({ kind: Type.Literal("contest"), ...reviewFields, concern: text }, ClosedObject),
	Type.Object(
		{
			kind: Type.Literal("decision"),
			...reviewFields,
			contestId: id,
			outcome: Type.Union([
				Type.Literal("accept"),
				Type.Literal("revise"),
				Type.Literal("defer"),
				Type.Literal("reject"),
			]),
			rationale: text,
		},
		ClosedObject,
	),
]);
export type WorkspaceEditProposal = Static<typeof WorkspaceEditProposalSchema>;

export interface WorkspaceEditAuthority {
	/** Supplied by the host, never sourced from a tool proposal. */
	actor: string;
	/** An independent host decision for this exact proposal. Do not delegate approval to the model. */
	authorize: (proposal: Readonly<WorkspaceEditProposal>) => boolean | Promise<boolean>;
	/** Defaults to the host clock. */
	now?: () => Date;
}

/** Apply one explicitly confirmed edit to an isolated copy, with stakeholder attribution and append-only review history. */
export async function applyWorkspaceEdit(
	workspace: ThreatModelWorkspace,
	proposal: unknown,
	authority: WorkspaceEditAuthority,
): Promise<ThreatModelWorkspace> {
	if (!Check(WorkspaceEditProposalSchema, proposal)) throw new Error("Invalid workspace edit proposal.");
	if (!authority.actor.trim() || authority.actor.length > 256) throw new Error("Invalid workspace edit authority.");
	assertValidWorkspace(workspace);
	const input = structuredClone(proposal);
	const next = structuredClone(workspace);
	const at = (authority.now?.() ?? new Date()).toISOString();
	applyProposal(next, input, authority.actor, at);
	assertValidWorkspace(next);
	if ((await authority.authorize(structuredClone(input))) !== true) throw new Error("Workspace edit not authorized.");
	return next;
}

function assertContestTargetInScope(workspace: ThreatModelWorkspace, scopeId: string, target: ModelRecordRef): void {
	const { records } = workspace;
	const scope = records.scopes.find(({ id }) => id === scopeId);
	const current = records[recordCollections[target.kind]].find(({ id }) => id === target.id);
	if (!current || !scope) throw new Error("Unknown workspace edit target.");
	const context = getScopeContext(workspace, scopeId);
	let visible = false;
	switch (target.kind) {
		case "scope":
			visible = target.id === scopeId || context.children.some(({ id }) => id === target.id);
			break;
		case "objective":
			visible = context.objectives.some(({ id }) => id === target.id);
			break;
		case "trust-zone":
			visible = context.trustZones.some(({ id }) => id === target.id);
			break;
		case "data-flow":
			visible = context.dataFlows.some(({ id }) => id === target.id);
			break;
		case "scenario":
			visible = "scopeId" in current && current.scopeId === scopeId;
			break;
		case "control-observation":
		case "impact-assessment":
		case "mitigation-priority":
			visible =
				"scenarioId" in current &&
				records.scenarios.find(({ id }) => id === current.scenarioId)?.scopeId === scopeId;
			break;
		case "evidence": {
			const localScenarios = records.scenarios.filter((scenario) => scenario.scopeId === scopeId);
			const localScenarioIds = new Set(localScenarios.map(({ id }) => id));
			const visibleEvidence = new Set<string>();
			const addIds = (ids: readonly string[]) => {
				for (const id of ids) visibleEvidence.add(id);
			};
			for (const item of [
				context.scope,
				...context.children,
				...context.objectives,
				...context.trustZones,
				...context.dataFlows,
				...localScenarios,
			]) {
				addIds(item.evidenceIds);
			}
			for (const item of [
				...records.controlObservations,
				...records.impactAssessments,
				...records.mitigationPriorities,
			]) {
				if (localScenarioIds.has(item.scenarioId)) addIds(item.evidenceIds);
			}
			for (const item of [...records.contests, ...records.decisions]) {
				if (item.scopeId === scopeId) addIds(item.evidenceIds);
			}
			const byId = new Map(records.evidence.map((item) => [item.id, item]));
			const queue = [...visibleEvidence];
			for (let i = 0; i < queue.length; i++) {
				const item = byId.get(queue[i]);
				if (item?.provenance.kind !== "inference") continue;
				for (const basisId of item.provenance.basisEvidenceIds) {
					if (!visibleEvidence.has(basisId)) {
						visibleEvidence.add(basisId);
						queue.push(basisId);
					}
				}
			}
			visible = visibleEvidence.has(target.id);
			break;
		}
	}
	if (!visible) throw new Error("Workspace edit target is not part of the selected scope.");
}

function applyProposal(
	workspace: ThreatModelWorkspace,
	proposal: WorkspaceEditProposal,
	actor: string,
	at: string,
): void {
	const { records } = workspace;
	const { scopeId } = proposal;
	if (proposal.kind === "contest") {
		assertContestTargetInScope(workspace, scopeId, proposal.target);
		records.contests.push({
			id: randomUUID(),
			scopeId,
			target: proposal.target,
			raisedBy: actor,
			raisedAt: at,
			concern: proposal.concern,
			evidenceIds: proposal.evidenceIds ?? [],
		});
		return;
	}
	if (proposal.kind === "decision") {
		records.decisions.push({
			id: randomUUID(),
			scopeId,
			target: proposal.target,
			contestId: proposal.contestId,
			decidedBy: actor,
			decidedAt: at,
			outcome: proposal.outcome,
			rationale: proposal.rationale,
			evidenceIds: proposal.evidenceIds ?? [],
		});
		return;
	}
	const target = { kind: proposal.kind, id: proposal.id };
	const scope = records.scopes.find(({ id }) => id === scopeId);
	const current = records[recordCollections[proposal.kind]].find(({ id }) => id === target.id);
	if (!current || !scope) throw new Error("Unknown workspace edit target.");
	const owner =
		"scopeId" in current
			? current.scopeId
			: "scenarioId" in current
				? records.scenarios.find(({ id }) => id === current.scenarioId)?.scopeId
				: undefined;
	if (
		(owner !== undefined && owner !== scopeId) ||
		(proposal.kind === "scope" && current.id !== scopeId) ||
		(proposal.kind === "objective" && !scope.objectiveIds.includes(current.id))
	)
		throw new Error("Workspace edit target is not part of the selected scope.");

	switch (proposal.kind) {
		case "objective":
		case "scope":
			Object.assign(current, { title: proposal.title, description: proposal.description });
			break;
		case "trust-zone":
			Object.assign(current, { title: proposal.title, trustAssumptions: proposal.trustAssumptions });
			break;
		case "data-flow":
			Object.assign(current, { title: proposal.title, dataCategories: proposal.dataCategories });
			break;
		case "scenario":
			Object.assign(current, {
				title: proposal.title,
				concern: proposal.concern,
				architecturalAssumptions: proposal.architecturalAssumptions,
			});
			break;
		case "control-observation":
			Object.assign(current, { state: proposal.state, rationale: proposal.rationale });
			break;
		case "impact-assessment":
			Object.assign(current, { level: proposal.level, consequence: proposal.consequence });
			break;
		case "mitigation-priority":
			Object.assign(current, {
				recommendation: proposal.recommendation,
				priority: proposal.priority,
				rationale: proposal.rationale,
			});
			break;
	}
	const evidenceId = randomUUID();
	records.evidence.push({
		id: evidenceId,
		summary: confirmedEditEvidenceSummary,
		provenance: { kind: "stakeholder", attributedTo: actor },
	});
	current.evidenceIds.push(evidenceId);
	records.decisions.push({
		id: randomUUID(),
		scopeId,
		target,
		decidedBy: actor,
		decidedAt: at,
		outcome: "revise",
		rationale: proposal.reason,
		evidenceIds: [evidenceId],
	});
}

const stageCollections = {
	S1: ["objectives", "scopes"],
	S2: ["trustZones", "dataFlows"],
	S3: ["scenarios"],
	S4: ["controlObservations"],
	S5: ["impactAssessments"],
	S6: ["mitigationPriorities"],
} as const satisfies Partial<Record<StageId, readonly (keyof ModelRecords)[]>>;

type RegenerableStage = keyof typeof stageCollections;
type RegenerableCollection = (typeof stageCollections)[RegenerableStage][number];

export type WorkspaceRegenerationPatch = {
	[S in RegenerableStage]: {
		scopeId: string;
		stage: S;
		records: Partial<Pick<ModelRecords, (typeof stageCollections)[S][number] | "evidence">>;
	};
}[RegenerableStage];

/**
 * Merge a host-selected stage contribution without deleting records or rewriting human-reviewed claims.
 * New evidence needs fresh IDs and still requires separate verification. This does not run a stage.
 */
export function mergeWorkspaceRegeneration(
	workspace: ThreatModelWorkspace,
	patch: WorkspaceRegenerationPatch,
): ThreatModelWorkspace {
	assertValidWorkspace(workspace);
	const next = structuredClone(workspace);
	const { records } = next;
	const { scopeId, stage } = patch;
	const scope = records.scopes.find(({ id }) => id === scopeId);
	if (!scope) throw new Error("Unknown regeneration scope.");
	const allowed: readonly string[] = [...stageCollections[stage], "evidence"];
	if (Object.keys(patch.records).some((collection) => !allowed.includes(collection))) {
		throw new Error("Regeneration may only update the selected stage.");
	}
	const updates = structuredClone(patch.records) as Partial<Pick<ModelRecords, RegenerableCollection | "evidence">>;
	if (updates.evidence?.some(({ provenance }) => provenance.kind === "stakeholder")) {
		throw new Error("Generated records cannot create stakeholder attribution.");
	}
	mergeRecords(
		records.evidence,
		updates.evidence,
		() => true,
		() => true,
	);
	const sharedObjectives = new Set(
		records.scopes.filter(({ id }) => id !== scopeId).flatMap(({ objectiveIds }) => objectiveIds),
	);
	const scenarioIds = new Set(
		records.scenarios.filter((scenario) => scenario.scopeId === scopeId).map(({ id }) => id),
	);
	const reviews = [...records.contests, ...records.decisions];
	const protectedIds = new Map<string, Set<string>>();
	for (const { target } of reviews) {
		const collection = recordCollections[target.kind];
		const ids = protectedIds.get(collection) ?? new Set<string>();
		ids.add(target.id);
		protectedIds.set(collection, ids);
	}
	const locked = (collection: RegenerableCollection, id: string) => protectedIds.get(collection)?.has(id) ?? false;
	const inheritedObjectiveIds = new Set(
		updates.scopes?.length
			? getScopePath(records, next.rootScopeId, scopeId)
					.slice(0, -1)
					.flatMap(({ objectiveIds }) => objectiveIds)
			: [],
	);
	const newChildObjectiveIds = new Set<string>();
	mergeRecords(
		records.scopes,
		updates.scopes,
		(item, current) =>
			current ? current.id === scopeId && item.parentId === current.parentId : item.parentId === scopeId,
		(id) => locked("scopes", id),
		(current, item) => {
			// Validate the proposal before merging: a union must not hide malformed or duplicate references.
			if (!Check(ScopeSchema, item)) throw new Error("Invalid threat-model workspace shape.");
			const additions = item.objectiveIds.filter((id) => !inheritedObjectiveIds.has(id));
			if (additions.some((id) => sharedObjectives.has(id) && !current.objectiveIds.includes(id))) {
				throw new Error("Regeneration record is outside the selected scope.");
			}
			// Generated scope drafts use a bounded excerpt, not the authoritative association lists.
			return {
				...item,
				objectiveIds: [...new Set([...current.objectiveIds, ...additions])],
				flowNodeIds: [...new Set([...current.flowNodeIds, ...item.flowNodeIds])],
				evidenceIds: [...new Set([...current.evidenceIds, ...item.evidenceIds])],
			};
		},
		(item) => {
			if (!Check(ScopeSchema, item)) throw new Error("Invalid threat-model workspace shape.");
			const additions = item.objectiveIds.filter((id) => !inheritedObjectiveIds.has(id));
			if (additions.some((id) => sharedObjectives.has(id))) {
				throw new Error("Regeneration record is outside the selected scope.");
			}
			const objectiveIds = [...new Set(additions)];
			for (const id of objectiveIds) newChildObjectiveIds.add(id);
			return { ...item, objectiveIds };
		},
	);
	const scopeLocked = locked("scopes", scopeId);
	mergeRecords(
		records.objectives,
		updates.objectives,
		({ id }, current) => !current || (scope.objectiveIds.includes(id) && !sharedObjectives.has(id)),
		(id) => locked("objectives", id),
		undefined,
		undefined,
		(item) => scopeLocked && !newChildObjectiveIds.has(item.id),
	);
	mergeRecords(
		records.trustZones,
		updates.trustZones,
		(item, current) => item.scopeId === scopeId && (!current || current.scopeId === scopeId),
		(id) => locked("trustZones", id),
	);
	mergeRecords(
		records.dataFlows,
		updates.dataFlows,
		(item, current) => item.scopeId === scopeId && (!current || current.scopeId === scopeId),
		(id) => locked("dataFlows", id),
	);
	mergeRecords(
		records.scenarios,
		updates.scenarios,
		(item, current) => item.scopeId === scopeId && (!current || current.scopeId === scopeId),
		(id) => locked("scenarios", id),
	);
	mergeRecords(
		records.controlObservations,
		updates.controlObservations,
		(item, current) => scenarioIds.has(item.scenarioId) && (!current || item.scenarioId === current.scenarioId),
		(id) => locked("controlObservations", id),
	);
	mergeRecords(
		records.impactAssessments,
		updates.impactAssessments,
		(item, current) => scenarioIds.has(item.scenarioId) && (!current || item.scenarioId === current.scenarioId),
		(id) => locked("impactAssessments", id),
	);
	mergeRecords(
		records.mitigationPriorities,
		updates.mitigationPriorities,
		(item, current) => scenarioIds.has(item.scenarioId) && (!current || item.scenarioId === current.scenarioId),
		(id) => locked("mitigationPriorities", id),
	);
	assertValidWorkspace(next);
	return next;
}

function mergeRecords<T extends { id: string }>(
	current: T[],
	updates: T[] | undefined,
	inScope: (item: T, current: T | undefined) => boolean,
	isProtected: (id: string) => boolean,
	mergeExisting?: (current: T, item: T) => T,
	prepareNew?: (item: T) => T,
	skipNew?: (item: T) => boolean,
): void {
	if (!updates?.length) return;
	const indexes = new Map(current.map(({ id }, index) => [id, index]));
	const seen = new Set<string>();
	for (const item of updates) {
		if (seen.has(item.id)) throw new Error("Duplicate regeneration record ID.");
		seen.add(item.id);
		const index = indexes.get(item.id);
		const prior = index === undefined ? undefined : current[index];
		if (prior && isDeepStrictEqual(prior, item)) continue;
		if (prior && isProtected(item.id)) continue;
		if (!prior && skipNew?.(item)) continue;
		if (!inScope(item, prior)) throw new Error("Regeneration record is outside the selected scope.");
		if (index === undefined) current.push(prepareNew ? prepareNew(item) : item);
		else current[index] = prior && mergeExisting ? mergeExisting(prior, item) : item;
	}
}
