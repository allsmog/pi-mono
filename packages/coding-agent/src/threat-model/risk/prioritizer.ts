import type { ContestRecord, DecisionRecord, ModelRecordRef } from "../review.ts";
import type { ControlObservation, ImpactAssessment, MitigationPriority, ThreatScenario } from "../risk.ts";

export type MitigationProposal = Pick<
	MitigationPriority,
	"id" | "scenarioId" | "recommendation" | "controlObservationIds" | "impactAssessmentIds"
>;

export interface MitigationPriorityInput {
	proposal: MitigationProposal;
	scenario: ThreatScenario;
	controlObservations: readonly ControlObservation[];
	impactAssessments: readonly ImpactAssessment[];
	contests: readonly ContestRecord[];
	decisions: readonly DecisionRecord[];
}

type KnownImpact = Exclude<ImpactAssessment["level"], "unknown">;

export interface PrioritizedMitigation {
	mitigation: MitigationPriority;
	/** Highest known consequence, not a claim that every consequence is known. */
	knownImpact: KnownImpact | "unknown";
	controlStates: Pick<ControlObservation, "id" | "state">[];
	impactLevels: Pick<ImpactAssessment, "id" | "level">[];
	unassessedObjectiveIds: string[];
	contestIds: string[];
	openContestIds: string[];
	decisionIds: string[];
}

export interface MitigationPriorityChange {
	before: PrioritizedMitigation;
	after: PrioritizedMitigation;
	movement: "unchanged" | "raised" | "lowered" | "ranked" | "unranked";
}

/** Rank a defensive mitigation from the linked observations, retaining uncertainty and review history. */
export function prioritizeMitigation(input: MitigationPriorityInput): PrioritizedMitigation {
	const { proposal, scenario } = input;
	if (proposal.scenarioId !== scenario.id) {
		throw new Error(`Mitigation ${proposal.id} does not belong to scenario ${scenario.id}`);
	}
	const controls = linkedRecords(proposal.controlObservationIds, input.controlObservations, scenario.id, "control");
	const impacts = linkedRecords(proposal.impactAssessmentIds, input.impactAssessments, scenario.id, "impact");
	const knownImpact =
		(["high", "moderate", "low"] as const).find((level) => impacts.some((impact) => impact.level === level)) ??
		"unknown";
	const assessedObjectives = new Set(
		impacts.filter(({ level }) => level !== "unknown").flatMap(({ objectiveIds }) => objectiveIds),
	);
	const unassessedObjectiveIds = scenario.objectiveIds.filter((id) => !assessedObjectives.has(id)).sort();
	const evidenceIds = [...new Set([scenario, ...controls, ...impacts].flatMap((record) => record.evidenceIds))].sort();
	const review = reviewHistory(input, controls, impacts, evidenceIds);
	const unknownInputs: string[] = [];
	if (impacts.length === 0) unknownInputs.push("no linked impact assessments");
	if (controls.length === 0) unknownInputs.push("no linked control observations");
	if (impacts.some(({ level }) => level === "unknown")) unknownInputs.push("unknown impact assessments");
	if (controls.some(({ state }) => state === "unknown")) unknownInputs.push("unknown control observations");
	if (unassessedObjectiveIds.length > 0) unknownInputs.push("objectives without a known impact assessment");
	if (controls.length > 0 && controls.every(({ state }) => state === "not-applicable")) {
		unknownInputs.push("no applicable control observations");
	}
	if (review.openContestIds.length > 0) unknownInputs.push("unresolved review contests");

	const gap = controls.some(({ state }) => state === "absent" || state === "partial");
	let priority: MitigationPriority["priority"] = "unranked";
	if (unknownInputs.length === 0) {
		if (gap && knownImpact === "high") priority = "now";
		else if (gap && knownImpact === "moderate") priority = "next";
		else priority = "later";
	}
	const rationale =
		priority === "unranked"
			? `Not ranked: ${unknownInputs.join("; ")}.`
			: `Highest assessed impact: ${knownImpact}; ${gap ? "linked controls include a documented gap" : "no gap in the linked applicable controls"}.`;
	return {
		mitigation: {
			id: proposal.id,
			scenarioId: proposal.scenarioId,
			recommendation: proposal.recommendation,
			controlObservationIds: controls.map(({ id }) => id),
			impactAssessmentIds: impacts.map(({ id }) => id),
			priority,
			rationale,
			evidenceIds,
		},
		knownImpact,
		controlStates: controls.map(({ id, state }) => ({ id, state })),
		impactLevels: impacts.map(({ id, level }) => ({ id, level })),
		unassessedObjectiveIds,
		...review,
	};
}

/** Compare the same mitigation across revisions; a rank change is not proof of effectiveness. */
export function compareMitigationPriorities(
	before: PrioritizedMitigation,
	after: PrioritizedMitigation,
): MitigationPriorityChange {
	if (before.mitigation.id !== after.mitigation.id || before.mitigation.scenarioId !== after.mitigation.scenarioId) {
		throw new Error("Cannot compare priorities for different mitigations");
	}
	const first = before.mitigation.priority;
	const second = after.mitigation.priority;
	if (first === second) return { before, after, movement: "unchanged" };
	if (first === "unranked") return { before, after, movement: "ranked" };
	if (second === "unranked") return { before, after, movement: "unranked" };
	const order = ["now", "next", "later"];
	return { before, after, movement: order.indexOf(second) < order.indexOf(first) ? "raised" : "lowered" };
}

function linkedRecords<T extends { id: string; scenarioId: string }>(
	ids: readonly string[],
	records: readonly T[],
	scenarioId: string,
	kind: string,
): T[] {
	const wanted = new Set(ids);
	const linked = new Map<string, T>();
	for (const record of records) {
		if (!wanted.has(record.id)) continue;
		if (linked.has(record.id)) throw new Error(`Ambiguous ${kind} reference: ${record.id}`);
		if (record.scenarioId !== scenarioId) {
			throw new Error(`${kind} ${record.id} does not belong to scenario ${scenarioId}`);
		}
		linked.set(record.id, record);
	}
	return [...wanted].sort().map((id) => {
		const record = linked.get(id);
		if (!record) throw new Error(`Unknown ${kind} reference: ${id}`);
		return record;
	});
}

function reviewHistory(
	input: MitigationPriorityInput,
	controls: readonly ControlObservation[],
	impacts: readonly ImpactAssessment[],
	evidenceIds: readonly string[],
): Pick<PrioritizedMitigation, "contestIds" | "openContestIds" | "decisionIds"> {
	const { proposal, scenario } = input;
	const targets = {
		"mitigation-priority": new Set([proposal.id]),
		scenario: new Set([scenario.id]),
		scope: new Set([scenario.scopeId]),
		objective: new Set([...scenario.objectiveIds, ...impacts.flatMap(({ objectiveIds }) => objectiveIds)]),
		"control-observation": new Set(controls.map(({ id }) => id)),
		"impact-assessment": new Set(impacts.map(({ id }) => id)),
		"trust-zone": new Set(scenario.trustZoneIds),
		"data-flow": new Set(scenario.dataFlowIds),
		evidence: new Set(evidenceIds),
	} satisfies Record<ModelRecordRef["kind"], Set<string>>;
	return summarizeContestReview(
		input.contests.filter(({ target }) => targets[target.kind].has(target.id)),
		input.decisions,
	);
}

/** A contest stays open until its latest matching decision (by decidedAt, then id) settles it with any outcome but defer. */
export function summarizeContestReview(
	contests: readonly ContestRecord[],
	decisions: readonly DecisionRecord[],
): Pick<PrioritizedMitigation, "contestIds" | "openContestIds" | "decisionIds"> {
	const contestById = new Map(contests.map((contest) => [contest.id, contest]));
	if (contestById.size !== contests.length) throw new Error("Ambiguous contest IDs in mitigation review");
	const latest = new Map<string, DecisionRecord>();
	const decisionIds: string[] = [];
	for (const decision of decisions) {
		if (decision.contestId === undefined) continue;
		const contest = contestById.get(decision.contestId);
		if (
			!contest ||
			decision.scopeId !== contest.scopeId ||
			decision.target.kind !== contest.target.kind ||
			decision.target.id !== contest.target.id
		) {
			continue;
		}
		decisionIds.push(decision.id);
		const prior = latest.get(contest.id);
		// Same ordering as the report's review history; stored timestamps are compared as recorded text.
		if (
			!prior ||
			prior.decidedAt < decision.decidedAt ||
			(prior.decidedAt === decision.decidedAt && prior.id < decision.id)
		)
			latest.set(contest.id, decision);
	}
	const contestIds = [...contestById.keys()].sort();
	return {
		contestIds,
		openContestIds: contestIds.filter((id) => (latest.get(id)?.outcome ?? "defer") === "defer"),
		decisionIds: [...new Set(decisionIds)].sort(),
	};
}
