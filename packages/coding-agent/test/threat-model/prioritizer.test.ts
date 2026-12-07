import { Value } from "typebox/value";
import { describe, expect, it } from "vitest";
import type { ContestRecord, DecisionRecord } from "../../src/threat-model/review.ts";
import {
	compareMitigationPriorities,
	type MitigationPriorityInput,
	prioritizeMitigation,
} from "../../src/threat-model/risk/prioritizer.ts";
import { MitigationPrioritySchema } from "../../src/threat-model/risk.ts";

function fixture(): MitigationPriorityInput {
	return {
		proposal: {
			id: "mitigation",
			scenarioId: "scenario",
			recommendation: "Document and rehearse the service continuity procedure.",
			controlObservationIds: ["continuity"],
			impactAssessmentIds: ["availability"],
		},
		scenario: {
			id: "scenario",
			scopeId: "orders",
			title: "Order service continuity",
			concern: "Responsibility for continuity during maintenance is not explicit.",
			architecturalAssumptions: [],
			objectiveIds: ["reliable-orders"],
			trustZoneIds: [],
			dataFlowIds: [],
			evidenceIds: ["diagram"],
		},
		controlObservations: [
			{
				id: "continuity",
				scenarioId: "scenario",
				control: "Continuity review",
				state: "partial",
				rationale: "Review is documented but not rehearsed.",
				evidenceIds: ["procedure", "diagram"],
			},
		],
		impactAssessments: [
			{
				id: "availability",
				scenarioId: "scenario",
				objectiveIds: ["reliable-orders"],
				level: "high",
				consequence: "Maintenance delays order processing.",
				evidenceIds: ["objective"],
			},
		],
		contests: [],
		decisions: [],
	};
}

const contest: ContestRecord = {
	id: "contest",
	scopeId: "orders",
	target: { kind: "control-observation", id: "continuity" },
	raisedBy: "Operations review",
	raisedAt: "review 1",
	concern: "The rehearsal record may be incomplete.",
	evidenceIds: [],
};

const decision: DecisionRecord = {
	id: "decision",
	scopeId: "orders",
	target: contest.target,
	contestId: contest.id,
	decidedBy: "Review owner",
	decidedAt: "review 2",
	outcome: "accept",
	rationale: "The control observation is adequately supported.",
	evidenceIds: [],
};

describe("prioritizeMitigation", () => {
	it.each([
		["partial", "high", "now"],
		["absent", "moderate", "next"],
		["absent", "low", "later"],
		["present", "high", "later"],
		["unknown", "high", "unranked"],
		["not-applicable", "high", "unranked"],
		["present", "unknown", "unranked"],
	] as const)("maps %s control and %s impact to %s", (state, level, priority) => {
		const input = fixture();
		const result = prioritizeMitigation({
			...input,
			controlObservations: input.controlObservations.map((record) => ({ ...record, state })),
			impactAssessments: input.impactAssessments.map((record) => ({ ...record, level })),
		});
		expect(Value.Check(MitigationPrioritySchema, result.mitigation)).toBe(true);
		expect(result.mitigation.priority).toBe(priority);
		expect(result.mitigation.rationale.length).toBeGreaterThan(0);
		expect(result.controlStates).toEqual([{ id: "continuity", state }]);
		expect(result.impactLevels).toEqual([{ id: "availability", level }]);
	});

	it("preserves a known impact alongside unknown inputs and ensures link order does not change output", () => {
		const input = fixture();
		const mixed: MitigationPriorityInput = {
			...input,
			proposal: { ...input.proposal, impactAssessmentIds: ["unknown", "availability"] },
			scenario: { ...input.scenario, objectiveIds: ["reliable-orders", "timely-notices"] },
			impactAssessments: [
				...input.impactAssessments,
				{
					id: "unknown",
					scenarioId: "scenario",
					objectiveIds: ["timely-notices"],
					level: "unknown",
					consequence: "Notice impact has not been reviewed.",
					evidenceIds: [],
				},
			],
		};
		const result = prioritizeMitigation(mixed);
		expect(result.knownImpact).toBe("high");
		expect(result.mitigation.priority).toBe("unranked");
		expect(result.mitigation.rationale).toContain("unknown impact assessments");
		expect(result.unassessedObjectiveIds).toEqual(["timely-notices"]);
		expect(result.mitigation.evidenceIds).toEqual(["diagram", "objective", "procedure"]);
		expect(
			prioritizeMitigation({
				...mixed,
				proposal: { ...mixed.proposal, impactAssessmentIds: [...mixed.proposal.impactAssessmentIds].reverse() },
				impactAssessments: [...mixed.impactAssessments].reverse(),
			}),
		).toEqual(result);
	});

	it("does not treat observations that weren't linked as part of the ranking", () => {
		const input = fixture();
		const result = prioritizeMitigation({
			...input,
			proposal: { ...input.proposal, controlObservationIds: [], impactAssessmentIds: [] },
		});
		expect(result.mitigation.priority).toBe("unranked");
		expect(result.mitigation.rationale).toContain("no linked control observations");
		expect(result.mitigation.rationale).toContain("no linked impact assessments");
		expect(result.controlStates).toEqual([]);
	});

	it("holds a rank when the basis is contested and preserves the record after resolution", () => {
		const input = fixture();
		const disputed = {
			...input,
			contests: [contest, { ...contest, id: "other-contest", target: { kind: "scenario", id: "other" } }],
		} satisfies MitigationPriorityInput;
		const mismatch: DecisionRecord = {
			...decision,
			id: "wrong-target",
			target: { kind: "scenario", id: "scenario" },
		};
		const open = prioritizeMitigation({ ...disputed, decisions: [mismatch] });
		expect(open.mitigation.priority).toBe("unranked");
		expect(open.openContestIds).toEqual(["contest"]);
		expect(open.decisionIds).toEqual([]);
		const settled = prioritizeMitigation({ ...disputed, decisions: [decision, mismatch] });
		expect(settled.mitigation.priority).toBe("now");
		expect(settled.contestIds).toEqual(["contest"]);
		expect(settled.openContestIds).toEqual([]);
		expect(settled.decisionIds).toEqual(["decision"]);
		const conflicted = prioritizeMitigation({
			...disputed,
			decisions: [decision, { ...decision, id: "deferred", outcome: "defer" }],
		});
		expect(conflicted.openContestIds).toEqual(["contest"]);
		expect(conflicted.mitigation.priority).toBe("unranked");
	});

	it("rejects dangling and cross-scenario references", () => {
		const input = fixture();
		expect(() => prioritizeMitigation({ ...input, impactAssessments: [] })).toThrow("Unknown impact reference");
		expect(() =>
			prioritizeMitigation({
				...input,
				controlObservations: input.controlObservations.map((record) => ({ ...record, scenarioId: "other" })),
			}),
		).toThrow("does not belong to scenario");
	});
});

describe("compareMitigationPriorities", () => {
	it("distinguishes priority movement from gaining or losing a rank", () => {
		const input = fixture();
		const before = prioritizeMitigation(input);
		const after = prioritizeMitigation({
			...input,
			controlObservations: input.controlObservations.map((record) => ({ ...record, state: "present" })),
		});
		const unranked = prioritizeMitigation({ ...input, contests: [contest] });
		expect(compareMitigationPriorities(before, after)).toEqual({ before, after, movement: "lowered" });
		expect(compareMitigationPriorities(after, before).movement).toBe("raised");
		expect(compareMitigationPriorities(before, before).movement).toBe("unchanged");
		expect(compareMitigationPriorities(before, unranked).movement).toBe("unranked");
		expect(compareMitigationPriorities(unranked, after).movement).toBe("ranked");
	});
});
