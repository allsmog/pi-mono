import { describe, expect, it } from "vitest";
import type { DataFlow, Scope, TrustZone } from "../../src/threat-model/architecture.ts";
import type { ContestRecord } from "../../src/threat-model/review.ts";
import { prioritizeMitigation } from "../../src/threat-model/risk/prioritizer.ts";
import { rollupScopeReviews, type ScopeReviewRollupInput } from "../../src/threat-model/risk/rollup.ts";
import type { ThreatScenario } from "../../src/threat-model/risk.ts";

function scope(id: string, parentId?: string): Scope {
	return {
		id,
		parentId,
		title: id,
		description: `Architecture scope: ${id}`,
		objectiveIds: [],
		flowNodeIds: [],
		evidenceIds: [],
	};
}

function fixture(): ScopeReviewRollupInput {
	const checkout: ThreatScenario = {
		id: "checkout-continuity",
		scopeId: "checkout",
		title: "Continuity ownership",
		concern: "Operational responsibility has not been documented.",
		architecturalAssumptions: [],
		objectiveIds: [],
		trustZoneIds: ["orders-zone", "checkout-zone"],
		dataFlowIds: ["submission"],
		evidenceIds: [],
	};
	const checkoutContest: ContestRecord = {
		id: "checkout-review",
		scopeId: "checkout",
		target: { kind: "scenario", id: checkout.id },
		raisedBy: "Architecture reviewer",
		raisedAt: "review 1",
		concern: "Ownership requires additional confirmation.",
		evidenceIds: [],
	};
	const orders = { ...checkout, id: "orders-continuity", scopeId: "orders" };
	const zones: TrustZone[] = [
		{ id: "orders-zone", scopeId: "orders", title: "Orders", trustAssumptions: [], flowNodeIds: [], evidenceIds: [] },
		{
			id: "checkout-zone",
			scopeId: "checkout",
			title: "Checkout",
			trustAssumptions: [],
			flowNodeIds: [],
			evidenceIds: [],
		},
	];
	const crossing: DataFlow = {
		id: "submission",
		scopeId: "root",
		title: "Order submission",
		sourceZoneId: "checkout-zone",
		targetZoneId: "orders-zone",
		dataCategories: ["order details"],
		flowEdgeIds: [],
		evidenceIds: [],
	};
	const ordersControl = {
		id: "orders-review",
		scenarioId: orders.id,
		control: "Continuity planning",
		state: "absent",
		rationale: "Not recorded in reviewed material.",
		evidenceIds: [],
	} as const;
	return {
		rootScopeId: "root",
		scopes: [
			scope("checkout", "commerce"),
			scope("orders", "root"),
			scope("commerce", "root"),
			scope("root"),
			scope("unseen", "root"),
		],
		scenarios: [orders, checkout, { ...checkout, id: "unprioritized-review", dataFlowIds: [] }],
		trustZones: zones,
		dataFlows: [crossing, { ...crossing, id: "local", sourceZoneId: "orders-zone" }],
		prioritizedMitigations: [
			prioritizeMitigation({
				proposal: {
					id: "orders-mitigation",
					scenarioId: orders.id,
					recommendation: "Document the continuity plan.",
					controlObservationIds: [ordersControl.id],
					impactAssessmentIds: ["orders-impact"],
				},
				scenario: orders,
				controlObservations: [{ ...ordersControl, evidenceIds: [] }],
				impactAssessments: [
					{
						id: "orders-impact",
						scenarioId: orders.id,
						objectiveIds: [],
						level: "high",
						consequence: "Order availability.",
						evidenceIds: [],
					},
				],
				contests: [],
				decisions: [],
			}),
			...["checkout-mitigation", "checkout-review-plan"].map((id) =>
				prioritizeMitigation({
					proposal: {
						id,
						scenarioId: checkout.id,
						recommendation: "Review the ownership notes.",
						controlObservationIds: [],
						impactAssessmentIds: [],
					},
					scenario: checkout,
					controlObservations: [],
					impactAssessments: [],
					contests: [checkoutContest],
					decisions: [],
				}),
			),
		],
		contests: [
			checkoutContest,
			{ ...checkoutContest, id: "unseen-review", scopeId: "unseen", target: { kind: "scope", id: "unseen" } },
		],
		decisions: [],
		reviewedScopeIds: ["orders", "checkout"],
	};
}

describe("rollupScopeReviews", () => {
	it("rolls descendant reviews and shared boundary references up without counting a record twice", () => {
		const input = fixture();
		const result = rollupScopeReviews(input);
		expect(result.map(({ scopeId }) => scopeId)).toEqual(["root", "commerce", "checkout", "orders", "unseen"]);
		expect(result[0]).toMatchObject({
			childScopeIds: ["commerce", "orders", "unseen"],
			coverage: "partial",
			reviewedScopeIds: ["checkout", "orders"],
			unreviewedScopeIds: ["commerce", "root", "unseen"],
			highestKnownPriority: "now",
			scenarioIds: ["checkout-continuity", "orders-continuity", "unprioritized-review"],
			scenariosWithoutMitigationIds: ["unprioritized-review"],
			mitigationIdsByPriority: {
				now: ["orders-mitigation"],
				next: [],
				later: [],
				unranked: ["checkout-mitigation", "checkout-review-plan"],
			},
			contestIds: ["checkout-review", "unseen-review"],
			openContestIds: ["checkout-review", "unseen-review"],
			boundaryReferences: [
				{
					dataFlowId: "submission",
					sourceZoneId: "checkout-zone",
					targetZoneId: "orders-zone",
					sourceScopeId: "checkout",
					targetScopeId: "orders",
				},
			],
		});
		expect(result[1]).toMatchObject({ coverage: "partial", highestKnownPriority: null });
		expect(result[2]).toMatchObject({ coverage: "reviewed", highestKnownPriority: null });
		expect(result[4]).toMatchObject({
			coverage: "unreviewed",
			highestKnownPriority: null,
			openContestIds: ["unseen-review"],
		});
		expect(
			rollupScopeReviews({
				...input,
				scopes: [...input.scopes].reverse(),
				scenarios: [...input.scenarios].reverse(),
				dataFlows: [...input.dataFlows].reverse(),
				prioritizedMitigations: [...input.prioritizedMitigations].reverse(),
				reviewedScopeIds: [...input.reviewedScopeIds].reverse(),
			}),
		).toEqual(result);
	});

	it("can summarize a subtree without promoting sibling priorities or dropping external boundary endpoints", () => {
		const result = rollupScopeReviews({ ...fixture(), rootScopeId: "commerce" });
		expect(result.map(({ scopeId }) => scopeId)).toEqual(["commerce", "checkout"]);
		expect(result[0]).toMatchObject({
			unreviewedScopeIds: ["commerce"],
			highestKnownPriority: null,
			contestIds: ["checkout-review"],
			boundaryReferences: [{ dataFlowId: "submission", targetScopeId: "orders" }],
		});
	});

	it("rejects inconsistent hierarchy and ambiguous record identities", () => {
		const input = fixture();
		expect(() =>
			rollupScopeReviews({
				...input,
				scopes: [...input.scopes, scope("cycle-a", "cycle-b"), scope("cycle-b", "cycle-a")],
			}),
		).toThrow("cycle");
		expect(() => rollupScopeReviews({ ...input, scopes: [...input.scopes, scope("orphan", "absent")] })).toThrow(
			"Unknown scope reference",
		);
		expect(() => rollupScopeReviews({ ...input, reviewedScopeIds: ["absent"] })).toThrow("Unknown scope reference");
		expect(() =>
			rollupScopeReviews({
				...input,
				prioritizedMitigations: [...input.prioritizedMitigations, ...input.prioritizedMitigations],
			}),
		).toThrow("Duplicate mitigation ID");
		expect(() => rollupScopeReviews({ ...input, trustZones: [] })).toThrow("Unknown endpoint zone");
	});
});
