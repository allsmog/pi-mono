import { describe, expect, it } from "vitest";
import { applyWorkspaceEdit } from "../src/workspace/live-editor.ts";
import {
	projectLiveMitigationRanks,
	queryWorkspace,
	renderWorkspaceQueryResult,
	type WorkspaceQueryContext,
	type WorkspaceQueryRequest,
} from "../src/workspace/query-engine.ts";
import { listRecordedWorkspaceOverrides } from "../src/workspace/store.ts";
import type { ModelRecords, ThreatModelWorkspace } from "../src/workspace.ts";

function fixture(): ThreatModelWorkspace {
	const records: ModelRecords = {
		objectives: [
			{ id: "continuity", title: "Preserve continuity", description: "Keep records available.", evidenceIds: [] },
		],
		scopes: [
			{
				id: "root",
				title: "Workspace",
				description: "Architectural model",
				objectiveIds: ["continuity"],
				flowNodeIds: [],
				evidenceIds: [],
			},
			{
				id: "web",
				parentId: "root",
				title: "Web",
				description: "Web interface",
				objectiveIds: [],
				flowNodeIds: [],
				evidenceIds: [],
			},
			{
				id: "store",
				parentId: "web",
				title: "Store",
				description: "Record storage",
				objectiveIds: [],
				flowNodeIds: [],
				evidenceIds: [],
			},
		],
		trustZones: [
			{
				id: "service",
				scopeId: "root",
				title: "Service zone",
				trustAssumptions: [],
				flowNodeIds: [],
				evidenceIds: [],
			},
			{
				id: "browser",
				scopeId: "web",
				title: "Browser zone",
				trustAssumptions: [],
				flowNodeIds: [],
				evidenceIds: [],
			},
		],
		dataFlows: [
			{
				id: "read",
				scopeId: "root",
				title: "Record delivery",
				sourceZoneId: "service",
				targetZoneId: "browser",
				dataCategories: ["records"],
				flowEdgeIds: [],
				evidenceIds: [],
			},
		],
		scenarios: [
			{
				id: "continuity-review",
				scopeId: "web",
				title: "Review continuity",
				concern: "Records may be delayed.",
				architecturalAssumptions: ["Internal service owns the records."],
				objectiveIds: ["continuity"],
				trustZoneIds: ["service", "browser"],
				dataFlowIds: ["read"],
				evidenceIds: ["source-note"],
			},
		],
		controlObservations: [
			{
				id: "recovery",
				scenarioId: "continuity-review",
				control: "Documented recovery",
				state: "partial",
				rationale: "The model records a manual process.",
				evidenceIds: ["source-note"],
			},
		],
		impactAssessments: [
			{
				id: "delay",
				scenarioId: "continuity-review",
				objectiveIds: ["continuity"],
				level: "high",
				consequence: "Delayed service to record owners.",
				evidenceIds: [],
			},
		],
		mitigationPriorities: [
			{
				id: "continuity-plan",
				scenarioId: "continuity-review",
				controlObservationIds: ["recovery"],
				impactAssessmentIds: ["delay"],
				recommendation: "Review the recovery plan.",
				priority: "later",
				rationale: "Stored priority",
				evidenceIds: [],
			},
		],
		evidence: [
			{
				id: "source-note",
				summary: "Recorded observation",
				provenance: { kind: "source", file: "private/internal-service.ts", line: 5 },
			},
			{
				id: "inference-note",
				summary: "An interpretation",
				provenance: { kind: "inference", basisEvidenceIds: ["source-note"] },
			},
			{
				id: "docs-note",
				summary: "From team notes",
				provenance: { kind: "documentation", reference: "private-documentation-location" },
			},
		],
		contests: [],
		decisions: [],
	};
	return {
		version: 1,
		rootScopeId: "root",
		flowGraph: {
			version: 1,
			project: {
				name: "Fixture",
				root: "/private/checkout",
				scannedAt: "2026-01-01",
				gitBranch: "main",
				fileCount: 1,
				lineCount: 1,
				durationMs: 1,
				languages: [],
			},
			nodes: [],
			edges: [],
			files: [],
			warnings: [],
		},
		records,
		snapshots: [
			{
				id: "capture",
				scopeId: "web",
				stage: "S7",
				revision: 1,
				capturedAt: "2026-01-01",
				records: structuredClone(records),
			},
		],
		focus: { scopeId: "web", stage: "S7" },
	};
}

function addContest(workspace: ThreatModelWorkspace) {
	const target = { kind: "control-observation", id: "recovery" } as const;
	workspace.records.contests.push({
		id: "coverage-dispute",
		scopeId: "web",
		target,
		raisedBy: "Reviewer",
		raisedAt: "2026-01-01",
		concern: "Clarify documented recovery.",
		evidenceIds: [],
	});
	return target;
}

function expectRoute<K extends ReturnType<typeof queryWorkspace>["kind"]>(
	workspace: ThreatModelWorkspace,
	request: WorkspaceQueryRequest,
	kind: K,
	context?: Parameters<typeof queryWorkspace>[2],
) {
	const result = queryWorkspace(workspace, request, context);
	if (result.kind !== kind) throw new Error(`Expected ${kind}, got ${result.kind}`);
	return result as Extract<ReturnType<typeof queryWorkspace>, { kind: K }>;
}

describe("queryWorkspace", () => {
	it("drills into scope context without changing selection or exposing the graph", () => {
		const workspace = fixture();
		const before = structuredClone(workspace);
		const root = expectRoute(workspace, { kind: "scope" }, "scope");
		const child = expectRoute(workspace, { kind: "scope", scopeId: "web" }, "scope");
		expect(root.scope.id).toBe("root");
		expect(child.breadcrumbs.items.map(({ id }) => id)).toEqual(["root", "web"]);
		expect(child.children.items.map(({ id }) => id)).toEqual(["store"]);
		expect(child.objectives.items.map(({ id }) => id)).toEqual(["continuity"]);
		expect(child.trustZones.items.map(({ id }) => id)).toEqual(["browser", "service"]);
		expect(child.boundaryFlows.items.map(({ id }) => id)).toEqual(["read"]);
		child.scope.title = "Local display edit";
		child.boundaryFlows.items[0].dataCategories.items.push("local annotation");
		expect(workspace).toEqual(before);
		expect(JSON.stringify(child)).not.toContain(workspace.flowGraph.project.root);
	});

	it("paginates stable IDs in a direct scope and retains recorded uncertainty in details", () => {
		const workspace = fixture();
		const [scenario] = workspace.records.scenarios;
		workspace.records.scenarios.unshift({ ...scenario, id: "second" });
		workspace.records.scenarios.push({ ...scenario, id: "unrelated", scopeId: "store" });
		workspace.records.controlObservations[0].state = "unknown";
		const first = expectRoute(workspace, { kind: "scenarios", scopeId: "web", limit: 1 }, "scenarios");
		const second = expectRoute(workspace, { kind: "scenarios", scopeId: "web", limit: 1, offset: 1 }, "scenarios");
		const detail = expectRoute(workspace, { kind: "scenario", scenarioId: "continuity-review" }, "scenario");
		expect(first.scenarios).toMatchObject({ items: [{ id: "continuity-review" }], total: 2, nextOffset: 1 });
		expect(second.scenarios).toMatchObject({ items: [{ id: "second" }], total: 2, nextOffset: null });
		expect(detail.controlObservations.items).toMatchObject([{ recordedState: "unknown" }]);
		expect(detail.mitigationPriorities.items).toMatchObject([{ recordedPriority: "later" }]);
	});

	it("exposes provenance kind without paths, snippets, or verification claims", () => {
		const workspace = fixture();
		const request = { kind: "evidence", evidenceId: "source-note" } as const;
		expect(expectRoute(workspace, request, "evidence")).toEqual({
			kind: "evidence",
			id: "source-note",
			summary: "Recorded observation",
			provenanceKind: "source",
			freshness: "unknown",
		});
		const stale = expectRoute(workspace, request, "evidence", {
			evidenceFreshness: [{ evidenceId: "source-note", status: "stale" }],
		});
		expect(stale.freshness).toBe("stale");
		expect(renderWorkspaceQueryResult(stale).text).not.toContain("private/internal-service.ts");
		const unverified = expectRoute(workspace, request, "evidence", {
			evidenceFreshness: [{ evidenceId: "source-note", status: "unverified" }],
		});
		expect(unverified.freshness).toBe("unverified");
		const inferred = expectRoute(workspace, { kind: "evidence", evidenceId: "inference-note" }, "evidence", {
			evidenceFreshness: [{ evidenceId: "inference-note", status: "fresh" }],
		});
		expect(inferred).toMatchObject({
			provenanceKind: "inference",
			freshness: "inference",
			basisEvidenceIds: { items: ["source-note"] },
		});
		const attribution = expectRoute(workspace, { kind: "evidence", evidenceId: "docs-note" }, "evidence");
		expect(attribution).toEqual({
			kind: "evidence",
			id: "docs-note",
			summary: "From team notes",
			provenanceKind: "documentation",
			freshness: "attributed",
		});
	});

	it("filters review history by typed target and preserves open/settled state", () => {
		const workspace = fixture();
		const target = addContest(workspace);
		const request = { kind: "review", scopeId: "web", target } as const;
		expect(expectRoute(workspace, request, "review").contests.items[0].open).toBe(true);
		workspace.records.decisions.push({
			id: "review-decision",
			scopeId: "web",
			target,
			contestId: "coverage-dispute",
			decidedBy: "Reviewer",
			decidedAt: "2026-01-02",
			outcome: "accept",
			rationale: "Accept the model record.",
			evidenceIds: [],
		});
		const reviewed = expectRoute(workspace, request, "review");
		expect(reviewed.contests.items[0].open).toBe(false);
		expect(reviewed.decisions.items).toMatchObject([{ outcome: "accept", target }]);
		expect(
			expectRoute(workspace, { ...request, target: { kind: "scenario", id: "continuity-review" } }, "review")
				.contests.total,
		).toBe(0);
	});

	it("rolls up nested qualitative priorities without deriving coverage from snapshots or stored rank", () => {
		const workspace = fixture();
		const request = { kind: "rollup" } as const;
		const rollup = expectRoute(workspace, request, "rollup");
		expect(rollup.coverage).toBe("unreviewed");
		expect(rollup.highestKnownPriority).toBe("now");
		expect(rollup.mitigationIdsByPriority.now.items).toEqual(["continuity-plan"]);
		expect(rollup.boundaryReferences.items.map(({ dataFlowId }) => dataFlowId)).toEqual(["read"]);
		const stale = expectRoute(workspace, request, "rollup", {
			reviewedScopeIds: ["web"],
			evidenceFreshness: [{ evidenceId: "source-note", status: "stale" }],
		});
		expect(stale.coverage).toBe("partial");
		expect(stale.highestKnownPriority).toBeNull();
		expect(stale.mitigationIdsByPriority.unranked.items).toEqual(["continuity-plan"]);
		addContest(workspace);
		const contested = expectRoute(workspace, { kind: "rollup", scopeId: "web" }, "rollup", {
			reviewedScopeIds: ["web", "store"],
		});
		expect(contested.coverage).toBe("reviewed");
		expect(contested.highestKnownPriority).toBeNull();
		expect(contested.openContestIds.items).toEqual(["coverage-dispute"]);
	});

	it("counts direct evidence and pending stages in the requested scope only", () => {
		const workspace = fixture();
		workspace.flowGraph.warnings.push("Coverage excludes archived records.");
		workspace.records.scopes[0].evidenceIds.push("docs-note");
		workspace.records.scenarios[0].evidenceIds.push("inference-note");
		workspace.records.controlObservations[0].state = "unknown";
		workspace.records.evidence.push(
			{ id: "fresh-note", summary: "Current note", provenance: { kind: "source", file: "notes.txt", line: 1 } },
			{ id: "missing-note", summary: "Missing note", provenance: { kind: "source", file: "notes.txt", line: 2 } },
		);
		workspace.records.impactAssessments[0].evidenceIds.push("fresh-note", "missing-note");
		const context: WorkspaceQueryContext = {
			pendingStages: [
				{ scopeId: "web", stages: ["S6", "S4", "S4"] },
				{ scopeId: "store", stages: ["S2"] },
			],
			evidenceFreshness: [
				{ evidenceId: "source-note", status: "stale" },
				{ evidenceId: "inference-note", status: "fresh" },
				{ evidenceId: "fresh-note", status: "fresh" },
				{ evidenceId: "missing-note", status: "unavailable" },
			],
		};
		const rollup = (scopeId: string) => expectRoute(workspace, { kind: "rollup", scopeId }, "rollup", context);
		expect(rollup("root").scenarioIds.items).toEqual(["continuity-review"]);
		expect(rollup("root").coverageSummary).toEqual({
			pendingStages: [],
			evidenceCounts: { fresh: 0, stale: 0, unavailable: 0, unknown: 1 },
			unknownControlCount: 0,
			warningCount: 1,
		});
		expect(rollup("web").coverageSummary).toEqual({
			pendingStages: ["S4", "S6"],
			evidenceCounts: { fresh: 1, stale: 1, unavailable: 1, unknown: 1 },
			unknownControlCount: 1,
			warningCount: 1,
		});
		expect(rollup("store").coverageSummary.pendingStages).toEqual(["S2"]);
	});

	it("shows the latest still-open scenario contest and latest recorded decision", () => {
		const workspace = fixture();
		const target = { kind: "scenario", id: "continuity-review" } as const;
		const contest = {
			scopeId: "web",
			target,
			raisedBy: "Reviewer",
			concern: "Clarify the continuity schedule.",
			evidenceIds: [],
		};
		workspace.records.contests.push(
			{ ...contest, id: "settled", raisedAt: "2026-01-03" },
			{ ...contest, id: "older", raisedAt: "2026-01-01" },
			{ ...contest, id: "newer", raisedAt: "2026-01-02" },
		);
		const decision = {
			scopeId: "web",
			target,
			decidedBy: "Reviewer",
			rationale: "Agree to revisit the schedule.",
			evidenceIds: [],
		};
		workspace.records.decisions.push(
			{ ...decision, id: "latest-review", contestId: "settled", decidedAt: "2026-01-04", outcome: "accept" },
			{ ...decision, id: "earlier-review", decidedAt: "2026-01-02", outcome: "defer" },
		);
		const result = expectRoute(workspace, { kind: "scenario", scenarioId: target.id }, "scenario");
		expect(result.scenario).toMatchObject({
			openContestCount: 2,
			latestDecisionOutcome: "accept",
			posture: {
				openContestCount: 2,
				latestContest: { id: "newer", raisedBy: contest.raisedBy, concern: contest.concern },
				latestDecision: {
					id: "latest-review",
					outcome: "accept",
					decidedBy: decision.decidedBy,
					rationale: decision.rationale,
				},
			},
		});
	});

	it("distinguishes a host-confirmed override from a derived rank without asserting verification", () => {
		const workspace = fixture();
		const request = { kind: "rollup", scopeId: "web" } as const;
		const target = { kind: "mitigation-priority", id: "continuity-plan" } as const;
		workspace.records.evidence.push({
			id: "edit-note",
			summary: "User review",
			provenance: { kind: "stakeholder", attributedTo: "Reviewer" },
		});
		workspace.records.mitigationPriorities[0].evidenceIds.push("edit-note");
		workspace.records.decisions.push({
			id: "edit",
			scopeId: "web",
			target,
			decidedBy: "Reviewer",
			decidedAt: "2026-01-02",
			outcome: "revise",
			rationale: "Qualitative judgment",
			evidenceIds: ["edit-note"],
		});
		const modelOnly = expectRoute(workspace, request, "rollup");
		expect(modelOnly.highestKnownPriority).toBe("now");
		expect(modelOnly.appliedOverrideIds.items).toEqual([]);
		const context = { confirmedMitigationIds: [target.id] };
		const reviewed = expectRoute(workspace, request, "rollup", context);
		expect(reviewed.highestKnownPriority).toBe("later");
		expect(reviewed.appliedOverrideIds.items).toEqual([target.id]);
		addContest(workspace);
		const contested = expectRoute(workspace, request, "rollup", context);
		expect(contested.highestKnownPriority).toBeNull();
		expect(contested.appliedOverrideIds.items).toEqual([]);
	});

	it("keeps the inspector projection and chat rollup aligned after review and evidence changes", async () => {
		const initial = fixture();
		const [proposal] = initial.records.mitigationPriorities;
		const workspace = await applyWorkspaceEdit(
			initial,
			{
				kind: "mitigation-priority",
				id: proposal.id,
				scopeId: "web",
				priority: "later",
				recommendation: proposal.recommendation,
				rationale: "The reviewer scheduled a continuity review.",
				reason: "Record the review schedule.",
			},
			{ actor: "Reviewer", now: () => new Date("2026-01-02"), authorize: () => true },
		);
		const recorded = structuredClone(workspace.records.mitigationPriorities);
		const confirmedMitigationIds = listRecordedWorkspaceOverrides(workspace).map(({ id }) => id);
		expect(confirmedMitigationIds).toEqual([proposal.id]);
		const cases = [
			{ status: "fresh", confirmed: false, priority: "now" },
			{ status: "fresh", confirmed: true, priority: "later" },
			{ status: "stale", confirmed: true, priority: "unranked" },
			{ status: "unavailable", confirmed: true, priority: "unranked" },
			// Evidence that could not be checked (e.g. over the read budget) keeps its rank, flagged.
			{ status: "unverified", confirmed: false, priority: "now" },
			{ status: "unverified", confirmed: true, priority: "later" },
		] as const;

		for (const { status, confirmed, priority } of cases) {
			const context: WorkspaceQueryContext = {
				evidenceFreshness: [{ evidenceId: "source-note", status }],
				confirmedMitigationIds: confirmed ? confirmedMitigationIds : [],
			};
			const [inspector] = projectLiveMitigationRanks(workspace.records, context);
			const chat = expectRoute(workspace, { kind: "rollup", scopeId: "web" }, "rollup", context);
			expect(inspector.mitigation.priority).toBe(priority);
			expect(inspector.unverified).toBe(status === "unverified");
			expect(chat.mitigationIdsByPriority[priority].items).toEqual([inspector.mitigation.id]);
			expect(chat.highestKnownPriority).toBe(priority === "unranked" ? null : priority);
			expect(inspector.appliedOverride).toBe(priority === "later");
			expect(chat.appliedOverrideIds.items).toEqual(inspector.appliedOverride ? [proposal.id] : []);
			const scenario = expectRoute(
				workspace,
				{ kind: "scenario", scenarioId: proposal.scenarioId },
				"scenario",
				context,
			);
			expect(scenario.mitigationPriorities.items).toMatchObject([
				{
					id: proposal.id,
					recordedPriority: "later",
					projectedPriority: "now",
					appliedOverride: priority === "later",
					held: priority === "unranked",
					unverified: status === "unverified",
					openContestCount: 0,
				},
			]);
			expect(chat.overriddenMitigations).toEqual({
				items:
					priority === "later" ? [{ id: proposal.id, recordedPriority: "later", projectedPriority: "now" }] : [],
				total: priority === "later" ? 1 : 0,
				nextOffset: null,
			});
		}
		expect(workspace.records.mitigationPriorities).toEqual(recorded);
	});

	it("returns a typed miss and rejects unrecognized arguments and over-budget queries", () => {
		const workspace = fixture();
		expect(queryWorkspace(workspace, { kind: "evidence", evidenceId: "private/internal-service.ts" })).toEqual({
			kind: "not-found",
			recordKind: "evidence",
		});
		expect(() => queryWorkspace(workspace, { kind: "scope", limit: 51 })).toThrow("Invalid workspace query");
		expect(() => queryWorkspace(workspace, { kind: "scope", offset: 1.5 })).toThrow("Invalid workspace query");
		const extra = { kind: "rollup", reviewedScopeIds: ["root"] } as const;
		expect(() => queryWorkspace(workspace, extra)).toThrow("Invalid workspace query");
		const sourcePath = { kind: "evidence", evidenceId: "source-note", path: "private/internal-service.ts" } as const;
		expect(() => queryWorkspace(workspace, sourcePath)).toThrow("Invalid workspace query");
		const [scenario] = workspace.records.scenarios;
		workspace.records.scenarios = Array.from({ length: 5000 }, (_, i) => ({ ...scenario, id: `extra-${i}` }));
		expect(() => queryWorkspace(workspace, { kind: "scope" })).toThrow("query record limit");
	});

	it("accepts up to 1024 rollup scopes and counts Evidence.provenance fields in query budgets", () => {
		const workspace = fixture();
		workspace.records.scopes = [
			workspace.records.scopes[0],
			...Array.from({ length: 1_023 }, (_, index) => ({
				id: `child-${index}`,
				parentId: "root",
				title: `Child ${index}`,
				description: "Nested scope",
				objectiveIds: [],
				flowNodeIds: [],
				evidenceIds: [],
			})),
		];
		workspace.records.trustZones = [workspace.records.trustZones[0]];
		workspace.records.dataFlows = [];
		workspace.records.scenarios = [];
		workspace.records.controlObservations = [];
		workspace.records.impactAssessments = [];
		workspace.records.mitigationPriorities = [];
		const rollup = expectRoute(workspace, { kind: "rollup" }, "rollup");
		expect(rollup.childScopeIds.total).toBe(1_023);

		const overScopeLimit = structuredClone(workspace);
		overScopeLimit.records.scopes.push({
			id: "child-1023",
			parentId: "root",
			title: "Overflow",
			description: "1025th scope",
			objectiveIds: [],
			flowNodeIds: [],
			evidenceIds: [],
		});
		expect(() => queryWorkspace(overScopeLimit, { kind: "rollup" })).toThrow("rollup scope limit");

		const overTextLimit = fixture();
		overTextLimit.records.evidence = Array.from({ length: 17 }, (_, index) => ({
			id: `doc-${index}`,
			summary: "Large reference",
			provenance: { kind: "documentation", reference: "r".repeat(1_000_000) },
		}));
		expect(() => queryWorkspace(overTextLimit, { kind: "scope" })).toThrow("query text limit");

		const overLinkLimit = fixture();
		overLinkLimit.records.evidence = [
			{
				id: "huge-graph-ev",
				summary: "Many graph links",
				provenance: {
					kind: "flow-graph",
					nodeIds: Array.from({ length: 50_001 }, (_, index) => `node-${index}`),
					edgeIds: [],
				},
			},
		];
		expect(() => queryWorkspace(overLinkLimit, { kind: "scope" })).toThrow("query link limit");
	});
});

describe("renderWorkspaceQueryResult", () => {
	it("labels untrusted text, redacts synthetic secrets, and applies the shared byte limit", () => {
		const workspace = fixture();
		const sample = "fixture-alpha\nfixture-beta";
		workspace.records.evidence[0].summary = `Reviewer note: ${sample}\napi_key = sample-only\nRésumé 📄`;
		const result = expectRoute(workspace, { kind: "evidence", evidenceId: "source-note" }, "evidence");
		const rendered = renderWorkspaceQueryResult(result, { secrets: [sample] });
		expect(rendered.text).toContain(`[UNTRUSTED DATA ${rendered.nonce}]`);
		expect(rendered.text).toContain(`[END UNTRUSTED DATA ${rendered.nonce}]`);
		expect(rendered.text).toContain("[redacted]");
		expect(rendered.text).not.toMatch(/fixture-alpha|fixture-beta|sample-only/);
		expect(rendered.text).toContain("Résumé 📄");
		const short = renderWorkspaceQueryResult(result, { maxBytes: 40 });
		expect(short.truncated).toBe(true);
		expect(Buffer.byteLength(short.text.split("\n")[1])).toBeLessThanOrEqual(40);
	});

	it("omits an oversized field without returning any unredacted prefix", () => {
		const workspace = fixture();
		workspace.records.evidence[0].summary = `private-prefix${"x".repeat(2048)}`;
		const result = expectRoute(workspace, { kind: "evidence", evidenceId: "source-note" }, "evidence");
		expect(renderWorkspaceQueryResult(result).text).toContain("omitted: text exceeds query field limit");
		expect(renderWorkspaceQueryResult(result).text).not.toContain("private-prefix");
	});

	it("renders empty arrays explicitly as field: []", () => {
		const workspace = fixture();
		const result = expectRoute(workspace, { kind: "scope", scopeId: "store" }, "scope");
		const rendered = renderWorkspaceQueryResult(result).text;
		expect(rendered).toContain("children.items: []");
		expect(rendered).toContain("scope.evidenceIds.items: []");
		const scenarios = expectRoute(workspace, { kind: "scenarios", scopeId: "store" }, "scenarios");
		expect(renderWorkspaceQueryResult(scenarios).text).toContain("scenarios.items: []");
		workspace.records.dataFlows = [];
		const withoutFlows = expectRoute(workspace, { kind: "scope", scopeId: "store" }, "scope");
		expect(renderWorkspaceQueryResult(withoutFlows).text).toContain("dataFlows.items: []");
	});
});
