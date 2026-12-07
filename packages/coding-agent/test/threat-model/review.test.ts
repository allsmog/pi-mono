import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { exportThreatModelMarkdown } from "../../src/threat-model/exporters/markdown.ts";
import {
	findReviewTargets,
	type ModelRecordRef,
	type ReviewAction,
	recordOwnerScopeId,
	recordReviewAction,
} from "../../src/threat-model/review.ts";
import { summarizeContestReview } from "../../src/threat-model/risk/prioritizer.ts";
import { applyWorkspaceEdit } from "../../src/threat-model/workspace/live-editor.ts";
import { WorkspaceStore } from "../../src/threat-model/workspace/store.ts";
import { assertAppendOnly, assertValidWorkspace } from "../../src/threat-model/workspace/validation.ts";
import type { ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

const scenario = { kind: "scenario", id: "sharing" } as const satisfies ModelRecordRef;

function fixture(): ThreatModelWorkspace {
	const scope = { objectiveIds: [], flowNodeIds: [], evidenceIds: [] };
	return {
		version: 1,
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root: "/imported",
				scannedAt: "2026-01-01T00:00:00.000Z",
				gitBranch: "main",
				fileCount: 0,
				lineCount: 0,
				durationMs: 0,
				languages: [],
			},
			nodes: [],
			edges: [],
			files: [],
			warnings: [],
		},
		rootScopeId: "root",
		records: {
			objectives: [],
			scopes: [
				{ id: "root", title: "Notes", description: "Workspace", ...scope },
				{ id: "storage", parentId: "root", title: "Storage", description: "Local notes", ...scope },
			],
			trustZones: [],
			dataFlows: [],
			scenarios: [
				{
					id: "sharing",
					scopeId: "storage",
					title: "Shared notebook",
					concern: "Shared notes may leave the device.",
					architecturalAssumptions: [],
					objectiveIds: [],
					trustZoneIds: [],
					dataFlowIds: [],
					evidenceIds: [],
				},
			],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [],
			contests: [
				{
					id: "contest",
					scopeId: "storage",
					target: scenario,
					raisedBy: "Pi (model)",
					raisedAt: "2026-01-01T00:00:00.000Z",
					concern: "Sharing may be disabled by default.",
					evidenceIds: [],
				},
			],
			decisions: [],
		},
		completions: [],
	};
}

function clock(): () => Date {
	let minute = 0;
	return () => new Date(Date.UTC(2026, 0, 2, 0, minute++));
}

function review(workspace: ThreatModelWorkspace, actions: readonly ReviewAction[]): ThreatModelWorkspace {
	const reviewer = { name: "alice", now: clock() };
	return actions.reduce((current, action) => recordReviewAction(current, action, reviewer), workspace);
}

function reviewLine(workspace: ThreatModelWorkspace): string {
	const markdown = exportThreatModelMarkdown(workspace);
	const start = markdown.indexOf("#### Shared notebook");
	expect(start).toBeGreaterThanOrEqual(0);
	return markdown.slice(start, markdown.indexOf("\n#", start + 1));
}

describe("record review actions", () => {
	it.each([
		["accept", "No note given.", "Accepted"],
		["defer", "Waiting for the retention policy.", "Deferred"],
		["reject", "Sharing is not a feature of this app.", "Rejected"],
		["revise", "Name the sync service.", "Revision requested"],
	] as const)("appends one %s decision under the human reviewer", (kind, note, label) => {
		const before = fixture();
		const action: ReviewAction =
			kind === "accept"
				? { kind, scopeId: "storage", target: scenario }
				: { kind, scopeId: "storage", target: scenario, note: `  ${note}  ` };
		const after = review(before, [action]);
		expect(before.records.decisions).toEqual([]);
		expect(after.records.decisions).toEqual([
			{
				id: expect.any(String),
				scopeId: "storage",
				target: scenario,
				decidedBy: "alice",
				decidedAt: "2026-01-02T00:00:00.000Z",
				outcome: kind,
				rationale: note,
				evidenceIds: [],
			},
		]);
		assertValidWorkspace(after);
		assertAppendOnly(before, after);
		// The open contest outranks any record decision until someone resolves it.
		expect(reviewLine(after)).toContain("**Review:** Contested");
		const resolvedFirst = review(before, [
			{ kind: "resolve", contestId: "contest", resolution: "dismiss", note: "Checked." },
			action,
		]);
		expect(reviewLine(resolvedFirst)).toContain(`**Review:** ${label}`);
	});

	it("requires a reason to reject and a note to request a revision", () => {
		const workspace = fixture();
		expect(() => review(workspace, [{ kind: "reject", scopeId: "storage", target: scenario, note: " " }])).toThrow(
			"Rejecting a record needs a reason.",
		);
		expect(() => review(workspace, [{ kind: "revise", scopeId: "storage", target: scenario, note: "" }])).toThrow(
			"Requesting a revision needs a note.",
		);
		expect(() =>
			review(workspace, [{ kind: "accept", scopeId: "storage", target: { kind: "scenario", id: "missing" } }]),
		).toThrow("Unknown review target.");
		expect(() =>
			recordReviewAction(workspace, { kind: "accept", scopeId: "storage", target: scenario }, { name: " " }),
		).toThrow("Invalid reviewer name.");
	});

	it("lets the latest decision win in the export", () => {
		const workspace = review(fixture(), [
			{ kind: "resolve", contestId: "contest", resolution: "dismiss", note: "Checked the settings." },
			{ kind: "reject", scopeId: "storage", target: scenario, note: "Out of scope." },
			{ kind: "accept", scopeId: "storage", target: scenario, note: "Back in scope." },
		]);
		expect(reviewLine(workspace)).toContain("**Review:** Accepted");
	});

	it("shows a later revision request on an edited record as requested, not edited", async () => {
		const resolved = review(fixture(), [
			{ kind: "resolve", contestId: "contest", resolution: "dismiss", note: "Checked the settings." },
		]);
		const edited = await applyWorkspaceEdit(
			resolved,
			{
				kind: "scenario",
				scopeId: "storage",
				id: "sharing",
				reason: "Clarify the sync path.",
				title: "Shared notebook",
				concern: "Shared notes sync through the vendor cloud.",
				architecturalAssumptions: [],
			},
			{ actor: "alice", authorize: () => true, now: () => new Date("2026-01-03T00:00:00.000Z") },
		);
		expect(reviewLine(edited)).toContain("**Review:** Edited by reviewer");
		const requested = recordReviewAction(
			edited,
			{ kind: "revise", scopeId: "storage", target: scenario, note: "Name the sync service." },
			{ name: "alice", now: () => new Date("2026-01-04T00:00:00.000Z") },
		);
		expect(reviewLine(requested)).toContain("**Review:** Revision requested");
	});
});

describe("contest resolution", () => {
	it.each([
		["uphold", "revise", "Revision requested", "Contest upheld: Sharing is on by default."],
		["dismiss", "accept", "Accepted", "Contest dismissed: Sharing is on by default."],
	] as const)("%s closes the contest and the export shows %s", (resolution, outcome, label, rationale) => {
		const before = fixture();
		expect(reviewLine(before)).toContain("**Review:** Contested");
		const after = review(before, [
			{ kind: "resolve", contestId: "contest", resolution, note: "Sharing is on by default." },
		]);
		expect(after.records.decisions).toMatchObject([
			{ scopeId: "storage", target: scenario, contestId: "contest", decidedBy: "alice", outcome, rationale },
		]);
		expect(summarizeContestReview(after.records.contests, after.records.decisions).openContestIds).toEqual([]);
		assertValidWorkspace(after);
		assertAppendOnly(before, after);
		const markdown = exportThreatModelMarkdown(after);
		expect(reviewLine(after)).toContain(`**Review:** ${label}`);
		expect(markdown).toContain("- **Status:** Resolved");
		expect(markdown).not.toContain("CONTESTED");
		expect(() => review(after, [{ kind: "resolve", contestId: "contest", resolution, note: "Again." }])).toThrow(
			"This contest is already resolved.",
		);
	});

	it("keeps a contest open when its latest linked decision defers it", () => {
		const workspace = review(fixture(), [
			{ kind: "resolve", contestId: "contest", resolution: "dismiss", note: "Checked." },
		]);
		workspace.records.decisions.push({
			...workspace.records.decisions[0],
			id: "later-defer",
			decidedAt: "2026-01-03T00:00:00.000Z",
			outcome: "defer",
		});
		expect(summarizeContestReview(workspace.records.contests, workspace.records.decisions).openContestIds).toEqual([
			"contest",
		]);
	});

	it("needs a note and an existing contest", () => {
		expect(() =>
			review(fixture(), [{ kind: "resolve", contestId: "contest", resolution: "uphold", note: " " }]),
		).toThrow("Resolving a contest needs a note.");
		expect(() =>
			review(fixture(), [{ kind: "resolve", contestId: "missing", resolution: "dismiss", note: "x" }]),
		).toThrow("Unknown contest.");
	});
});

describe("append-only review history", () => {
	let directory: string;
	beforeEach(async () => {
		directory = await realpath(await mkdtemp(join(tmpdir(), "review-actions-")));
	});
	afterEach(async () => {
		await rm(directory, { recursive: true, force: true });
	});

	it("still rejects rewriting a recorded human decision", async () => {
		const store = new WorkspaceStore(directory, "notes");
		const saved = await store.save(fixture(), null);
		const reviewed = await store.save(
			review(saved.workspace, [{ kind: "reject", scopeId: "storage", target: scenario, note: "Not shipped." }]),
			saved.token,
		);
		for (const rewrite of [
			(workspace: ThreatModelWorkspace) => {
				workspace.records.decisions[0].outcome = "accept";
			},
			(workspace: ThreatModelWorkspace) => {
				workspace.records.decisions[0].decidedBy = "Pi (model)";
			},
			(workspace: ThreatModelWorkspace) => {
				workspace.records.decisions.pop();
			},
		]) {
			const tampered = structuredClone(reviewed.workspace);
			rewrite(tampered);
			await expect(store.save(tampered, reviewed.token)).rejects.toThrow(/append-only/);
		}
	});
});

describe("command targets", () => {
	it("finds a record by ID, by kind and ID, and reports ambiguity", () => {
		const workspace = fixture();
		expect(findReviewTargets(workspace.records, "sharing")).toEqual([scenario]);
		expect(findReviewTargets(workspace.records, "scenario:sharing")).toEqual([scenario]);
		expect(findReviewTargets(workspace.records, "missing")).toEqual([]);
		expect(findReviewTargets(workspace.records, "storage")).toEqual([{ kind: "scope", id: "storage" }]);
		workspace.records.trustZones.push({
			id: "sharing",
			scopeId: "root",
			title: "Sync",
			trustAssumptions: [],
			flowNodeIds: [],
			evidenceIds: [],
		});
		expect(findReviewTargets(workspace.records, "sharing")).toHaveLength(2);
		expect(findReviewTargets(workspace.records, "trust-zone:sharing")).toEqual([
			{ kind: "trust-zone", id: "sharing" },
		]);
	});

	it("records a command review in the record's own scope", () => {
		const { records } = fixture();
		expect(recordOwnerScopeId(records, scenario, "root")).toBe("storage");
		expect(recordOwnerScopeId(records, { kind: "scope", id: "storage" }, "root")).toBe("storage");
		expect(recordOwnerScopeId(records, { kind: "evidence", id: "any" }, "root")).toBe("root");
	});
});
