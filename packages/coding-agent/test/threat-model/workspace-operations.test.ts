import { link, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Check } from "typebox/value";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	completedStagesForScope,
	recordedSurveyFingerprints,
	recordStageCompletion,
} from "../../src/threat-model/workspace/completions.ts";
import { getScopeContext } from "../../src/threat-model/workspace/hierarchy.ts";
import {
	applyWorkspaceEdit,
	mergeWorkspaceRegeneration,
	type WorkspaceEditProposal,
	WorkspaceEditProposalSchema,
} from "../../src/threat-model/workspace/live-editor.ts";
import { WorkspaceStore, workspaceCapacityMessage } from "../../src/threat-model/workspace/store.ts";
import { assertValidWorkspace, listRecordedWorkspaceOverrides } from "../../src/threat-model/workspace/validation.ts";
import type { StageId, ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

const date = "2026-01-02T00:00:00.000Z";

function fixture(): ThreatModelWorkspace {
	return {
		version: 1,
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root: "/imported",
				scannedAt: date,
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
			objectives: [{ id: "privacy", title: "Privacy", description: "Protect notes.", evidenceIds: [] }],
			scopes: [
				{
					id: "root",
					title: "Notes",
					description: "Workspace",
					objectiveIds: ["privacy"],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "storage",
					parentId: "root",
					title: "Storage",
					description: "Local notes",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "index",
					parentId: "storage",
					title: "Index",
					description: "Local index",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			trustZones: [
				{
					id: "app",
					scopeId: "root",
					title: "Application",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{ id: "host", scopeId: "storage", title: "Host", trustAssumptions: [], flowNodeIds: [], evidenceIds: [] },
			],
			dataFlows: [
				{
					id: "notes",
					scopeId: "storage",
					title: "Notes",
					sourceZoneId: "app",
					targetZoneId: "host",
					dataCategories: [],
					flowEdgeIds: [],
					evidenceIds: [],
				},
			],
			scenarios: [
				{
					id: "sharing",
					scopeId: "storage",
					title: "Sharing",
					concern: "Shared host resources",
					architecturalAssumptions: [],
					objectiveIds: ["privacy"],
					trustZoneIds: ["host"],
					dataFlowIds: ["notes"],
					evidenceIds: [],
				},
			],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [],
			contests: [],
			decisions: [],
		},
		completions: [],
	};
}

const proposal: WorkspaceEditProposal = {
	kind: "scenario",
	id: "sharing",
	scopeId: "storage",
	title: "Shared storage",
	concern: "Host sharing policy is unknown.",
	architecturalAssumptions: [],
	reason: "Keep the concern conditional.",
};
const authority = { actor: "Reviewer", now: () => new Date(date), authorize: () => true };

let directory: string;
beforeEach(async () => {
	directory = await realpath(await mkdtemp(join(tmpdir(), "review-workspace-")));
});
afterEach(async () => {
	await rm(directory, { recursive: true, force: true });
});

describe("workspace persistence", () => {
	it("derives resume and survey fingerprints from the latest completion receipts", async () => {
		const store = new WorkspaceStore(directory, "notes");
		let saved = await store.save(fixture(), null);
		expect(completedStagesForScope(saved.workspace, "root").size).toBe(0);
		const stages: StageId[] = ["S1", "S2", "S3", "S4", "S5", "S6", "S7"];
		for (const stage of stages) {
			const inputsHash = stage === "S1" ? "a".repeat(64) : stage === "S2" ? "b".repeat(64) : undefined;
			saved = await store.save(
				recordStageCompletion(saved.workspace, { scopeId: "storage", stage, inputsHash }, date),
				saved.token,
			);
		}
		// A regenerated S1 records the newer survey it was drafted against.
		saved = await store.save(
			recordStageCompletion(saved.workspace, { scopeId: "storage", stage: "S1", inputsHash: "c".repeat(64) }, date),
			saved.token,
		);
		const loaded = (await store.load())!;
		expect(loaded).toEqual(saved);
		expect(loaded.workspace.completions).toHaveLength(8);
		expect([...completedStagesForScope(loaded.workspace, "storage")]).toEqual(stages);
		expect(completedStagesForScope(loaded.workspace, "root").size).toBe(0);
		expect(recordedSurveyFingerprints(loaded.workspace)).toEqual(
			new Map([["storage", { S1: "c".repeat(64), S2: "b".repeat(64) }]]),
		);
	});

	it("rejects a model over capacity without changing the saved workspace", async () => {
		const store = new WorkspaceStore(directory, "notes");
		const saved = await store.save(fixture(), null);
		const path = join(directory, "notes.workspace.sqlite");
		const previous = await readFile(path);
		const oversized = structuredClone(saved.workspace);
		oversized.records.scopes[0].description = "x".repeat(16 * 1024 * 1024);
		await expect(store.save(oversized, saved.token)).rejects.toThrow(workspaceCapacityMessage);
		expect(workspaceCapacityMessage).toContain(
			"Export the saved work for reference and continue in a smaller workspace",
		);
		expect(await readFile(path)).toEqual(previous);
		expect(await store.load()).toEqual(saved);
	});

	it("checks references and protects review history across saves", async () => {
		const store = new WorkspaceStore(directory, "notes");
		expect(await store.load()).toBeUndefined();
		const saved = await store.save(recordStageCompletion(fixture(), { scopeId: "storage", stage: "S3" }, date), null);
		const edited = await applyWorkspaceEdit(saved.workspace, proposal, authority);
		const updated = await store.save(edited, saved.token);
		expect(await store.load()).toEqual(updated);
		await expect(store.save(edited, saved.token)).rejects.toThrow(/changed/);
		const tampered = structuredClone(edited);
		tampered.records.decisions[0].rationale = "Rewritten";
		await expect(store.save(tampered, updated.token)).rejects.toThrow(/append-only/);
		const unauthorized = structuredClone(edited);
		unauthorized.records.scenarios[0].title = "Unauthorized replacement";
		await expect(store.save(unauthorized, updated.token)).rejects.toThrow(/reviewer edit/);
		const second = await applyWorkspaceEdit(edited, { ...proposal, title: "Further reviewer edit" }, authority);
		const next = await store.save(second, updated.token);
		expect(next.workspace.records.scenarios[0].title).toBe("Further reviewer edit");
	});

	it("never applies two writes based on the same version", async () => {
		const first = new WorkspaceStore(directory, "notes");
		const second = new WorkspaceStore(directory, "notes");
		const saved = await first.save(fixture(), null);
		const a = recordStageCompletion(saved.workspace, { scopeId: "root", stage: "S1" }, date);
		const b = recordStageCompletion(saved.workspace, { scopeId: "storage", stage: "S2" }, date);
		const result = await Promise.allSettled([first.save(a, saved.token), second.save(b, saved.token)]);
		expect(result.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
		expect((await first.load())?.workspace.completions).toHaveLength(1);
	});

	it("rejects missing references, scope cycles, and inconsistent contest decisions", async () => {
		const dangling = fixture();
		dangling.records.scenarios[0].objectiveIds.push("missing");
		expect(() => assertValidWorkspace(dangling)).toThrow(/unresolved/);
		const cycle = fixture();
		cycle.records.scopes[1].parentId = "index";
		expect(() => assertValidWorkspace(cycle)).toThrow(/cycle/);
		const target = { kind: "scenario", id: "sharing" } as const;
		const contested = await applyWorkspaceEdit(
			fixture(),
			{ kind: "contest", scopeId: "storage", target, concern: "Check host assumptions." },
			authority,
		);
		const mismatched = structuredClone(contested);
		mismatched.records.decisions.push({
			id: "decision",
			scopeId: "root",
			target,
			contestId: contested.records.contests[0].id,
			decidedBy: "Reviewer",
			decidedAt: date,
			outcome: "defer",
			rationale: "Pending review.",
			evidenceIds: [],
		});
		expect(() => assertValidWorkspace(mismatched)).toThrow(/contest/);
	});

	it("rejects decision proposals; decisions are recorded by people, not edit proposals", async () => {
		const decision = {
			kind: "decision",
			scopeId: "storage",
			target: { kind: "scenario", id: "sharing" },
			outcome: "accept",
			rationale: "Looks right.",
		};
		expect(Check(WorkspaceEditProposalSchema, decision)).toBe(false);
		await expect(applyWorkspaceEdit(fixture(), decision, authority)).rejects.toThrow(/invalid workspace edit/i);
	});

	it.skipIf(process.platform === "win32")("rejects linked roots and linked model files", async () => {
		const actual = join(directory, "actual");
		await mkdir(actual, { mode: 0o700 });
		const linked = join(directory, "linked");
		await symlink(actual, linked);
		await expect(new WorkspaceStore(linked, "notes").load()).rejects.toThrow(/private directory/);
		expect(() => new WorkspaceStore(actual, "../notes")).toThrow(/key/);
		const victim = join(directory, "benign.txt");
		await writeFile(victim, "leave alone");
		const path = join(actual, "notes.workspace.sqlite");
		await symlink(victim, path);
		await expect(new WorkspaceStore(actual, "notes").save(fixture(), null)).rejects.toThrow(/storage file/);
		await link(victim, join(actual, "other.workspace.sqlite"));
		await expect(new WorkspaceStore(actual, "other").load()).rejects.toThrow(/storage file/);
		expect(await readFile(victim, "utf8")).toBe("leave alone");
	});
});

describe("confirmed model edits and local regeneration", () => {
	it("uses host approval, rejects untyped edits and preserves stakeholder attribution", async () => {
		const original = fixture();
		await expect(applyWorkspaceEdit(original, proposal, { ...authority, authorize: () => false })).rejects.toThrow(
			/not authorized/,
		);
		await expect(applyWorkspaceEdit(original, { ...proposal, actor: "arbitrary" }, authority)).rejects.toThrow(
			/invalid workspace edit/i,
		);
		await expect(applyWorkspaceEdit(original, { ...proposal, scopeId: "root" }, authority)).rejects.toThrow(
			/selected scope/,
		);
		const edited = await applyWorkspaceEdit(original, proposal, authority);
		expect(original.records.decisions).toEqual([]);
		expect(edited.records.decisions[0]).toMatchObject({
			decidedBy: "Reviewer",
			decidedAt: date,
			outcome: "revise",
			rationale: proposal.reason,
		});
		expect(edited.records.evidence[0].provenance).toEqual({ kind: "stakeholder", attributedTo: "Reviewer" });
		expect(listRecordedWorkspaceOverrides(edited)).toEqual([{ kind: "scenario", id: "sharing" }]);
	});

	it("protects reviewer edits and contests while allowing other in-scope stage updates", async () => {
		const edited = await applyWorkspaceEdit(fixture(), proposal, authority);
		const contested = await applyWorkspaceEdit(
			edited,
			{
				kind: "contest",
				scopeId: "storage",
				target: { kind: "data-flow", id: "notes" },
				concern: "Validate retention.",
			},
			authority,
		);
		const proposalScenario = { ...contested.records.scenarios[0], title: "Generator replacement", evidenceIds: [] };
		const merged = mergeWorkspaceRegeneration(contested, {
			scopeId: "storage",
			stage: "S3",
			records: { scenarios: [proposalScenario, { ...proposalScenario, id: "retention" }] },
		});
		expect(merged.records.scenarios.map(({ id, title }) => [id, title])).toEqual([
			["sharing", proposal.title],
			["retention", "Generator replacement"],
		]);
		expect(merged.records.decisions).toEqual(contested.records.decisions);
		const dataFlow = { ...merged.records.dataFlows[0], title: "Generated revision" };
		const result = mergeWorkspaceRegeneration(merged, {
			scopeId: "storage",
			stage: "S2",
			records: { dataFlows: [dataFlow] },
		});
		expect(result.records.dataFlows[0].title).toBe("Notes");
		expect(result.records.contests).toEqual(contested.records.contests);
		expect(() =>
			mergeWorkspaceRegeneration(result, {
				scopeId: "root",
				stage: "S3",
				records: { scenarios: [{ ...proposalScenario, id: "outside-scope" }] },
			}),
		).toThrow(/outside/);
	});

	it("rejects cross-scope contest proposals and skips orphaned objectives on locked scopes", async () => {
		const workspace = fixture();
		workspace.records.trustZones.push({
			id: "storage-vault",
			scopeId: "storage",
			title: "Storage vault",
			trustAssumptions: [],
			flowNodeIds: [],
			evidenceIds: [],
		});
		workspace.records.dataFlows.push({
			id: "storage-sync",
			scopeId: "storage",
			title: "Storage sync",
			sourceZoneId: "storage-vault",
			targetZoneId: "storage-vault",
			dataCategories: [],
			flowEdgeIds: [],
			evidenceIds: [],
		});
		workspace.records.evidence.push({
			id: "storage-only-ev",
			summary: "Storage evidence",
			provenance: { kind: "documentation", reference: "Storage guide" },
		});
		workspace.records.scenarios[0].evidenceIds.push("storage-only-ev");

		for (const target of [
			{ kind: "scenario", id: "sharing" },
			{ kind: "trust-zone", id: "storage-vault" },
			{ kind: "data-flow", id: "storage-sync" },
			{ kind: "evidence", id: "storage-only-ev" },
		] as const) {
			await expect(
				applyWorkspaceEdit(
					workspace,
					{ kind: "contest", scopeId: "root", target, concern: "Cross-scope challenge." },
					authority,
				),
			).rejects.toThrow(/selected scope/);
		}

		const locked = await applyWorkspaceEdit(
			workspace,
			{
				kind: "contest",
				scopeId: "storage",
				target: { kind: "scope", id: "storage" },
				concern: "Lock storage scope.",
			},
			authority,
		);
		const storageScope = locked.records.scopes.find(({ id }) => id === "storage")!;
		const merged = mergeWorkspaceRegeneration(locked, {
			scopeId: "storage",
			stage: "S1",
			records: {
				scopes: [
					{ ...storageScope, objectiveIds: ["orphan-obj"] },
					{
						id: "cache",
						parentId: "storage",
						title: "Cache",
						description: "Child cache",
						objectiveIds: ["child-obj"],
						flowNodeIds: [],
						evidenceIds: [],
					},
				],
				objectives: [
					{
						id: "orphan-obj",
						title: "Orphan",
						description: "Should be skipped on locked scope.",
						evidenceIds: [],
					},
					{ id: "child-obj", title: "Child", description: "Referenced by new child scope.", evidenceIds: [] },
				],
			},
		});
		expect(merged.records.objectives.some(({ id }) => id === "orphan-obj")).toBe(false);
		expect(merged.records.objectives.some(({ id }) => id === "child-obj")).toBe(true);
		expect(merged.records.scopes.some(({ id }) => id === "cache")).toBe(true);
	});
});

describe("scope drill context", () => {
	it("carries ancestor objectives and boundaries into a nested scope without aliasing model state", () => {
		const workspace = fixture();
		const context = getScopeContext(workspace, "index");
		expect(context.breadcrumbs.map(({ id }) => id)).toEqual(["root", "storage", "index"]);
		expect(context.objectives.map(({ id }) => id)).toEqual(["privacy"]);
		expect(context.trustZones.map(({ id }) => id)).toEqual(["app", "host"]);
		expect(context.boundaryFlows.map(({ id }) => id)).toEqual(["notes"]);
		expect(getScopeContext(workspace, "storage").children.map(({ id }) => id)).toEqual(["index"]);
		context.scope.title = "Changed client view";
		expect(workspace.records.scopes[2].title).toBe("Index");
	});
});
