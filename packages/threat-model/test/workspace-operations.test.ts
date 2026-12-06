import { execFile } from "node:child_process";
import { link, lstat, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	applyWorkspaceEdit,
	assertValidWorkspace,
	captureWorkspaceSnapshot,
	completedStagesForScope,
	getScopeContext,
	listRecordedWorkspaceOverrides,
	mergeWorkspaceRegeneration,
	type StageId,
	type ThreatModelWorkspace,
	type WorkspaceEditProposal,
	WorkspaceStore,
	workspaceCapacityMessage,
} from "../src/index.ts";

const date = "2026-01-02T00:00:00.000Z";
const storageFiles = process.getBuiltinModule("node:sqlite")?.DatabaseSync
	? ["notes.workspace.json", "notes.workspace.sqlite"]
	: ["notes.workspace.json"];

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
		snapshots: [],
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
	it("compacts completed scopes without repeating stages or losing review and survey history", async () => {
		const store = new WorkspaceStore(directory, "notes");
		const workspace = fixture();
		const [root] = workspace.records.scopes;
		for (let i = 1; i <= 9; i++) {
			workspace.records.scopes.push({ ...root, id: `area-${i}`, title: `Area ${i}`, parentId: root.id });
		}
		const scopeIds = workspace.records.scopes.slice(1).map(({ id }) => id);
		const stages: StageId[] = ["S1", "S2", "S3", "S4", "S5", "S6", "S7"];
		workspace.surveyFingerprints = [];
		let saved = await store.save(captureWorkspaceSnapshot(workspace, root.id, "S1", date, "seed"), null);
		const seed = saved.workspace.snapshots[0];
		expect(seed.kind).toBe("seed");
		expect(completedStagesForScope(saved.workspace, root.id).size).toBe(0);

		const firstCheckpoints = new Map<StageId, ThreatModelWorkspace["snapshots"][number]>();
		const requiredHistory: ThreatModelWorkspace["snapshots"] = [seed];
		for (const scopeId of scopeIds) {
			for (const stage of stages) {
				let draft = saved.workspace;
				if (scopeId === "storage" && stage === "S2") {
					draft = await applyWorkspaceEdit(draft, proposal, authority);
				} else if (scopeId === "storage" && stage === "S3") {
					draft = await applyWorkspaceEdit(
						draft,
						{
							kind: "contest",
							scopeId,
							target: { kind: "data-flow", id: "notes" },
							concern: "Confirm retention with the team.",
						},
						authority,
					);
				}
				const checkpoint = captureWorkspaceSnapshot(draft, scopeId, stage, date);
				const snapshot = checkpoint.snapshots.at(-1)!;
				if (scopeId === "storage") {
					firstCheckpoints.set(stage, snapshot);
					if (stage === "S1" || stage === "S2") {
						checkpoint.surveyFingerprints!.push({
							scopeId,
							stage,
							fingerprint: stage === "S1" ? "a".repeat(64) : "b".repeat(64),
						});
					}
					if (stage === "S4") checkpoint.focus = { scopeId, stage, snapshotId: snapshot.id };
					if (stage === "S2" || stage === "S3" || stage === "S4") requiredHistory.push(snapshot);
				}
				if (stage === "S7") requiredHistory.push(snapshot);
				saved = await store.save(checkpoint, saved.token);
			}
		}

		const loaded = (await store.load())!;
		expect(loaded).toEqual(saved);
		const result = loaded.workspace;
		expect(result.records.scopes).toHaveLength(12);
		expect(result.snapshots).toHaveLength(64);
		expect(result.snapshots.at(-1)?.revision).toBe(78);
		expect(result.snapshots).toEqual(expect.arrayContaining(requiredHistory));
		expect(result.snapshots).not.toContainEqual(firstCheckpoints.get("S1"));
		expect(result.focus?.snapshotId).toBe(firstCheckpoints.get("S4")?.id);
		expect(result.records.scenarios[0].title).toBe(proposal.title);
		expect(result.records.decisions).toEqual(firstCheckpoints.get("S2")?.records.decisions);
		expect(result.records.evidence).toEqual(firstCheckpoints.get("S2")?.records.evidence);
		expect(result.records.contests).toEqual(firstCheckpoints.get("S3")?.records.contests);
		expect(result.surveyFingerprints).toEqual([
			{ scopeId: "storage", stage: "S1", fingerprint: "a".repeat(64) },
			{ scopeId: "storage", stage: "S2", fingerprint: "b".repeat(64) },
		]);
		for (const scopeId of scopeIds) {
			const completed = completedStagesForScope(result, scopeId);
			expect(stages.filter((stage) => !completed.has(stage))).toEqual([]);
		}
		expect(completedStagesForScope(result, root.id).size).toBe(0);
	}, 15_000);

	it("reports required history over capacity without changing the saved workspace", async () => {
		const store = new WorkspaceStore(directory, "notes");
		let draft = fixture();
		const [root] = draft.records.scopes;
		for (let i = 1; i <= 62; i++) {
			draft.records.scopes.push({ ...root, id: `area-${i}`, title: `Area ${i}`, parentId: root.id });
		}
		const scopeIds = draft.records.scopes.map(({ id }) => id);
		for (const scopeId of scopeIds.slice(0, 64)) {
			draft = captureWorkspaceSnapshot(draft, scopeId, "S1", date);
		}
		const saved = await store.save(draft, null);
		const paths = storageFiles.map((name) => join(directory, name));
		const previous = await Promise.all(paths.map((path) => readFile(path)));
		const overflow = captureWorkspaceSnapshot(saved.workspace, scopeIds[64], "S1", date);

		await expect(store.save(overflow, saved.token)).rejects.toThrow(workspaceCapacityMessage);
		expect(workspaceCapacityMessage).toContain(
			"Export the saved work for reference and continue in a smaller workspace",
		);
		expect(await Promise.all(paths.map((path) => readFile(path)))).toEqual(previous);
		expect(await store.load()).toEqual(saved);
		expect((await readdir(directory)).sort()).toEqual(storageFiles);
	}, 15_000);

	it("checks references and protects captured revisions across saves", async () => {
		const store = new WorkspaceStore(directory, "notes");
		expect(await store.load()).toBeUndefined();
		const start = fixture();
		const captured = captureWorkspaceSnapshot(start, "storage", "S3", date);
		start.records.scenarios[0].title = "Different original";
		expect(captured.snapshots[0].records.scenarios[0].title).toBe("Sharing");
		const saved = await store.save(captured, null);
		const edited = await applyWorkspaceEdit(captured, proposal, authority);
		const updated = await store.save(edited, saved.token);
		expect(await store.load()).toEqual(updated);
		expect(updated.workspace.snapshots[0].records.scenarios[0].title).toBe("Sharing");
		await expect(store.save(edited, saved.token)).rejects.toThrow(/changed/);
		const tampered = structuredClone(edited);
		tampered.snapshots[0].records.scenarios[0].title = "Rewritten";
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
		const a = captureWorkspaceSnapshot(saved.workspace, "root", "S1", date);
		const b = captureWorkspaceSnapshot(saved.workspace, "storage", "S2", date);
		const result = await Promise.allSettled([first.save(a, saved.token), second.save(b, saved.token)]);
		expect(result.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
		expect((await first.load())?.workspace.snapshots).toHaveLength(1);
	});

	it("recovers a departed writer's lock and commits exactly one concurrent update", async () => {
		const store = new WorkspaceStore(directory, "notes");
		const original = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
		const lock = join(directory, "notes.workspace.lock");
		// Let a child publish the lock for its own PID, then await its exit before racing saves.
		await promisify(execFile)(
			process.execPath,
			[
				"--input-type=commonjs",
				"-e",
				`
				const { createHash, randomUUID } = require("node:crypto");
				const { mkdirSync, readlinkSync, writeFileSync } = require("node:fs");
				const { hostname } = require("node:os");
				const { join } = require("node:path");
				const lock = process.argv[1];
				const namespace = process.platform === "linux" ? readlinkSync("/proc/self/ns/pid") : "";
				const host = createHash("sha256").update(hostname() + "\\0" + namespace).digest("hex");
				const owner = ["owner", host, process.pid, Date.now(), randomUUID()].join("-");
				mkdirSync(lock, { mode: 0o700 });
				writeFileSync(join(lock, owner), "", { flag: "wx", mode: 0o600 });
				`,
				lock,
			],
			{ timeout: 2000 },
		);
		expect(await readdir(lock)).toHaveLength(1);

		const drafts = Array.from({ length: 8 }, () =>
			captureWorkspaceSnapshot(original.workspace, "storage", "S2", date),
		);
		const results = await Promise.allSettled(
			drafts.map((draft) => new WorkspaceStore(directory, "notes").save(draft, original.token)),
		);
		const winners = results.flatMap((result) => (result.status === "fulfilled" ? [result.value] : []));
		expect(winners).toHaveLength(1);
		for (const result of results) {
			if (result.status === "rejected") {
				expect(result.reason).toHaveProperty(
					"message",
					expect.stringMatching(/^Workspace (?:store is locked|changed since it was loaded)\.$/),
				);
			}
		}
		const [winner] = winners;
		expect(winner.token).not.toBe(original.token);
		expect(winner.workspace.snapshots).toHaveLength(2);
		expect(winner.workspace.snapshots[0]).toEqual(original.workspace.snapshots[0]);
		expect(drafts).toContainEqual(winner.workspace);
		expect(await store.load()).toEqual(winner);
		expect((await readdir(directory)).sort()).toEqual(storageFiles);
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
		await expect(
			applyWorkspaceEdit(
				contested,
				{
					kind: "decision",
					scopeId: "root",
					target,
					contestId: contested.records.contests[0].id,
					outcome: "defer",
					rationale: "Pending review.",
				},
				authority,
			),
		).rejects.toThrow(/contest/);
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
		const path = join(actual, "notes.workspace.json");
		await symlink(victim, path);
		await expect(new WorkspaceStore(actual, "notes").save(fixture(), null)).rejects.toThrow(/storage file/);
		await link(victim, join(actual, "other.workspace.json"));
		await expect(new WorkspaceStore(actual, "other").load()).rejects.toThrow(/storage file/);
		expect(await readFile(victim, "utf8")).toBe("leave alone");
	});

	it("publishes new files with single links and sweeps orphaned temporary files on lock acquire", async () => {
		const store = new WorkspaceStore(directory, "notes");
		const legacyPath = join(directory, "notes.workspace.json");
		await writeFile(legacyPath, `${JSON.stringify(fixture())}\n`, { mode: 0o600 });
		const ownTemp = join(directory, ".workspace-notes-00000000-0000-0000-0000-000000000001.tmp");
		const ownSqliteTemp = join(directory, ".workspace-notes-00000000-0000-0000-0000-000000000002.sqlite.tmp");
		const legacyTemp = join(directory, ".workspace-00000000-0000-0000-0000-000000000003.tmp");
		const unrelated = join(directory, "keep.txt");
		await writeFile(ownTemp, "orphan", { mode: 0o600 });
		await writeFile(ownSqliteTemp, "orphan-sqlite", { mode: 0o600 });
		await writeFile(legacyTemp, "orphan-legacy", { mode: 0o600 });
		await writeFile(unrelated, "keep", { mode: 0o600 });

		const loaded = (await store.load())!;
		const saved = await store.save(loaded.workspace, loaded.token);
		expect(await store.load()).toEqual(saved);
		const entries = (await readdir(directory)).sort();
		expect(entries).toContain("keep.txt");
		expect(entries).toContain("notes.workspace.legacy.json");
		expect(entries.some((name) => name.startsWith(".workspace-"))).toBe(false);
		for (const name of [...storageFiles, "notes.workspace.legacy.json"]) {
			expect((await lstat(join(directory, name), { bigint: true })).nlink).toBe(1n);
		}
	});

	it("allows deleting survey fingerprints for removed scopes while protecting live scope fingerprints", async () => {
		const store = new WorkspaceStore(directory, "notes");
		let draft = captureWorkspaceSnapshot(fixture(), "root", "S1", date);
		draft = captureWorkspaceSnapshot(draft, "index", "S1", date);
		draft.surveyFingerprints = [
			{ scopeId: "root", stage: "S1", fingerprint: "a".repeat(64) },
			{ scopeId: "index", stage: "S1", fingerprint: "b".repeat(64) },
		];
		const saved = await store.save(draft, null);

		const removedLiveFingerprint = structuredClone(saved.workspace);
		removedLiveFingerprint.surveyFingerprints = [{ scopeId: "root", stage: "S1", fingerprint: "a".repeat(64) }];
		await expect(store.save(removedLiveFingerprint, saved.token)).rejects.toThrow(
			"Cannot remove a workspace survey fingerprint.",
		);

		const removedScope = structuredClone(saved.workspace);
		removedScope.records.scopes = removedScope.records.scopes.filter(({ id }) => id !== "index");
		removedScope.surveyFingerprints = [{ scopeId: "root", stage: "S1", fingerprint: "a".repeat(64) }];
		const updated = await store.save(removedScope, saved.token);
		expect(updated.workspace.surveyFingerprints).toEqual([
			{ scopeId: "root", stage: "S1", fingerprint: "a".repeat(64) },
		]);
		expect(await store.load()).toEqual(updated);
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
