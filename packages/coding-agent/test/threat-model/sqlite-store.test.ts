import { createHash } from "node:crypto";
import { chmod, mkdtemp, readdir, readFile, realpath, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { completedStagesForScope, recordStageCompletion } from "../../src/threat-model/workspace/completions.ts";
import { WorkspaceStore } from "../../src/threat-model/workspace/store.ts";
import type { ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

const date = "2026-01-02T00:00:00.000Z";
const rawAnchor = "SYNTHETIC ARCHIVE SOURCE TEXT";
const existingAnchor = `Static anchor digest: ${"a".repeat(64)}`;
const Sqlite = process.getBuiltinModule("node:sqlite").DatabaseSync;

function fixture(): ThreatModelWorkspace {
	const reference = { file: "src/notebook.ts", line: 4, endLine: 5, text: rawAnchor, kind: "reference" } as const;
	const root = {
		id: "root",
		title: "Notebook",
		description: "Notebook boundaries and local retention.",
		objectiveIds: [],
		flowNodeIds: ["local", "notebook"],
		evidenceIds: [],
	};
	return {
		version: 1,
		rootScopeId: root.id,
		flowGraph: {
			version: 1,
			project: {
				name: "Notebook",
				root: "/synthetic",
				scannedAt: date,
				gitBranch: "main",
				fileCount: 1,
				lineCount: 8,
				durationMs: 0,
				languages: ["TypeScript"],
			},
			nodes: [
				{
					id: "notebook",
					label: "Notebook UI",
					kind: "process",
					boundary: "project",
					description: "Edits entries.",
					files: [reference.file],
					technologies: [],
					references: [reference, { ...reference, line: 7, endLine: 8, text: existingAnchor }],
				},
				{
					id: "local",
					label: "Local store",
					kind: "store",
					boundary: "host",
					description: "Retains entries.",
					files: [],
					technologies: [],
				},
			],
			edges: [
				{
					id: "write",
					source: "notebook",
					target: "local",
					label: "Save entries",
					kind: "write",
					confidence: "detected",
					evidence: [reference],
					count: 1,
				},
				{
					id: "read",
					source: "local",
					target: "notebook",
					label: "Open entries",
					kind: "read",
					confidence: "inferred",
					evidence: [],
					count: 1,
				},
			],
			files: [{ path: reference.file, language: "TypeScript", lines: 8, componentId: "notebook" }],
			warnings: [],
		},
		records: {
			objectives: [],
			scopes: [root, { ...root, id: "unassigned", parentId: root.id, title: "Unassigned", flowNodeIds: [] }],
			trustZones: [
				{
					id: "app",
					scopeId: root.id,
					title: "App",
					trustAssumptions: [],
					flowNodeIds: ["notebook"],
					evidenceIds: [],
				},
				{
					id: "host",
					scopeId: root.id,
					title: "Host",
					trustAssumptions: [],
					flowNodeIds: ["local"],
					evidenceIds: [],
				},
			],
			dataFlows: [
				{
					id: "entries",
					scopeId: root.id,
					title: "Entries",
					sourceZoneId: "app",
					targetZoneId: "host",
					dataCategories: ["Notes"],
					flowEdgeIds: ["write", "read"],
					evidenceIds: [],
				},
			],
			scenarios: [],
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

let directory: string;
let database: string;
let store: WorkspaceStore;

beforeEach(async () => {
	directory = await realpath(await mkdtemp(join(tmpdir(), "notebook-storage-")));
	database = join(directory, "notebook.workspace.sqlite");
	store = new WorkspaceStore(directory, "notebook");
});

afterEach(async () => {
	vi.restoreAllMocks();
	await rm(directory, { recursive: true, force: true });
});

function rows(sql: string) {
	const db = new Sqlite(database, { readOnly: true });
	try {
		return db.prepare(sql).all();
	} finally {
		db.close();
	}
}

describe("SQLite workspace storage", () => {
	it("creates one private database and stores graph anchors as digests", async () => {
		expect(await store.load()).toBeUndefined();
		const saved = await store.save(fixture(), null);
		expect(await readdir(directory)).toEqual(["notebook.workspace.sqlite"]);
		expect((await readFile(database)).subarray(0, 16).toString()).toBe("SQLite format 3\0");
		if (process.getuid) expect((await stat(database)).mode & 0o777).toBe(0o600);
		expect(await store.load()).toEqual(saved);
		const digest = `Static anchor digest: ${createHash("sha256").update(rawAnchor).digest("hex")}`;
		const [first, second] = fixture().flowGraph.nodes[0].references!;
		expect(saved.workspace.flowGraph.nodes[0].references).toEqual([{ ...first, text: digest }, second]);
		expect(saved.workspace.flowGraph.edges[0].evidence[0].text).toBe(digest);
		expect((await readFile(database)).includes(rawAnchor)).toBe(false);
	});

	it("appends completion receipts as rows and leaves the model row alone for focus and completion saves", async () => {
		const first = await store.save(fixture(), null);
		const model = rows("SELECT model FROM workspace");
		const models = [
			{ provider: "faux", id: "draft-model" },
			{ provider: "faux", id: "fallback-model" },
		];
		const completed = recordStageCompletion(
			first.workspace,
			{ scopeId: "root", stage: "S1", inputsHash: "b".repeat(64), models, piVersion: "1.2.3" },
			date,
		);
		const second = await store.save({ ...completed, focus: { scopeId: "unassigned", stage: "S2" } }, first.token);
		const third = await store.save(
			recordStageCompletion(second.workspace, { scopeId: "root", stage: "S2" }, date),
			second.token,
		);
		expect(rows("SELECT model FROM workspace")).toEqual(model);
		expect(rows("SELECT * FROM stage_completions")).toEqual([
			{
				ordinal: 0,
				scope_id: "root",
				stage: "S1",
				completed_at: date,
				inputs_hash: "b".repeat(64),
				models: JSON.stringify(models),
				pi_version: "1.2.3",
			},
			{
				ordinal: 1,
				scope_id: "root",
				stage: "S2",
				completed_at: date,
				inputs_hash: null,
				models: null,
				pi_version: null,
			},
		]);
		expect(await store.load()).toEqual(third);
		expect(third.workspace.completions[0]).toEqual({
			scopeId: "root",
			stage: "S1",
			completedAt: date,
			inputsHash: "b".repeat(64),
			models,
			piVersion: "1.2.3",
		});
		expect([...completedStagesForScope(third.workspace, "root")]).toEqual(["S1", "S2"]);
		expect(third.workspace.focus).toEqual({ scopeId: "unassigned", stage: "S2" });

		const rewritten = structuredClone(third.workspace);
		rewritten.completions[0].stage = "S3";
		await expect(store.save(rewritten, third.token)).rejects.toThrow(/append-only/);
		await expect(store.save({ ...third.workspace, completions: [] }, third.token)).rejects.toThrow(/append-only/);
		// Provenance is part of the receipt: a later save can neither change nor add it.
		const reattributed = structuredClone(third.workspace);
		reattributed.completions[0].models = [{ provider: "other", id: "reviewer-model" }];
		await expect(store.save(reattributed, third.token)).rejects.toThrow(/append-only/);
		const backfilled = structuredClone(third.workspace);
		backfilled.completions[1].piVersion = "1.2.3";
		await expect(store.save(backfilled, third.token)).rejects.toThrow(/append-only/);
		expect(await store.load()).toEqual(third);
	});

	it("reports another writer's lock and keeps the saved revision", async () => {
		const saved = await store.save(fixture(), null);
		const writer = new Sqlite(database);
		try {
			writer.exec("BEGIN IMMEDIATE");
			const started = performance.now();
			await expect(
				store.save(recordStageCompletion(saved.workspace, { scopeId: "root", stage: "S1" }, date), saved.token),
			).rejects.toThrow("Workspace store is locked.");
			expect(performance.now() - started).toBeLessThan(5000);
		} finally {
			writer.close();
		}
		expect(await store.load()).toEqual(saved);
	});

	it("rejects unsupported schemas, edited rows, corrupt files, and loose permissions", async () => {
		const saved = await store.save(fixture(), null);
		const db = new Sqlite(database);
		try {
			db.exec("PRAGMA user_version = 2");
			await expect(store.load()).rejects.toThrow("Unsupported workspace SQLite schema.");
			db.exec("PRAGMA user_version = 1");
			db.prepare("UPDATE workspace SET focus = ?").run(JSON.stringify({ scopeId: "missing", stage: "S1" }));
			await expect(store.load()).rejects.toThrow("Unknown focus scope.");
			db.prepare("UPDATE workspace SET focus = NULL").run();
			db.prepare("INSERT INTO stage_completions VALUES (0, 'root', 'S9', ?, NULL, NULL, NULL)").run(date);
			await expect(store.load()).rejects.toThrow("Invalid threat-model workspace shape.");
			await expect(store.save(saved.workspace, saved.token)).rejects.toThrow(
				"Invalid threat-model workspace shape.",
			);
		} finally {
			db.close();
		}
		if (process.getuid) {
			await chmod(database, 0o644);
			await expect(store.load()).rejects.toThrow("Invalid workspace storage file.");
			await chmod(database, 0o600);
		}
		await writeFile(database, Buffer.alloc(4096, 1), { mode: 0o600 });
		await expect(store.load()).rejects.toThrow(/not a database/i);
	});

	it("fails clearly when the runtime has no SQLite builtin", async () => {
		const getBuiltinModule = process.getBuiltinModule.bind(process);
		vi.spyOn(process, "getBuiltinModule").mockImplementation((name) => {
			if (name === "node:sqlite") throw new Error("No such built-in module: node:sqlite");
			return getBuiltinModule(name);
		});
		await expect(store.save(fixture(), null)).rejects.toThrow(/needs SQLite/);
		expect(await readdir(directory)).toEqual(["notebook.workspace.sqlite"]);
		vi.restoreAllMocks();
		expect(await store.load()).toBeUndefined();
	});
});
