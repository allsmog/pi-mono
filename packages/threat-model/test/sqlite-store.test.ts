import { createHash } from "node:crypto";
import { chmod, mkdtemp, readdir, readFile, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	assertValidWorkspace,
	captureWorkspaceSnapshot,
	completedStagesForScope,
	exportThreatModelMarkdown,
	type ThreatModelWorkspace,
	WorkspaceStore,
} from "../src/index.ts";
import {
	decodeWorkspacePayload,
	encodeWorkspaceHeader,
	encodeWorkspacePayload,
	legacyPayloadMetrics,
	saveWorkspaceSqlite,
	updateWorkspaceSqliteHeader,
	workspacePayloadBodyMetrics,
	workspacePayloadDigest,
	workspaceSqliteBuiltin,
} from "../src/workspace/sqlite-store.ts";

const date = "2026-01-02T00:00:00.000Z";
const rawAnchor = "SYNTHETIC ARCHIVE SOURCE TEXT";
const existingAnchor = `Static anchor digest: ${"a".repeat(64)}`;
const Sqlite = process.getBuiltinModule("node:sqlite")?.DatabaseSync;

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
		snapshots: [],
	};
}

let directory: string;
let marker: string;
let database: string;
let backup: string;
let store: WorkspaceStore;

beforeEach(async () => {
	directory = await realpath(await mkdtemp(join(tmpdir(), "notebook-storage-")));
	marker = join(directory, "notebook.workspace.json");
	database = join(directory, "notebook.workspace.sqlite");
	backup = join(directory, "notebook.workspace.legacy.json");
	store = new WorkspaceStore(directory, "notebook");
});

afterEach(async () => {
	vi.restoreAllMocks();
	await rm(directory, { recursive: true, force: true });
});

function disableSqlite() {
	const getBuiltinModule = process.getBuiltinModule.bind(process);
	return vi.spyOn(process, "getBuiltinModule").mockImplementation((name) => {
		return name === "node:sqlite" ? undefined : getBuiltinModule(name);
	});
}

describe.skipIf(!Sqlite)("SQLite workspace storage", () => {
	it("loads legacy bytes read-only and migrates them to a private database with an exact backup", async () => {
		const legacy = captureWorkspaceSnapshot(fixture(), "root", "S1", date);
		const [checkpoint] = legacy.snapshots;
		legacy.focus = { scopeId: "root", stage: "S1", snapshotId: checkpoint.id };
		legacy.surveyFingerprints = [{ scopeId: "root", stage: "S1", fingerprint: "b".repeat(64) }];
		const original = Buffer.from(` \r\n${JSON.stringify(legacy, null, 2).replaceAll("\n", "\r\n")}\r\n`);
		await writeFile(marker, original, { mode: 0o600 });
		const loaded = (await store.load())!;
		expect(loaded).toEqual({ workspace: legacy, token: createHash("sha256").update(original).digest("hex") });
		await expect(store.save(legacy, null)).rejects.toThrow("Workspace changed since it was loaded.");
		expect(await readdir(directory)).toEqual(["notebook.workspace.json"]);
		expect(await readFile(marker)).toEqual(original);

		const migrated = await store.save(loaded.workspace, loaded.token);
		const pointer: unknown = JSON.parse(await readFile(marker, "utf8"));
		expect(pointer).toEqual({ format: "pi-threat-model-sqlite-v1", id: expect.stringMatching(/^[a-f0-9]{64}$/) });
		expect(() => assertValidWorkspace(pointer)).toThrow("Invalid threat-model workspace shape.");
		expect((await readFile(database)).subarray(0, 16).toString()).toBe("SQLite format 3\0");
		expect(await readFile(backup)).toEqual(original);
		expect((await readdir(directory)).sort()).toEqual([
			"notebook.workspace.json",
			"notebook.workspace.legacy.json",
			"notebook.workspace.sqlite",
		]);
		if (process.getuid) {
			for (const path of [marker, backup, database]) expect((await stat(path)).mode & 0o777).toBe(0o600);
		}
		expect(migrated.token).not.toBe(loaded.token);
		expect(await store.load()).toEqual(migrated);
		const { workspace } = migrated;
		const digest = `Static anchor digest: ${createHash("sha256").update(rawAnchor).digest("hex")}`;
		const [first, second] = legacy.flowGraph.nodes[0].references!;
		expect(workspace.flowGraph.nodes[0].references).toEqual([{ ...first, text: digest }, second]);
		expect(workspace.flowGraph.edges[0].evidence).toEqual([
			{ ...legacy.flowGraph.edges[0].evidence[0], text: digest },
		]);
		expect((await readFile(database)).includes(rawAnchor)).toBe(false);
		expect(loaded.workspace.flowGraph.nodes[0].references?.[0].text).toBe(rawAnchor);
		expect(workspace).toMatchObject({
			records: legacy.records,
			snapshots: legacy.snapshots,
			focus: legacy.focus,
			surveyFingerprints: legacy.surveyFingerprints,
		});
		expect([...completedStagesForScope(workspace, "root")]).toEqual(["S1"]);

		const draft = structuredClone(workspace);
		draft.records.scopes[0].title = "Current notebook scope";
		await store.save(captureWorkspaceSnapshot(draft, "root", "S2", date), migrated.token);
		const updated = (await store.load())!;
		const archive = exportThreatModelMarkdown(updated.workspace, { snapshotId: checkpoint.id });
		expect(archive).toBe(exportThreatModelMarkdown(legacy, { snapshotId: checkpoint.id }));
		expect(archive).not.toContain(rawAnchor);
		expect(archive).not.toContain("Current notebook scope");
		expect(exportThreatModelMarkdown(updated.workspace)).toContain("Current notebook scope");
		expect(await readFile(backup)).toEqual(original);
		expect(JSON.parse(await readFile(marker, "utf8"))).toEqual(pointer);
	});

	it("never clobbers an existing conflicting legacy backup", async () => {
		const legacy = `${JSON.stringify(fixture(), null, 2)}\n`;
		const unrelatedBackup = "Different archived bytes\n";
		await writeFile(marker, legacy, { mode: 0o600 });
		await writeFile(backup, unrelatedBackup, { mode: 0o600 });
		const loaded = (await store.load())!;
		await expect(store.save(loaded.workspace, loaded.token)).rejects.toThrow(/backup does not match/);
		expect(await readFile(marker, "utf8")).toBe(legacy);
		expect(await readFile(backup, "utf8")).toBe(unrelatedBackup);
		expect(await store.load()).toEqual(loaded);
		expect((await readdir(directory)).sort()).toEqual(["notebook.workspace.json", "notebook.workspace.legacy.json"]);
	});

	it("retries interrupted migration only from an unpublished matching marker", async () => {
		const original = `${JSON.stringify(fixture(), null, 2)}\n`;
		await writeFile(marker, original, { mode: 0o600 });
		const legacy = (await store.load())!;
		await store.save(legacy.workspace, legacy.token);
		const published = await readFile(marker);
		const pending = join(directory, "notebook.workspace.pending");
		// Recreate the on-disk state after the DB rename but before marker publication.
		await rename(marker, pending);
		await writeFile(marker, original, { mode: 0o600 });
		expect(await store.load()).toEqual(legacy);
		await rm(pending);
		await expect(store.save(legacy.workspace, legacy.token)).rejects.toThrow(/publication is inconsistent/);
		expect(await readFile(marker, "utf8")).toBe(original);
		await writeFile(pending, published, { mode: 0o600 });
		const retried = await store.save(legacy.workspace, legacy.token);
		expect(await store.load()).toEqual(retried);
		expect(await readFile(marker)).toEqual(published);
		expect(await readFile(backup, "utf8")).toBe(original);
		await expect(stat(pending)).rejects.toMatchObject({ code: "ENOENT" });
	});

	it("uses v2 incremental-vacuum schema without graph_memberships and rejects corrupt payloads", async () => {
		const saved = await store.save(fixture(), null);
		const db = new Sqlite!(database);
		try {
			expect(db.prepare("PRAGMA user_version").get()?.user_version).toBe(2);
			expect(db.prepare("PRAGMA auto_vacuum").get()?.auto_vacuum).toBe(2);
			const memberships = db
				.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'graph_memberships'")
				.get();
			expect(memberships).toBeUndefined();
			expect(saved.workspace.records.scopes[1].flowNodeIds).toEqual([]);
			expect(await store.load()).toEqual(saved);
			db.prepare("UPDATE workspace_state SET payload_digest = ? WHERE id = 1").run("0".repeat(64));
		} finally {
			db.close();
		}
		await expect(store.load()).rejects.toThrow("Invalid workspace storage payload.");
	});

	it("migrates v1 SQLite databases to v2 by dropping graph_memberships", async () => {
		const saved = await store.save(fixture(), null);
		const payload = encodeWorkspacePayload(saved.workspace);
		const legacyDigest = legacyPayloadMetrics(saved.token, payload).digest;
		const db = new Sqlite!(database);
		try {
			db.exec(`
				CREATE TABLE graph_memberships (
					kind INTEGER NOT NULL,
					ordinal INTEGER NOT NULL,
					reference_ordinal INTEGER NOT NULL,
					graph_id TEXT NOT NULL,
					PRIMARY KEY (kind, ordinal, reference_ordinal)
				) STRICT;
				PRAGMA user_version = 1;
			`);
			db.prepare("UPDATE workspace_state SET payload_digest = ? WHERE id = 1").run(legacyDigest);
		} finally {
			db.close();
		}

		expect(await store.load()).toEqual(saved);
		const next = captureWorkspaceSnapshot(saved.workspace, "root", "S1", date);
		const migrated = await store.save(next, saved.token);
		const migratedDb = new Sqlite!(database, { readOnly: true });
		try {
			expect(migratedDb.prepare("PRAGMA user_version").get()?.user_version).toBe(2);
			const memberships = migratedDb
				.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'graph_memberships'")
				.get();
			expect(memberships).toBeUndefined();
		} finally {
			migratedDb.close();
		}
		expect(await store.load()).toEqual(migrated);
	});

	it("uses LIS RFC 6902 diffing to skip unchanged middle rows across snapshot checkpoints", () => {
		const base = fixture();
		base.records.objectives = Array.from({ length: 8 }, (_, index) => ({
			id: `obj-${index}`,
			title: `Objective ${index}`,
			description: `Description ${index}`,
			evidenceIds: [],
		}));
		const first = captureWorkspaceSnapshot(base, "root", "S1", date);
		const next = structuredClone(first);
		next.records.objectives.unshift({
			id: "obj-head",
			title: "Head objective",
			description: "Inserted at head",
			evidenceIds: [],
		});
		next.records.objectives.push({
			id: "obj-tail",
			title: "Tail objective",
			description: "Appended at tail",
			evidenceIds: [],
		});
		const second = captureWorkspaceSnapshot(next, "root", "S2", date);

		const payload = encodeWorkspacePayload(second);
		const secondCheckpoint = JSON.parse(payload.checkpoints[1]) as {
			patch?: Array<{ op: string; path: string; value?: { id: string } }>;
		};
		expect(secondCheckpoint.patch).toEqual([
			{ op: "add", path: "/objectives/0", value: expect.objectContaining({ id: "obj-head" }) },
			{ op: "add", path: "/objectives/9", value: expect.objectContaining({ id: "obj-tail" }) },
		]);
		expect(decodeWorkspacePayload(payload)).toEqual(second);
	});

	it("performs focus-only header fast saves with valid payload_digest and enforces CAS", async () => {
		const first = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
		const focused = structuredClone(first.workspace);
		focused.focus = { scopeId: "root", stage: "S1", snapshotId: focused.snapshots[0].id };
		const fastSaved = await store.save(focused, first.token);
		expect(fastSaved.token).not.toBe(first.token);
		expect(await store.load()).toEqual(fastSaved);

		const { id } = JSON.parse(await readFile(marker, "utf8")) as { id: string };
		const body = workspacePayloadBodyMetrics(encodeWorkspacePayload(fastSaved.workspace));
		const nextFocus = structuredClone(fastSaved.workspace);
		nextFocus.focus = { scopeId: "unassigned", stage: "S2" };
		const nextHeader = encodeWorkspaceHeader(nextFocus);
		const nextToken = "d".repeat(64);
		const nextDigest = workspacePayloadDigest(nextToken, nextHeader, body.digest);
		expect(() => updateWorkspaceSqliteHeader(database, id, nextToken, nextDigest, nextHeader, first.token)).toThrow(
			"Workspace changed since it was loaded.",
		);
		expect(await store.load()).toEqual(fastSaved);

		updateWorkspaceSqliteHeader(database, id, nextToken, nextDigest, nextHeader, fastSaved.token);
		const reloaded = (await store.load())!;
		expect(reloaded.token).toBe(nextToken);
		expect(reloaded.workspace.focus).toEqual({ scopeId: "unassigned", stage: "S2" });
		const db = new Sqlite!(database, { readOnly: true });
		try {
			const row = db.prepare("SELECT payload_digest FROM workspace_state WHERE id = 1").get();
			expect(row?.payload_digest).toBe(nextDigest);
		} finally {
			db.close();
		}
	});

	it("reports a committed save as saved when the post-commit vacuum fails", async () => {
		const sqlite = process.getBuiltinModule("node:sqlite");
		let vacuums = 0;
		class BusyVacuum extends sqlite.DatabaseSync {
			override exec(sql: string): void {
				if (sql === "PRAGMA incremental_vacuum") {
					vacuums++;
					throw new Error("database is locked");
				}
				super.exec(sql);
			}
		}
		const getBuiltinModule = process.getBuiltinModule.bind(process);
		vi.spyOn(process, "getBuiltinModule").mockImplementation((name) =>
			name === "node:sqlite" ? { ...sqlite, DatabaseSync: BusyVacuum } : getBuiltinModule(name),
		);
		const first = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
		const second = await store.save(captureWorkspaceSnapshot(first.workspace, "root", "S2", date), first.token);
		const focused = structuredClone(second.workspace);
		focused.focus = { scopeId: "root", stage: "S2" };
		const fastSaved = await store.save(focused, second.token);
		expect(vacuums).toBe(3);
		expect(await store.load()).toEqual(fastSaved);
		expect(fastSaved.workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S2"]);
	});

	it("leaves the winning CAS revision intact after a failed SQL write and permits a retry", async () => {
		const first = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
		const stale = new WorkspaceStore(directory, "notebook");
		const staleRead = (await stale.load())!;
		const second = await store.save(captureWorkspaceSnapshot(first.workspace, "root", "S2", date), first.token);
		const draft = captureWorkspaceSnapshot(second.workspace, "root", "S3", date);
		const changedMessage = "Workspace changed since it was loaded.";
		await expect(stale.save(staleRead.workspace, staleRead.token)).rejects.toThrow(changedMessage);
		const { id } = JSON.parse(await readFile(marker, "utf8")) as { id: string };
		const payload = encodeWorkspacePayload(draft);
		const invalid = structuredClone(payload);
		const scopes = invalid.records.find((rows) => rows.includes(JSON.stringify(draft.records.scopes[0])))!;
		scopes.push(scopes[0]); // A duplicate model ID fails after the transaction has already cleared old rows.
		const token = "c".repeat(64);
		expect(() => saveWorkspaceSqlite(database, id, token, payload, first.token)).toThrow(changedMessage);
		expect(() => saveWorkspaceSqlite(database, id, token, invalid, second.token)).toThrow(/UNIQUE constraint failed/);
		expect(await store.load()).toEqual(second);
		expect((await readdir(directory)).sort()).toEqual(["notebook.workspace.json", "notebook.workspace.sqlite"]);
		const retried = await store.save(draft, second.token);
		expect(await store.load()).toEqual(retried);
		expect(retried.workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S2", "S3"]);
	});

	it("never falls back after publication when SQLite is unavailable, missing, or corrupt", async () => {
		const legacy = `${JSON.stringify(fixture())}\n`;
		await writeFile(marker, legacy, { mode: 0o600 });
		const first = (await store.load())!;
		const migrated = await store.save(first.workspace, first.token);
		const pointer = await readFile(marker);
		const withoutSqlite = disableSqlite();
		await expect(store.load()).rejects.toThrow(/uses SQLite.*unavailable/);
		await expect(store.save(migrated.workspace, migrated.token)).rejects.toThrow(/uses SQLite.*unavailable/);
		withoutSqlite.mockRestore();
		if (process.getuid) {
			await chmod(database, 0o644);
			await expect(store.load()).rejects.toThrow(/Invalid workspace SQLite storage file/);
			await chmod(database, 0o600);
		}
		await rm(database);
		await expect(store.load()).rejects.toThrow(/SQLite storage file is missing/);
		await writeFile(database, Buffer.alloc(4096, 1), { mode: 0o600 });
		await expect(store.load()).rejects.toThrow(/not a database/i);
		expect(await readFile(marker)).toEqual(pointer);
		expect(await readFile(backup, "utf8")).toBe(legacy);
	});
});

it("uses the JSON fallback when the runtime throws for the SQLite builtin", async () => {
	const getBuiltinModule = process.getBuiltinModule.bind(process);
	vi.spyOn(process, "getBuiltinModule").mockImplementation((name) => {
		if (name === "node:sqlite") throw new Error("No such built-in module: node:sqlite");
		return getBuiltinModule(name);
	});
	expect(workspaceSqliteBuiltin()).toBeUndefined();
	const saved = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
	expect(JSON.parse(await readFile(marker, "utf8"))).toMatchObject({ format: "pi-threat-model-json-patch-v1" });
	expect(await store.load()).toEqual(saved);
	expect(await readdir(directory)).toEqual(["notebook.workspace.json"]);
});

it("replays compact JSON checkpoints when SQLite is missing and keeps that file authoritative", async () => {
	const withoutSqlite = disableSqlite();
	const first = await store.save(captureWorkspaceSnapshot(fixture(), "root", "S1", date), null);
	const next = structuredClone(first.workspace);
	next.records.scopes[0].title = "Reviewed notebook";
	const second = await store.save(captureWorkspaceSnapshot(next, "root", "S2", date), first.token);
	const stored: unknown = JSON.parse(await readFile(marker, "utf8"));
	expect(stored).toMatchObject({
		format: "pi-threat-model-json-patch-v1",
		payload: { checkpoints: [expect.stringContaining('"full"'), expect.stringContaining('"patch"')] },
	});
	expect(JSON.stringify(stored)).not.toContain(rawAnchor);
	expect(await store.load()).toEqual(second);
	withoutSqlite.mockRestore();
	const third = await store.save(captureWorkspaceSnapshot(second.workspace, "root", "S3", date), second.token);
	const reloaded = (await new WorkspaceStore(directory, "notebook").load())!;
	expect(reloaded).toEqual(third);
	expect(reloaded.workspace.snapshots.map(({ records }) => records.scopes[0].title)).toEqual([
		"Notebook",
		"Reviewed notebook",
		"Reviewed notebook",
	]);
	expect(await readdir(directory)).toEqual(["notebook.workspace.json"]);
});
