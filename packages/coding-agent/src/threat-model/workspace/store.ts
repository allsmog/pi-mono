import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import type { FlowGraph } from "../../flow/types.ts";
import type { ThreatModelWorkspace } from "../workspace.ts";
import { assertAppendOnly, assertValidWorkspace } from "./validation.ts";

const maxModelBytes = 16 * 1024 * 1024;
const applicationId = 0x5049544d;
const schemaVersion = 1;
// SQLite's busy handler waits this long for another Pi process to finish its write transaction.
const busyTimeoutMs = 1000;
const changedMessage = "Workspace changed since it was loaded.";
const lockedMessage = "Workspace store is locked.";
const schema = `
	CREATE TABLE workspace (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		token TEXT NOT NULL,
		model TEXT NOT NULL,
		focus TEXT
	) STRICT;
	CREATE TABLE stage_completions (
		ordinal INTEGER PRIMARY KEY,
		scope_id TEXT NOT NULL,
		stage TEXT NOT NULL,
		completed_at TEXT NOT NULL,
		inputs_hash TEXT,
		models TEXT,
		pi_version TEXT
	) STRICT;
	PRAGMA application_id = ${applicationId};
	PRAGMA user_version = ${schemaVersion};
`;

export const workspaceCapacityMessage =
	"The workspace model exceeds 16 MiB. Existing data was not changed. Export the saved work for reference and continue in a smaller workspace.";

export interface StoredWorkspace {
	workspace: ThreatModelWorkspace;
	/** Opaque compare-and-swap token, not a record-level evidence digest. */
	token: string;
}

interface StoredRow extends StoredWorkspace {
	model: string;
}

/**
 * One SQLite database per workspace. SQLite's file locks serialize writers across Pi processes; the token
 * makes each save a compare-and-swap. Stage completions are an append-only table, so a save inserts only new receipts.
 * The host must supply a stable private directory outside the surveyed checkout and a host-selected key.
 */
export class WorkspaceStore {
	readonly #directory: string;
	readonly #path: string;

	constructor(directory: string, workspaceKey: string) {
		if (!isAbsolute(directory) || directory !== resolve(directory))
			throw new Error("Invalid workspace storage root.");
		if (
			!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(workspaceKey) ||
			/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(workspaceKey)
		) {
			throw new Error("Invalid workspace storage key.");
		}
		this.#directory = directory;
		this.#path = join(directory, `${workspaceKey}.workspace.sqlite`);
	}

	async load(): Promise<StoredWorkspace | undefined> {
		await this.#checkDirectory();
		if (!(await this.#checkFile())) return undefined;
		return withDatabase(this.#path, (db) => {
			db.exec("BEGIN");
			const current = readWorkspace(db);
			return current && { workspace: current.workspace, token: current.token };
		});
	}

	/** A null token creates a new document; a loaded token is required to update an existing document. */
	async save(workspace: ThreatModelWorkspace, expectedToken: string | null): Promise<StoredWorkspace> {
		// Validate the persisted JSON form so optional undefined fields don't change history identity.
		const proposed: unknown = JSON.parse(JSON.stringify(workspace));
		assertValidWorkspace(proposed);
		const next = withoutGraphExcerpts(proposed);
		const { completions, focus, ...model } = next;
		const modelJson = JSON.stringify(model);
		if (Buffer.byteLength(modelJson) > maxModelBytes) throw new Error(workspaceCapacityMessage);
		await this.#checkDirectory();
		if (!(await this.#checkFile())) {
			// Create the file privately before SQLite opens it; SQLite gives its journal the same mode.
			const file = await open(
				this.#path,
				constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
				0o600,
			).catch((error: NodeJS.ErrnoException) => {
				if (error.code !== "EEXIST") throw error;
			});
			await file?.close();
			await this.#checkFile();
		}
		return withDatabase(this.#path, (db) => {
			db.exec("BEGIN IMMEDIATE");
			if (!hasSchema(db)) db.exec(schema);
			const current = readWorkspace(db);
			if ((current?.token ?? null) !== expectedToken) throw new Error(changedMessage);
			if (current) assertAppendOnly(current.workspace, next);
			const token = randomUUID();
			const focusJson = focus ? JSON.stringify(focus) : null;
			if (!current) {
				db.prepare("INSERT INTO workspace (id, token, model, focus) VALUES (1, ?, ?, ?)").run(
					token,
					modelJson,
					focusJson,
				);
			} else if (current.model === modelJson) {
				// Focus-only and completion-only saves leave the model row alone.
				db.prepare("UPDATE workspace SET token = ?, focus = ? WHERE id = 1").run(token, focusJson);
			} else {
				db.prepare("UPDATE workspace SET token = ?, model = ?, focus = ? WHERE id = 1").run(
					token,
					modelJson,
					focusJson,
				);
			}
			const insert = db.prepare(
				"INSERT INTO stage_completions (ordinal, scope_id, stage, completed_at, inputs_hash, models, pi_version) VALUES (?, ?, ?, ?, ?, ?, ?)",
			);
			const known = current?.workspace.completions.length ?? 0;
			for (const [ordinal, completion] of completions.entries()) {
				if (ordinal < known) continue;
				const { scopeId, stage, completedAt, inputsHash, models, piVersion } = completion;
				insert.run(
					ordinal,
					scopeId,
					stage,
					completedAt,
					inputsHash ?? null,
					models ? JSON.stringify(models) : null,
					piVersion ?? null,
				);
			}
			db.exec("COMMIT");
			return { workspace: next, token };
		});
	}

	/** Return whether the database file exists; reject links and files other users can read or replace. */
	async #checkFile(): Promise<boolean> {
		const entry = await lstat(this.#path, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
			if (error.code !== "ENOENT") throw error;
		});
		if (!entry) return false;
		const uid = process.getuid?.();
		if (
			!entry.isFile() ||
			entry.nlink !== 1n ||
			(uid !== undefined && (entry.uid !== BigInt(uid) || (entry.mode & 0o077n) !== 0n))
		) {
			throw new Error("Invalid workspace storage file.");
		}
		return true;
	}

	async #checkDirectory(): Promise<void> {
		const directory = await lstat(this.#directory, { bigint: true });
		const uid = process.getuid?.();
		if (
			!directory.isDirectory() ||
			(await realpath(this.#directory)) !== this.#directory ||
			(uid !== undefined && (directory.uid !== BigInt(uid) || (directory.mode & 0o077n) !== 0n))
		) {
			throw new Error("Workspace storage root must be a stable, private directory.");
		}
	}
}

/** Run one synchronous unit of work; closing the connection rolls back an uncommitted transaction. */
function withDatabase<T>(path: string, work: (db: DatabaseSync) => T): T {
	const db = new (sqliteDatabase())(path, { timeout: busyTimeoutMs, allowExtension: false });
	try {
		db.exec("PRAGMA trusted_schema = OFF");
		return work(db);
	} catch (error) {
		// SQLITE_BUSY and SQLITE_LOCKED, including extended codes: another process holds the write lock.
		if (error instanceof Error && "errcode" in error && typeof error.errcode === "number") {
			if ((error.errcode & 0xff) === 5 || (error.errcode & 0xff) === 6) throw new Error(lockedMessage);
		}
		throw error;
	} finally {
		db.close();
	}
}

/** Load node:sqlite on first use, so importing the package neither fails nor warns on runtimes without it. */
function sqliteDatabase(): typeof DatabaseSync {
	let database: typeof DatabaseSync | undefined;
	try {
		database = process.getBuiltinModule("node:sqlite")?.DatabaseSync;
	} catch {
		// Some runtimes throw for an unknown builtin instead of returning undefined.
	}
	if (!database) throw new Error("Threat-model storage needs SQLite, which is unavailable in this runtime.");
	return database;
}

function hasSchema(db: DatabaseSync): boolean {
	const id = db.prepare("PRAGMA application_id").get()?.application_id;
	const version = db.prepare("PRAGMA user_version").get()?.user_version;
	if (id === applicationId && version === schemaVersion) return true;
	// A file created by a save that has not committed its schema yet holds no workspace.
	if (id === 0 && version === 0 && !db.prepare("SELECT 1 FROM sqlite_master").get()) return false;
	throw new Error("Unsupported workspace SQLite schema.");
}

function readWorkspace(db: DatabaseSync): StoredRow | undefined {
	if (!hasSchema(db)) return undefined;
	const row = db.prepare("SELECT token, model, focus FROM workspace WHERE id = 1").get();
	if (!row) return undefined;
	const token = text(row.token);
	const model = text(row.model);
	const completions = db
		.prepare(
			"SELECT scope_id, stage, completed_at, inputs_hash, models, pi_version FROM stage_completions ORDER BY ordinal",
		)
		.all()
		.map((completion) => ({
			scopeId: completion.scope_id,
			stage: completion.stage,
			completedAt: completion.completed_at,
			...(completion.inputs_hash !== null && { inputsHash: completion.inputs_hash }),
			...(completion.models !== null && { models: JSON.parse(text(completion.models)) }),
			...(completion.pi_version !== null && { piVersion: completion.pi_version }),
		}));
	const workspace: unknown = {
		...JSON.parse(model),
		completions,
		...(row.focus !== null && { focus: JSON.parse(text(row.focus)) }),
	};
	// The database is a trust boundary: another process or an edited file may hold any shape.
	assertValidWorkspace(workspace);
	return { workspace, token, model };
}

function text(value: SQLOutputValue | undefined): string {
	if (typeof value !== "string") throw new Error("Invalid workspace storage payload.");
	return value;
}

const anchorDigestPattern = /^Static anchor digest: [a-f0-9]{64}$/;

function stripFlowGraphExcerpts(graph: FlowGraph): FlowGraph {
	// Keep existing anchor digests and replace only raw reference text before storage.
	const reference = <T extends { text: string }>(value: T): T =>
		anchorDigestPattern.test(value.text)
			? value
			: { ...value, text: `Static anchor digest: ${createHash("sha256").update(value.text).digest("hex")}` };
	let changed = false;
	const nodes = graph.nodes.map((node) => {
		if (!node.references?.length) return node;
		let nodeChanged = false;
		const references = node.references.map((item) => {
			const next = reference(item);
			if (next !== item) nodeChanged = true;
			return next;
		});
		if (!nodeChanged) return node;
		changed = true;
		return { ...node, references };
	});
	const edges = graph.edges.map((edge) => {
		if (!edge.evidence.length) return edge;
		let edgeChanged = false;
		const evidence = edge.evidence.map((item) => {
			const next = reference(item);
			if (next !== item) edgeChanged = true;
			return next;
		});
		if (!edgeChanged) return edge;
		changed = true;
		return { ...edge, evidence };
	});
	return changed ? { ...graph, nodes, edges } : graph;
}

/** Replace raw source anchor excerpts in a workspace or FlowGraph with deterministic static anchor digests. */
export function withoutGraphExcerpts(workspace: ThreatModelWorkspace): ThreatModelWorkspace;
export function withoutGraphExcerpts(graph: FlowGraph): FlowGraph;
export function withoutGraphExcerpts(input: ThreatModelWorkspace | FlowGraph): ThreatModelWorkspace | FlowGraph {
	if ("flowGraph" in input) {
		const flowGraph = stripFlowGraphExcerpts(input.flowGraph);
		return flowGraph === input.flowGraph ? input : { ...input, flowGraph };
	}
	return stripFlowGraphExcerpts(input);
}
