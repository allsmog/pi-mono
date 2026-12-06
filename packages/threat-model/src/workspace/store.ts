import { createHash, randomUUID } from "node:crypto";
import { type BigIntStats, constants } from "node:fs";
import { lstat, mkdir, open, readdir, readlink, realpath, rename, rmdir, unlink, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { setTimeout } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import { Compile } from "typebox/compile";
import type { FlowGraph } from "../flow-graph.ts";
import type { ModelRecordRef } from "../review.ts";
import { indexFlowGraph } from "../scope/flow-adapter.ts";
import {
	type ModelRecords,
	type ScopeSnapshot,
	type StageId,
	type ThreatModelWorkspace,
	ThreatModelWorkspaceSchema,
} from "../workspace.ts";
import {
	decodeWorkspacePayload,
	encodeWorkspaceHeader,
	encodeWorkspacePayload,
	inspectWorkspaceSqlite,
	isWorkspaceDigest,
	isWorkspacePayload,
	legacyPayloadMetrics,
	loadWorkspaceSqlite,
	maxWorkspaceBytes as maxBytes,
	maxWorkspaceSnapshots as maxSnapshots,
	saveWorkspaceSqlite,
	updateWorkspaceSqliteHeader,
	type WorkspacePayload,
	workspaceDigest,
	workspacePayloadBytes,
	workspacePayloadDigest,
	workspaceSqliteBuiltin,
} from "./sqlite-store.ts";

const maxScopes = 1024;
const sqliteMarker = "pi-threat-model-sqlite-v1";
const fallbackMarker = "pi-threat-model-json-patch-v1";
const changedMessage = "Workspace changed since it was loaded.";
// SQLITE_READONLY_ROLLBACK, not generic READONLY or a corruption code.
const sqliteReadonlyRollback = 776;
const lockTimeoutMs = 2000;
const lockRetrySliceMs = 25;
const workspaceValidator = Compile(ThreatModelWorkspaceSchema);
const activeStoreLocks = new Map<string, Promise<void>>();
const legacyOrphanTempPattern = /^\.workspace-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.(?:sqlite\.)?tmp$/;

type WorkspaceDocument =
	| { kind: "legacy"; bytes: Buffer; saved: StoredWorkspace }
	| { kind: "fallback"; saved: StoredWorkspace }
	| {
			kind: "sqlite";
			id: string;
			version: 1 | 2;
			bodyDigest?: string;
			bodyBytes?: number;
			saved: StoredWorkspace;
	  };
const lockOwnerPattern =
	/^owner-([a-f0-9]{64})-([1-9]\d{0,9})-([1-9]\d{0,15})-([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/;

export const legacyWorkspaceLockMessage =
	"Workspace has an ownerless lock. Close all Pi processes using this workspace before checking or removing the old lock.";

export const workspaceCapacityMessage =
	"The workspace cannot fit within 64 snapshots and 16 MiB while keeping required history. Existing data was not changed. Export the saved work for reference and continue in a smaller workspace.";

interface WorkspaceLockOwner {
	name: string;
	identity: BigIntStats;
}

export interface StoredWorkspace {
	workspace: ThreatModelWorkspace;
	/** Opaque compare-and-swap token, not a record-level evidence digest. */
	token: string;
}

export const confirmedEditEvidenceSummary = "A reviewer confirmed this model edit; this is not source verification.";

/** Recognize edit audit records in a trusted store; this does not authenticate imported history. */
export function listRecordedWorkspaceOverrides(workspace: ThreatModelWorkspace): ModelRecordRef[] {
	return recordedOverrides(workspace.records, workspace.records.decisions).map(({ target }) => ({ ...target }));
}

export const recordCollections = {
	objective: "objectives",
	scope: "scopes",
	"trust-zone": "trustZones",
	"data-flow": "dataFlows",
	scenario: "scenarios",
	"control-observation": "controlObservations",
	"impact-assessment": "impactAssessments",
	"mitigation-priority": "mitigationPriorities",
	evidence: "evidence",
} as const satisfies Record<ModelRecordRef["kind"], keyof ModelRecords>;

/** The host must supply a stable private directory outside the surveyed checkout and a host-selected key. */
export class WorkspaceStore {
	readonly #directory: string;
	readonly #key: string;
	readonly #path: string;
	readonly #lock: string;
	readonly #sqlite: string;
	readonly #backup: string;
	readonly #pending: string;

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
		this.#key = workspaceKey;
		this.#path = join(directory, `${workspaceKey}.workspace.json`);
		this.#lock = join(directory, `${workspaceKey}.workspace.lock`);
		this.#sqlite = join(directory, `${workspaceKey}.workspace.sqlite`);
		this.#backup = join(directory, `${workspaceKey}.workspace.legacy.json`);
		this.#pending = join(directory, `${workspaceKey}.workspace.pending`);
	}

	async load(): Promise<StoredWorkspace | undefined> {
		const directory = await this.#checkDirectory();
		try {
			const loaded = await this.#read();
			await this.#checkDirectory(directory);
			return loaded?.saved;
		} catch (error) {
			// SQLite only requests a write handle when a hot rollback journal needs recovery.
			if (!(error instanceof Error) || !("errcode" in error) || error.errcode !== sqliteReadonlyRollback)
				throw error;
			return withStoreMutex(this.#lock, async () => {
				const lock = await this.#acquireLock(directory);
				try {
					await this.#checkDirectory(directory);
					const recovered = await this.#read("recover");
					await this.#checkDirectory(directory);
					return recovered?.saved;
				} finally {
					await this.#releaseLock(directory, lock);
				}
			});
		}
	}

	/** A null token creates a new document; a loaded token is required to update an existing document. */
	async save(workspace: ThreatModelWorkspace, expectedToken: string | null): Promise<StoredWorkspace> {
		// Compare and validate the persisted JSON form once so optional undefined fields don't change history identity.
		const serialized = JSON.stringify(workspace);
		if (serialized === undefined) throw new Error("Invalid threat-model workspace shape.");
		const proposed: unknown = JSON.parse(serialized);
		validateWorkspace(proposed);
		const directory = await this.#checkDirectory();
		return withStoreMutex(this.#lock, async () => {
			const lock = await this.#acquireLock(directory);
			try {
				await this.#checkDirectory(directory);
				const current = await this.#read("recover", expectedToken);
				if ((current?.saved.token ?? null) !== expectedToken) throw new Error(changedMessage);
				const stripped = withoutGraphExcerpts(proposed);
				if (
					current?.kind === "sqlite" &&
					current.version === 2 &&
					current.bodyDigest !== undefined &&
					current.bodyBytes !== undefined &&
					isFocusOnlyChange(current.saved.workspace, stripped)
				) {
					const header = encodeWorkspaceHeader(stripped);
					if (Buffer.byteLength(header) + current.bodyBytes > maxBytes) {
						throw new Error(workspaceCapacityMessage);
					}
					const nextToken = workspaceDigest(randomUUID());
					const payloadDigest = workspacePayloadDigest(nextToken, header, current.bodyDigest);
					await this.#checkDirectory(directory);
					await this.#assertLockOwner(lock);
					updateWorkspaceSqliteHeader(
						this.#sqlite,
						current.id,
						nextToken,
						payloadDigest,
						header,
						current.saved.token,
					);
					return { workspace: stripped, token: nextToken };
				}
				// Only the store may remove snapshots, after checking the original history under the lock.
				if (current) assertAppendOnly(current.saved.workspace, proposed);
				const useFallback =
					current?.kind === "fallback" || (current?.kind !== "sqlite" && !workspaceSqliteBuiltin());
				const { workspace: persisted, payload } = serializeWorkspace(stripped, useFallback);
				const saved: StoredWorkspace = { workspace: persisted, token: workspaceDigest(randomUUID()) };
				if (current?.kind === "sqlite") {
					await this.#checkDirectory(directory);
					await this.#assertLockOwner(lock);
					saveWorkspaceSqlite(this.#sqlite, current.id, saved.token, payload, current.saved.token);
				} else if (useFallback) {
					// Once published, the fallback remains the only writer even on SQLite-capable runtimes.
					if (inspectWorkspaceSqlite(this.#sqlite).file)
						throw new Error("Workspace SQLite publication is incomplete.");
					if (current?.kind === "legacy") await this.#preserveLegacy(current.bytes, directory, lock);
					const bytes = Buffer.from(
						JSON.stringify({
							format: fallbackMarker,
							token: saved.token,
							digest: legacyPayloadMetrics(saved.token, payload).digest,
							payload,
						}),
					);
					if (bytes.length > maxBytes) throw new Error(workspaceCapacityMessage);
					await this.#publishBytes(this.#path, bytes, directory, lock);
				} else {
					await this.#publishSqlite(current, payload, saved, directory, lock);
				}
				return saved;
			} finally {
				await this.#releaseLock(directory, lock);
			}
		});
	}

	async #releaseLock(directory: BigIntStats, lock: WorkspaceLockOwner): Promise<void> {
		await this.#checkDirectory(directory);
		await this.#assertLockOwner(lock);
		await unlink(join(this.#lock, lock.name)).catch(ignoreMissing);
		await this.#removeEmptyLock();
	}

	async #publishSqlite(
		current: Extract<WorkspaceDocument, { kind: "legacy" }> | undefined,
		payload: WorkspacePayload,
		saved: StoredWorkspace,
		directory: BigIntStats,
		lock: WorkspaceLockOwner,
	): Promise<void> {
		const { file, journal } = inspectWorkspaceSqlite(this.#sqlite);
		const pending = await this.#readPending();
		if (journal || (file && !pending)) throw new Error("Workspace SQLite publication is inconsistent.");
		if (file && pending) loadWorkspaceSqlite(this.#sqlite, pending);
		if (current) await this.#preserveLegacy(current.bytes, directory, lock);
		const id = pending ?? workspaceDigest(randomUUID());
		const path = join(this.#directory, `.workspace-${this.#key}-${randomUUID()}.sqlite.tmp`);
		await (await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600)).close();
		try {
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			saveWorkspaceSqlite(path, id, saved.token, payload, null);
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			if (!pending) {
				await this.#publishBytes(
					this.#pending,
					Buffer.from(JSON.stringify({ format: sqliteMarker, id })),
					directory,
					lock,
					"create",
				);
			}
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			await rename(path, this.#sqlite);
			await this.#syncDirectory(directory);
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			// The unpublished marker is consumed by this rename. On retry the same ID can be reused safely.
			await rename(this.#pending, this.#path);
			await this.#syncDirectory(directory);
		} finally {
			const ok = await this.#checkDirectory(directory).then(
				() => true,
				() => false,
			);
			if (ok) await unlink(path).catch(ignoreMissing);
		}
	}

	async #preserveLegacy(bytes: Buffer, directory: BigIntStats, lock: WorkspaceLockOwner): Promise<void> {
		const existing = await this.#readFile(this.#backup);
		// The same lock excludes other old or new writers. A conflicting backup is never replaced.
		if (!existing) await this.#publishBytes(this.#backup, bytes, directory, lock, "create");
		if (!(existing ?? (await this.#readFile(this.#backup)))?.equals(bytes)) {
			throw new Error("Workspace legacy backup does not match the original bytes.");
		}
	}

	async #publishBytes(
		path: string,
		bytes: Buffer,
		directory: BigIntStats,
		lock: WorkspaceLockOwner,
		mode?: "create",
	): Promise<void> {
		await this.#checkDirectory(directory);
		const tempPath = join(this.#directory, `.workspace-${this.#key}-${randomUUID()}.tmp`);
		const temp = await open(tempPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
		try {
			try {
				await temp.writeFile(bytes);
				await temp.sync();
			} finally {
				await temp.close();
			}
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			if (mode === "create") {
				// Under the exclusive store lock, verify absence before atomic rename so nlink stays 1n.
				const existing = await lstat(path, { bigint: true }).catch(ignoreMissing);
				if (existing) {
					const error: NodeJS.ErrnoException = new Error("Workspace storage file already exists.");
					error.code = "EEXIST";
					throw error;
				}
			}
			await rename(tempPath, path);
			await this.#syncDirectory(directory);
		} finally {
			const ok = await this.#checkDirectory(directory).then(
				() => true,
				() => false,
			);
			if (ok) await unlink(tempPath).catch(ignoreMissing);
		}
	}

	async #syncDirectory(expected: BigIntStats): Promise<void> {
		await this.#checkDirectory(expected);
		// Windows does not support opening directories to fsync via this Node API.
		if (process.platform === "win32") return;
		const directory = await open(
			this.#directory,
			constants.O_RDONLY | constants.O_DIRECTORY | (constants.O_NOFOLLOW ?? 0),
		);
		try {
			if (!sameFile(expected, await directory.stat({ bigint: true })))
				throw new Error("Workspace storage root changed.");
			await directory.sync();
		} finally {
			await directory.close();
		}
	}

	async #acquireLock(directory: BigIntStats): Promise<WorkspaceLockOwner> {
		// Compare PIDs only in the same host and PID namespace. If identity cannot
		// be established on a platform, fail closed rather than reaping a live writer.
		const namespace = process.platform === "linux" ? await readlink("/proc/self/ns/pid").catch(() => undefined) : "";
		const host =
			namespace === undefined ? undefined : createHash("sha256").update(`${hostname()}\0${namespace}`).digest("hex");
		const nonce = randomUUID();
		const staged = `${this.#lock}-${nonce}.tmp`;
		const name = `owner-${host ?? "0".repeat(64)}-${process.pid}-${Date.now()}-${nonce}`;
		const marker = join(staged, name);
		await mkdir(staged, { mode: 0o700 });
		let acquired = false;
		try {
			// Publish a complete lock atomically. The kernel cannot replace a
			// nonempty lock directory. An empty directory has no writer.
			await writeFile(marker, "", { flag: "wx", mode: 0o600 });
			const identity = await lstat(marker, { bigint: true });
			const deadline = Date.now() + lockTimeoutMs;
			const maxAttempts = 128;
			for (let attempt = 0; attempt < maxAttempts; attempt++) {
				await this.#checkDirectory(directory);
				try {
					await rename(staged, this.#lock);
					acquired = true;
					const lock = { name, identity };
					await this.#sweepOrphanedTemps(directory, lock);
					return lock;
				} catch (error) {
					const code = (error as NodeJS.ErrnoException).code;
					// Propagate permission denials (EACCES/EPERM) instead of mistaking them for lock contention.
					if (code !== "EEXIST" && code !== "ENOTEMPTY" && code !== "ENOTDIR" && code !== "EISDIR") throw error;
					const state = await this.#recoverLock(directory, host);
					const remaining = deadline - Date.now();
					if (remaining <= 0) break;
					if (state === "busy") {
						const slice = Math.max(5, Math.floor(lockRetrySliceMs * (0.5 + Math.random())));
						await setTimeout(Math.min(remaining, slice));
					}
				}
			}
			throw new Error("Workspace store is locked.");
		} finally {
			if (!acquired) {
				const ok = await this.#checkDirectory(directory).then(
					() => true,
					() => false,
				);
				if (ok) {
					await unlink(marker).catch(ignoreMissing);
					await rmdir(staged).catch(ignoreMissing);
				}
			}
		}
	}

	async #sweepOrphanedTemps(directory: BigIntStats, lock: WorkspaceLockOwner): Promise<void> {
		await this.#checkDirectory(directory);
		await this.#assertLockOwner(lock);
		const entries = await readdir(this.#directory).catch(ignoreMissing);
		if (!entries) return;
		const ownLockName = `${this.#key}.workspace.lock`;
		const hasOtherLock = entries.some((entry) => entry.endsWith(".workspace.lock") && entry !== ownLockName);
		const keyPrefix = `.workspace-${this.#key}-`;
		for (const entry of entries) {
			const isOwnKeyTemp = entry.startsWith(keyPrefix) && (entry.endsWith(".tmp") || entry.endsWith(".sqlite.tmp"));
			const isLegacyTemp = !hasOtherLock && legacyOrphanTempPattern.test(entry);
			if (!isOwnKeyTemp && !isLegacyTemp) continue;
			const candidate = join(this.#directory, entry);
			const info = await lstat(candidate, { bigint: true }).catch(ignoreMissing);
			if (!info || !info.isFile() || info.nlink !== 1n || !isPrivate(info)) continue;
			await this.#checkDirectory(directory);
			await this.#assertLockOwner(lock);
			await unlink(candidate).catch(ignoreMissing);
		}
	}

	async #recoverLock(directory: BigIntStats, host: string | undefined): Promise<"recovered" | "busy"> {
		const entry = await lstat(this.#lock, { bigint: true }).catch(ignoreMissing);
		if (!entry) return "recovered";
		if (!isPrivate(entry) || !entry.isDirectory()) {
			if (entry.isFile() && entry.nlink === 1n && entry.size === 0n && isPrivate(entry)) {
				throw new Error(legacyWorkspaceLockMessage);
			}
			throw new Error("Invalid workspace storage lock.");
		}
		const owners = await readdir(this.#lock).catch(ignoreMissing);
		if (!owners) return "recovered";
		if (owners.length > 0) {
			const [name] = owners;
			const match = owners.length === 1 ? lockOwnerPattern.exec(name) : null;
			const pid = Number(match?.[2]);
			if (!match || pid > 0x7fffffff || !Number.isSafeInteger(Number(match[3]))) {
				throw new Error("Invalid workspace storage lock.");
			}
			if (match[1] !== host || !isDeadProcess(pid)) return "busy";
			const path = join(this.#lock, name);
			const marker = await lstat(path, { bigint: true }).catch(ignoreMissing);
			if (marker) {
				if (!marker.isFile() || marker.nlink !== 1n || marker.size !== 0n || !isPrivate(marker)) {
					throw new Error("Invalid workspace storage lock.");
				}
				await this.#checkDirectory(directory);
				const observed = await lstat(path, { bigint: true }).catch(ignoreMissing);
				if (observed && sameFile(marker, observed)) {
					// A competing reaper might remove this marker first. A new writer
					// never publishes this name, so unlink cannot release its lock.
					await unlink(path).catch(ignoreMissing);
				}
			}
		}
		await this.#checkDirectory(directory);
		await this.#removeEmptyLock();
		return "recovered";
	}

	async #assertLockOwner(lock: WorkspaceLockOwner): Promise<void> {
		const marker = await lstat(join(this.#lock, lock.name), { bigint: true }).catch(ignoreMissing);
		if (!marker || !sameFile(lock.identity, marker) || marker.nlink !== 1n || !isPrivate(marker)) {
			throw new Error("Workspace storage lock changed during save.");
		}
	}

	async #removeEmptyLock(): Promise<void> {
		await rmdir(this.#lock).catch((error: NodeJS.ErrnoException) => {
			// The kernel refuses to remove a newly acquired, nonempty directory.
			if (!["ENOENT", "ENOTEMPTY", "EEXIST", "ENOTDIR"].includes(error.code ?? "")) throw error;
		});
	}

	async #checkDirectory(expected?: BigIntStats): Promise<BigIntStats> {
		const directory = await lstat(this.#directory, { bigint: true });
		const uid = process.getuid?.();
		if (
			!directory.isDirectory() ||
			(await realpath(this.#directory)) !== this.#directory ||
			(uid !== undefined && (directory.uid !== BigInt(uid) || (directory.mode & 0o077n) !== 0n)) ||
			(expected && (directory.ino !== expected.ino || directory.dev !== expected.dev))
		) {
			throw new Error("Workspace storage root must be a stable, private directory.");
		}
		return directory;
	}

	async #read(mode?: "recover", expectedToken?: string | null): Promise<WorkspaceDocument | undefined> {
		let bytes = await this.#readFile(this.#path);
		if (!bytes) {
			const { file } = inspectWorkspaceSqlite(this.#sqlite);
			const pending = await this.#readPending();
			if ((file && !pending) || (await this.#readFile(this.#backup))) {
				// The first save may have consumed the pending marker after the initial lookup.
				bytes = await this.#readFile(this.#path);
				if (!bytes) throw new Error("Workspace storage marker is missing.");
			} else {
				return undefined;
			}
		}
		const document = parseStorageJson(bytes);
		const id = sqliteMarkerId(document);
		if (id) {
			const loaded = loadWorkspaceSqlite(this.#sqlite, id, mode === "recover" ? "recover" : undefined);
			if (expectedToken !== undefined && loaded.token !== expectedToken) throw new Error(changedMessage);
			return {
				kind: "sqlite",
				id,
				version: loaded.version,
				bodyDigest: loaded.bodyDigest,
				bodyBytes: loaded.bodyBytes,
				saved: materializeWorkspace(loaded.payload, loaded.token),
			};
		}
		if (typeof document === "object" && document !== null && "format" in document) {
			if (
				document.format === fallbackMarker &&
				Object.keys(document).length === 4 &&
				"digest" in document &&
				"token" in document &&
				isWorkspaceDigest(document.token) &&
				"payload" in document &&
				isWorkspacePayload(document.payload) &&
				!inspectWorkspaceSqlite(this.#sqlite).file
			) {
				if (document.digest !== legacyPayloadMetrics(document.token, document.payload).digest) {
					throw new Error("Invalid workspace storage payload.");
				}
				if (expectedToken !== undefined && document.token !== expectedToken) throw new Error(changedMessage);
				return { kind: "fallback", saved: materializeWorkspace(document.payload, document.token) };
			}
			throw new Error("Invalid workspace storage marker.");
		}
		const token = workspaceDigest(bytes);
		if (expectedToken !== undefined && token !== expectedToken) throw new Error(changedMessage);
		assertValidWorkspace(document);
		return { kind: "legacy", bytes, saved: { workspace: document, token } };
	}

	async #readPending(): Promise<string | undefined> {
		const pending = await this.#readFile(this.#pending);
		if (!pending) return undefined;
		const id = sqliteMarkerId(parseStorageJson(pending));
		if (!id) throw new Error("Invalid unpublished workspace storage marker.");
		return id;
	}

	async #readFile(path: string): Promise<Buffer | undefined> {
		const entry = await lstat(path, { bigint: true }).catch(ignoreMissing);
		if (!entry) return undefined;
		const uid = process.getuid?.();
		if (
			!entry.isFile() ||
			entry.nlink !== 1n ||
			entry.size > BigInt(maxBytes) ||
			(uid !== undefined && (entry.uid !== BigInt(uid) || (entry.mode & 0o077n) !== 0n))
		) {
			throw new Error("Invalid workspace storage file.");
		}
		const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
		try {
			const before = await file.stat({ bigint: true });
			if (!before.isFile() || before.nlink !== 1n || before.dev !== entry.dev || before.ino !== entry.ino) {
				throw new Error("Workspace storage file changed during load.");
			}
			const bytes = Buffer.alloc(Number(entry.size) + 1);
			let offset = 0;
			while (offset < bytes.length) {
				const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
				if (!bytesRead) break;
				offset += bytesRead;
			}
			const after = await file.stat({ bigint: true });
			if (offset !== Number(entry.size) || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) {
				throw new Error("Workspace storage file changed during load.");
			}
			return bytes.subarray(0, offset);
		} finally {
			await file.close();
		}
	}
}

function parseStorageJson(bytes: Buffer): unknown {
	return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

function sqliteMarkerId(document: unknown): string | undefined {
	if (
		typeof document === "object" &&
		document !== null &&
		Object.keys(document).length === 2 &&
		"format" in document &&
		document.format === sqliteMarker &&
		"id" in document &&
		isWorkspaceDigest(document.id)
	) {
		return document.id;
	}
	return undefined;
}

async function withStoreMutex<T>(key: string, work: () => Promise<T>): Promise<T> {
	const previous = activeStoreLocks.get(key) ?? Promise.resolve();
	let release!: () => void;
	const current = new Promise<void>((resolvePromise) => {
		release = resolvePromise;
	});
	const tail = previous.then(() => current);
	activeStoreLocks.set(key, tail);
	await previous;
	try {
		return await work();
	} finally {
		release();
		if (activeStoreLocks.get(key) === tail) activeStoreLocks.delete(key);
	}
}

function isFocusOnlyChange(before: ThreatModelWorkspace, after: ThreatModelWorkspace): boolean {
	return (
		before.version === after.version &&
		before.rootScopeId === after.rootScopeId &&
		isDeepStrictEqual(before.flowGraph, after.flowGraph) &&
		isDeepStrictEqual(before.records, after.records) &&
		isDeepStrictEqual(before.snapshots, after.snapshots) &&
		isDeepStrictEqual(before.completedStages, after.completedStages) &&
		isDeepStrictEqual(before.surveyFingerprints, after.surveyFingerprints)
	);
}

const anchorDigestPattern = /^Static anchor digest: [a-f0-9]{64}$/;

function stripFlowGraphExcerpts(graph: FlowGraph): FlowGraph {
	// Legacy bytes may have raw references; keep their anchors and replace only the text in active storage.
	const reference = <T extends { text: string }>(value: T): T =>
		anchorDigestPattern.test(value.text)
			? value
			: { ...value, text: `Static anchor digest: ${workspaceDigest(value.text)}` };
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

function ignoreMissing(error: NodeJS.ErrnoException): undefined {
	if (error.code !== "ENOENT") throw error;
	return undefined;
}

function isPrivate(entry: BigIntStats): boolean {
	const uid = process.getuid?.();
	return uid === undefined || (entry.uid === BigInt(uid) && (entry.mode & 0o077n) === 0n);
}

function sameFile(first: BigIntStats, second: BigIntStats): boolean {
	return first.dev === second.dev && first.ino === second.ino;
}

function isDeadProcess(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return false;
	} catch (error) {
		// Neither elapsed time, permission denial, nor a reused PID establishes death.
		return (error as NodeJS.ErrnoException).code === "ESRCH";
	}
}

function serializeWorkspace(
	workspace: ThreatModelWorkspace,
	useFallback: boolean,
): { workspace: ThreatModelWorkspace; payload: WorkspacePayload } {
	const fits = (payload: WorkspacePayload) =>
		(useFallback ? legacyPayloadMetrics("", payload).bytes : workspacePayloadBytes(payload)) <= maxBytes - 256;
	if (workspace.snapshots.length <= maxSnapshots) {
		const encoded = encodeWorkspacePayload(workspace);
		if (fits(encoded)) return { workspace, payload: encoded };
	}
	const { snapshots, focus } = workspace;
	const completed = indexCompletedStages(workspace);
	const compacted: ThreatModelWorkspace = {
		...workspace,
		completedStages: [...completed].map(([scopeId, stages]) => ({ scopeId, stages: [...stages] })),
		snapshots: [],
	};
	const latest = new Map<string, ScopeSnapshot>();
	for (const snapshot of snapshots) {
		if (snapshot.kind !== "seed") latest.set(snapshot.scopeId, snapshot);
	}
	const retained = new Set(latest.values());
	const extra: ScopeSnapshot[] = [];
	const seenContests = new Map<string, ModelRecords["contests"][number]>();
	const seenDecisions = new Map<string, ModelRecords["decisions"][number]>();
	const seenEvidence = new Map<string, ModelRecords["evidence"][number]>();
	for (const [index, snapshot] of snapshots.entries()) {
		const { contests, decisions, evidence } = snapshot.records;
		// Compare each collection even if another one has already made the snapshot necessary.
		const newContest = recordsChanged(contests, seenContests);
		const newDecision = recordsChanged(decisions, seenDecisions);
		const newAttribution = recordsChanged(
			evidence.filter(({ provenance }) => provenance.kind === "stakeholder"),
			seenEvidence,
		);
		if (index === 0 || snapshot.id === focus?.snapshotId || newContest || newDecision || newAttribution) {
			retained.add(snapshot);
		}
		if (!retained.has(snapshot)) extra.push(snapshot);
	}
	if (retained.size > maxSnapshots) throw new Error(workspaceCapacityMessage);
	// Prefer the newest optional captures. Re-encode only a bounded number of windows: removing a base can enlarge a delta chain.
	let keep = Math.min(extra.length, maxSnapshots - retained.size);
	for (;;) {
		const optional = new Set(extra.slice(extra.length - keep));
		compacted.snapshots = snapshots.filter((snapshot) => retained.has(snapshot) || optional.has(snapshot));
		const payload = encodeWorkspacePayload(compacted);
		if (fits(payload)) return { workspace: compacted, payload };
		if (keep === 0) throw new Error(workspaceCapacityMessage);
		keep = Math.floor(keep / 2);
	}
}

function recordsChanged<T extends { id: string }>(records: readonly T[], seen: Map<string, T>): boolean {
	let changed = false;
	for (const record of records) {
		if (!isDeepStrictEqual(record, seen.get(record.id))) {
			seen.set(record.id, record);
			changed = true;
		}
	}
	return changed;
}

/** Return completed stages even when their full snapshots have been superseded. */
export function completedStagesForScope(workspace: ThreatModelWorkspace, scopeId: string): ReadonlySet<StageId> {
	return indexCompletedStages(workspace).get(scopeId) ?? new Set();
}

function indexCompletedStages(workspace: ThreatModelWorkspace): Map<string, Set<StageId>> {
	const completed = new Map(workspace.completedStages?.map(({ scopeId, stages }) => [scopeId, new Set(stages)]));
	for (const { scopeId, stage, kind } of workspace.snapshots) {
		if (kind === "seed") continue;
		const stages = completed.get(scopeId) ?? new Set<StageId>();
		stages.add(stage);
		completed.set(scopeId, stages);
	}
	return completed;
}

function materializeWorkspace(payload: unknown, token: string): StoredWorkspace {
	const workspace = decodeWorkspacePayload(payload);
	assertValidWorkspace(workspace);
	return { workspace, token };
}

/** Capture the full connected model record set; scope and stage identify the revision's focus. */
export function captureWorkspaceSnapshot(
	workspace: ThreatModelWorkspace,
	scopeId: string,
	stage: StageId,
	capturedAt = new Date().toISOString(),
	kind?: "seed",
): ThreatModelWorkspace {
	const revision = (workspace.snapshots.at(-1)?.revision ?? 0) + 1;
	const captured = structuredClone(workspace);
	captured.snapshots.push({
		id: randomUUID(),
		scopeId,
		stage,
		revision,
		capturedAt,
		...(kind && { kind }),
		records: structuredClone(workspace.records),
	});
	// Allow a transient overflow; only save may compact it, after compare-and-swap.
	validateWorkspace(captured);
	return captured;
}

/** Validate shape and internal references; this does not verify provenance or the contents of any evidence. */
export function assertValidWorkspace(value: unknown): asserts value is ThreatModelWorkspace {
	validateWorkspace(value);
	if (value.snapshots.length > maxSnapshots) throw new Error(workspaceCapacityMessage);
}

function validateWorkspace(value: unknown): asserts value is ThreatModelWorkspace {
	if (!workspaceValidator.Check(value)) throw new Error("Invalid threat-model workspace shape.");
	const graph = indexFlowGraph(value.flowGraph);
	const liveIds = validateRecords(value.records, value.rootScopeId, graph);
	const snapshots = indexIds(value.snapshots);
	const checkpointScopes = new Set<string>();
	let lastRevision = 0;
	for (const snapshot of value.snapshots) {
		const ids = validateRecords(snapshot.records, value.rootScopeId);
		if (
			!ids.scopes.has(snapshot.scopeId) ||
			!Number.isSafeInteger(snapshot.revision) ||
			snapshot.revision <= lastRevision
		) {
			throw new Error("Invalid workspace snapshot revision.");
		}
		if (snapshot.kind === "seed") {
			if (
				lastRevision !== 0 ||
				snapshot.revision !== 1 ||
				snapshot.scopeId !== value.rootScopeId ||
				snapshot.stage !== "S1"
			) {
				throw new Error("Invalid workspace seed snapshot.");
			}
		} else {
			checkpointScopes.add(snapshot.scopeId);
		}
		lastRevision = snapshot.revision;
	}
	const completionScopes = new Set<string>();
	for (const { scopeId, stages } of value.completedStages ?? []) {
		// Compaction always keeps a full checkpoint for each scope in the ledger.
		if (!checkpointScopes.has(scopeId) || completionScopes.has(scopeId) || new Set(stages).size !== stages.length) {
			throw new Error("Invalid workspace stage completion history.");
		}
		completionScopes.add(scopeId);
	}
	validateSurveyFingerprints(value, liveIds.scopes);
	const { focus } = value;
	if (!focus) return;
	const snapshot = focus.snapshotId === undefined ? undefined : snapshots.get(focus.snapshotId);
	if (
		focus.snapshotId !== undefined &&
		(!snapshot || snapshot.scopeId !== focus.scopeId || snapshot.stage !== focus.stage)
	) {
		throw new Error("Invalid workspace snapshot focus.");
	}
	const focusRecords = snapshot?.records ?? value.records;
	if (!focusRecords.scopes.some(({ id }) => id === focus.scopeId)) throw new Error("Unknown focus scope.");
	if (focus.record && !focusRecords[recordCollections[focus.record.kind]].some(({ id }) => id === focus.record?.id)) {
		throw new Error("Unknown focus record.");
	}
	if (!snapshot && !liveIds.scopes.has(focus.scopeId)) throw new Error("Unknown focus scope.");
}

function validateSurveyFingerprints(workspace: ThreatModelWorkspace, scopes: ReadonlyMap<string, unknown>): void {
	const { surveyFingerprints } = workspace;
	if (!surveyFingerprints?.length) return;
	if (surveyFingerprints.length > 2 * scopes.size) throw new Error("Invalid workspace survey fingerprints.");
	const completed = indexCompletedStages(workspace);
	const seen = new Set<string>();
	for (const { scopeId, stage } of surveyFingerprints) {
		const key = surveyStageKey(scopeId, stage);
		if (!scopes.has(scopeId) || !completed.get(scopeId)?.has(stage) || seen.has(key)) {
			throw new Error("Invalid workspace survey fingerprints.");
		}
		seen.add(key);
	}
}

function surveyStageKey(scopeId: string, stage: StageId): string {
	return `${stage}:${scopeId}`;
}

function indexIds<T extends { id: string }>(records: readonly T[]): Map<string, T> {
	const result = new Map<string, T>();
	for (const record of records) {
		if (!record.id.trim() || result.has(record.id)) throw new Error("Workspace has an empty or duplicate record ID.");
		result.set(record.id, record);
	}
	return result;
}

function validateRecords(records: ModelRecords, rootScopeId: string, graph?: ReturnType<typeof indexFlowGraph>) {
	const ids = {
		objectives: indexIds(records.objectives),
		scopes: indexIds(records.scopes),
		trustZones: indexIds(records.trustZones),
		dataFlows: indexIds(records.dataFlows),
		scenarios: indexIds(records.scenarios),
		controlObservations: indexIds(records.controlObservations),
		impactAssessments: indexIds(records.impactAssessments),
		mitigationPriorities: indexIds(records.mitigationPriorities),
		evidence: indexIds(records.evidence),
		contests: indexIds(records.contests),
		decisions: indexIds(records.decisions),
	};
	const root = ids.scopes.get(rootScopeId);
	if (!root || root.parentId !== undefined || ids.scopes.size > maxScopes)
		throw new Error("Invalid workspace root scope.");
	const children = new Map<string, string[]>();
	for (const scope of records.scopes) {
		if (scope.id !== rootScopeId) {
			if (scope.parentId === undefined || !ids.scopes.has(scope.parentId))
				throw new Error("Orphaned workspace scope.");
			const siblings = children.get(scope.parentId) ?? [];
			siblings.push(scope.id);
			children.set(scope.parentId, siblings);
		}
		requireIds(ids.objectives, scope.objectiveIds);
		if (graph) requireIds(graph.nodes, scope.flowNodeIds);
	}
	const pending = [rootScopeId];
	for (const id of pending) for (const child of children.get(id) ?? []) pending.push(child);
	if (pending.length !== ids.scopes.size) throw new Error("Workspace scope hierarchy contains a cycle.");
	for (const zone of records.trustZones) {
		requireIds(ids.scopes, [zone.scopeId]);
		if (graph) requireIds(graph.nodes, zone.flowNodeIds);
	}
	for (const flow of records.dataFlows) {
		requireIds(ids.scopes, [flow.scopeId]);
		requireIds(ids.trustZones, [flow.sourceZoneId, flow.targetZoneId]);
		if (graph) requireIds(graph.edges, flow.flowEdgeIds);
	}
	for (const scenario of records.scenarios) {
		requireIds(ids.scopes, [scenario.scopeId]);
		requireIds(ids.objectives, scenario.objectiveIds);
		requireIds(ids.trustZones, scenario.trustZoneIds);
		requireIds(ids.dataFlows, scenario.dataFlowIds);
	}
	for (const { scenarioId } of records.controlObservations) requireIds(ids.scenarios, [scenarioId]);
	for (const { scenarioId, objectiveIds } of records.impactAssessments) {
		requireIds(ids.scenarios, [scenarioId]);
		requireIds(ids.objectives, objectiveIds);
	}
	for (const mitigation of records.mitigationPriorities) {
		requireIds(ids.scenarios, [mitigation.scenarioId]);
		if (
			mitigation.controlObservationIds.some(
				(id) => ids.controlObservations.get(id)?.scenarioId !== mitigation.scenarioId,
			) ||
			mitigation.impactAssessmentIds.some(
				(id) => ids.impactAssessments.get(id)?.scenarioId !== mitigation.scenarioId,
			)
		)
			throw new Error("Workspace mitigation links records from outside its scenario.");
	}
	for (const { provenance } of records.evidence) {
		if (provenance.kind === "inference") requireIds(ids.evidence, provenance.basisEvidenceIds);
		if (provenance.kind === "flow-graph" && graph) {
			requireIds(graph.nodes, provenance.nodeIds);
			requireIds(graph.edges, provenance.edgeIds);
		}
	}
	for (const review of [...records.contests, ...records.decisions]) {
		requireIds(ids.scopes, [review.scopeId]);
		requireIds(ids[recordCollections[review.target.kind]], [review.target.id]);
	}
	for (const decision of records.decisions) {
		if (decision.contestId === undefined) continue;
		const contest = ids.contests.get(decision.contestId);
		if (!contest || contest.scopeId !== decision.scopeId || !isDeepStrictEqual(contest.target, decision.target)) {
			throw new Error("Workspace decision does not match its contest.");
		}
	}
	for (const collection of Object.values(records)) {
		for (const record of collection) if ("evidenceIds" in record) requireIds(ids.evidence, record.evidenceIds);
	}
	return ids;
}

function requireIds(index: ReadonlyMap<string, unknown>, ids: readonly string[]): void {
	if (ids.some((id) => !index.has(id))) throw new Error("Workspace contains an unresolved record reference.");
}

function assertAppendOnly(before: ThreatModelWorkspace, after: ThreatModelWorkspace): void {
	if (before.rootScopeId !== after.rootScopeId) throw new Error("Cannot change the workspace root scope.");
	if (!isDeepStrictEqual(before.completedStages, after.completedStages)) {
		throw new Error("Workspace stage completion history can only be updated by the store.");
	}
	for (const [prior, next] of [
		[before.snapshots, after.snapshots],
		[before.records.contests, after.records.contests],
		[before.records.decisions, after.records.decisions],
	] as const) {
		if (prior.length > next.length || prior.some((record, index) => !isDeepStrictEqual(record, next[index]))) {
			throw new Error("Workspace snapshots and review history are append-only.");
		}
	}
	assertSurveyFingerprintUpdate(before, after);
	const newOverrides = recordedOverrides(
		after.records,
		after.records.decisions.slice(before.records.decisions.length),
	);
	const key = ({ kind, id }: ModelRecordRef) => `${kind}:${id}`;
	const replaced = new Set(newOverrides.map(({ target }) => key(target)));
	const previousEvidence = indexIds(before.records.evidence);
	const nextEvidence = indexIds(after.records.evidence);
	for (const { target, evidenceIds } of recordedOverrides(before.records, before.records.decisions)) {
		for (const id of evidenceIds) {
			if (!isDeepStrictEqual(previousEvidence.get(id), nextEvidence.get(id))) {
				throw new Error("Workspace edit attribution is append-only.");
			}
		}
		if (replaced.has(key(target))) continue;
		const collection = recordCollections[target.kind];
		const prior = before.records[collection].find(({ id }) => id === target.id);
		const next = after.records[collection].find(({ id }) => id === target.id);
		if (!isDeepStrictEqual(prior, next)) throw new Error("Workspace cannot overwrite a recorded reviewer edit.");
	}
}

function assertSurveyFingerprintUpdate(before: ThreatModelWorkspace, after: ThreatModelWorkspace): void {
	const prior = before.surveyFingerprints;
	// A legacy workspace may establish baselines for stages that already completed.
	if (prior === undefined) return;
	const next = after.surveyFingerprints;
	if (isDeepStrictEqual(prior, next)) return;
	if (next === undefined) throw new Error("Cannot reset workspace survey fingerprints.");
	const appended = new Set(
		after.snapshots.slice(before.snapshots.length).map(({ scopeId, stage }) => surveyStageKey(scopeId, stage)),
	);
	const priorByStage = new Map(
		prior.map(({ scopeId, stage, fingerprint }) => [surveyStageKey(scopeId, stage), { scopeId, fingerprint }]),
	);
	for (const { scopeId, stage, fingerprint } of next) {
		const key = surveyStageKey(scopeId, stage);
		if (fingerprint !== priorByStage.get(key)?.fingerprint && !appended.has(key)) {
			throw new Error("A workspace survey fingerprint requires a new checkpoint for its stage.");
		}
		priorByStage.delete(key);
	}
	const liveScopes = new Set(after.records.scopes.map(({ id }) => id));
	for (const { scopeId } of priorByStage.values()) {
		if (liveScopes.has(scopeId)) throw new Error("Cannot remove a workspace survey fingerprint.");
	}
}

function recordedOverrides(records: ModelRecords, decisions: ModelRecords["decisions"]): ModelRecords["decisions"] {
	const evidence = indexIds(records.evidence);
	return decisions.filter((decision) => {
		if (decision.outcome !== "revise" || decision.contestId !== undefined || decision.evidenceIds.length !== 1) {
			return false;
		}
		const reviewed = evidence.get(decision.evidenceIds[0]);
		const target = records[recordCollections[decision.target.kind]].find(({ id }) => id === decision.target.id);
		if (
			reviewed?.summary !== confirmedEditEvidenceSummary ||
			reviewed.provenance.kind !== "stakeholder" ||
			reviewed.provenance.attributedTo !== decision.decidedBy ||
			target === undefined
		) {
			return false;
		}
		// Evidence records do not carry an evidenceIds list; protect them via the revise decision itself.
		if (decision.target.kind === "evidence") return true;
		return "evidenceIds" in target && target.evidenceIds.includes(reviewed.id);
	});
}
