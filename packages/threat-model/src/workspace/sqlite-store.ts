import { createHash } from "node:crypto";
import { type BigIntStats, lstatSync } from "node:fs";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import type { ModelRecords, ScopeSnapshot, ThreatModelWorkspace } from "../workspace.ts";

export const maxWorkspaceBytes = 16 * 1024 * 1024;
export const maxWorkspaceSnapshots = 64;
const maxDatabaseBytes = 64 * 1024 * 1024;
const maxExpandedBytes = 128 * 1024 * 1024;
const maxPatchBytes = 256 * 1024;
const maxPatchOps = 1024;
const maxChain = 7;
const applicationId = 0x5049544d;
const legacySchemaVersion = 1;
const schemaVersion = 2;
const digestPattern = /^[a-f0-9]{64}$/;
const recordKinds = [
	"objectives",
	"scopes",
	"trustZones",
	"dataFlows",
	"scenarios",
	"controlObservations",
	"impactAssessments",
	"mitigationPriorities",
	"evidence",
	"contests",
	"decisions",
] as const satisfies readonly (keyof ModelRecords)[];
const graphKinds = ["files", "nodes", "edges"] as const;
const metadataKinds = ["completedStages", "surveyFingerprints"] as const;
type Collection = keyof ModelRecords;
type RecordValue = ModelRecords[Collection][number];
type Patch = { op: "add" | "replace"; path: string; value: RecordValue } | { op: "remove"; path: string };

type Checkpoint =
	| (Omit<ScopeSnapshot, "records"> & { full: ModelRecords; patch?: never })
	| (Omit<ScopeSnapshot, "records"> & { full?: never; patch: Patch[] });

type WorkspaceHeader = Omit<
	ThreatModelWorkspace,
	"records" | "snapshots" | "flowGraph" | (typeof metadataKinds)[number]
> & {
	flowGraph: Omit<ThreatModelWorkspace["flowGraph"], (typeof graphKinds)[number]>;
	completionPresent: boolean;
	fingerprintsPresent: boolean;
};

/** The same ordered payload is carried by typed SQLite rows and by the JSON fallback. */
export interface WorkspacePayload {
	header: string;
	files: string[];
	nodes: string[];
	edges: string[];
	records: string[][];
	checkpoints: string[];
	completedStages: string[];
	surveyFingerprints: string[];
}

export function workspaceDigest(data: string | Uint8Array): string {
	return createHash("sha256").update(data).digest("hex");
}

export function isWorkspaceDigest(value: unknown): value is string {
	return typeof value === "string" && digestPattern.test(value);
}

/** Node 22.19+ provides this builtin; custom builds without it can still open JSON. */
export function workspaceSqliteBuiltin(): typeof DatabaseSync | undefined {
	try {
		return process.getBuiltinModule("node:sqlite")?.DatabaseSync;
	} catch {
		// Some runtimes throw for an unknown builtin instead of returning undefined.
		return undefined;
	}
}

/** Encode only the workspace header JSON (including focus) without touching body collections. */
export function encodeWorkspaceHeader(workspace: ThreatModelWorkspace): string {
	const {
		records: _records,
		snapshots: _snapshots,
		flowGraph,
		completedStages,
		surveyFingerprints,
		...fields
	} = workspace;
	const { files: _files, nodes: _nodes, edges: _edges, ...graphHeader } = flowGraph;
	const header: WorkspaceHeader = {
		...fields,
		flowGraph: graphHeader,
		completionPresent: completedStages !== undefined,
		fingerprintsPresent: surveyFingerprints !== undefined,
	};
	return JSON.stringify(header);
}

export function encodeWorkspacePayload(workspace: ThreatModelWorkspace): WorkspacePayload {
	const { records, snapshots, flowGraph, completedStages, surveyFingerprints } = workspace;
	const { files, nodes, edges } = flowGraph;
	let prior: ModelRecords | undefined;
	let chain = 0;
	const checkpoints = snapshots.map(({ records: captured, ...metadata }) => {
		// Every chain starts with a full base and has a fixed maximum replay distance.
		const patch = prior && chain < maxChain ? diffRecords(prior, captured) : undefined;
		prior = captured;
		if (patch) {
			const delta = JSON.stringify({ ...metadata, patch } satisfies Checkpoint);
			if (
				Buffer.byteLength(delta) <= maxPatchBytes &&
				(patch.length === 0 || delta.length < JSON.stringify(captured).length)
			) {
				chain++;
				return delta;
			}
		}
		chain = 0;
		return JSON.stringify({ ...metadata, full: captured } satisfies Checkpoint);
	});
	return {
		header: encodeWorkspaceHeader(workspace),
		files: files.map((file) => JSON.stringify(file)),
		nodes: nodes.map((node) => JSON.stringify(node)),
		edges: edges.map((edge) => JSON.stringify(edge)),
		records: recordKinds.map((kind) => records[kind].map((record) => JSON.stringify(record))),
		checkpoints,
		completedStages: (completedStages ?? []).map((completion) => JSON.stringify(completion)),
		surveyFingerprints: (surveyFingerprints ?? []).map((fingerprint) => JSON.stringify(fingerprint)),
	};
}

function diffRecords(before: ModelRecords, after: ModelRecords): Patch[] | undefined {
	const patch: Patch[] = [];
	for (const kind of recordKinds) {
		const old = before[kind];
		const next = after[kind];
		let start = 0;
		while (start < old.length && start < next.length && isDeepStrictEqual(old[start], next[start])) start++;
		let oldEnd = old.length;
		let nextEnd = next.length;
		while (oldEnd > start && nextEnd > start && isDeepStrictEqual(old[oldEnd - 1], next[nextEnd - 1])) {
			oldEnd--;
			nextEnd--;
		}
		if (start === oldEnd && start === nextEnd) continue;

		// Align matching record IDs via LIS so distant edits skip unchanged middle elements.
		const oldById = new Map<string, number>();
		for (let i = start; i < oldEnd; i++) {
			if (!oldById.has(old[i].id)) oldById.set(old[i].id, i);
		}
		const anchors = longestIncreasingAnchors(oldById, next, start, nextEnd);
		anchors.push([oldEnd, nextEnd]);

		let prevOld = start - 1;
		let prevNext = start - 1;
		for (const [curOld, curNext] of anchors) {
			const oldLen = curOld - prevOld - 1;
			const nextLen = curNext - prevNext - 1;
			const common = Math.min(oldLen, nextLen);
			if (patch.length + Math.max(oldLen, nextLen) > maxPatchOps) return undefined;
			for (let i = 0; i < common; i++) {
				const targetIndex = prevNext + 1 + i;
				patch.push({ op: "replace", path: `/${kind}/${targetIndex}`, value: next[targetIndex] });
			}
			for (let i = common; i < oldLen; i++) {
				patch.push({ op: "remove", path: `/${kind}/${prevNext + 1 + common}` });
			}
			for (let i = common; i < nextLen; i++) {
				const targetIndex = prevNext + 1 + i;
				patch.push({ op: "add", path: `/${kind}/${targetIndex}`, value: next[targetIndex] });
			}
			if (curOld < oldEnd && !isDeepStrictEqual(old[curOld], next[curNext])) {
				if (patch.length + 1 > maxPatchOps) return undefined;
				patch.push({ op: "replace", path: `/${kind}/${curNext}`, value: next[curNext] });
			}
			prevOld = curOld;
			prevNext = curNext;
		}
	}
	return patch;
}

function longestIncreasingAnchors(
	oldById: ReadonlyMap<string, number>,
	next: readonly RecordValue[],
	start: number,
	end: number,
): [number, number][] {
	const matches: [number, number][] = [];
	for (let j = start; j < end; j++) {
		const oldIdx = oldById.get(next[j].id);
		if (oldIdx !== undefined) matches.push([oldIdx, j]);
	}
	if (matches.length === 0) return [];
	const tails: number[] = [];
	const tailMatch: number[] = [];
	const prev = new Int32Array(matches.length).fill(-1);
	for (let k = 0; k < matches.length; k++) {
		const oldIdx = matches[k][0];
		let lo = 0;
		let hi = tails.length;
		while (lo < hi) {
			const mid = (lo + hi) >>> 1;
			if (tails[mid] < oldIdx) lo = mid + 1;
			else hi = mid;
		}
		tails[lo] = oldIdx;
		tailMatch[lo] = k;
		if (lo > 0) prev[k] = tailMatch[lo - 1];
	}
	const anchors: [number, number][] = [];
	for (let k = tailMatch[tails.length - 1]; k !== -1; k = prev[k]) {
		anchors.push(matches[k]);
	}
	anchors.reverse();
	return anchors;
}

const corrupt = "Invalid workspace storage payload.";

/** Validate the raw payload envelope structure before hashing or decoding rows. */
export function isWorkspacePayload(raw: unknown): raw is WorkspacePayload {
	if (!plainObject(raw) || typeof raw.header !== "string") return false;
	const { header: _header, ...rows } = raw;
	return (
		Object.keys(rows).length === 7 &&
		stringRows(rows.files) &&
		stringRows(rows.nodes) &&
		stringRows(rows.edges) &&
		stringRows(rows.completedStages) &&
		stringRows(rows.surveyFingerprints) &&
		stringRows(rows.checkpoints) &&
		rows.checkpoints.length <= maxWorkspaceSnapshots &&
		Array.isArray(rows.records) &&
		rows.records.length === recordKinds.length &&
		rows.records.every(stringRows)
	);
}

/** Check the storage envelope before materializing a document, then let the caller validate model references. */
export function decodeWorkspacePayload(raw: unknown): unknown {
	if (!isWorkspacePayload(raw)) throw new Error(corrupt);
	const { header, files, nodes, edges, records, checkpoints, completedStages, surveyFingerprints } = raw;
	const fields: unknown = JSON.parse(header);
	if (
		!plainObject(fields) ||
		typeof fields.completionPresent !== "boolean" ||
		typeof fields.fingerprintsPresent !== "boolean"
	) {
		throw new Error(corrupt);
	}
	const { flowGraph, completionPresent, fingerprintsPresent, ...modelHeader } = fields;
	if (
		!plainObject(flowGraph) ||
		(!completionPresent && completedStages.length) ||
		(!fingerprintsPresent && surveyFingerprints.length)
	) {
		throw new Error(corrupt);
	}
	let base: ModelRecords | undefined;
	let baseBytes = 0;
	let chain = 0;
	let expandedBytes = 0;
	const snapshots = checkpoints.map((json) => {
		const input: unknown = JSON.parse(json);
		if (!plainObject(input)) throw new Error(corrupt);
		const { full, patch, ...metadata } = input;
		if (full !== undefined && patch === undefined && isCheckpointBase(full)) {
			base = full;
			baseBytes = Buffer.byteLength(json);
			chain = 0;
		} else if (
			patch !== undefined &&
			full === undefined &&
			base &&
			++chain <= maxChain &&
			Buffer.byteLength(json) <= maxPatchBytes
		) {
			const applied = applyCheckpointPatch(base, patch);
			base = applied.records;
			baseBytes = Math.max(0, baseBytes + applied.deltaBytes);
		} else {
			throw new Error(corrupt);
		}
		// Bound the expanded history incrementally without re-serializing or deep-cloning base per snapshot.
		expandedBytes += baseBytes;
		if (expandedBytes > maxExpandedBytes) throw new Error(corrupt);
		return { ...metadata, records: shallowCloneRecords(base) };
	});
	return {
		...modelHeader,
		flowGraph: {
			...flowGraph,
			files: files.map((row) => JSON.parse(row)),
			nodes: nodes.map((row) => JSON.parse(row)),
			edges: edges.map((row) => JSON.parse(row)),
		},
		records: Object.fromEntries(
			recordKinds.map((kind, index) => [kind, records[index].map((row: string) => JSON.parse(row))]),
		),
		snapshots,
		...(completionPresent && { completedStages: completedStages.map((row) => JSON.parse(row)) }),
		...(fingerprintsPresent && { surveyFingerprints: surveyFingerprints.map((row) => JSON.parse(row)) }),
	};
}

function plainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringRows(value: unknown): value is string[] {
	return Array.isArray(value) && value.every((row: unknown) => typeof row === "string");
}

function isCheckpointBase(value: unknown): value is ModelRecords {
	// Only the structure needed for safe patch application; the reconstructed workspace is schema-validated.
	return (
		plainObject(value) &&
		Object.keys(value).length === recordKinds.length &&
		recordKinds.every((kind) => Array.isArray(value[kind]))
	);
}

const patchPath = new RegExp(`^/(${recordKinds.join("|")})/(0|[1-9][0-9]{0,7})$`);

function shallowCloneRecords(records: ModelRecords): ModelRecords {
	return {
		objectives: [...records.objectives],
		scopes: [...records.scopes],
		trustZones: [...records.trustZones],
		dataFlows: [...records.dataFlows],
		scenarios: [...records.scenarios],
		controlObservations: [...records.controlObservations],
		impactAssessments: [...records.impactAssessments],
		mitigationPriorities: [...records.mitigationPriorities],
		evidence: [...records.evidence],
		contests: [...records.contests],
		decisions: [...records.decisions],
	};
}

function applyCheckpointPatch(base: ModelRecords, patch: unknown): { records: ModelRecords; deltaBytes: number } {
	if (!Array.isArray(patch) || patch.length > maxPatchOps) throw new Error(corrupt);
	const next = { ...base };
	const mutable = new Map<Collection, RecordValue[]>();
	let deltaBytes = 0;
	for (const input of patch as unknown[]) {
		if (!plainObject(input) || typeof input.path !== "string") throw new Error(corrupt);
		const match = patchPath.exec(input.path);
		if (!match) throw new Error(corrupt);
		const kind = match[1] as Collection;
		const index = Number(match[2]);
		const op = input.op;
		if (op !== "add" && op !== "remove" && op !== "replace") throw new Error(corrupt);
		const array = mutable.get(kind) ?? [...base[kind]];
		mutable.set(kind, array);
		if (index > array.length || (op !== "add" && index === array.length)) throw new Error(corrupt);
		if (op === "remove") {
			if (Object.keys(input).length !== 2) throw new Error(corrupt);
			const [removed] = array.splice(index, 1);
			deltaBytes -= Buffer.byteLength(JSON.stringify(removed));
		} else {
			if (Object.keys(input).length !== 3 || !plainObject(input.value) || typeof input.value.id !== "string") {
				throw new Error(corrupt);
			}
			const added = input.value as RecordValue;
			const addedBytes = Buffer.byteLength(JSON.stringify(added));
			if (op === "replace") {
				const [replaced] = array.splice(index, 1, added);
				deltaBytes += addedBytes - Buffer.byteLength(JSON.stringify(replaced));
			} else {
				array.splice(index, 0, added);
				deltaBytes += addedBytes;
			}
		}
	}
	return { records: Object.assign(next, Object.fromEntries(mutable)), deltaBytes };
}

/** Hash and measure all non-header payload rows incrementally without materializing a single JSON string. */
export function workspacePayloadBodyMetrics(payload: WorkspacePayload): { bytes: number; digest: string } {
	const hash = createHash("sha256");
	let bytes = 0;
	const feedRow = (row: string): void => {
		const rowBytes = Buffer.byteLength(row);
		bytes += rowBytes;
		hash.update(`${rowBytes}:`);
		hash.update(row);
		hash.update("\0");
	};
	const feedList = (tag: string, rows: readonly string[]): void => {
		hash.update(`${tag}:${rows.length}\0`);
		for (const row of rows) feedRow(row);
	};
	feedList("files", payload.files);
	feedList("nodes", payload.nodes);
	feedList("edges", payload.edges);
	hash.update(`records:${payload.records.length}\0`);
	for (const rows of payload.records) feedList("kind", rows);
	feedList("checkpoints", payload.checkpoints);
	feedList("completedStages", payload.completedStages);
	feedList("surveyFingerprints", payload.surveyFingerprints);
	return { bytes, digest: hash.digest("hex") };
}

/** Combine token, header JSON, and body digest into the v2 SQLite payload_digest. */
export function workspacePayloadDigest(token: string, header: string, bodyDigest: string): string {
	const hash = createHash("sha256");
	hash.update("pi-tm-v2\0");
	hash.update(`${Buffer.byteLength(token)}:${token}\0`);
	hash.update(`${Buffer.byteLength(header)}:${header}\0`);
	hash.update(bodyDigest);
	return hash.digest("hex");
}

/** Sum raw UTF-8 byte lengths across header and all payload rows. */
export function workspacePayloadBytes(payload: WorkspacePayload): number {
	let bytes = Buffer.byteLength(payload.header);
	for (const key of rowKeys) {
		for (const row of payload[key]) bytes += Buffer.byteLength(row);
	}
	for (const list of payload.records) {
		for (const row of list) bytes += Buffer.byteLength(row);
	}
	return bytes;
}

/**
 * Incrementally compute the exact SHA-256 of JSON.stringify([token, payload]) and the UTF-8 byte length
 * of JSON.stringify(payload), for v1 SQLite DBs and the JSON fallback envelope.
 */
export function legacyPayloadMetrics(token: string, payload: WorkspacePayload): { bytes: number; digest: string } {
	const hash = createHash("sha256");
	let bytes = 0;
	const feed = (chunk: string): void => {
		hash.update(chunk);
		bytes += Buffer.byteLength(chunk);
	};
	hash.update("[");
	hash.update(JSON.stringify(token));
	hash.update(",");
	feed('{"header":');
	feed(JSON.stringify(payload.header));
	const feedArray = (key: string, rows: readonly string[]): void => {
		feed(`,"${key}":[`);
		for (let i = 0; i < rows.length; i++) {
			if (i > 0) feed(",");
			feed(JSON.stringify(rows[i]));
		}
		feed("]");
	};
	feedArray("files", payload.files);
	feedArray("nodes", payload.nodes);
	feedArray("edges", payload.edges);
	feed(',"records":[');
	for (let kind = 0; kind < payload.records.length; kind++) {
		if (kind > 0) feed(",");
		feed("[");
		const rows = payload.records[kind];
		for (let i = 0; i < rows.length; i++) {
			if (i > 0) feed(",");
			feed(JSON.stringify(rows[i]));
		}
		feed("]");
	}
	feed("]");
	feedArray("checkpoints", payload.checkpoints);
	feedArray("completedStages", payload.completedStages);
	feedArray("surveyFingerprints", payload.surveyFingerprints);
	feed("}");
	hash.update("]");
	return { bytes, digest: hash.digest("hex") };
}

const rowTables = {
	files: "files",
	nodes: "graph_nodes",
	edges: "graph_edges",
	checkpoints: "checkpoints",
	completedStages: "completed_stages",
	surveyFingerprints: "survey_fingerprints",
} as const;
const rowKeys = ["files", "nodes", "edges", "checkpoints", "completedStages", "surveyFingerprints"] as const;
const schema = `
	CREATE TABLE workspace_state (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		database_id TEXT NOT NULL,
		token TEXT NOT NULL,
		payload_digest TEXT NOT NULL,
		header TEXT NOT NULL
	) STRICT;
	CREATE TABLE model_records (
		kind INTEGER NOT NULL,
		ordinal INTEGER NOT NULL,
		model_id TEXT NOT NULL,
		data TEXT NOT NULL,
		PRIMARY KEY (kind, ordinal),
		UNIQUE (kind, model_id)
	) STRICT;
	${Object.values(rowTables)
		.map((table) => `CREATE TABLE ${table} (ordinal INTEGER PRIMARY KEY, data TEXT NOT NULL) STRICT;`)
		.join("\n")}
`;

function sqlField(value: SQLOutputValue | undefined): string {
	if (typeof value !== "string") throw new Error(corrupt);
	return value;
}

function walkItems<T extends { ordinal?: SQLOutputValue; data?: SQLOutputValue }>(rows: T[]): string[] {
	return rows.map(({ ordinal, data }, index) => {
		if (ordinal !== index) throw new Error(corrupt);
		return sqlField(data);
	});
}

function recordId(data: string): string {
	const value: unknown = JSON.parse(data);
	if (!plainObject(value) || typeof value.id !== "string") throw new Error(corrupt);
	// Encoding the ID also preserves JSON strings that SQLite's UTF-8 bridge cannot roundtrip directly.
	return JSON.stringify(value.id);
}

export interface LoadedWorkspaceSqlite {
	token: string;
	payload: WorkspacePayload;
	version: 1 | 2;
	bodyDigest?: string;
	bodyBytes?: number;
}

function readSqlitePayload(db: DatabaseSync, databaseId: string, version: 1 | 2): LoadedWorkspaceSqlite {
	const state = db
		.prepare("SELECT database_id, token, payload_digest, header FROM workspace_state WHERE id = 1")
		.get();
	if (
		!state ||
		state.database_id !== databaseId ||
		!isWorkspaceDigest(state.token) ||
		!isWorkspaceDigest(state.payload_digest)
	) {
		throw new Error(corrupt);
	}
	const lists = Object.fromEntries(
		rowKeys.map((key) => [
			key,
			walkItems(db.prepare(`SELECT ordinal, data FROM ${rowTables[key]} ORDER BY ordinal`).all()),
		]),
	) as Pick<WorkspacePayload, (typeof rowKeys)[number]>;
	const list = db.prepare("SELECT ordinal, model_id, data FROM model_records WHERE kind = ? ORDER BY ordinal");
	const records = recordKinds.map((_, kind) =>
		walkItems(
			list.all(kind).map((row) => {
				if (row.model_id !== recordId(sqlField(row.data))) throw new Error(corrupt);
				return row;
			}),
		),
	);
	if (
		db.prepare("SELECT count(*) AS count FROM model_records").get()?.count !==
		records.reduce((n, items) => n + items.length, 0)
	) {
		throw new Error(corrupt);
	}
	// Use the same field order as the JSON encoding when hashing the logical payload.
	const { files, nodes, edges, checkpoints, completedStages, surveyFingerprints } = lists;
	const payload = {
		header: sqlField(state.header),
		files,
		nodes,
		edges,
		records,
		checkpoints,
		completedStages,
		surveyFingerprints,
	};
	if (version === legacySchemaVersion) {
		const { bytes, digest } = legacyPayloadMetrics(state.token, payload);
		if (bytes > maxWorkspaceBytes || digest !== state.payload_digest) throw new Error(corrupt);
		return { token: state.token, payload, version };
	}
	const body = workspacePayloadBodyMetrics(payload);
	const totalBytes = Buffer.byteLength(payload.header) + body.bytes;
	if (
		totalBytes > maxWorkspaceBytes ||
		workspacePayloadDigest(state.token, payload.header, body.digest) !== state.payload_digest
	) {
		throw new Error(corrupt);
	}
	return { token: state.token, payload, version, bodyDigest: body.digest, bodyBytes: body.bytes };
}

function writeSqlitePayload(db: DatabaseSync, databaseId: string, token: string, payload: WorkspacePayload): void {
	const body = workspacePayloadBodyMetrics(payload);
	if (Buffer.byteLength(payload.header) + body.bytes > maxWorkspaceBytes) throw new Error(corrupt);
	const writeRecord = db.prepare("INSERT INTO model_records (kind, ordinal, model_id, data) VALUES (?, ?, ?, ?)");
	db.exec("DELETE FROM model_records");
	for (const [kind, list] of payload.records.entries()) {
		for (const [ordinal, data] of list.entries()) writeRecord.run(kind, ordinal, recordId(data), data);
	}
	for (const key of rowKeys) {
		const table = rowTables[key];
		db.exec(`DELETE FROM ${table}`);
		const insert = db.prepare(`INSERT INTO ${table} (ordinal, data) VALUES (?, ?)`);
		for (const [ordinal, row] of payload[key].entries()) insert.run(ordinal, row);
	}
	db.prepare("INSERT OR REPLACE INTO workspace_state VALUES (1, ?, ?, ?, ?)").run(
		databaseId,
		token,
		workspacePayloadDigest(token, payload.header, body.digest),
		payload.header,
	);
}

/** Best effort after COMMIT: a failure here (e.g. SQLITE_BUSY) must not report the committed save as failed. */
function reclaimFreePages(db: DatabaseSync): void {
	try {
		db.exec("PRAGMA incremental_vacuum");
	} catch {
		// Free pages are reclaimed by a later save.
	}
}

function privateFile(path: string, maxBytes: number): BigIntStats | undefined {
	const entry = lstatSync(path, { bigint: true, throwIfNoEntry: false });
	if (!entry) return undefined;
	const uid = process.getuid?.();
	if (
		!entry.isFile() ||
		entry.nlink !== 1n ||
		entry.size > BigInt(maxBytes) ||
		(uid !== undefined && (entry.uid !== BigInt(uid) || (entry.mode & 0o077n) !== 0n))
	) {
		throw new Error("Invalid workspace SQLite storage file.");
	}
	return entry;
}

/** Inspect generated SQLite paths before opening or replacing a database; WAL is not enabled. */
export function inspectWorkspaceSqlite(path: string): { file: BigIntStats | undefined; journal: boolean } {
	if (privateFile(`${path}-wal`, maxDatabaseBytes) || privateFile(`${path}-shm`, maxDatabaseBytes)) {
		throw new Error("Unexpected workspace SQLite WAL sidecar.");
	}
	const file = privateFile(path, maxDatabaseBytes);
	const journal = Boolean(privateFile(`${path}-journal`, maxDatabaseBytes));
	if (journal && !file) throw new Error("Workspace SQLite journal has no database.");
	return { file, journal };
}

function openWorkspaceSqlite(path: string, readOnly: boolean): DatabaseSync {
	const Sqlite = workspaceSqliteBuiltin();
	if (!Sqlite) throw new Error("This workspace uses SQLite, which is unavailable in this runtime.");
	const { file } = inspectWorkspaceSqlite(path);
	if (!file) throw new Error("Workspace SQLite storage file is missing.");
	const db = new Sqlite(path, { readOnly, timeout: 1500, allowExtension: false });
	try {
		const after = inspectWorkspaceSqlite(path).file;
		if (!after || after.dev !== file.dev || after.ino !== file.ino) {
			throw new Error("Workspace SQLite storage file changed during open.");
		}
		db.exec("PRAGMA trusted_schema = OFF");
		if (db.prepare("PRAGMA journal_mode").get()?.journal_mode !== "delete") {
			throw new Error("Unsupported workspace SQLite journal mode.");
		}
		if (!readOnly) db.exec("PRAGMA synchronous = FULL");
		return db;
	} catch (error) {
		db.close();
		throw error;
	}
}

function checkSchema(db: DatabaseSync): 1 | 2 {
	const userVersion = db.prepare("PRAGMA user_version").get()?.user_version;
	if (
		db.prepare("PRAGMA application_id").get()?.application_id !== applicationId ||
		(userVersion !== legacySchemaVersion && userVersion !== schemaVersion)
	) {
		throw new Error("Unsupported workspace SQLite schema.");
	}
	return userVersion;
}

function assertExpectedState(db: DatabaseSync, databaseId: string, expectedToken: string): void {
	const state = db.prepare("SELECT database_id, token FROM workspace_state WHERE id = 1").get();
	if (!state || state.database_id !== databaseId || !isWorkspaceDigest(state.token)) {
		throw new Error(corrupt);
	}
	if (state.token !== expectedToken) {
		throw new Error("Workspace changed since it was loaded.");
	}
}

/** Read one consistent revision; a writer can use the same handle to recover a hot journal. */
export function loadWorkspaceSqlite(path: string, databaseId: string, mode?: "recover"): LoadedWorkspaceSqlite {
	const db = openWorkspaceSqlite(path, mode !== "recover");
	try {
		db.exec("BEGIN");
		const version = checkSchema(db);
		return readSqlitePayload(db, databaseId, version);
	} finally {
		db.close();
	}
}

/** On an exclusive staged file initialize once; otherwise validate the old token and update in one transaction. */
export function saveWorkspaceSqlite(
	path: string,
	databaseId: string,
	token: string,
	payload: WorkspacePayload,
	expectedToken: string | null,
): void {
	const db = openWorkspaceSqlite(path, false);
	try {
		if (expectedToken === null) {
			// Must be set on a brand-new database before creating any tables.
			db.exec("PRAGMA auto_vacuum = INCREMENTAL");
		}
		db.exec("BEGIN IMMEDIATE");
		if (expectedToken === null) {
			db.exec(`${schema} PRAGMA application_id = ${applicationId}; PRAGMA user_version = ${schemaVersion};`);
		} else {
			const version = checkSchema(db);
			assertExpectedState(db, databaseId, expectedToken);
			if (version === legacySchemaVersion) {
				db.exec(`DROP TABLE IF EXISTS graph_memberships; PRAGMA user_version = ${schemaVersion};`);
			}
		}
		writeSqlitePayload(db, databaseId, token, payload);
		db.exec("COMMIT");
		reclaimFreePages(db);
		// Closing an uncommitted connection rolls the transaction back on any error above.
	} finally {
		db.close();
	}
}

/** Fast header-only update (e.g. focus changes) on a v2 database without rewriting body tables. */
export function updateWorkspaceSqliteHeader(
	path: string,
	databaseId: string,
	token: string,
	payloadDigest: string,
	header: string,
	expectedToken: string,
): void {
	if (!isWorkspaceDigest(token) || !isWorkspaceDigest(payloadDigest)) throw new Error(corrupt);
	const db = openWorkspaceSqlite(path, false);
	try {
		db.exec("BEGIN IMMEDIATE");
		if (checkSchema(db) !== schemaVersion) throw new Error("Unsupported workspace SQLite schema.");
		assertExpectedState(db, databaseId, expectedToken);
		db.prepare("UPDATE workspace_state SET token = ?, payload_digest = ?, header = ? WHERE id = 1").run(
			token,
			payloadDigest,
			header,
		);
		db.exec("COMMIT");
		reclaimFreePages(db);
	} finally {
		db.close();
	}
}
