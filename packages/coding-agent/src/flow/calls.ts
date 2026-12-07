/** Classifies call chains by the module their root comes from: imported modules, client objects and imported project clients. */
import {
	type CatalogLanguage,
	type ClientKind,
	DATABASE_WRITE_METHOD,
	DERIVED_CLIENT_METHODS,
	entryClientKind,
	HTTP_CLIENT_METHODS,
	isRustCrateRoot,
	LIFECYCLE_METHODS,
	lookupModule,
	type ModuleEntry,
	matchesMember,
	PYTHON_MANAGER_ATTRIBUTES,
	QUEUE_READ_METHOD,
	QUEUE_WRITE_METHOD,
	SERVER_METHODS,
	TRANSPARENT_METHODS,
} from "./catalog.ts";
import { type CallChain, type ChainSegment, findCallChains } from "./chains.ts";
import type { ImportBinding } from "./imports.ts";
import type { FlowEdge } from "./types.ts";

/** One I/O connection a call makes, in the scanner's resource vocabulary. */
export interface CallOutcome {
	resource: string;
	kind: FlowEdge["kind"];
	incoming: boolean;
	label: string;
	confidence: FlowEdge["confidence"];
}

/** A call on a name imported from a project file; it counts only if that file exports a client of `client` kind. */
export interface ImportedClientCall {
	target: string;
	exportName: string;
	client: ClientKind;
	outcome: CallOutcome;
}

/** The I/O of the chains rooted on one source line (0-based). */
export interface ModuleCallLine {
	line: number;
	outcomes: CallOutcome[];
	imported: ImportedClientCall[];
}

/** Classified call lines, and the client objects the file binds to names (which other files may import). */
export interface ModuleCallScan {
	lines: ModuleCallLine[];
	clients: Map<string, ClientKind>;
}

/** What `scanModuleCalls` needs from the file being analyzed. */
export interface ModuleCallSource {
	language: CatalogLanguage;
	masked: string;
	bindings: ReadonlyMap<string, ImportBinding>;
	/** Comment-free source lines (strings kept), read only when a database call needs SQL text. */
	commentFreeLines: () => readonly string[];
	/** The project file an import specifier resolves to, if any. */
	resolveImport: (specifier: string) => string | undefined;
}

/**
 * Classify every call chain of one file. Client bindings are collected in a first pass, so a call before the
 * assignment that creates its client (a function declared above it) still resolves.
 */
export function scanModuleCalls(source: ModuleCallSource): ModuleCallScan {
	const chains = findCallChains(source.masked, source.language);
	const lineStarts = [0];
	for (let i = source.masked.indexOf("\n"); i !== -1; i = source.masked.indexOf("\n", i + 1)) lineStarts.push(i + 1);
	const scope: Scope = { source, lineStarts, clients: new Map(), importedAliases: new Map(), sql: new Map() };
	for (const chain of chains) {
		if (chain.target === undefined) continue;
		const result = evaluateChain(chain, scope);
		if (result.client) scope.clients.set(chain.target, result.client);
		else if (!result.imported.length) {
			const keys = importKeys(chain, scope);
			if (keys.length && keys.every((key) => key.derived)) scope.importedAliases.set(chain.target, keys);
		}
	}
	const lines: ModuleCallLine[] = [];
	for (const chain of chains) {
		if (chain.annotation || !chain.segments.some((segment) => segment.call)) continue;
		const result = evaluateChain(chain, scope);
		if (!result.outcomes.length && !result.imported.length) continue;
		const line = lineOf(chain.offset, scope);
		const previous = lines.at(-1);
		if (previous?.line === line) {
			previous.outcomes.push(...result.outcomes);
			previous.imported.push(...result.imported);
		} else lines.push({ line, outcomes: result.outcomes, imported: result.imported });
	}
	return { lines, clients: scope.clients };
}

interface Scope {
	source: ModuleCallSource;
	/** Offset of each line's first character. */
	lineStarts: readonly number[];
	clients: Map<string, ClientKind>;
	/** Names assigned from a project import through client-returning calls, e.g. `const users = db.collection("u")`. */
	importedAliases: Map<string, ImportKey[]>;
	/** Whether a line's string literals hold a writing SQL statement, computed once per line. */
	sql: Map<number, boolean>;
}

interface ChainResult {
	outcomes: CallOutcome[];
	client?: ClientKind;
	imported: ImportedClientCall[];
}

/** A project export a chain's root may name, and where the client's own segments start in the chain. */
interface ImportKey {
	target: string;
	exportName: string;
	from: number;
	directCall: boolean;
	derived: boolean;
}

const NONE: ChainResult = { outcomes: [], imported: [] };

function evaluateChain(chain: CallChain, scope: Scope): ChainResult {
	const segments = chain.segments;
	const root = segments[0];
	if (!root) return NONE;
	// `this.db` is also found as a class field `db` that was assigned without its receiver.
	const client = scope.clients.get(root.name) ?? scope.clients.get(root.name.slice(root.name.indexOf(".") + 1));
	if (client) return walkClient(client, chain, 1, root.call, scope);
	const binding = scope.source.bindings.get(root.name);
	const language = scope.source.language;
	if (binding) {
		const base =
			language === "js" ? [binding.module, ...binding.path] : [...binding.module.split("."), ...binding.path];
		if (lookupModule(language, base)) return walkModule(chain, base, scope);
		return { outcomes: [], imported: importedCalls(chain, scope) };
	}
	if (scope.importedAliases.has(root.name)) return { outcomes: [], imported: importedCalls(chain, scope) };
	if (language === "rust" && isRustCrateRoot(root.name)) return walkModule(chain, [root.name], scope);
	const manager = language === "python" && /^[A-Z]/.test(root.name) ? segments[1] : undefined;
	const managerKind = manager && !manager.call ? PYTHON_MANAGER_ATTRIBUTES[manager.name] : undefined;
	if (managerKind) return walkClient(managerKind, chain, 2, false, scope);
	return NONE;
}

/**
 * Walk a chain rooted at a module binding. `base` is the binding's module path; members accumulate until a call
 * (or, for an annotation or a plain assignment, the end), which the catalog classifies as I/O, as a factory
 * whose result is a client, or as neither.
 */
function walkModule(chain: CallChain, base: readonly string[], scope: Scope): ChainResult {
	const path = [...base];
	for (const [index, segment] of chain.segments.entries()) {
		if (index > 0) path.push(segment.name);
		const match = lookupModule(scope.source.language, path);
		if (!match) return NONE;
		if (!segment.call) {
			const attribute = findClientEntry(match.entries, "clients", match.remainder);
			if (attribute) return walkClient(attribute, chain, index + 1, false, scope);
			// An annotation names the client's type; a plain assignment of a factory aliases it, not a client.
			const factory = chain.annotation ? findClientEntry(match.entries, "factories", match.remainder) : undefined;
			if (factory && index === chain.segments.length - 1) return { outcomes: [], client: factory, imported: [] };
			continue;
		}
		const outcomes: CallOutcome[] = [];
		for (const entry of match.entries) {
			if (matchesMember(entry.calls, match.remainder))
				outcomes.push(moduleOutcome(entry, match.remainder, chain, index, scope));
		}
		const factory = findClientEntry(match.entries, "factories", match.remainder);
		if (!factory) return { outcomes, imported: [] };
		const rest = walkClient(factory, chain, index + 1, false, scope);
		return { outcomes: [...outcomes, ...rest.outcomes], client: rest.client, imported: [] };
	}
	return NONE;
}

/** The client kind of the first entry whose `clients` or `factories` list matches the member path. */
function findClientEntry(
	entries: readonly ModuleEntry[],
	list: "clients" | "factories",
	remainder: readonly string[],
): ClientKind | undefined {
	for (const entry of entries) {
		const kind = entryClientKind(entry);
		if (kind && matchesMember(entry[list], remainder)) return kind;
	}
	return undefined;
}

/** The I/O of calling a catalog member directly, such as `fs.writeFile(...)` or `requests.get(...)`. */
function moduleOutcome(
	entry: ModuleEntry,
	remainder: readonly string[],
	chain: CallChain,
	index: number,
	scope: Scope,
): CallOutcome {
	const callee = remainder.at(-1) ?? "";
	switch (entry.kind) {
		case "filesystem":
			return matchesMember(entry.writes, remainder)
				? outcome("host:filesystem", "write", "detected")
				: outcome("host:filesystem", "read", "detected");
		case "process":
			return outcome("host:processes", "execute", "detected");
		case "http":
		case "cloud":
			return outcome("network:services", "network", "detected");
		case "server":
			return outcome("network:clients", "input", "inferred");
		case "queue":
			return queueOutcome([callee]) ?? outcome("network:queues", "read", "inferred");
		case "database":
		case "sqlite":
			return databaseOutcome(entry.kind, [callee, ...callNames(chain.segments, index + 1)], chain, scope);
	}
}

/**
 * Walk the segments of a client from `from` on. `directCall` is a call of the client value itself, as in
 * knex's `db("users")`. Returns the call's I/O, and the client kind when the chain's value is still a client.
 */
function walkClient(kind: ClientKind, chain: CallChain, from: number, directCall: boolean, scope: Scope): ChainResult {
	const methods = clientMethods(chain.segments, from, directCall);
	const io = clientOutcome(kind, methods, chain, scope);
	const last = methods.at(-1);
	const stillClient =
		!io && (last === undefined || DERIVED_CLIENT_METHODS.has(last) || (last === "" && kind !== "http"));
	return { outcomes: io ? [io] : [], client: stillClient ? kind : undefined, imported: [] };
}

function clientOutcome(
	kind: ClientKind,
	methods: readonly string[],
	chain: CallChain,
	scope: Scope,
): CallOutcome | undefined {
	switch (kind) {
		case "http":
			return methods.some((method) => method === "" || HTTP_CLIENT_METHODS.has(method))
				? outcome("network:services", "network", "inferred")
				: undefined;
		case "server":
			return methods.some((method) => SERVER_METHODS.has(method))
				? outcome("network:clients", "input", "inferred")
				: undefined;
		case "queue":
			// `kafka.producer()` returns a producer; only the producer's own calls publish.
			return queueOutcome(methods.filter((method) => !DERIVED_CLIENT_METHODS.has(method)));
		case "database":
		case "sqlite":
		case "cloud": {
			const last = methods.at(-1);
			if (last === undefined || last === "" || DERIVED_CLIENT_METHODS.has(last) || LIFECYCLE_METHODS.has(last))
				return undefined;
			return kind === "cloud"
				? outcome("network:services", "network", "inferred")
				: databaseOutcome(kind, methods, chain, scope);
		}
	}
}

function queueOutcome(methods: readonly string[]): CallOutcome | undefined {
	if (methods.some((method) => QUEUE_WRITE_METHOD.test(method))) return outcome("network:queues", "write", "inferred");
	if (methods.some((method) => QUEUE_READ_METHOD.test(method))) return outcome("network:queues", "read", "inferred");
	return undefined;
}

/** A database call writes when its SQL text or one of its method names says so; otherwise it reads. */
function databaseOutcome(
	kind: "database" | "sqlite",
	methods: readonly string[],
	chain: CallChain,
	scope: Scope,
): CallOutcome {
	const writes = methods.some((method) => DATABASE_WRITE_METHOD.test(method)) || writesSql(chain, scope);
	return outcome(kind === "sqlite" ? "host:database" : "network:database", writes ? "write" : "read", "inferred");
}

// SQL is read from the string literals on the chain's own lines, at most this many.
const MAX_SQL_LINES = 8;
const SQL_WRITE =
	/\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+[\w."`[\]]+\s+SET|DELETE\s+FROM|REPLACE\s+INTO|UPSERT|MERGE\s+INTO|TRUNCATE|(?:CREATE|DROP|ALTER)\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE)|CREATE\s+UNIQUE\s+INDEX)\b/i;

function writesSql(chain: CallChain, scope: Scope): boolean {
	const first = lineOf(chain.offset, scope);
	const last = Math.min(lineOf(Math.max(chain.offset, chain.end - 1), scope), first + MAX_SQL_LINES - 1);
	for (let line = first; line <= last; line++) {
		let writes = scope.sql.get(line);
		if (writes === undefined) {
			writes = SQL_WRITE.test(stringLiterals(line, scope));
			scope.sql.set(line, writes);
		}
		if (writes) return true;
	}
	return false;
}

/** The string-literal characters of one line: comment-free source where the masked source is blank. */
function stringLiterals(line: number, scope: Scope): string {
	const masked = scope.source.masked;
	const source = scope.source.commentFreeLines()[line] ?? "";
	const start = scope.lineStarts[line] ?? 0;
	let text = "";
	for (let i = 0; i < source.length; i++) {
		const code = masked.charCodeAt(start + i);
		text += code === 32 || code === 9 ? source[i] : " ";
	}
	return text;
}

/** The 0-based line of an offset. */
function lineOf(offset: number, scope: Scope): number {
	const starts = scope.lineStarts;
	let low = 0;
	let high = starts.length - 1;
	while (low < high) {
		const middle = (low + high + 1) >> 1;
		if ((starts[middle] ?? 0) <= offset) low = middle;
		else high = middle - 1;
	}
	return low;
}

/**
 * Method names of a client's calls from segment `from` on, without trailing pass-through calls such as
 * `.promise()` or `.unwrap()`. `""` stands for a call of the client value itself.
 */
function clientMethods(segments: readonly ChainSegment[], from: number, directCall: boolean): string[] {
	const methods = directCall ? ["", ...callNames(segments, from)] : callNames(segments, from);
	while (methods.length && TRANSPARENT_METHODS.has(methods[methods.length - 1] ?? "")) methods.pop();
	return methods;
}

function callNames(segments: readonly ChainSegment[], from: number): string[] {
	const names: string[] = [];
	for (let index = from; index < segments.length; index++) {
		const segment = segments[index];
		if (segment?.call) names.push(segment.name);
	}
	return names;
}

const LABELS: Readonly<Record<string, string>> = {
	"host:filesystem:read": "Reads files",
	"host:filesystem:write": "Writes files",
	"host:processes:execute": "Starts process",
	"network:services:network": "Calls service",
	"network:clients:input": "Accepts requests",
	"network:database:read": "Queries records",
	"network:database:write": "Writes records",
	"host:database:read": "Queries records",
	"host:database:write": "Writes records",
	"network:queues:read": "Consumes messages",
	"network:queues:write": "Publishes messages",
};

function outcome(resource: string, kind: FlowEdge["kind"], confidence: FlowEdge["confidence"]): CallOutcome {
	return {
		resource,
		kind,
		incoming: kind === "read" || kind === "input",
		label: LABELS[`${resource}:${kind}`] ?? "Calls service",
		confidence,
	};
}

/** The project exports a chain rooted at an import (or an alias derived from one) may call. */
function importKeys(chain: CallChain, scope: Scope): ImportKey[] {
	const segments = chain.segments;
	const root = segments[0];
	if (!root) return [];
	const alias = scope.importedAliases.get(root.name);
	const keys = alias
		? alias.map((key) => ({ ...key, from: 1, directCall: root.call }))
		: bindingKeys(root, segments[1], scope);
	for (const key of keys) {
		const last = clientMethods(segments, key.from, key.directCall).at(-1);
		key.derived = last === undefined || last === "" || DERIVED_CLIENT_METHODS.has(last);
	}
	return keys;
}

function bindingKeys(root: ChainSegment, member: ChainSegment | undefined, scope: Scope): ImportKey[] {
	const binding = scope.source.bindings.get(root.name);
	if (!binding) return [];
	const language = scope.source.language;
	const specifier = language === "rust" ? [binding.module, ...binding.path].join("::") : binding.module;
	const target = scope.source.resolveImport(specifier);
	if (!target) return [];
	const keys: ImportKey[] = [];
	const add = (exportName: string, from: number, directCall: boolean): void => {
		keys.push({ target, exportName, from, directCall, derived: false });
	};
	if (language === "rust") add(binding.path.at(-1) ?? binding.module, 1, root.call);
	else if (binding.path.length === 1) add(binding.path[0] ?? "", 1, root.call);
	else if (binding.path.length === 0) {
		// A default or whole-module import may be the client itself or hold it as a member.
		if (language === "js") add("default", 1, root.call);
		if (member && !root.call) add(member.name, 2, member.call);
	}
	return keys;
}

const CLIENT_KINDS: readonly ClientKind[] = ["database", "sqlite", "http", "cloud", "queue", "server"];

function importedCalls(chain: CallChain, scope: Scope): ImportedClientCall[] {
	const calls: ImportedClientCall[] = [];
	for (const key of importKeys(chain, scope)) {
		for (const client of CLIENT_KINDS) {
			for (const result of walkClient(client, chain, key.from, key.directCall, scope).outcomes)
				calls.push({ target: key.target, exportName: key.exportName, client, outcome: result });
		}
	}
	return calls;
}
