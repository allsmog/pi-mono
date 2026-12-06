/** Bounded, local static overview: recognizable I/O call sites and separate import dependencies. */
import { createHash } from "node:crypto";
import { type BigIntStats, constants, type Dirent } from "node:fs";
import { lstat, open, opendir, realpath } from "node:fs/promises";
import { basename, dirname, extname, join, posix, resolve } from "node:path";
import { isWorkspaceSourceDirectory, isWorkspaceSourcePath } from "@earendil-works/pi-threat-model";
import ignore, { type Ignore } from "ignore";
import { readGitMetadata } from "./git-metadata.ts";
import type { FlowEdge, FlowEvidence, FlowGraph, FlowNode } from "./types.ts";

interface ImportReference {
	specifier: string;
	line: number;
	evidenceText: string;
}

interface IoHit {
	resource: string;
	kind: FlowEdge["kind"];
	incoming: boolean;
	label: string;
	confidence: FlowEdge["confidence"];
	count: number;
	evidence: FlowEvidence[];
}

interface SourceFile {
	path: string;
	language: string;
	lineCount: number;
	isEntry: boolean;
	group: string;
	componentId: string;
	imports: ImportReference[];
	ioHits: IoHit[];
}

interface SourceCandidate {
	path: string;
	language: string;
}

interface Manifest {
	directory: string;
	name?: string;
	binPaths: string[];
}

interface IgnoreScope {
	directory: string;
	rules: Ignore;
}

interface QuickAnalysisOptions {
	mode?: "quick" | "predigest";
	signal?: AbortSignal;
}

interface ConcurrencyLimiter {
	run<T>(task: () => Promise<T>): Promise<T>;
}

type SkipReason = "oversized" | "encoding" | "unreadable";

interface BoundedRead {
	content: string;
	bytes: number;
}

type DirectoryListing =
	| { status: "unreadable" }
	| { status: "too-large" }
	| {
			status: "listed";
			entries: Dirent[];
			truncated: boolean;
			ignoreFiles: (BoundedRead | undefined)[];
			ignoreError: boolean;
	  };

type SourceRead = { status: "read"; file: SourceFile; bytes: number } | { status: "skipped"; reason?: SkipReason };

interface ScanState {
	options: QuickAnalysisOptions;
	root: string;
	io: ConcurrencyLimiter;
	verifiedDirs: Set<string>;
	candidates: SourceCandidate[];
	files: SourceFile[];
	manifests: Manifest[];
	warnings: Set<string>;
	skipped: Map<SkipReason, number>;
	stopped: boolean;
	bytes: number;
	directories: number;
	entries: number;
}

class SkippedFileError extends Error {
	readonly reason: SkipReason;
	constructor(reason: SkipReason) {
		super(reason);
		this.reason = reason;
	}
}

const MAX_FILES = 15_000;
const MAX_BYTES = 128 * 1024 * 1024;
const MAX_DIRECTORIES = 10_000;
const MAX_ENTRIES = 250_000;
const MAX_ENTRIES_PER_DIRECTORY = 8_192;
// A directory is sorted before truncation; beyond this size it is skipped instead of holding every name in memory.
const MAX_LISTED_ENTRIES_PER_DIRECTORY = 262_144;
const MAX_DEPTH = 32;
const IO_CONCURRENCY = 24;
const FILE_BYTE_LIMIT = { source: 256 * 1024, manifest: 256 * 1024, ignore: 128 * 1024 } as const;
const IGNORE_FILES = [".gitignore", ".ignore", ".pi-flowignore"] as const;
const IGNORE_FILE_SET = new Set<string>(IGNORE_FILES);
const MANIFEST_FILES = new Set(["package.json", "Cargo.toml", "pyproject.toml"]);
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const MAX_COMPONENTS = 18;
const MAX_EVIDENCE = 8;
const SOURCE_LANGUAGES: Readonly<Record<string, string>> = {
	".ts": "TypeScript",
	".tsx": "TypeScript",
	".mts": "TypeScript",
	".cts": "TypeScript",
	".js": "JavaScript",
	".jsx": "JavaScript",
	".mjs": "JavaScript",
	".cjs": "JavaScript",
	".py": "Python",
	".rs": "Rust",
};
const SOURCE_EXTENSIONS = Object.keys(SOURCE_LANGUAGES);
// Dependency, cache, test and documentation directories are excluded at any depth.
const EXCLUDED_DIRECTORIES = new Set([
	"node_modules",
	"bower_components",
	"jspm_packages",
	"vendor",
	"__pycache__",
	"venv",
	"test",
	"tests",
	"__tests__",
	"testing",
	"fixtures",
	"__fixtures__",
	"snapshots",
	"__snapshots__",
	"generated",
	"__generated__",
	"docs",
	"examples",
]);
// Build-output and scratch names are excluded only beside a project or package manifest; `src/build/` is source.
const PACKAGE_ROOT_EXCLUDED_DIRECTORIES = new Set([
	"dist",
	"build",
	"out",
	"target",
	"coverage",
	"tmp",
	"temp",
	"logs",
]);
// .js files may contain JSX; TypeScript only allows it in .tsx because `<T>value` is a type assertion.
const JSX_EXTENSIONS = new Set([".tsx", ".jsx", ".js", ".mjs", ".cjs"]);
const FS_MODULES = new Set([
	"fs",
	"node:fs",
	"fs/promises",
	"node:fs/promises",
	"fs-extra",
	"fs-extra/esm",
	"graceful-fs",
	"original-fs",
]);
const SERVER_MODULES = new Set([
	// Node.js
	"http",
	"https",
	"http2",
	"net",
	"node:http",
	"node:https",
	"node:http2",
	"node:net",
	"express",
	"fastify",
	"koa",
	"@koa/router",
	"koa-router",
	"@hapi/hapi",
	"hapi",
	"restify",
	"polka",
	"hono",
	"@hono/node-server",
	"elysia",
	"h3",
	"connect",
	"micro",
	"@nestjs/core",
	"@nestjs/common",
	// Python
	"flask",
	"fastapi",
	"aiohttp",
	"sanic",
	"starlette",
	"bottle",
	"tornado",
	"django",
	// Rust
	"axum",
	"hyper",
	"actix_web",
	"warp",
	"rocket",
	"tide",
	"poem",
]);
const REGEX_PRECEDING_KEYWORDS = new Set([
	"return",
	"case",
	"throw",
	"in",
	"instanceof",
	"typeof",
	"void",
	"delete",
	"new",
	"yield",
	"await",
	"of",
	"else",
	"do",
	"default",
]);
const ROUTE_METHODS = "(?:get|post|put|patch|delete|options|head|all|route)";
// Route registration on an app/router-like receiver, e.g. `app.get(`, `router.post(`, `@app.route(`.
const ROUTE_RECEIVER_CALL = new RegExp(
	`\\b(?:app|application|router|server|srv|api|routes?|fastify|blueprint|bp|web|[A-Za-z_$][\\w$]*(?:App|Router|Server|Api|API|Routes?))\\s*\\.\\s*${ROUTE_METHODS}\\s*\\(`,
);
const ROUTE_METHOD_CALL = new RegExp(`\\.\\s*${ROUTE_METHODS}\\s*\\(`);
// Any receiver qualifies when the first argument is a literal URL path, e.g. `instance.get("/health", ...)`.
const ROUTE_PATH_ARGUMENT = new RegExp(`\\.\\s*${ROUTE_METHODS}\\s*\\(\\s*["'\`]/`);
// `.exec(` is also RegExp#exec, so it counts only on a database-like receiver or beside SQL text.
const DATABASE_EXEC_CALL =
	/\b(?:db|database|sqlite3?|conn|connection|con|cursor|cur|executor|sql|stmt|statement|tx|trx|transaction|pool|[A-Za-z_$][\w$]*(?:Db|DB|Database|Sqlite|SQLite|Conn|Connection|Cursor|Executor|Sql|SQL|Stmt|Statement|Transaction))\s*\.\s*exec\s*\(/;
const SQL_STATEMENT = /\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE|PRAGMA|WITH)\b/;
const QUOTED_SECRET_ASSIGNMENT =
	/(["']?(?:[A-Za-z0-9_$-]*(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|private[_-]?key|signing[_-]?key|token|password|passwd|authorization|cookie|credential)[A-Za-z0-9_$-]*)["']?\s*[:=]\s*)(["'`])(?:\\.|(?!\2)[\s\S])*?\2/gi;
const QUERY_SECRET_PARAM =
	/([?&][a-z0-9_-]*(?:token|key|secret|password|passwd|auth|sig|signature|credential)=)[^&\s"'`#]+/gi;
const BASIC_AUTH_URL = /(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s"'`@]+@)/gi;
const AUTH_SCHEME_VALUE = /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}/gi;
const PROVIDER_SECRET_TOKEN =
	/\b(?:(?:sk-(?:ant-|proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|glpat-|npm_|hf_|pypi-|(?:sk|pk|rk)_(?:live|test)_)[A-Za-z0-9_-]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g;
const PRIVATE_KEY_HEADER = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/gi;

/** Analyze source beneath root without executing project code, Git, or contacting external services. */
export async function analyzeProject(root: string, options: QuickAnalysisOptions = {}): Promise<FlowGraph> {
	options.signal?.throwIfAborted();
	const startedAt = performance.now();
	const projectRoot = await realpath(resolve(root));
	if (!(await lstat(projectRoot)).isDirectory()) throw new Error("The project root must be a directory.");
	const state: ScanState = {
		options,
		root: projectRoot,
		io: createLimiter(IO_CONCURRENCY, options.signal),
		verifiedDirs: new Set([projectRoot]),
		candidates: [],
		files: [],
		manifests: [],
		skipped: new Map(),
		stopped: false,
		bytes: 0,
		directories: 0,
		entries: 0,
		warnings: new Set([
			"Static heuristic analysis, not runtime tracing or taint analysis. Detected means a recognizable source pattern; inferred connections need review.",
			"Imports are dependency edges, not proof that data flows between components. Dynamic dispatch, aliases, generated code and template expressions may be missed.",
			"Scans TypeScript, JavaScript, Python and Rust. Conventional test/generated filenames, dependency/test/example/docs directories, build-output directories beside a project or package manifest, hidden paths, secret-named files and symlinks are excluded; .gitignore, .ignore and .pi-flowignore are honored. Inline tests and unusually named generated code may remain.",
		]),
	};
	const metadataPromise = options.mode === "predigest" ? undefined : readGitMetadata(projectRoot);
	// Traversal order alone decides which files fit the limits, so truncated scans are reproducible.
	await walkDirectory("", [], startListing("", state), state);
	await readSources(state);
	reportSkippedFiles(state);
	state.files.sort((left, right) => compareText(left.path, right.path));
	state.manifests.sort((left, right) => compareText(left.directory, right.directory));
	const nodes = groupComponents(state);
	const edges = new Map<string, FlowEdge>();
	const fileIndex = new Map<string, SourceFile>();
	const firstFileByDir = new Map<string, SourceFile>();
	for (const file of state.files) {
		fileIndex.set(file.path, file);
		let slash = file.path.indexOf("/");
		while (slash !== -1) {
			const prefix = file.path.slice(0, slash);
			if (!firstFileByDir.has(prefix)) firstFileByDir.set(prefix, file);
			slash = file.path.indexOf("/", slash + 1);
		}
	}
	const workspaces = state.manifests
		.filter((manifest) => manifest.name)
		.sort(
			(a, b) =>
				(b.name?.length ?? 0) - (a.name?.length ?? 0) ||
				compareText(a.name ?? "", b.name ?? "") ||
				compareText(a.directory, b.directory),
		);
	const manifestsByDir = [...state.manifests].sort(
		(a, b) => b.directory.length - a.directory.length || compareText(a.directory, b.directory),
	);
	for (const file of state.files) {
		options.signal?.throwIfAborted();
		for (const reference of file.imports) {
			const target = resolveImport(file, reference.specifier, fileIndex, firstFileByDir, workspaces, manifestsByDir);
			if (target && target.componentId !== file.componentId) {
				addEdge(edges, file.componentId, target.componentId, "dependency", "Imports", "detected", {
					file: file.path,
					line: reference.line,
					text: reference.evidenceText,
				});
			}
		}
		emitIoHits(file, nodes, edges);
	}
	const metadata = (await metadataPromise) ?? { gitBranch: "Not inspected" };
	options.signal?.throwIfAborted();
	const projectManifest = state.manifests.find((manifest) => manifest.directory === "");
	if (!state.files.length)
		state.warnings.add("No supported application source files were found within the scan limits.");
	return {
		version: 1,
		project: {
			name: (options.mode === "predigest" ? undefined : projectManifest?.name) || basename(projectRoot),
			root: projectRoot,
			scannedAt: new Date().toISOString(),
			...metadata,
			fileCount: state.files.length,
			lineCount: state.files.reduce((sum, file) => sum + file.lineCount, 0),
			durationMs: Math.round(performance.now() - startedAt),
			languages: [...new Set(state.files.map((file) => file.language))].sort(compareText),
		},
		nodes: [...nodes.values()],
		edges: [...edges.values()].sort((a, b) => compareText(a.id, b.id)),
		files: state.files.map((file) => ({
			path: file.path,
			language: file.language,
			lines: file.lineCount,
			componentId: file.componentId,
		})),
		warnings: [...state.warnings],
	};
}

function createLimiter(limit: number, signal?: AbortSignal): ConcurrencyLimiter {
	let active = 0;
	const queue: (() => void)[] = [];
	return {
		run<T>(task: () => Promise<T>): Promise<T> {
			return new Promise<T>((resolvePromise, rejectPromise) => {
				const start = (): void => {
					if (signal?.aborted) {
						rejectPromise(signal.reason);
						const next = queue.shift();
						if (next) next();
						return;
					}
					active++;
					task()
						.then(resolvePromise, rejectPromise)
						.finally(() => {
							active--;
							const next = queue.shift();
							if (next) next();
						});
				};
				if (active < limit) start();
				else queue.push(start);
			});
		},
	};
}

function stopAtScanLimit(state: ScanState): void {
	state.stopped = true;
	state.warnings.add(
		"Scan limit reached: at most 15,000 source files, 128 MiB of file contents and 250,000 directory entries are inspected, in sorted path order. This overview is partial.",
	);
}

function addScannedBytes(state: ScanState, bytes: number): boolean {
	if (state.bytes + bytes > MAX_BYTES) {
		stopAtScanLimit(state);
		return false;
	}
	state.bytes += bytes;
	return true;
}

function startListing(directory: string, state: ScanState): Promise<DirectoryListing> {
	// Listings are prefetched concurrently; an abort is rethrown by the traversal that awaits it.
	return state.io.run(() => listDirectory(directory, state)).catch((): DirectoryListing => ({ status: "unreadable" }));
}

/** Depth-first traversal in sorted name order; only directory listings are prefetched in parallel. */
async function walkDirectory(
	directory: string,
	inherited: IgnoreScope[],
	listing: Promise<DirectoryListing>,
	state: ScanState,
): Promise<void> {
	state.options.signal?.throwIfAborted();
	if (state.stopped) return;
	if (state.directories >= MAX_DIRECTORIES || (directory && directory.split("/").length > MAX_DEPTH)) {
		state.warnings.add("Directory depth or count limit reached. This overview is partial.");
		return;
	}
	state.directories++;
	const listed = await listing;
	state.options.signal?.throwIfAborted();
	if (listed.status === "unreadable") {
		state.warnings.add("Skipped a directory that could not be read at its project path.");
		return;
	}
	if (listed.status === "too-large") {
		state.warnings.add(
			`Skipped a directory with more than ${MAX_LISTED_ENTRIES_PER_DIRECTORY.toLocaleString("en-US")} entries.`,
		);
		return;
	}
	if (listed.truncated) {
		state.warnings.add(
			"Directories with more than 8,192 entries were scanned partially: only their first 8,192 names in sorted order were inspected.",
		);
	}

	let scopes = inherited;
	if (listed.ignoreError) {
		state.warnings.add(`Could not read ignore rules in ${directory || "."}; built-in exclusions still apply.`);
	}
	const rules = ignore();
	let addedRules = false;
	for (const file of listed.ignoreFiles) {
		if (!file) continue;
		if (!addScannedBytes(state, file.bytes)) return;
		if (hasIgnoreRules(file.content)) {
			rules.add(file.content);
			addedRules = true;
		}
	}
	if (addedRules) scopes = [...inherited, { directory, rules }];

	const isPackageRoot =
		directory === "" || listed.entries.some((entry) => entry.isFile() && MANIFEST_FILES.has(entry.name));
	const subdirectories: string[] = [];
	const manifestFiles: string[] = [];

	for (const entry of listed.entries) {
		if (entry.isSymbolicLink()) continue;
		const isDirectory = entry.isDirectory();
		const lowerName = entry.name.toLowerCase();
		if (
			isDirectory &&
			(EXCLUDED_DIRECTORIES.has(lowerName) || (isPackageRoot && PACKAGE_ROOT_EXCLUDED_DIRECTORIES.has(lowerName)))
		)
			continue;
		if (state.entries >= MAX_ENTRIES) {
			stopAtScanLimit(state);
			break;
		}
		state.entries++;
		const relativePath = directory ? `${directory}/${entry.name}` : entry.name;
		if (!(isDirectory ? isWorkspaceSourceDirectory(relativePath) : isWorkspaceSourcePath(relativePath))) continue;
		if (isIgnored(relativePath, isDirectory, scopes)) continue;
		if (isDirectory) {
			subdirectories.push(relativePath);
			continue;
		}
		if (!entry.isFile()) continue;
		if (MANIFEST_FILES.has(entry.name)) {
			manifestFiles.push(relativePath);
			continue;
		}
		const language = SOURCE_LANGUAGES[extname(entry.name)];
		if (!language || isExcludedSource(entry.name)) continue;
		if (state.candidates.length >= MAX_FILES) {
			stopAtScanLimit(state);
			break;
		}
		// Reserve the file's slot now; reading happens later, so read timing cannot change the selection.
		state.candidates.push({ path: relativePath, language });
	}

	// Manifests are read in sorted order within a directory so name precedence is stable.
	for (const path of manifestFiles) {
		state.options.signal?.throwIfAborted();
		await state.io.run(() => readManifest(path, directory, state));
		if (state.stopped) return;
	}

	const listings: Promise<DirectoryListing>[] = [];
	for (let index = 0; index < subdirectories.length && !state.stopped; index++) {
		for (let ahead = index; ahead < Math.min(subdirectories.length, index + IO_CONCURRENCY); ahead++) {
			listings[ahead] ??= startListing(subdirectories[ahead], state);
		}
		await walkDirectory(subdirectories[index], scopes, listings[index], state);
	}
}

/** Read reserved source files concurrently and commit them strictly in traversal order. */
async function readSources(state: ScanState): Promise<void> {
	const { candidates } = state;
	const reads: Promise<SourceRead>[] = [];
	for (let index = 0; index < candidates.length; index++) {
		for (let ahead = index; ahead < Math.min(candidates.length, index + IO_CONCURRENCY * 2); ahead++) {
			reads[ahead] ??= state.io
				.run(() => readSource(candidates[ahead], state))
				.catch((): SourceRead => ({ status: "skipped", reason: "unreadable" }));
		}
		const result = await reads[index];
		state.options.signal?.throwIfAborted();
		if (result.status === "skipped") {
			if (result.reason) state.skipped.set(result.reason, (state.skipped.get(result.reason) ?? 0) + 1);
			continue;
		}
		if (!addScannedBytes(state, result.bytes)) return;
		state.files.push(result.file);
	}
}

async function readSource(candidate: SourceCandidate, state: ScanState): Promise<SourceRead> {
	state.options.signal?.throwIfAborted();
	try {
		const read = await readBounded(candidate.path, "source", state);
		if (!read) return { status: "skipped" };
		return {
			status: "read",
			bytes: read.bytes,
			file: analyzeSourceFile(candidate.path, candidate.language, read.content, state.options.mode),
		};
	} catch (error) {
		return { status: "skipped", reason: error instanceof SkippedFileError ? error.reason : "unreadable" };
	}
}

function reportSkippedFiles(state: ScanState): void {
	const count = (reason: SkipReason): string => {
		const total = state.skipped.get(reason) ?? 0;
		return `${total.toLocaleString("en-US")} source file${total === 1 ? "" : "s"}`;
	};
	if (state.skipped.has("oversized"))
		state.warnings.add(`Skipped ${count("oversized")} larger than 256 KiB (the per-file read limit).`);
	if (state.skipped.has("encoding"))
		state.warnings.add(`Skipped ${count("encoding")} with binary or non-UTF-8 content.`);
	if (state.skipped.has("unreadable"))
		state.warnings.add(
			`Could not safely read ${count("unreadable")}: not a regular file, changed while being read, or not readable at its project path.`,
		);
}

function hasIgnoreRules(content: string): boolean {
	for (const line of content.split(/\r?\n/)) {
		if (line.trim().length > 0 && !line.startsWith("#")) return true;
	}
	return false;
}

async function listDirectory(directory: string, state: ScanState): Promise<DirectoryListing> {
	state.options.signal?.throwIfAborted();
	const absolute = join(state.root, directory);
	try {
		const before = await lstat(absolute, { bigint: true });
		if (!before.isDirectory()) throw new Error();
		if (!state.verifiedDirs.has(absolute)) {
			if ((await realpath(absolute)) !== absolute) throw new Error();
			state.verifiedDirs.add(absolute);
		}
		const entries: Dirent[] = [];
		const presentIgnore = new Set<string>();
		let rawCount = 0;
		for await (const entry of await opendir(absolute)) {
			// Enumeration order is filesystem-specific, so collect every name and sort before truncating.
			if (++rawCount > MAX_LISTED_ENTRIES_PER_DIRECTORY) return { status: "too-large" };
			if (IGNORE_FILE_SET.has(entry.name)) presentIgnore.add(entry.name);
			else if (!entry.name.startsWith(".")) entries.push(entry);
		}
		// Discard listings of a directory replaced while it was being read.
		const after = await lstat(absolute, { bigint: true });
		if (!after.isDirectory() || after.dev !== before.dev || after.ino !== before.ino) throw new Error();
		entries.sort((left, right) => compareText(left.name, right.name));
		const truncated = entries.length > MAX_ENTRIES_PER_DIRECTORY;
		if (truncated) entries.length = MAX_ENTRIES_PER_DIRECTORY;
		let ignoreError = false;
		const ignoreFiles: (BoundedRead | undefined)[] = [];
		for (const name of IGNORE_FILES) {
			if (!presentIgnore.has(name)) continue;
			try {
				ignoreFiles.push(await readBounded(directory ? `${directory}/${name}` : name, "ignore", state));
			} catch {
				ignoreError = true;
			}
		}
		return { status: "listed", entries, truncated, ignoreFiles, ignoreError };
	} catch {
		state.options.signal?.throwIfAborted();
		return { status: "unreadable" };
	}
}

function isIgnored(path: string, directory: boolean, scopes: IgnoreScope[]): boolean {
	let ignored = false;
	for (const scope of scopes) {
		const relativePath = scope.directory ? path.slice(scope.directory.length + 1) : path;
		const result = scope.rules.test(`${relativePath}${directory ? "/" : ""}`);
		if (result.ignored) ignored = true;
		else if (result.unignored) ignored = false;
	}
	return ignored;
}

function isExcludedSource(name: string): boolean {
	return (
		/(?:\.d\.[cm]?ts|\.(?:test|spec|generated|gen|min|bundle)\.[^.]+)$/i.test(name) ||
		/^(?:test_|conftest\.)/i.test(name) ||
		/^(?:vitest|vite|webpack|rollup|jest|playwright|eslint|babel|tailwind|postcss)\.config\./i.test(name)
	);
}

/**
 * Read one regular file beneath the verified project root. Hard links are read: unlike symlinks, the path
 * itself stays inside the root, and the opened inode is checked against the path's lstat before and after.
 */
async function readBounded(
	path: string,
	kind: keyof typeof FILE_BYTE_LIMIT,
	state: ScanState,
): Promise<BoundedRead | undefined> {
	const name = posix.basename(path);
	if (!isWorkspaceSourcePath(path) || (kind === "ignore" && !IGNORE_FILE_SET.has(name))) {
		throw new SkippedFileError("unreadable");
	}
	const absolute = join(state.root, path);
	const parentDir = dirname(absolute);
	if (!state.verifiedDirs.has(parentDir)) {
		if ((await realpath(parentDir)) !== parentDir) throw new SkippedFileError("unreadable");
		state.verifiedDirs.add(parentDir);
	}
	const fileLimit = FILE_BYTE_LIMIT[kind];
	let expected: BigIntStats;
	try {
		expected = await lstat(absolute, { bigint: true });
	} catch (error) {
		if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined;
		throw error;
	}
	if (!expected.isFile()) throw new SkippedFileError("unreadable");
	if (expected.size > BigInt(fileLimit)) throw new SkippedFileError("oversized");

	// Recheck the opened file identity before reading. Parent directory realpath is verified and cached above.
	const handle = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		const opened = await handle.stat({ bigint: true });
		if (
			!opened.isFile() ||
			opened.dev !== expected.dev ||
			opened.ino !== expected.ino ||
			opened.size !== expected.size ||
			opened.mtimeNs !== expected.mtimeNs ||
			opened.ctimeNs !== expected.ctimeNs
		)
			throw new SkippedFileError("unreadable");

		const buffer = Buffer.alloc(Math.min(Number(opened.size) + 1, fileLimit + 1));
		let total = 0;
		while (total < buffer.length) {
			const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
			if (!bytesRead) break;
			total += bytesRead;
		}
		const after = await handle.stat({ bigint: true });
		if (
			total !== Number(opened.size) ||
			after.size !== opened.size ||
			after.mtimeNs !== opened.mtimeNs ||
			after.ctimeNs !== opened.ctimeNs
		)
			throw new SkippedFileError("unreadable");
		const bytes = buffer.subarray(0, total);
		if (bytes.includes(0)) throw new SkippedFileError("encoding");
		try {
			return { content: utf8Decoder.decode(bytes), bytes: total };
		} catch {
			throw new SkippedFileError("encoding");
		}
	} finally {
		await handle.close();
	}
}

async function readManifest(path: string, directory: string, state: ScanState): Promise<void> {
	try {
		const read = await readBounded(path, "manifest", state);
		if (!read || !addScannedBytes(state, read.bytes)) return;
		const { content } = read;
		if (!content) return;
		let name: string | undefined;
		const binPaths: string[] = [];
		if (path.endsWith("package.json")) {
			// Package manifests are untrusted project input; validate only the fields used here.
			const value: unknown = JSON.parse(content);
			if (!value || typeof value !== "object" || Array.isArray(value)) return;
			if ("name" in value && typeof value.name === "string") name = cleanManifestName(value.name);
			if ("bin" in value) {
				const bins =
					typeof value.bin === "string"
						? [value.bin]
						: value.bin && typeof value.bin === "object"
							? Object.values(value.bin)
							: [];
				for (const bin of bins)
					if (typeof bin === "string") binPaths.push(posix.normalize(posix.join(directory, bin)));
			}
		} else {
			name = readTomlManifestName(content, path.endsWith("Cargo.toml"));
		}
		const existing = state.manifests.find((manifest) => manifest.directory === directory);
		if (!existing) state.manifests.push({ directory, name, binPaths });
		else {
			existing.name ??= name;
			existing.binPaths.push(...binPaths);
		}
	} catch {
		state.warnings.add(`Could not parse ${path}; directory names will be used where needed.`);
	}
}

function cleanManifestName(raw: string): string | undefined {
	const cleaned = raw
		.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
		.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
		.replace(/[\p{Cc}\p{Cf}]/gu, "")
		.trim()
		.slice(0, 160);
	return cleaned || undefined;
}

function readTomlManifestName(content: string, isCargo: boolean): string | undefined {
	let section = "";
	let multiline: string | undefined;
	let fallbackName: string | undefined;
	for (const line of content.split(/\r?\n/)) {
		if (!multiline) {
			const header = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
			if (header) {
				section = header[1].trim();
				continue;
			}
			const isPrimary = isCargo ? section === "package" : section === "project";
			const isSecondary = !isCargo && section === "tool.poetry";
			if (isPrimary || isSecondary) {
				const match = /^\s*name\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$/.exec(line);
				const parsed = match ? cleanManifestName(match[1] ?? match[2] ?? "") : undefined;
				if (parsed) {
					if (isPrimary) return parsed;
					fallbackName ??= parsed;
				}
			}
		}
		let quoted: string | undefined;
		for (let i = 0; i < line.length; i++) {
			const ch = line[i];
			if ((multiline === '"""' || quoted === '"') && ch === "\\") {
				i++;
				continue;
			}
			if (multiline) {
				if (line.startsWith(multiline, i)) {
					i += 2;
					while (line[i + 1] === ch) i++;
					multiline = undefined;
				}
			} else if (quoted) {
				if (ch === quoted) quoted = undefined;
			} else if (ch === "#") {
				break;
			} else if (ch === '"' || ch === "'") {
				if (line.startsWith(ch.repeat(3), i)) {
					multiline = ch.repeat(3);
					i += 2;
				} else quoted = ch;
			}
		}
	}
	return fallbackName;
}

function analyzeSourceFile(
	path: string,
	language: string,
	content: string,
	mode: QuickAnalysisOptions["mode"],
): SourceFile {
	const lines = content ? content.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n") : [];
	const jsx = JSX_EXTENSIONS.has(extname(path));
	const masked = maskNonCode(content, language, jsx);
	const imports = extractImports(language, content, masked, lines, mode);
	const ioHits = collectIoHits(path, language, content, masked, lines, imports, mode, jsx);
	const isEntry =
		/(?:^|\/)(?:cli|main|server)\.[cm]?[jt]s$/.test(path) ||
		(language === "Rust" && /\bfn\s+main\s*\(/.test(masked)) ||
		(language === "Python" && hasPythonMain(content, masked));
	return {
		path,
		language,
		lineCount: lines.length,
		isEntry,
		group: "",
		componentId: "",
		imports,
		ioHits,
	};
}

function hasPythonMain(content: string, masked: string): boolean {
	for (const match of content.matchAll(/\bif\s+__name__\s*==\s*["']__main__["']/g)) {
		const start = match.index;
		if (masked[start]?.trim() && masked.slice(start, start + match[0].length).includes("==")) return true;
	}
	return false;
}

function groupComponents(state: ScanState): Map<string, FlowNode> {
	const manifests = [...state.manifests].sort(
		(left, right) => right.directory.length - left.directory.length || compareText(left.directory, right.directory),
	);
	const groupCounts = new Map<string, number>();
	for (const file of state.files) {
		const manifest = manifests.find((item) => item.directory && file.path.startsWith(`${item.directory}/`));
		const parts = file.path.split("/");
		file.group =
			["packages", "apps", "services", "crates"].includes(parts[0] ?? "") && parts.length > 2
				? parts.slice(0, 2).join("/")
				: manifest?.directory ||
					(["src", "lib", "source"].includes(parts[0] ?? "")
						? parts.length > 2
							? parts.slice(0, 2).join("/")
							: "."
						: parts.length > 1
							? (parts[0] ?? ".")
							: ".");
		groupCounts.set(file.group, (groupCounts.get(file.group) ?? 0) + 1);
	}
	const ranked = [...groupCounts].sort((a, b) => b[1] - a[1] || compareText(a[0], b[0]));
	const kept = new Set(
		ranked.slice(0, ranked.length > MAX_COMPONENTS ? MAX_COMPONENTS - 1 : MAX_COMPONENTS).map(([group]) => group),
	);
	if (ranked.length > MAX_COMPONENTS)
		state.warnings.add(
			`Overview groups ${ranked.length - kept.size} smaller components under Other to keep at most ${MAX_COMPONENTS} project nodes readable.`,
		);
	const nodes = new Map<string, FlowNode>();
	const binPaths = new Set(state.manifests.flatMap((manifest) => manifest.binPaths));
	for (const file of state.files) {
		const group = kept.has(file.group) ? file.group : "__other__";
		file.componentId = `component:${encodeURIComponent(group)}`;
		let node = nodes.get(file.componentId);
		if (!node) {
			node = {
				id: file.componentId,
				label: componentLabel(group),
				kind: "process",
				boundary: "project",
				description:
					group === "__other__"
						? "Smaller source components grouped for this overview."
						: `Application source grouped by ${group === "." ? "the project root" : group}. Connections are static evidence, not an execution trace.`,
				files: [],
				technologies: [],
			};
			nodes.set(node.id, node);
		}
		node.files.push(file.path);
		if (!node.technologies.includes(file.language)) node.technologies.push(file.language);
		if (file.isEntry || binPaths.has(file.path)) node.kind = "entry";
	}
	return nodes;
}

function componentLabel(group: string): string {
	if (group === ".") return "Application";
	if (group === "__other__") return "Other components";
	const name = posix.basename(group).replace(/[-_]/g, " ");
	if (["ai", "tui", "mcp", "api", "ui", "cli"].includes(name)) return name.toUpperCase();
	return name.charAt(0).toUpperCase() + name.slice(1);
}

function maskNonCode(content: string, language: string, jsx: boolean): string {
	// Preserve byte-independent JS string offsets and line numbers while ignoring comments and string payloads.
	// Templates are intentionally masked in full; evaluating their expressions is outside this scanner's scope.
	if (language === "JavaScript" || language === "TypeScript") return maskJsTs(content, "all", jsx);
	const pattern =
		language === "Python"
			? /"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|#[^\n]*/g
			: /\bb?r(#*)"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'(?:\\.|[^'\\])'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;
	return content.replace(pattern, (match) => match.replace(/[^\r\n]/g, " "));
}

function maskComments(content: string, language: string, jsx: boolean): string {
	if (language === "JavaScript" || language === "TypeScript") return maskJsTs(content, "comments", jsx);
	if (language === "Python") {
		const pattern =
			/"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|#[^\n]*/g;
		return content.replace(pattern, (match) => (match.startsWith("#") ? match.replace(/[^\r\n]/g, " ") : match));
	}
	const pattern = /\bb?r(#*)"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'(?:\\.|[^'\\])'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;
	return content.replace(pattern, (match) =>
		match.startsWith("//") || match.startsWith("/*") ? match.replace(/[^\r\n]/g, " ") : match,
	);
}

/** JSX context enclosing the scanner position; an empty stack is ordinary module code. */
type JsxFrame = { kind: "tag"; closing: boolean } | { kind: "text" } | { kind: "expression"; braces: number };

function isTypeParameterList(content: string, start: number): boolean {
	const head = content.slice(start, start + 240);
	return (
		/^<\s*[A-Za-z_$][\w$]*\s*(?:,|=|extends\b)/.test(head) ||
		/^<[A-Za-z_$][\w$]*>\s*\([^()]*\)\s*(?::[^;{}()=]*)?=>/.test(head)
	);
}

function maskJsTs(content: string, mode: "all" | "comments", jsx: boolean): string {
	const out: string[] = [];
	const len = content.length;
	let i = 0;
	let lastFlush = 0;
	let regexAllowed = true;
	const stack: JsxFrame[] = [];
	const maskRange = (start: number, end: number): void => {
		if (start > lastFlush) out.push(content.slice(lastFlush, start));
		out.push(content.slice(start, end).replace(/[^\r\n]/g, " "));
		lastFlush = end;
	};
	const finishElement = (): void => {
		// A completed element is a value in code, or one more child inside its parent element's text.
		if (stack.at(-1)?.kind !== "text") regexAllowed = false;
	};
	while (i < len) {
		const ch = content[i];
		const next = content[i + 1];
		const frame = stack.at(-1);
		if (frame?.kind === "text") {
			// JSX text is prose, not code: quotes and backticks in it do not start strings.
			const start = i;
			while (i < len && content[i] !== "<" && content[i] !== "{") i++;
			if (mode === "all" && i > start) maskRange(start, i);
			if (i >= len) break;
			if (content[i] === "{") {
				stack.push({ kind: "expression", braces: 0 });
				regexAllowed = true;
				i++;
			} else {
				stack.push({ kind: "tag", closing: content[i + 1] === "/" });
				i += content[i + 1] === "/" ? 2 : 1;
			}
			continue;
		}
		if (frame?.kind === "tag") {
			if (ch === '"' || ch === "'") {
				const start = i;
				i++;
				while (i < len && content[i] !== ch) i++;
				if (i < len) i++;
				if (mode === "all") maskRange(start, i);
			} else if (ch === "{") {
				stack.push({ kind: "expression", braces: 0 });
				regexAllowed = true;
				i++;
			} else if (ch === "/" && next === ">") {
				stack.pop();
				i += 2;
				finishElement();
			} else if (ch === ">") {
				stack.pop();
				i++;
				if (!frame.closing) stack.push({ kind: "text" });
				else {
					if (stack.at(-1)?.kind === "text") stack.pop();
					finishElement();
				}
			} else i++;
			continue;
		}
		if (ch === "/" && next === "/") {
			const start = i;
			i += 2;
			while (i < len && content[i] !== "\n" && content[i] !== "\r") i++;
			maskRange(start, i);
			continue;
		}
		if (ch === "/" && next === "*") {
			const start = i;
			i += 2;
			while (i < len && !(content[i] === "*" && content[i + 1] === "/")) i++;
			if (i < len) i += 2;
			maskRange(start, i);
			continue;
		}
		if (ch === '"' || ch === "'" || ch === "`") {
			const start = i;
			const quote = ch;
			i++;
			while (i < len) {
				const cur = content[i];
				if (cur === "\\") {
					i += content[i + 1] === "\r" && content[i + 2] === "\n" ? 3 : 2;
					continue;
				}
				if (cur === quote) {
					i++;
					break;
				}
				if (quote !== "`" && (cur === "\n" || cur === "\r")) break;
				i++;
			}
			if (mode === "all") maskRange(start, i);
			regexAllowed = false;
			continue;
		}
		if (ch === "/" && regexAllowed) {
			let j = i + 1;
			let inClass = false;
			let closed = false;
			while (j < len) {
				const cur = content[j];
				if (cur === "\n" || cur === "\r") break;
				if (cur === "\\") {
					j += 2;
					continue;
				}
				if (inClass) {
					if (cur === "]") inClass = false;
				} else if (cur === "[") {
					inClass = true;
				} else if (cur === "/") {
					j++;
					while (j < len && /[a-z]/i.test(content[j])) j++;
					closed = true;
					break;
				}
				j++;
			}
			if (closed) {
				if (mode === "all") maskRange(i, j);
				i = j;
				regexAllowed = false;
				continue;
			}
		}
		// `<` where an expression may start opens a JSX element (or fragment) unless it is a generic arrow function.
		if (jsx && ch === "<" && regexAllowed && /[A-Za-z>]/.test(next ?? "") && !isTypeParameterList(content, i)) {
			stack.push({ kind: "tag", closing: false });
			i++;
			continue;
		}
		if (frame?.kind === "expression" && (ch === "{" || ch === "}")) {
			i++;
			regexAllowed = true;
			if (ch === "{") frame.braces++;
			else if (frame.braces > 0) frame.braces--;
			else {
				// The `{expression}` ends; scanning resumes in its enclosing tag or text.
				stack.pop();
			}
			continue;
		}
		if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
			i++;
			continue;
		}
		if ((ch === "+" && next === "+") || (ch === "-" && next === "-")) {
			i += 2;
			continue;
		}
		if (/[A-Za-z_$]/.test(ch)) {
			const start = i;
			i++;
			while (i < len && /[A-Za-z0-9_$]/.test(content[i])) i++;
			regexAllowed = REGEX_PRECEDING_KEYWORDS.has(content.slice(start, i));
			continue;
		}
		if (ch >= "0" && ch <= "9") {
			i++;
			while (i < len && /[0-9a-zA-Z_.]/.test(content[i])) i++;
			regexAllowed = false;
			continue;
		}
		i++;
		regexAllowed = ch !== ")" && ch !== "]";
	}
	if (lastFlush === 0) return content;
	if (lastFlush < len) out.push(content.slice(lastFlush));
	return out.join("");
}

function extractImports(
	language: string,
	content: string,
	masked: string,
	lines: string[],
	mode: QuickAnalysisOptions["mode"],
): ImportReference[] {
	const references: ImportReference[] = [];
	const pattern =
		language === "Python"
			? /\b(?:from\s+([.\w]+)\s+import|import\s+([\w.]+))/g
			: language === "Rust"
				? /\b(?:use\s+([\w:]+)|mod\s+(\w+)\s*;)/g
				: /\b(?:from\s*["']([^"']+)["']|import\s*["']([^"']+)["']|(?:import|require)\s*\(\s*["']([^"']+)["']\s*\))/g;
	let line = 1;
	let cursor = 0;
	for (const match of content.matchAll(pattern)) {
		const offset = match.index;
		if (!masked[offset]?.trim()) continue;
		const specifier = match[1] || match[2] || match[3];
		if (!specifier || specifier.length > 1_024) continue;
		while (cursor < offset) if (content[cursor++] === "\n") line++;
		references.push({ specifier, line, evidenceText: formatEvidenceText(lines[line - 1] ?? "", mode) });
	}
	return references;
}

function resolveImport(
	file: SourceFile,
	specifier: string,
	files: Map<string, SourceFile>,
	firstFileByDir: Map<string, SourceFile>,
	workspaces: Manifest[],
	manifestsByDir: Manifest[],
): SourceFile | undefined {
	const bases: string[] = [];
	let fallbackManifestDir: string | undefined;
	if (file.language === "Python") {
		const dots = /^\.+/.exec(specifier)?.[0].length ?? 0;
		const name = specifier.slice(dots).replace(/\./g, "/");
		if (dots) bases.push(posix.join(posix.dirname(file.path), "../".repeat(dots - 1), name));
		else bases.push(name, `src/${name}`, posix.join(posix.dirname(file.path), name));
	} else if (file.language === "Rust") {
		const packageRoot =
			manifestsByDir.find((item) => item.directory && file.path.startsWith(`${item.directory}/`))?.directory ?? "";
		const segments = specifier.split("::");
		if (segments[0] === "crate") bases.push(posix.join(packageRoot, "src", ...segments.slice(1)));
		else if (segments[0] === "super") bases.push(posix.join(posix.dirname(file.path), "..", ...segments.slice(1)));
		else if (segments[0] === "self") bases.push(posix.join(posix.dirname(file.path), ...segments.slice(1)));
		else if (!specifier.includes("::")) bases.push(posix.join(posix.dirname(file.path), specifier));
	} else if (specifier.startsWith(".")) {
		bases.push(posix.normalize(posix.join(posix.dirname(file.path), specifier)));
	} else {
		const manifest = workspaces.find((item) => specifier === item.name || specifier.startsWith(`${item.name}/`));
		if (manifest?.name) {
			const suffix = specifier.slice(manifest.name.length).replace(/^\//, "");
			bases.push(
				posix.join(manifest.directory, "src", suffix || "index"),
				posix.join(manifest.directory, suffix || "index"),
			);
			if (!suffix && manifest.directory) fallbackManifestDir = manifest.directory;
		}
	}
	for (const base of bases) {
		const stem = base.replace(/\.(?:[cm]?[jt]sx?)$/, "");
		const candidates = [
			base,
			stem,
			...SOURCE_EXTENSIONS.map((extension) => stem + extension),
			...SOURCE_EXTENSIONS.map((extension) => `${stem}/index${extension}`),
			`${stem}/__init__.py`,
			`${stem}/mod.rs`,
		];
		for (const candidate of candidates) {
			const target = files.get(candidate);
			if (target) return target;
		}
		if (file.language === "Rust") {
			// A use path can end with a symbol rather than a module.
			const parent = files.get(`${posix.dirname(base)}.rs`) ?? files.get(`${posix.dirname(base)}/mod.rs`);
			if (parent) return parent;
		}
	}
	return fallbackManifestDir ? firstFileByDir.get(fallbackManifestDir) : undefined;
}

const RESOURCES: Readonly<Record<string, Omit<FlowNode, "id" | "files">>> = {
	"host:stdin": {
		label: "Terminal input",
		kind: "entry",
		boundary: "host",
		description: "Standard input and interactive terminal reads detected in source.",
		technologies: ["stdin"],
	},
	"host:stdout": {
		label: "Console / stdout",
		kind: "external",
		boundary: "host",
		description: "Console logging and standard-output writes. Browser console calls may also appear here.",
		technologies: ["stdout", "stderr"],
	},
	"host:filesystem": {
		label: "Local filesystem",
		kind: "store",
		boundary: "host",
		description: "Filesystem reads and mutations. Actual paths are resolved at runtime and are not inferred here.",
		technologies: ["Files"],
	},
	"host:environment": {
		label: "Environment",
		kind: "store",
		boundary: "host",
		description: "Environment-variable access detected in source. Values are never read from this process.",
		technologies: ["Environment variables"],
	},
	"host:processes": {
		label: "OS processes",
		kind: "external",
		boundary: "host",
		description: "Subprocess creation calls. No project commands are executed by this scanner.",
		technologies: ["Subprocesses"],
	},
	"network:services": {
		label: "HTTP / APIs",
		kind: "external",
		boundary: "network",
		description:
			"Network request and SDK call patterns; destinations, payloads and actual execution are not verified.",
		technologies: ["HTTP", "SDKs"],
	},
	"network:clients": {
		label: "Network clients",
		kind: "entry",
		boundary: "network",
		description: "Incoming network connections inferred from listener and HTTP route declarations.",
		technologies: ["HTTP", "TCP"],
	},
	"host:database": {
		label: "Local database",
		kind: "store",
		boundary: "host",
		description: "SQLite query patterns. Query direction is inferred from nearby SQL when available.",
		technologies: ["SQLite"],
	},
};

/** The package or top-level module an import specifier names, e.g. `@koa/router`, `node:http`, `flask`. */
function moduleName(specifier: string, language: string): string {
	if (language === "Python") return specifier.startsWith(".") ? specifier : (specifier.split(".")[0] ?? "");
	if (language === "Rust") return specifier.split("::")[0] ?? "";
	const parts = specifier.split("/");
	return specifier.startsWith("@") ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
}

function collectIoHits(
	path: string,
	language: string,
	content: string,
	masked: string,
	lines: string[],
	importReferences: ImportReference[],
	mode: QuickAnalysisOptions["mode"],
	jsx: boolean,
): IoHit[] {
	const specifiers = importReferences.map((reference) => reference.specifier);
	const imports = specifiers.join(" ");
	const js = language === "JavaScript" || language === "TypeScript";
	const python = language === "Python";
	const rust = language === "Rust";
	// Module checks compare whole specifiers, so `./refs` or `./http-utils` are not mistaken for fs or http.
	const fsImported = js && specifiers.some((specifier) => FS_MODULES.has(specifier));
	const processImported = /child_process|cross-spawn|execa|subprocess|std::process/.test(imports);
	const sdkImported = /anthropic|openai|google-genai|generative-ai|aws-sdk|groq|mistral|cohere/.test(imports);
	const serverImported = specifiers.some((specifier) => SERVER_MODULES.has(moduleName(specifier, language)));
	const sqliteImported = /sqlite|rusqlite/.test(imports);
	const commentFreeLines = sqliteImported ? maskComments(content, language, jsx).split(/\r?\n/) : undefined;
	const maskedLines = masked.split(/\r?\n/);
	const hits = new Map<string, IoHit>();
	for (let index = 0; index < maskedLines.length; index++) {
		const code = maskedLines[index] ?? "";
		if (!code.trim()) continue;
		const original = lines[index] ?? "";
		let sourceEvidence: FlowEvidence | undefined;
		const connect = (
			resource: string,
			kind: FlowEdge["kind"],
			incoming: boolean,
			label: string,
			confidence: FlowEdge["confidence"] = "detected",
		) => {
			if (!RESOURCES[resource]) return;
			sourceEvidence ??= { file: path, line: index + 1, text: formatEvidenceText(original, mode) };
			const key = `${resource}:${kind}`;
			const existing = hits.get(key);
			if (existing) {
				existing.count++;
				if (confidence === "inferred") existing.confidence = "inferred";
				if (
					existing.evidence.length < MAX_EVIDENCE &&
					!existing.evidence.some((entry) => entry.line === sourceEvidence?.line)
				)
					existing.evidence.push(sourceEvidence);
			} else {
				hits.set(key, {
					resource,
					kind,
					incoming,
					label,
					confidence,
					count: 1,
					evidence: [sourceEvidence],
				});
			}
		};
		if (
			(js && /\bprocess\.stdin\b/.test(code)) ||
			(python && /\b(?:input\s*\(|sys\.stdin\b)/.test(code)) ||
			(rust && /\b(?:std::io::)?stdin\s*\(/.test(code))
		)
			connect("host:stdin", "input", true, "Reads input");
		if (
			(js &&
				/\b(?:console\.(?:log|info|warn|error|debug)\s*\(|process\.(?:stdout|stderr)\.write\s*\()/.test(code)) ||
			(python && /\b(?:print\s*\(|sys\.(?:stdout|stderr)\.write\s*\()/.test(code)) ||
			(rust && /\b(?:e?print(?:ln)?!|(?:std::io::)?stdout\s*\()/.test(code))
		)
			connect("host:stdout", "output", false, "Writes output");
		if (
			(js && /\bprocess\.env\b/.test(code)) ||
			(python && /\bos\.(?:environ|getenv)\b/.test(code)) ||
			(rust && /\b(?:std::)?env::vars?(?:_os)?\s*\(/.test(code))
		)
			connect("host:environment", "read", true, "Reads configuration");
		if (
			(js && fsImported && /\b(?:readFile(?:Sync)?|createReadStream|readdir(?:Sync)?)\s*\(/.test(code)) ||
			(python && /\.(?:read_text|read_bytes)\s*\(/.test(code)) ||
			(rust && /\b(?:fs::(?:read|read_to_string|read_dir)|File::open)\s*\(/.test(code))
		)
			connect("host:filesystem", "read", true, "Reads files");
		if (
			(js &&
				fsImported &&
				/\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|rename(?:Sync)?|unlink(?:Sync)?|mkdir(?:Sync)?|rm(?:Sync)?)\s*\(/.test(
					code,
				)) ||
			(python && /\.(?:write_text|write_bytes)\s*\(/.test(code)) ||
			(rust && /\b(?:fs::(?:write|rename|remove_file|create_dir(?:_all)?)|File::create)\s*\(/.test(code))
		)
			connect("host:filesystem", "write", false, "Writes files");
		if (
			js &&
			fsImported &&
			/(?:(?<![.\w$])open(?:Sync)?|\b(?:fs|promises|fsPromises)\.open(?:Sync)?)\s*\(/.test(code)
		) {
			const writeFlags =
				/\b(?:O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)\b/.test(code) ||
				/\bopen(?:Sync)?\s*\([^\n]*?,\s*["'](?:[wax]|r\+|a\+|w\+|as\+|rs\+)[^"']*["']/.test(original);
			const readFlags =
				/\b(?:O_RDONLY|O_RDWR)\b/.test(code) ||
				/\bopen(?:Sync)?\s*\([^\n]*?,\s*["'](?:r|w\+|a\+|ax\+|wx\+)[^"']*["']/.test(original) ||
				!writeFlags;
			if (readFlags) connect("host:filesystem", "read", true, "Reads files");
			if (writeFlags) connect("host:filesystem", "write", false, "Writes files");
		}
		if (python && /\bopen\s*\(/.test(code)) {
			const openMode = /\bopen\s*\([^\n]*?,\s*(?:mode\s*=\s*)?["']([rwaxbt+]+)["']/.exec(original)?.[1] ?? "r";
			if (/[r+]/.test(openMode)) connect("host:filesystem", "read", true, "Reads files");
			if (/[wax+]/.test(openMode)) connect("host:filesystem", "write", false, "Writes files");
		}
		if (
			(js &&
				/\b(?:fetch\s*\(|axios(?:\.(?:get|post|put|patch|delete|request))?\s*\(|(?:https?|http2)\.(?:get|request|connect)\s*\(|new\s+WebSocket\s*\()/.test(
					code,
				)) ||
			(python &&
				/\b(?:requests|httpx|urllib\.request)\.(?:get|post|put|patch|delete|request|urlopen)\s*\(/.test(code)) ||
			(rust && /\b(?:reqwest::(?:get|blocking::get)|TcpStream::connect)\s*\(/.test(code))
		)
			connect("network:services", "network", false, "Calls service");
		if (
			sdkImported &&
			/\.(?:messages\.create|responses\.create|chat\.completions\.create|generateContent|generate_content|invoke_model|send)\s*\(/.test(
				code,
			)
		) {
			connect("network:services", "network", false, "Calls service", "inferred");
		}
		if (
			(js &&
				((processImported && /\b(?:exec(?:File)?(?:Sync)?|spawn(?:Sync)?|execa)\s*\(/.test(code)) ||
					/\bBun\.spawn\s*\(/.test(code))) ||
			(python && /\b(?:subprocess\.(?:run|call|Popen|check_call|check_output)|os\.system)\s*\(/.test(code)) ||
			(rust && /\b(?:std::process::)?Command::new\s*\(/.test(code))
		)
			connect("host:processes", "execute", false, "Starts process");
		if (
			(serverImported &&
				(/\b(?:createServer|createSecureServer)\s*\(|\w\s*\.\s*listen\s*\(/.test(code) ||
					ROUTE_RECEIVER_CALL.test(code) ||
					(ROUTE_METHOD_CALL.test(code) && ROUTE_PATH_ARGUMENT.test(original)))) ||
			(rust && /\b(?:TcpListener::bind|Server::bind)\s*\(/.test(code))
		)
			connect("network:clients", "input", true, "Accepts requests", "inferred");
		const sqlSource = commentFreeLines?.[index] ?? code;
		if (
			sqliteImported &&
			(/\.\s*(?:prepare|execute|executemany|query|run)\s*\(/.test(code) ||
				(/\.\s*exec\s*\(/.test(code) && (DATABASE_EXEC_CALL.test(code) || SQL_STATEMENT.test(sqlSource))))
		) {
			if (/\b(?:INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE)\b/i.test(sqlSource))
				connect("host:database", "write", false, "Writes records", "inferred");
			else connect("host:database", "read", true, "Queries records", "inferred");
		}
	}
	return [...hits.values()];
}

function emitIoHits(file: SourceFile, nodes: Map<string, FlowNode>, edges: Map<string, FlowEdge>): void {
	for (const hit of file.ioHits) {
		if (!nodes.has(hit.resource)) {
			const definition = RESOURCES[hit.resource];
			if (!definition) continue;
			nodes.set(hit.resource, { id: hit.resource, ...definition, files: [] });
		}
		const source = hit.incoming ? hit.resource : file.componentId;
		const target = hit.incoming ? file.componentId : hit.resource;
		addEdgeBatch(edges, source, target, hit.kind, hit.label, hit.confidence, hit.count, hit.evidence);
	}
}

function formatEvidenceText(rawLine: string, mode: QuickAnalysisOptions["mode"]): string {
	const text = rawLine
		.trim()
		.replace(/[\p{Cc}\p{Cf}]/gu, "")
		.replace(PRIVATE_KEY_HEADER, "[redacted]")
		.replace(QUOTED_SECRET_ASSIGNMENT, '$1"[redacted]"')
		.replace(QUERY_SECRET_PARAM, "$1[redacted]")
		.replace(BASIC_AUTH_URL, "$1[redacted]@")
		.replace(AUTH_SCHEME_VALUE, "$1[redacted]")
		.replace(PROVIDER_SECRET_TOKEN, "[redacted]")
		.slice(0, 240);
	// Preserve existing freshness comparisons without carrying snippets beyond the scanner.
	return mode === "predigest" ? `Static anchor digest: ${createHash("sha256").update(text).digest("hex")}` : text;
}

function addEdge(
	edges: Map<string, FlowEdge>,
	source: string,
	target: string,
	kind: FlowEdge["kind"],
	label: string,
	confidence: FlowEdge["confidence"],
	item: FlowEvidence,
): void {
	addEdgeBatch(edges, source, target, kind, label, confidence, 1, [item]);
}

function addEdgeBatch(
	edges: Map<string, FlowEdge>,
	source: string,
	target: string,
	kind: FlowEdge["kind"],
	label: string,
	confidence: FlowEdge["confidence"],
	count: number,
	items: FlowEvidence[],
): void {
	const id = `${source}>${target}:${kind}`;
	const existing = edges.get(id);
	if (existing) {
		existing.count += count;
		if (confidence === "inferred") existing.confidence = "inferred";
		for (const item of items) {
			if (existing.evidence.length >= MAX_EVIDENCE) break;
			if (!existing.evidence.some((entry) => entry.file === item.file && entry.line === item.line))
				existing.evidence.push(item);
		}
	} else {
		edges.set(id, {
			id,
			source,
			target,
			label,
			kind,
			confidence,
			evidence: items.slice(0, MAX_EVIDENCE),
			count,
		});
	}
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
