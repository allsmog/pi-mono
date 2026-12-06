/** Bounded, local static overview: recognizable I/O call sites and separate import dependencies. */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { type BigIntStats, constants, type Dirent } from "node:fs";
import { lstat, open, opendir, realpath } from "node:fs/promises";
import { basename, dirname, extname, join, posix, resolve } from "node:path";
import { promisify } from "node:util";
import { isWorkspaceSourcePath } from "@earendil-works/pi-threat-model";
import ignore, { type Ignore } from "ignore";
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

interface ScanState {
	options: QuickAnalysisOptions;
	root: string;
	io: ConcurrencyLimiter;
	verifiedDirs: Set<string>;
	files: SourceFile[];
	manifests: Manifest[];
	warnings: Set<string>;
	bytes: number;
	directories: number;
	entries: number;
}

const MAX_FILES = 15_000;
const MAX_BYTES = 128 * 1024 * 1024;
const MAX_DIRECTORIES = 10_000;
const MAX_ENTRIES = 250_000;
const MAX_ENTRIES_PER_DIRECTORY = 8_192;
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
const EXCLUDED_DIRECTORIES = new Set([
	"node_modules",
	"vendor",
	"dist",
	"build",
	"out",
	"target",
	"coverage",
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
	"tmp",
	"temp",
	"logs",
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
const QUOTED_SECRET_ASSIGNMENT =
	/(["']?(?:[A-Za-z0-9_$-]*(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|private[_-]?key|signing[_-]?key|token|password|passwd|authorization|cookie|credential)[A-Za-z0-9_$-]*)["']?\s*[:=]\s*)(["'`])(?:\\.|(?!\2)[\s\S])*?\2/gi;
const QUERY_SECRET_PARAM =
	/([?&][a-z0-9_-]*(?:token|key|secret|password|passwd|auth|sig|signature|credential)=)[^&\s"'`#]+/gi;
const BASIC_AUTH_URL = /(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s"'`@]+@)/gi;
const AUTH_SCHEME_VALUE = /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}/gi;
const PROVIDER_SECRET_TOKEN =
	/\b(?:(?:sk-(?:ant-|proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|glpat-|npm_|hf_|pypi-|(?:sk|pk|rk)_(?:live|test)_)[A-Za-z0-9_-]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g;
const PRIVATE_KEY_HEADER = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/gi;
const executeFile = promisify(execFile);

/** Analyze source beneath root without executing project code or contacting external services. */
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
		files: [],
		manifests: [],
		bytes: 0,
		directories: 0,
		entries: 0,
		warnings: new Set([
			"Static heuristic analysis, not runtime tracing or taint analysis. Detected means a recognizable source pattern; inferred connections need review.",
			"Imports are dependency edges, not proof that data flows between components. Dynamic dispatch, aliases, generated code and template expressions may be missed.",
			"Scans TypeScript, JavaScript, Python and Rust. Conventional test/generated filenames, test/example/docs/build directories, hidden paths, secret-named files and symlinks are excluded; .gitignore, .ignore and .pi-flowignore are honored. Inline tests and unusually named generated code may remain.",
		]),
	};
	const metadataPromise = options.mode === "predigest" ? undefined : readGitMetadata(projectRoot);
	await scanDirectory("", [], state);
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

function scanLimitReached(state: ScanState): boolean {
	if (state.files.length < MAX_FILES && state.bytes < MAX_BYTES && state.entries < MAX_ENTRIES) return false;
	state.warnings.add(
		"Scan limit reached: at most 15,000 source files, 128 MiB of file contents and 250,000 directory entries are inspected. This overview is partial.",
	);
	return true;
}

async function scanDirectory(directory: string, inherited: IgnoreScope[], state: ScanState): Promise<void> {
	state.options.signal?.throwIfAborted();
	if (scanLimitReached(state)) return;
	if (state.directories >= MAX_DIRECTORIES || (directory && directory.split("/").length > MAX_DEPTH)) {
		state.warnings.add("Directory depth or count limit reached. This overview is partial.");
		return;
	}
	state.directories++;
	const listed = await state.io.run(() => listDirectory(join(state.root, directory), state));
	if (!listed) return;

	let scopes = inherited;
	if (listed.ignoreNames.length > 0) {
		const rules = ignore();
		let addedRules = false;
		const ignoreContents = await Promise.all(
			listed.ignoreNames.map(async (name) => {
				try {
					const path = directory ? `${directory}/${name}` : name;
					return await state.io.run(() => readBounded(path, "ignore", state));
				} catch {
					state.warnings.add(
						`Could not read ignore rules in ${directory || "."}; built-in exclusions still apply.`,
					);
					return undefined;
				}
			}),
		);
		for (const content of ignoreContents) {
			if (content !== undefined && hasIgnoreRules(content)) {
				rules.add(content);
				addedRules = true;
			}
		}
		if (addedRules) scopes = [...inherited, { directory, rules }];
	}

	const subdirectories: string[] = [];
	const manifestFiles: string[] = [];
	const sourceCandidates: { path: string; language: string }[] = [];

	for (const entry of listed.entries) {
		state.options.signal?.throwIfAborted();
		if (scanLimitReached(state)) break;
		if (entry.isSymbolicLink() || entry.name.startsWith(".")) continue;
		const isDirectory = entry.isDirectory();
		if (isDirectory && EXCLUDED_DIRECTORIES.has(entry.name.toLowerCase())) continue;
		if (state.entries >= MAX_ENTRIES) {
			scanLimitReached(state);
			break;
		}
		state.entries++;
		const relativePath = directory ? `${directory}/${entry.name}` : entry.name;
		if (!isWorkspaceSourcePath(isDirectory ? `${relativePath}/_` : relativePath)) continue;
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
		sourceCandidates.push({ path: relativePath, language });
	}

	const work: Promise<void>[] = [];
	if (manifestFiles.length > 0) {
		// Process manifests in deterministic sorted order within a directory so name precedence is stable.
		work.push(
			(async () => {
				for (const path of manifestFiles) {
					state.options.signal?.throwIfAborted();
					if (scanLimitReached(state)) return;
					await state.io.run(() => readManifest(path, directory, state));
				}
			})(),
		);
	}
	for (const candidate of sourceCandidates) {
		work.push(
			state.io.run(async () => {
				state.options.signal?.throwIfAborted();
				if (scanLimitReached(state)) return;
				try {
					const content = await readBounded(candidate.path, "source", state);
					if (content === undefined) return;
					if (state.files.length >= MAX_FILES) {
						scanLimitReached(state);
						return;
					}
					state.files.push(analyzeSourceFile(candidate.path, candidate.language, content, state.options.mode));
				} catch {
					state.warnings.add(
						"Oversized, non-UTF-8, unreadable or unsafe source files were skipped (256 KiB per file maximum).",
					);
				}
			}),
		);
	}
	for (const subdir of subdirectories) {
		work.push(scanDirectory(subdir, scopes, state));
	}
	await Promise.all(work);
}

function hasIgnoreRules(content: string): boolean {
	for (const line of content.split(/\r?\n/)) {
		if (line.trim().length > 0 && !line.startsWith("#")) return true;
	}
	return false;
}

async function listDirectory(
	absolute: string,
	state: ScanState,
): Promise<{ entries: Dirent[]; ignoreNames: string[] } | undefined> {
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
			if (rawCount >= MAX_ENTRIES_PER_DIRECTORY) {
				state.warnings.add("Skipped a directory because its listing exceeded the scan limit.");
				return undefined;
			}
			rawCount++;
			if (IGNORE_FILE_SET.has(entry.name)) {
				presentIgnore.add(entry.name);
				continue;
			}
			entries.push(entry);
		}
		// Discard partial listings instead of analyzing an arbitrary enumeration prefix.
		const after = await lstat(absolute, { bigint: true });
		if (!after.isDirectory() || after.dev !== before.dev || after.ino !== before.ino) throw new Error();
		entries.sort((left, right) => compareText(left.name, right.name));
		const ignoreNames = IGNORE_FILES.filter((name) => presentIgnore.has(name));
		return { entries, ignoreNames };
	} catch {
		state.warnings.add("Skipped a directory that could not be read at its project path.");
		return undefined;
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
		/^(?:test_|conftest\.|secrets?(?:[._-]|$)|credentials?(?:[._-]|$))/i.test(name) ||
		/^(?:vitest|vite|webpack|rollup|jest|playwright|eslint|babel|tailwind|postcss)\.config\./i.test(name)
	);
}

async function readBounded(
	path: string,
	kind: keyof typeof FILE_BYTE_LIMIT,
	state: ScanState,
): Promise<string | undefined> {
	const name = posix.basename(path);
	if (!isWorkspaceSourcePath(path) || (kind === "ignore" && !IGNORE_FILE_SET.has(name))) {
		throw new Error();
	}
	const remainingBytes = MAX_BYTES - state.bytes;
	if (remainingBytes <= 0) {
		scanLimitReached(state);
		return undefined;
	}
	const absolute = join(state.root, path);
	const parentDir = dirname(absolute);
	if (!state.verifiedDirs.has(parentDir)) {
		if ((await realpath(parentDir)) !== parentDir) throw new Error();
		state.verifiedDirs.add(parentDir);
	}
	const fileLimit = FILE_BYTE_LIMIT[kind];
	const maximum = Math.min(fileLimit, remainingBytes);
	let expected: BigIntStats;
	try {
		expected = await lstat(absolute, { bigint: true });
	} catch (error) {
		if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined;
		throw error;
	}
	if (!expected.isFile() || expected.nlink !== 1n || expected.size > BigInt(fileLimit)) throw new Error();
	if (expected.size > BigInt(remainingBytes)) {
		scanLimitReached(state);
		return undefined;
	}

	// Recheck the opened file identity before reading. Parent directory realpath is verified and cached above.
	const handle = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		const opened = await handle.stat({ bigint: true });
		if (
			!opened.isFile() ||
			opened.nlink !== 1n ||
			opened.dev !== expected.dev ||
			opened.ino !== expected.ino ||
			opened.size !== expected.size ||
			opened.mtimeNs !== expected.mtimeNs ||
			opened.ctimeNs !== expected.ctimeNs
		)
			throw new Error();

		const buffer = Buffer.alloc(Math.min(Number(opened.size) + 1, maximum));
		let total = 0;
		while (total < buffer.length) {
			const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
			if (!bytesRead) break;
			total += bytesRead;
		}
		const after = await handle.stat({ bigint: true });
		if (
			total !== Number(opened.size) ||
			after.nlink !== 1n ||
			after.size !== opened.size ||
			after.mtimeNs !== opened.mtimeNs ||
			after.ctimeNs !== opened.ctimeNs
		)
			throw new Error();
		const bytes = buffer.subarray(0, total);
		if (bytes.includes(0)) throw new Error();
		const decoded = utf8Decoder.decode(bytes);
		if (state.bytes + total > MAX_BYTES) {
			scanLimitReached(state);
			return undefined;
		}
		state.bytes += total;
		return decoded;
	} finally {
		await handle.close();
	}
}

async function readManifest(path: string, directory: string, state: ScanState): Promise<void> {
	try {
		const content = await readBounded(path, "manifest", state);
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
	const masked = maskNonCode(content, language);
	const imports = extractImports(language, content, masked, lines, mode);
	const ioHits = collectIoHits(path, language, content, masked, lines, imports, mode);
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

function maskNonCode(content: string, language: string): string {
	// Preserve byte-independent JS string offsets and line numbers while ignoring comments and string payloads.
	// Templates are intentionally masked in full; evaluating their expressions is outside this scanner's scope.
	if (language === "JavaScript" || language === "TypeScript") return maskJsTs(content, "all");
	const pattern =
		language === "Python"
			? /"""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|#[^\n]*/g
			: /\bb?r(#*)"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'(?:\\.|[^'\\])'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g;
	return content.replace(pattern, (match) => match.replace(/[^\r\n]/g, " "));
}

function maskComments(content: string, language: string): string {
	if (language === "JavaScript" || language === "TypeScript") return maskJsTs(content, "comments");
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

function maskJsTs(content: string, mode: "all" | "comments"): string {
	const out: string[] = [];
	const len = content.length;
	let i = 0;
	let lastFlush = 0;
	let regexAllowed = true;
	const maskRange = (start: number, end: number): void => {
		if (start > lastFlush) out.push(content.slice(lastFlush, start));
		out.push(content.slice(start, end).replace(/[^\r\n]/g, " "));
		lastFlush = end;
	};
	while (i < len) {
		const ch = content[i];
		const next = content[i + 1];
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

function collectIoHits(
	path: string,
	language: string,
	content: string,
	masked: string,
	lines: string[],
	importReferences: ImportReference[],
	mode: QuickAnalysisOptions["mode"],
): IoHit[] {
	const imports = importReferences.map((reference) => reference.specifier).join(" ");
	const js = language === "JavaScript" || language === "TypeScript";
	const python = language === "Python";
	const rust = language === "Rust";
	const fsImported = /(?:node:)?fs(?:\/promises)?\b|pathlib|std::fs|tokio::fs/.test(imports);
	const processImported = /child_process|cross-spawn|execa|subprocess|std::process/.test(imports);
	const sdkImported = /anthropic|openai|google-genai|generative-ai|aws-sdk|groq|mistral|cohere/.test(imports);
	const serverImported = /(?:node:)?https?\b|http2|express|fastify|flask|fastapi|aiohttp|axum|hyper/.test(imports);
	const sqliteImported = /sqlite|rusqlite/.test(imports);
	const commentFreeLines = sqliteImported ? maskComments(content, language).split(/\r?\n/) : undefined;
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
			(serverImported && /\b(?:createServer\s*\(|\w+\.(?:listen|route|get|post|put|delete)\s*\()/.test(code)) ||
			(rust && /\b(?:TcpListener::bind|Server::bind)\s*\(/.test(code))
		)
			connect("network:clients", "input", true, "Accepts requests", "inferred");
		if (sqliteImported && /\.(?:prepare|execute|executemany|query|run|exec)\s*\(/.test(code)) {
			const sqlSource = commentFreeLines?.[index] ?? code;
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

async function readGitMetadata(root: string): Promise<{ gitBranch: string; gitCommit?: string }> {
	const [branch, commit] = await Promise.allSettled([
		executeFile("git", ["-C", root, "symbolic-ref", "--short", "HEAD"], { timeout: 3000, maxBuffer: 65536 }),
		executeFile("git", ["-C", root, "rev-parse", "HEAD"], { timeout: 3000, maxBuffer: 65536 }),
	]);
	return {
		gitBranch:
			branch.status === "fulfilled"
				? branch.value.stdout.trim().slice(0, 160)
				: commit.status === "fulfilled"
					? "Detached HEAD"
					: "No Git repository",
		gitCommit: commit.status === "fulfilled" ? commit.value.stdout.trim() : undefined,
	};
}
