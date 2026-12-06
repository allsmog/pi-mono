import { createHash } from "node:crypto";
import { constants, type Dirent } from "node:fs";
import { lstat, open, opendir, realpath } from "node:fs/promises";
import { join, posix, resolve } from "node:path";
import type { Evidence } from "../architecture.ts";
import { isWorkspaceSourcePath } from "../security/tool-guard.ts";

export interface ManifestModule {
	/** POSIX workspace-relative path; `.` is the root. */
	directory: string;
	title: string;
	evidenceIds: string[];
}

export interface ManifestScan {
	modules: ManifestModule[];
	evidence: Evidence[];
	warnings: string[];
	/** Transient declarations. Resolve against the host allowlist before using outside the scanner. */
	topology?: ManifestTopologyHint[];
	topologyWarnings?: string[];
}

export type ManifestTopologyKind =
	| "npm-workspace"
	| "npm-entry"
	| "pnpm-workspace"
	| "cargo-workspace"
	| "cargo-entry"
	| "cargo-local-dependency"
	| "tsconfig-reference"
	| "tsconfig-extends"
	| "tsconfig-alias";

export interface ManifestTopologyHint {
	kind: ManifestTopologyKind;
	file: string;
	line: number;
	/** Normalized repository-local target; may contain a simple `*` segment or suffix. */
	target?: string;
	excluded?: boolean;
}

type Candidate =
	| "npm"
	| "pnpm"
	| "tsconfig"
	| "rust"
	| "python"
	| "python-setup"
	| "requirements"
	| "go"
	| "go-work"
	| "deployment";

interface Recognition {
	summary: string;
	line: number;
	module?: { title?: string; rank: number };
}

interface CandidateRead {
	text: string;
	sha256: string;
}

interface GitIgnoreRule {
	negated: boolean;
	directoryOnly: boolean;
	anchored: boolean;
	pattern: GitIgnoreGlob;
}

interface IgnoreScope {
	directory: string;
	rules: GitIgnoreRule[];
}

const MAX_DEPTH = 12;
const MAX_DIRECTORIES = 4_096;
const MAX_ENTRIES_PER_DIRECTORY = 8_192;
const MAX_ENTRIES = 100_000;
const MAX_FILES = 1_024;
const MAX_FILE_BYTES = 128 * 1024;
const MAX_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_GITIGNORE_RULES = 512;
const MAX_GITIGNORE_LINE_LENGTH = 256;
const CARGO_WORKSPACE_LIST_MAX_CHARS = 32_768;
const CARGO_WORKSPACE_LIST_MAX_LINES = 512;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const SAFE_SEGMENT = /^[a-zA-Z0-9_@+.-]{1,96}$/;
const PROJECT_NAME = /^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*\/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
const EXCLUDED_DIRECTORIES = new Set(["node_modules", "vendor", "dist", "target", "build", "venv", "__pycache__"]);
const DEPLOYMENT_NAMES = new Map([
	["Chart.yaml", "Helm chart"],
	["kustomization.yaml", "Kustomize configuration"],
	["kustomization.yml", "Kustomize configuration"],
	["Kustomization", "Kustomize configuration"],
	["Pulumi.yaml", "Pulumi project"],
	["serverless.yml", "Serverless Framework configuration"],
	["serverless.yaml", "Serverless Framework configuration"],
	["fly.toml", "Fly.io configuration"],
	["render.yaml", "Render configuration"],
	["Procfile", "Process configuration"],
]);
const KUBE_DIRECTORIES = new Set(["k8s", "kubernetes", "kube", "manifests"]);
const KUBE_KINDS = new Set([
	"Deployment",
	"StatefulSet",
	"DaemonSet",
	"Service",
	"Ingress",
	"Job",
	"CronJob",
	"Pod",
	"NetworkPolicy",
	"Namespace",
	"ServiceAccount",
	"PersistentVolumeClaim",
	"ConfigMap",
	"Secret",
	"Gateway",
	"HTTPRoute",
]);

/**
 * Inventory local manifests and literal topology declarations, not runtime deployment. This scan
 * never follows a reference or expands a glob. Hidden, generated, sensitive and nonportable paths
 * are skipped. Non-JSON recognition covers common literal forms, not full language grammars.
 * Filesystem checks do not sandbox a concurrently modified workspace; use a stable checkout.
 */
export async function scanWorkspaceManifests(root: string, signal?: AbortSignal): Promise<ManifestScan> {
	signal?.throwIfAborted();
	const modules: ManifestModule[] = [];
	const evidence: Evidence[] = [];
	const topology: ManifestTopologyHint[] = [];
	const topologyWarnings = new Set<string>();
	const warnings = new Set<string>();
	let workspace: string;
	try {
		workspace = await realpath(resolve(root));
		if (!(await lstat(workspace)).isDirectory()) throw new Error();
	} catch {
		return { modules, evidence, topology, warnings: ["The workspace root is not a readable directory."] };
	}

	const directories: { directory: string; scopes: IgnoreScope[] }[] = [{ directory: ".", scopes: [] }];
	const budget = { entries: 0, files: 0, bytes: 0 };
	for (const { directory, scopes: inheritedScopes } of directories) {
		signal?.throwIfAborted();
		if (budget.entries >= MAX_ENTRIES || budget.files >= MAX_FILES || budget.bytes >= MAX_TOTAL_BYTES) break;
		const absolute = join(workspace, directory);
		const listed = await listDirectory(absolute, warnings);
		if (!listed) continue;
		let scopes = inheritedScopes;
		if (listed.hasGitIgnore) {
			const ignorePath = join(absolute, ".gitignore");
			const ignoreData = await readCandidate(ignorePath, budget, warnings);
			if (ignoreData) {
				const rules = parseGitIgnore(ignoreData.text);
				if (rules.length > 0) scopes = [...inheritedScopes, { directory, rules }];
			}
		}
		const evidenceIds: string[] = [];
		let title: string | undefined;
		let bestRank = Infinity;
		for (const entry of listed.entries) {
			signal?.throwIfAborted();
			if (!SAFE_SEGMENT.test(entry.name) || entry.name.startsWith(".")) continue;
			const isDirectory = entry.isDirectory();
			if (isDirectory && EXCLUDED_DIRECTORIES.has(entry.name.toLowerCase())) continue;
			const path = directory === "." ? entry.name : `${directory}/${entry.name}`;
			if (!isWorkspaceSourcePath(path)) continue;
			if (isGitIgnored(path, isDirectory, scopes)) continue;
			if (budget.entries >= MAX_ENTRIES) break;
			budget.entries++;
			if (isDirectory) {
				if (path.split("/").length > MAX_DEPTH || directories.length >= MAX_DIRECTORIES) {
					warnings.add("Workspace directory depth or count limit reached; scan may be incomplete.");
				} else {
					directories.push({ directory: path, scopes });
				}
				continue;
			}

			const candidate = classify(entry.name, directory);
			if (!candidate) continue;
			if (!entry.isFile()) {
				warnings.add("Skipped non-regular manifest or deployment files.");
				continue;
			}
			if (budget.files >= MAX_FILES || budget.bytes >= MAX_TOTAL_BYTES) break;
			const read = await readCandidate(join(workspace, path), budget, warnings);
			if (read === undefined) continue;
			const recognized = recognize(candidate, entry.name, read.text);
			if (!recognized) {
				if (candidate === "npm" || candidate === "rust" || candidate === "pnpm" || candidate === "tsconfig")
					topologyWarnings.add("Some workspace configuration was empty, malformed or unsupported.");
				continue;
			}
			budget.files++;
			if (candidate === "npm" || candidate === "rust" || candidate === "pnpm" || candidate === "tsconfig") {
				const remaining = MAX_TOPOLOGY_HINTS - topology.length;
				if (remaining > 0) topology.push(...readTopology(candidate, path, read.text, topologyWarnings, remaining));
				else topologyWarnings.add(incompleteTopology);
			}
			const id = `manifest:${createHash("sha256").update(path).digest("hex")}`;
			evidence.push({
				id,
				summary: recognized.summary,
				provenance: { kind: "source", file: path, line: recognized.line, sha256: read.sha256 },
			});
			evidenceIds.push(id);
			if (recognized.module && recognized.module.rank < bestRank) {
				title = recognized.module.title;
				bestRank = recognized.module.rank;
			}
		}
		if (bestRank < Infinity)
			modules.push({ directory, title: title ?? (directory === "." ? "Workspace" : directory), evidenceIds });
	}

	if (budget.entries >= MAX_ENTRIES || budget.files >= MAX_FILES || budget.bytes >= MAX_TOTAL_BYTES) {
		warnings.add("Workspace entry, file count or read budget reached; scan may be incomplete.");
	}
	signal?.throwIfAborted();
	return { modules, evidence, topology, warnings: [...warnings], topologyWarnings: [...topologyWarnings] };
}

async function listDirectory(
	absolute: string,
	warnings: Set<string>,
): Promise<{ entries: Dirent[]; hasGitIgnore: boolean } | undefined> {
	try {
		const before = await lstat(absolute, { bigint: true });
		if (!before.isDirectory() || (await realpath(absolute)) !== absolute) throw new Error();
		const entries: Dirent[] = [];
		let hasGitIgnore = false;
		let rawCount = 0;
		for await (const entry of await opendir(absolute)) {
			if (rawCount >= MAX_ENTRIES_PER_DIRECTORY) {
				warnings.add("Skipped a directory because its listing exceeded the scan limit.");
				return undefined;
			}
			rawCount++;
			if (entry.name === ".gitignore") {
				hasGitIgnore = true;
				continue;
			}
			entries.push(entry);
		}
		// Discard a partial or unstable listing instead of relying on directory enumeration order.
		const after = await lstat(absolute, { bigint: true });
		if (
			!after.isDirectory() ||
			after.dev !== before.dev ||
			after.ino !== before.ino ||
			(await realpath(absolute)) !== absolute
		)
			throw new Error();
		entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
		return { entries, hasGitIgnore };
	} catch {
		warnings.add("Skipped a directory that could not be read at its workspace path.");
		return undefined;
	}
}

async function readCandidate(
	absolute: string,
	budget: { bytes: number },
	warnings: Set<string>,
): Promise<CandidateRead | undefined> {
	try {
		const before = await lstat(absolute, { bigint: true });
		if (!before.isFile() || before.nlink !== 1n || (await realpath(absolute)) !== absolute) throw new Error();
		const limit = Math.min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - budget.bytes);
		if (limit <= 0 || before.size > BigInt(limit)) {
			warnings.add("Skipped manifest or deployment files that exceeded the byte limits.");
			return undefined;
		}
		const file = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
		try {
			const opened = await file.stat({ bigint: true });
			if (
				!opened.isFile() ||
				opened.nlink !== 1n ||
				opened.dev !== before.dev ||
				opened.ino !== before.ino ||
				opened.size !== before.size ||
				opened.mtimeNs !== before.mtimeNs ||
				opened.ctimeNs !== before.ctimeNs ||
				(await realpath(absolute)) !== absolute
			) {
				throw new Error();
			}
			// Allocate just enough to detect unexpected growth beyond the verified size, capped at limit.
			const buffer = Buffer.alloc(Math.min(Number(before.size) + 1, limit));
			let count = 0;
			while (count < buffer.length) {
				const { bytesRead } = await file.read(buffer, count, buffer.length - count, count);
				if (bytesRead === 0) break;
				count += bytesRead;
				budget.bytes += bytesRead;
			}
			const after = await file.stat({ bigint: true });
			if (
				BigInt(count) !== opened.size ||
				after.nlink !== 1n ||
				after.size !== opened.size ||
				after.mtimeNs !== opened.mtimeNs ||
				after.ctimeNs !== opened.ctimeNs
			) {
				warnings.add("Skipped manifest or deployment files that changed during the read.");
				return undefined;
			}
			const content = buffer.subarray(0, count);
			if (content.includes(0)) throw new Error();
			const text = utf8Decoder.decode(content);
			return { text, sha256: createHash("sha256").update(content).digest("hex") };
		} finally {
			await file.close();
		}
	} catch {
		warnings.add(
			"Skipped manifest or deployment files that were not readable regular UTF-8 files at their workspace paths.",
		);
		return undefined;
	}
}

function parseGitIgnore(text: string): GitIgnoreRule[] {
	const rules: GitIgnoreRule[] = [];
	for (const rawLine of text.split(/\r?\n/)) {
		if (rules.length >= MAX_GITIGNORE_RULES) break;
		if (!rawLine || rawLine.length > MAX_GITIGNORE_LINE_LENGTH) continue;
		let line = rawLine.replace(/ +$/, "");
		if (!line || line.startsWith("#")) continue;
		let negated = false;
		if (line.startsWith("!")) {
			negated = true;
			line = line.slice(1);
		} else if (line.startsWith("\\#") || line.startsWith("\\!")) {
			line = line.slice(1);
		}
		let directoryOnly = false;
		if (line.endsWith("/")) {
			directoryOnly = true;
			line = line.replace(/\/+$/, "");
		}
		if (!line) continue;
		const hasLeadingSlash = line.startsWith("/");
		if (hasLeadingSlash) line = line.replace(/^\/+/, "");
		if (!line) continue;
		const anchored = hasLeadingSlash || line.includes("/");
		const pattern = compileGitIgnoreGlob(line);
		if (pattern) rules.push({ negated, directoryOnly, anchored, pattern });
	}
	return rules;
}

/** Evaluate one `.gitignore` text, with the scanner's rule limits, against paths relative to its directory. */
export function createGitIgnoreMatcher(text: string): (path: string, isDirectory: boolean) => boolean {
	const scopes = [{ directory: ".", rules: parseGitIgnore(text) }];
	return (path, isDirectory) => isGitIgnored(path, isDirectory, scopes);
}

/** Pattern segments; `**` as a whole segment matches any number of path segments. */
type GitIgnoreGlob = readonly string[];

function compileGitIgnoreGlob(glob: string): GitIgnoreGlob | undefined {
	const segments = glob.split("/");
	if (segments.some((segment) => !segment)) return undefined;
	// Only a whole `**` segment crosses directories; other runs of asterisks act as one `*`.
	const compiled = segments.map((segment) => (segment === "**" ? segment : segment.replace(/\*{2,}/g, "*")));
	// A trailing `/**` matches everything inside, but not the directory itself.
	if (compiled.length > 1 && compiled.at(-1) === "**") compiled.splice(-1, 1, "*", "**");
	return compiled;
}

/**
 * Match without backtracking regular expressions: repository-controlled rules must not be able to
 * stall the scan. Both levels use the greedy wildcard algorithm with one resume point, which is
 * O(pattern * text) per level.
 */
function matchGitIgnoreGlob(glob: GitIgnoreGlob, path: string): boolean {
	return matchWildcard(glob, path.split("/"), "**", matchGitIgnoreSegment);
}

function matchGitIgnoreSegment(pattern: string, name: string): boolean {
	return matchWildcard(pattern, name, "*", (atom, character) => atom === "?" || atom === character);
}

function matchWildcard<T>(
	pattern: ArrayLike<T>,
	text: ArrayLike<T>,
	star: T,
	matches: (atom: T, value: T) => boolean,
): boolean {
	let p = 0;
	let t = 0;
	let resumePattern = -1;
	let resumeText = 0;
	while (t < text.length) {
		if (p < pattern.length && pattern[p] === star) {
			resumePattern = ++p;
			resumeText = t;
		} else if (p < pattern.length && matches(pattern[p], text[t])) {
			p++;
			t++;
		} else if (resumePattern !== -1) {
			p = resumePattern;
			t = ++resumeText;
		} else {
			return false;
		}
	}
	while (p < pattern.length && pattern[p] === star) p++;
	return p === pattern.length;
}

function isGitIgnored(path: string, isDirectory: boolean, scopes: readonly IgnoreScope[]): boolean {
	let ignored = false;
	for (const scope of scopes) {
		const relativePath = scope.directory === "." ? path : path.slice(scope.directory.length + 1);
		const name = posix.basename(relativePath);
		for (const rule of scope.rules) {
			if (rule.directoryOnly && !isDirectory) continue;
			const matched = matchGitIgnoreGlob(rule.pattern, rule.anchored ? relativePath : name);
			if (matched) ignored = !rule.negated;
		}
	}
	return ignored;
}

function classify(name: string, directory: string): Candidate | undefined {
	switch (name) {
		case "package.json":
			return "npm";
		case "pnpm-workspace.yaml":
		case "pnpm-workspace.yml":
			return "pnpm";
		case "Cargo.toml":
			return "rust";
		case "pyproject.toml":
			return "python";
		case "setup.cfg":
			return "python-setup";
		case "requirements.txt":
			return "requirements";
		case "go.mod":
			return "go";
		case "go.work":
			return "go-work";
	}
	if (/^tsconfig(?:\.[\w-]+)?\.json$/.test(name)) return "tsconfig";
	if (
		deploymentCategory(name) ||
		(directory.split("/").some((part) => KUBE_DIRECTORIES.has(part)) && /\.ya?ml$/.test(name))
	)
		return "deployment";
	return undefined;
}

function deploymentCategory(name: string): string | undefined {
	if (/^(?:Dockerfile|Containerfile)(?:\.[a-zA-Z0-9_-]+)?$/.test(name)) return "Container build configuration";
	if (/^(?:docker-)?compose(?:\.[a-zA-Z0-9_-]+)?\.ya?ml$/.test(name)) return "Compose configuration";
	if (/\.tf(?:\.json)?$/.test(name)) return "Terraform configuration";
	return DEPLOYMENT_NAMES.get(name);
}

function recognize(candidate: Candidate, name: string, text: string): Recognition | undefined {
	if (!text.trim()) return undefined;
	switch (candidate) {
		case "npm": {
			const manifest = parseJsonObject(text);
			if (!manifest) return undefined;
			const title = typeof manifest.name === "string" ? projectTitle(manifest.name) : undefined;
			return { summary: "npm package manifest", line: 1, module: { title, rank: title ? 0 : 10 } };
		}
		case "pnpm": {
			const line = text.split(/\r?\n/).findIndex((value) => /^packages\s*:/.test(value));
			return line < 0 ? undefined : { summary: "pnpm workspace declaration", line: line + 1 };
		}
		case "tsconfig":
			return parseJsonObject(text, "jsonc") ? { summary: "TypeScript project configuration", line: 1 } : undefined;
		case "rust":
		case "python":
			return recognizeToml(candidate, text);
		case "python-setup": {
			const lines = text.split(/\r?\n/);
			const metadata = lines.findIndex((line) => /^\[metadata\]\s*(?:[;#].*)?$/.test(line));
			if (metadata === -1) return undefined;
			for (let i = metadata + 1; i < lines.length && !/^\s*\[/.test(lines[i]); i++) {
				const match = /^name\s*=\s*([\w.-]+)\s*$/.exec(lines[i]);
				if (!match) continue;
				const title = projectTitle(match[1]);
				return { summary: "Python package metadata", line: i + 1, module: { title, rank: title ? 4 : 14 } };
			}
			return { summary: "Python package metadata", line: metadata + 1, module: { rank: 14 } };
		}
		case "requirements":
			return { summary: "Python dependency manifest (references not resolved)", line: 1 };
		case "go": {
			const lines = text.split(/\r?\n/);
			for (const [i, line] of lines.entries()) {
				const body = /^\s*module[\t ]+(.+?)\s*$/.exec(line)?.[1];
				if (!body) continue;
				const match = /^(?:"([\w./~-]+)"|([\w./~-]+))\s*(?:\/\/.*)?$/.exec(body);
				const path = match?.[1] ?? match?.[2];
				if (!path || path.length > 256 || path.split("/").some((part) => !part || part === "." || part === ".."))
					continue;
				const part = path.split("/").at(-1);
				const title = part && projectTitle(part);
				return { summary: "Go module declaration", line: i + 1, module: { title, rank: title ? 3 : 13 } };
			}
			return undefined;
		}
		case "go-work": {
			const line = text.split(/\r?\n/).findIndex((value) => /^\s*(?:go[\t ]+\d+\.\d+|use[\t ]+\S)/.test(value));
			return line < 0
				? undefined
				: { summary: "Go workspace declaration (references not resolved)", line: line + 1, module: { rank: 15 } };
		}
		case "deployment": {
			const category = deploymentCategory(name);
			if (category) return { summary: `${category} file (by filename)`, line: 1 };
			// Match only plain top-level keys in the first document, not YAML anchors, templates, or values under other keys.
			const lines = text.split(/\r?\n/);
			let hasVersion = false;
			let kindLine = 0;
			let started = false;
			for (const [i, line] of lines.entries()) {
				if (!line.trim() || /^\s*#/.test(line)) continue;
				if (/^(?:---|\.\.\.)\s*(?:#.*)?$/.test(line)) {
					if (started) break;
					continue;
				}
				started = true;
				if (/^apiVersion:[\t ]+(?:[\w.-]+\/)?v\d+(?:alpha\d+|beta\d+)?\s*(?:#.*)?$/.test(line)) hasVersion = true;
				const kind = /^kind:[\t ]+(\w+)\s*(?:#.*)?$/.exec(line)?.[1];
				if (kind && KUBE_KINDS.has(kind)) kindLine = i + 1;
				if (hasVersion && kindLine) return { summary: "Kubernetes resource declaration", line: kindLine };
			}
			return undefined;
		}
	}
}

function projectTitle(value: string): string | undefined {
	return value.length <= 80 && PROJECT_NAME.test(value) ? value : undefined;
}

function recognizeToml(
	candidate: "rust" | "python",
	text: string,
	visit?: (index: number, lines: string[]) => void,
): Recognition | undefined {
	const tables =
		candidate === "rust"
			? new Map([
					["package", 1],
					["workspace", 11],
				])
			: new Map([
					["project", 2],
					["tool.poetry", 3],
					["build-system", 12],
				]);
	const summary = candidate === "rust" ? "Rust package or workspace manifest" : "Python project manifest";
	let current: { line: number; rank: number } | undefined;
	let best: Recognition | undefined;
	let multiline: string | undefined;
	let brackets = 0;
	const lines = text.split(/\r?\n/);
	for (const [i, line] of lines.entries()) {
		if (!multiline && brackets === 0) {
			visit?.(i, lines);
			const table = /^\s*\[([\w.-]+)\]\s*(?:#.*)?$/.exec(line)?.[1];
			if (table || /^\s*\[/.test(line)) {
				const rank = table ? tables.get(table) : undefined;
				current = rank === undefined ? undefined : { rank, line: i + 1 };
				if (current && (!best?.module || current.rank + 20 < best.module.rank)) {
					best = { summary, line: current.line, module: { rank: current.rank + 20 } };
				}
				continue;
			}
			if (current && current.rank < 10) {
				const match = /^\s*name\s*=\s*(?:"([\w.-]+)"|'([\w.-]+)')\s*(?:#.*)?$/.exec(line);
				const title = match && projectTitle(match[1] ?? match[2]);
				if (title && (!best?.module || current.rank < best.module.rank)) {
					best = { summary, line: i + 1, module: { title, rank: current.rank } };
				}
			}
		}
		// Track multiline values to avoid treating their contents as table headers or name declarations.
		let quoted: string | undefined;
		for (let j = 0; j < line.length; j++) {
			const ch = line[j];
			if ((multiline === '"""' || quoted === '"') && ch === "\\") {
				j++;
				continue;
			}
			if (multiline) {
				if (line.startsWith(multiline, j)) {
					j += 2;
					while (line[j + 1] === ch) j++;
					multiline = undefined;
				}
			} else if (quoted) {
				if (ch === quoted) quoted = undefined;
			} else if (ch === "#") {
				break;
			} else if (ch === '"' || ch === "'") {
				if (line.startsWith(ch.repeat(3), j)) {
					multiline = ch.repeat(3);
					j += 2;
				} else quoted = ch;
			} else if (ch === "[" || ch === "{") {
				brackets++;
			} else if (ch === "]" || ch === "}") {
				brackets = Math.max(0, brackets - 1);
			}
		}
	}
	return best;
}

const MAX_HINTS_PER_FILE = 256;
const MAX_TOPOLOGY_HINTS = 4_096;
const incompleteTopology = "Some static topology declarations were unsupported or exceeded the hint limit.";

type TopologyCandidate = "npm" | "pnpm" | "tsconfig" | "rust";
type AddHint = (kind: ManifestTopologyKind, line: number, value: unknown, base?: string, excluded?: boolean) => void;

function readTopology(
	candidate: TopologyCandidate,
	file: string,
	text: string,
	warnings: Set<string>,
	remaining: number,
): ManifestTopologyHint[] {
	const directory = posix.dirname(file);
	const hints: ManifestTopologyHint[] = [];
	const add: AddHint = (kind, line, value, base = directory, exclude) => {
		if (hints.length >= Math.min(remaining, MAX_HINTS_PER_FILE)) {
			warnings.add(incompleteTopology);
			return;
		}
		// Config paths are untrusted. Keep valid local pattern components only, never raw values.
		const workspace = kind.endsWith("-workspace");
		const negated = kind === "pnpm-workspace" && typeof value === "string" && value.startsWith("!");
		const excluded = negated || exclude;
		const target = localTarget(base, negated ? value.slice(1) : value, workspace || kind === "tsconfig-alias");
		if (target === undefined) warnings.add(incompleteTopology);
		hints.push({ kind, file, line, target, ...(excluded ? { excluded } : {}) });
	};
	if (candidate === "rust") readCargoTopology(text, add, warnings);
	else if (candidate === "pnpm") readPnpmTopology(text, add, warnings);
	else {
		const json = parseJsonObject(text, candidate === "tsconfig" ? "jsonc" : "json");
		if (!json) return hints;
		if (candidate === "npm") {
			const workspaces = Array.isArray(json.workspaces) ? json.workspaces : jsonObject(json.workspaces)?.packages;
			if (Array.isArray(workspaces)) for (const target of workspaces) add("npm-workspace", 1, target);
			else if (json.workspaces !== undefined) add("npm-workspace", 1, undefined);
			const bins = jsonObject(json.bin);
			if (bins) for (const target of Object.values(bins)) add("npm-entry", 1, target);
			else if (json.bin !== undefined) add("npm-entry", 1, json.bin);
			if (json.main !== undefined) add("npm-entry", 1, json.main);
			if (typeof json.exports === "string") add("npm-entry", 1, json.exports);
			else if (json.exports !== undefined) {
				const exportsObj = jsonObject(json.exports);
				const rootExport = exportsObj?.["."];
				if (rootExport !== undefined) {
					const leaves: string[] = [];
					if (!collectExportTargets(rootExport, leaves) || leaves.length === 0) {
						add("npm-entry", 1, undefined);
					} else {
						for (const leaf of new Set(leaves)) add("npm-entry", 1, leaf);
					}
				} else if (
					exportsObj &&
					Object.keys(exportsObj).length > 0 &&
					Object.keys(exportsObj).every((key) => !key.startsWith("."))
				) {
					const leaves: string[] = [];
					if (!collectExportTargets(exportsObj, leaves) || leaves.length === 0) {
						add("npm-entry", 1, undefined);
					} else {
						for (const leaf of new Set(leaves)) add("npm-entry", 1, leaf);
					}
				} else {
					warnings.add(incompleteTopology);
				}
			}
		} else {
			if (Array.isArray(json.references)) {
				for (const reference of json.references) add("tsconfig-reference", 1, jsonObject(reference)?.path);
			} else if (json.references !== undefined) add("tsconfig-reference", 1, undefined);
			if (json.extends !== undefined) {
				for (const value of Array.isArray(json.extends) ? json.extends : [json.extends]) {
					// A package name or an absolute extends value is not a reference to a local file.
					add("tsconfig-extends", 1, typeof value === "string" && /^\.\.?\//.test(value) ? value : undefined);
				}
			}
			const compiler = jsonObject(json.compilerOptions);
			const base = compiler?.baseUrl === undefined ? directory : localTarget(directory, compiler.baseUrl, false);
			const paths = jsonObject(compiler?.paths);
			if (paths) {
				for (const targets of Object.values(paths)) {
					if (base !== undefined && Array.isArray(targets)) {
						for (const target of targets) add("tsconfig-alias", 1, target, base);
					} else add("tsconfig-alias", 1, undefined);
				}
			}
		}
	}
	return hints;
}

function collectExportTargets(value: unknown, out: string[], depth = 0): boolean {
	if (depth > 8 || out.length >= MAX_HINTS_PER_FILE) return false;
	if (typeof value === "string") {
		out.push(value);
		return true;
	}
	if (value === null) return true;
	if (Array.isArray(value)) {
		let ok = true;
		for (const item of value) {
			if (!collectExportTargets(item, out, depth + 1)) ok = false;
		}
		return ok;
	}
	const record = jsonObject(value);
	if (!record) return false;
	let ok = true;
	for (const entry of Object.values(record)) {
		if (!collectExportTargets(entry, out, depth + 1)) ok = false;
	}
	return ok;
}

function jsonObject(value: unknown): Record<string, unknown> | undefined {
	return value !== null && typeof value === "object" && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: undefined;
}

function parseJsonObject(text: string, format: "json" | "jsonc" = "json"): Record<string, unknown> | undefined {
	// Preserve JSON string payloads while removing JSONC comments and trailing commas.
	if (format === "jsonc") {
		const stringsOrComments = /"(?:[^"\\\r\n]|\\.)*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g;
		text = text.replace(stringsOrComments, (value) => (value.startsWith("/") ? " " : value));
		text = text.replace(/"(?:[^"\\\r\n]|\\.)*"|,(?=\s*[\]}])/g, (value) => (value === "," ? "" : value));
	}
	try {
		const value: unknown = JSON.parse(text);
		return jsonObject(value);
	} catch {
		return undefined;
	}
}

function localTarget(base: string, value: unknown, allowStar: boolean): string | undefined {
	if (typeof value !== "string" || value.length === 0 || value.length > 512 || value.startsWith("/")) return undefined;
	const parts = value.replace(/\/$/, "").split("/");
	if (parts.some((part) => !/^[a-zA-Z0-9_@+.*-]{1,96}$/.test(part))) return undefined;
	const stars = value.split("*").length - 1;
	if (stars > (allowStar ? 1 : 0) || (stars && !value.replace(/\/$/, "").endsWith("*"))) return undefined;
	const target = posix.normalize(posix.join(base, ...parts));
	if (stars && !target.endsWith("*")) return undefined;
	if (target === ".") return target;
	if (!stars) return isWorkspaceSourcePath(target) ? target : undefined;
	const withoutStar = target.replace("*", "").replace(/\/$/, "");
	return (withoutStar === "" || isWorkspaceSourcePath(withoutStar)) &&
		isWorkspaceSourcePath(target.replace("*", ".x")) &&
		isWorkspaceSourcePath(target.replace("*", "workspace-match"))
		? target
		: undefined;
}

function readPnpmTopology(text: string, add: AddHint, warnings: Set<string>): void {
	let packages = false;
	for (const [i, line] of text.split(/\r?\n/).entries()) {
		if (!line.trim() || /^\s*#/.test(line)) continue;
		const header = /^packages\s*:\s*(.*)$/.exec(line);
		if (header) {
			packages = !header[1] || header[1].startsWith("#");
			if (!packages && !/^\[\s*\]\s*(?:#.*)?$/.test(header[1])) add("pnpm-workspace", i + 1, undefined);
			continue;
		}
		if (/^[^\s-]/.test(line)) packages = false;
		if (!packages) continue;
		const value = /^ *- +(?:"([^"\\]*)"|'([^']*)'|([!.\w@+/*-]+)) *(?:#.*)?$/.exec(line);
		if (value) add("pnpm-workspace", i + 1, value[1] ?? value[2] ?? value[3]);
		else warnings.add(incompleteTopology);
	}
}

function stripTomlComment(line: string): string {
	let quoted: string | undefined;
	for (let i = 0; i < line.length; i++) {
		const ch = line[i];
		if (quoted === '"' && ch === "\\") {
			i++;
			continue;
		}
		if (quoted) {
			if (ch === quoted) quoted = undefined;
		} else if (ch === '"' || ch === "'") {
			quoted = ch;
		} else if (ch === "#") {
			return line.slice(0, i);
		}
	}
	return line;
}

function hasClosingBracket(text: string): boolean {
	let quoted: string | undefined;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (quoted === '"' && ch === "\\") {
			i++;
			continue;
		}
		if (quoted) {
			if (ch === quoted) quoted = undefined;
		} else if (ch === '"' || ch === "'") {
			quoted = ch;
		} else if (ch === "]") {
			return true;
		}
	}
	return false;
}

function readCargoTopology(text: string, add: AddHint, warnings: Set<string>): void {
	let section: "workspace" | "entry" | "dependency" | undefined;
	// Keep recognition and topology extraction on the same literal TOML boundaries.
	recognizeToml("rust", text, (i, lines) => {
		const line = lines[i];
		const trimmed = line.trimStart();
		if (trimmed.startsWith("[")) {
			section = /^\[workspace\]\s*(?:#.*)?$/.test(trimmed)
				? "workspace"
				: /^(?:\[lib\]|\[\[bin\]\])\s*(?:#.*)?$/.test(trimmed)
					? "entry"
					: /^\[(?:[\w.'"() =,-]+\.)?(?:(?:dev-|build-)?dependencies)(?:\.[\w-]+)?\]\s*(?:#.*)?$/.test(trimmed)
						? "dependency"
						: undefined;
			return;
		}
		if (section === "workspace") {
			const key = /^\s*(members|exclude)\s*=\s*/.exec(line);
			if (!key) return;
			let list = stripTomlComment(line.slice(key[0].length));
			// TOML workspace lists can span lines. Keep this separate cap below file byte limits.
			for (
				let next = i + 1;
				!hasClosingBracket(list) &&
				list.length <= CARGO_WORKSPACE_LIST_MAX_CHARS &&
				next < i + CARGO_WORKSPACE_LIST_MAX_LINES &&
				next < lines.length;
				next++
			) {
				list += `\n${stripTomlComment(lines[next])}`;
			}
			const body = /^\[([\s\S]*?)\]\s*$/.exec(list)?.[1];
			if (list.length > CARGO_WORKSPACE_LIST_MAX_CHARS || body === undefined) {
				add("cargo-workspace", i + 1, undefined, undefined, key[1] === "exclude");
				return;
			}
			for (const token of body.split(",")) {
				if (!token.trim()) continue;
				const value = /^\s*(?:"([^"\\]*)"|'([^']*)')\s*$/.exec(token);
				const target = value?.[1] ?? value?.[2];
				add("cargo-workspace", i + 1, target, undefined, key[1] === "exclude");
			}
		} else if (section === "entry" || section === "dependency") {
			const assignment = /^\s*path\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$/.exec(line);
			const inline = section === "dependency" ? /^\s*[\w.-]+\s*=\s*\{(.*)\}\s*(?:#.*)?$/.exec(line) : undefined;
			const fields = inline?.[1].match(/"(?:[^"\\]|\\.)*"|'[^']*'|[^,"']+|,/g);
			let field = "";
			for (const chunk of [...(fields ?? []), ","]) {
				if (chunk !== ",") {
					field += chunk;
					continue;
				}
				const match = /^\s*path\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*$/.exec(field);
				if (match) add("cargo-local-dependency", i + 1, match[1] ?? match[2]);
				else if (/^\s*path\s*=/.test(field)) warnings.add(incompleteTopology);
				field = "";
			}
			if (assignment) {
				add(section === "entry" ? "cargo-entry" : "cargo-local-dependency", i + 1, assignment[1] ?? assignment[2]);
			} else if (/^\s*path\s*=/.test(line)) warnings.add(incompleteTopology);
		}
	});
}
