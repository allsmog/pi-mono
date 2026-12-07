import { posix } from "node:path";
import type { FlowGraph } from "../../flow/types.ts";
import { isWorkspaceSourcePath } from "../security/tool-guard.ts";
import type { ManifestScan, ManifestTopologyHint } from "./manifest-scanner.ts";

export type RepoMapTier = "small" | "medium" | "large";

export interface RepoMapOptions {
	scopeId: string;
	/** Host-authorized paths; a map cannot grant permission to read additional files. */
	allowedFiles: ReadonlySet<string>;
	tier: RepoMapTier;
}

type RepoMapSignal = "entry" | "boundary" | "authorization" | "storage" | "configuration" | "dependency";

type RepoMapTopology = {
	kind: ManifestTopologyHint["kind"];
	file: string;
	line: number;
	/** Where omitted, no target could be identified within the allowlist. */
	targetFile?: string;
	excluded?: true;
};

export interface RepoMap {
	scopeId: string;
	tier: RepoMapTier;
	kind: "static-hints-not-runtime";
	tokenBudget: number;
	estimatedTokens: number;
	coverage: {
		allowedFiles: number;
		analyzedSourceFiles: number;
		includedFiles: number;
		omittedFiles: number;
		includedTopology: number;
		omittedTopology: number;
		unresolvedDeclarations: number;
		topologyWarnings: number;
		surveyWarnings: number;
	};
	topology: RepoMapTopology[];
	files: { path: string; score: number; signals: RepoMapSignal[] }[];
}

const budgets: Readonly<Record<RepoMapTier, number>> = { small: 1_200, medium: 3_200, large: 6_500 };
const visibilityWeight = 25;
const topologyMatchesPerHint = 24;
const primarySignals = new Set<RepoMapSignal>(["entry", "boundary", "authorization", "storage"]);
const ENTRY_SIGNAL = /(?:^|[/._-])(?:main|cli|server|entry|bootstrap)(?:[/._-]|$)/;
const AUTHORIZATION_SIGNAL = /(?:^|[/._-])(?:auth|authorization|authn|authz|permissions|policy|rbac|acl)(?:[/._-]|$)/;
const STORAGE_SIGNAL = /(?:^|[/._-])(?:store|storage|database|persistence|migrations?|db)(?:[/._-]|$)/;
const BOUNDARY_SIGNAL = /(?:^|[/._-])(?:routes?|handlers?|middleware|gateway|transport|ipc)(?:[/._-]|$)/;

/** Rank allowlisted architecture hints. No raw source, config values, graph labels, or new file reads. */
export function buildRepoMap(
	graph: Pick<FlowGraph, "files" | "nodes" | "edges"> & Partial<Pick<FlowGraph, "warnings">>,
	manifests: ManifestScan,
	options: RepoMapOptions,
): RepoMap {
	const files = [...options.allowedFiles].filter(isWorkspaceSourcePath).sort(compareText);
	const inventory = new Map(files.map((path) => [path, new Set<RepoMapSignal>()]));
	const sourceFiles = new Set<string>();
	const visibleNodes = new Set<string>();
	const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
	for (const { path, componentId } of graph.files) {
		if (!inventory.has(path)) continue;
		sourceFiles.add(path);
		visibleNodes.add(componentId);
	}
	for (const path of files) {
		const lowerPath = path.toLowerCase();
		const signals = inventory.get(path);
		if (ENTRY_SIGNAL.test(lowerPath)) signals?.add("entry");
		if (AUTHORIZATION_SIGNAL.test(lowerPath)) signals?.add("authorization");
		if (STORAGE_SIGNAL.test(lowerPath)) signals?.add("storage");
		if (BOUNDARY_SIGNAL.test(lowerPath)) signals?.add("boundary");
	}
	for (const edge of graph.edges) {
		const source = nodes.get(edge.source);
		const target = nodes.get(edge.target);
		if (!source || !target) continue;
		if (source.boundary === "project" && !visibleNodes.has(source.id)) continue;
		if (target.boundary === "project" && !visibleNodes.has(target.id)) continue;
		for (const { file } of edge.evidence) {
			const signals = inventory.get(file);
			if (edge.kind === "dependency") signals?.add("dependency");
			else if (source.boundary !== target.boundary && edge.kind !== "output") signals?.add("boundary");
		}
	}
	for (const { provenance } of manifests.evidence) {
		if (provenance.kind === "source") inventory.get(provenance.file)?.add("configuration");
	}
	const topology = scopedTopology(manifests.topology ?? [], files, inventory);
	const ranked = [...inventory].map(([path, found]) => {
		const signals = [...found].sort(compareText);
		const score = 1 + signals.reduce((sum, signal) => sum + (primarySignals.has(signal) ? visibilityWeight : 1), 0);
		return { path, score, signals };
	});
	ranked.sort((a, b) => b.score - a.score || compareText(a.path, b.path));
	const tokenBudget = budgets[options.tier];
	const result: RepoMap = {
		scopeId: options.scopeId,
		tier: options.tier,
		kind: "static-hints-not-runtime",
		tokenBudget,
		estimatedTokens: 0,
		coverage: {
			allowedFiles: files.length,
			analyzedSourceFiles: sourceFiles.size,
			includedFiles: 0,
			omittedFiles: files.length,
			includedTopology: 0,
			omittedTopology: topology.items.length + topology.capped,
			unresolvedDeclarations: topology.unresolved,
			topologyWarnings: manifests.topologyWarnings?.length ?? 0,
			surveyWarnings: manifests.warnings.length + (graph.warnings?.length ?? 0),
		},
		topology: [],
		files: [],
	};
	// Estimate one token per three UTF-8 bytes, reserve digits for counters, and spend at most
	// half the variable budget on topology so high-signal source files remain discoverable.
	const maxBytes = tokenBudget * 3;
	let bytes = Buffer.byteLength(JSON.stringify(result)) + 32;
	const topologyLimit = bytes + Math.floor(Math.max(0, maxBytes - bytes) / 2);
	for (const item of topology.items) {
		const next = bytes + Buffer.byteLength(JSON.stringify(item)) + 1;
		if (next > topologyLimit) break;
		result.topology.push(item);
		bytes = next;
	}
	for (const item of ranked) {
		const next = bytes + Buffer.byteLength(JSON.stringify(item)) + 1;
		if (next > maxBytes) break;
		result.files.push(item);
		bytes = next;
	}
	result.coverage.includedFiles = result.files.length;
	result.coverage.omittedFiles -= result.files.length;
	result.coverage.includedTopology = result.topology.length;
	result.coverage.omittedTopology -= result.topology.length;
	// The budget is approximate; report the final serialized estimate and include its own digits.
	result.estimatedTokens = Math.ceil((Buffer.byteLength(JSON.stringify(result)) + 3) / 3);
	return result;
}

function scopedTopology(
	hints: readonly ManifestTopologyHint[],
	files: readonly string[],
	inventory: ReadonlyMap<string, Set<RepoMapSignal>>,
): { items: RepoMapTopology[]; capped: number; unresolved: number } {
	let capped = 0;
	let unresolved = 0;
	const unique = new Map<string, RepoMapTopology>();
	const matching = new Map<string, string[]>();
	const byName = new Map<string, string[]>();
	for (const file of files) {
		const name = posix.basename(file);
		const list = byName.get(name);
		if (list) list.push(file);
		else byName.set(name, [file]);
	}
	function add(kind: ManifestTopologyHint["kind"], file: string, line: number, targetFile?: string, excluded?: true) {
		const item = { kind, file, line, ...(targetFile ? { targetFile } : {}), ...(excluded ? { excluded } : {}) };
		unique.set(JSON.stringify(item), item);
	}
	const exclusions = new Map<string, ManifestTopologyHint[]>();
	for (const hint of hints) {
		if (!inventory.has(hint.file) || !hint.excluded) continue;
		const list = exclusions.get(hint.file);
		if (list) list.push(hint);
		else exclusions.set(hint.file, [hint]);
	}
	for (const { kind, file, line, target, excluded } of hints) {
		if (!inventory.has(file)) continue;
		const key = JSON.stringify([kind, target]);
		let matches = matching.get(key);
		if (!matches) {
			matches = target === undefined ? [] : topologyMatches(kind, target, files, byName, inventory);
			matching.set(key, matches);
		}
		if (!excluded && kind.endsWith("-workspace")) {
			const denied = exclusions.get(file)?.filter((hint) => hint.kind === kind) ?? [];
			matches = matches.filter((item) =>
				denied.every((hint) => hint.target === undefined || !prefixMatch(hint.target, posix.dirname(item))),
			);
		}
		if (!matches.length) {
			unresolved++;
			add(kind, file, line, undefined, excluded ? true : undefined);
			continue;
		}
		capped += Math.max(0, matches.length - topologyMatchesPerHint);
		for (const match of matches.slice(0, topologyMatchesPerHint)) {
			add(kind, file, line, match, excluded ? true : undefined);
			if (kind.endsWith("-entry")) inventory.get(match)?.add("entry");
		}
	}
	// Broad alias patterns can match many source files; retain specific relationships first.
	const items = [...unique.values()].sort(
		(a, b) =>
			Number(!a.targetFile) - Number(!b.targetFile) ||
			Number(a.kind === "tsconfig-alias") - Number(b.kind === "tsconfig-alias") ||
			compareText(a.file, b.file) ||
			a.line - b.line ||
			compareText(a.kind, b.kind) ||
			compareText(a.targetFile ?? "", b.targetFile ?? "") ||
			Number(!!a.excluded) - Number(!!b.excluded),
	);
	return { items, capped, unresolved };
}

function topologyMatches(
	kind: ManifestTopologyHint["kind"],
	target: string,
	files: readonly string[],
	byName: ReadonlyMap<string, string[]>,
	inventory: ReadonlyMap<string, Set<RepoMapSignal>>,
): string[] {
	if (kind.endsWith("-workspace") || kind === "cargo-local-dependency") {
		const name = kind.startsWith("cargo-") ? "Cargo.toml" : "package.json";
		return (byName.get(name) ?? []).filter((file) => prefixMatch(target, posix.dirname(file)));
	}
	if (kind === "tsconfig-reference" || kind === "tsconfig-extends") {
		return [...new Set([target, `${target}.json`, posix.join(target, "tsconfig.json")])].filter(
			(file) => inventory.has(file) && /\.json$/.test(file),
		);
	}
	if (kind === "tsconfig-alias" && target.endsWith("*")) {
		// Unlike a workspace pattern, an alias can substitute a path with multiple segments.
		return prefixRange(files, target.slice(0, -1));
	}
	const sourceTarget = target.replace(/\.[cm]?jsx?$/, "");
	const candidates = [target, ...[".ts", ".tsx", ".mts", ".cts", ".js"].map((ext) => sourceTarget + ext)];
	if (kind === "cargo-entry") return inventory.has(target) ? [target] : [];
	return [...new Set(candidates)].filter((file) => inventory.has(file));
}

function prefixRange(files: readonly string[], prefix: string): string[] {
	if (!prefix) return [...files];
	let lo = 0;
	let hi = files.length;
	while (lo < hi) {
		const mid = (lo + hi) >>> 1;
		if (files[mid] < prefix) lo = mid + 1;
		else hi = mid;
	}
	const start = lo;
	hi = files.length;
	while (lo < hi) {
		const mid = (lo + hi) >>> 1;
		if (files[mid].startsWith(prefix)) lo = mid + 1;
		else hi = mid;
	}
	return files.slice(start, lo);
}

function prefixMatch(pattern: string, directory: string): boolean {
	if (!pattern.endsWith("*")) return pattern === directory;
	const prefix = pattern.slice(0, -1);
	if (!directory.startsWith(prefix)) return false;
	const suffix = directory.slice(prefix.length);
	return suffix.length > 0 && !suffix.includes("/") && directory !== ".";
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
