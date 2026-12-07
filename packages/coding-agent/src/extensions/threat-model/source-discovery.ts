import type { Tool, ToolCall } from "@earendil-works/pi-ai";
import { type Static, Type } from "typebox";
import { Check } from "typebox/value";
import type { Evidence } from "../../threat-model/architecture.ts";
import { sanitizeToolResult } from "../../threat-model/security/result-sanitizer.ts";
import { isWorkspaceSourcePath, readBoundedWorkspaceSource } from "../../threat-model/security/tool-guard.ts";
import { createSourceEvidence } from "../../threat-model/verify/evidence-verifier.ts";
import {
	closed,
	disallowedControlChars,
	onePathEditApart,
	sensitiveDraftLiteral,
	unsafeText,
} from "./draft-validation.ts";
import { scopeSubtree } from "./prompts.ts";
import { abortable } from "./provider-stream.ts";
import type { StageFailureCode } from "./stage-failure.ts";
import type { DraftStageOptions, ReadRejection, ReadSummary, ToolSummary } from "./stage-tools.ts";

const listParameters = Type.Object({ offset: Type.Optional(Type.Integer({ minimum: 0, maximum: 5000 })) }, closed);
const readParameters = Type.Object(
	{
		file: Type.String({ minLength: 1, maxLength: 1024 }),
		line: Type.Integer({ minimum: 1, maximum: 1_000_000 }),
		endLine: Type.Optional(Type.Integer({ minimum: 1, maximum: 1_000_000 })),
	},
	closed,
);

const fileParameter = Type.String({ minLength: 1, maxLength: 1024 });
const queryParameter = Type.String({ minLength: 2, maxLength: 80, pattern: "^[a-zA-Z0-9_.$ /-]+$" });
const searchParameters = Type.Object(
	{ query: queryParameter, files: Type.Array(fileParameter, { minItems: 1, maxItems: 8, uniqueItems: true }) },
	closed,
);

const outlineParameters = Type.Object({ file: fileParameter }, closed);
const batchParameters = Type.Object({ ranges: Type.Array(readParameters, { minItems: 1, maxItems: 8 }) }, closed);
export const dossierDiscovery: Tool[] = [
	{
		name: "tm_grep_scope",
		description: "Find literal architecture text in up to eight listed files; returns line pointers only.",
		parameters: searchParameters,
	},
	{
		name: "tm_outline",
		description: "List bounded declaration pointers in one listed file, not source bodies.",
		parameters: outlineParameters,
	},
	{
		name: "tm_read_batch",
		description:
			"Read up to eight bounded ranges from listed source files; references are issued only for delivered ranges.",
		parameters: batchParameters,
	},
	{
		name: "tm_search_symbols",
		description:
			"Find declaration names by literal substring in up to eight listed files; not a parser or a proof of absence.",
		parameters: searchParameters,
	},
];

export const stageDiscovery: Tool[] = [
	{
		name: "tm_list_files",
		description: "List a page of the allowlisted static workspace source inventory.",
		parameters: listParameters,
	},
	{
		name: "tm_read_slice",
		description:
			"Read a bounded, sanitized, one-based line range from a listed source file. The end may clamp at EOF.",
		parameters: readParameters,
	},
];

export const dossierToolNames = new Set(dossierDiscovery.map(({ name }) => name));
const filePage = 24;
const maxReadBytes = 4_000;
// Keep the shared source-slice bounds; soft-clamp only the end, never the start.
const maxReadLines = 100;
const maxRawReadBytes = 16 * 1024;
const maxSuggestedPathBytes = 128;
const maxPathSuggestions = 3;

export type ToolReply = { ok: true; text: string } | { ok: false; text: string; code: StageFailureCode };

export type Discovery = { reply: ToolReply; summary: ToolSummary; replay: ToolCall["arguments"] };

export type DiscoveryContext = {
	signal: AbortSignal;
	root: string;
	files: { ordered: string[]; allowed: ReadonlySet<string> };
	sanitization: StageSanitization;
	evidence: Map<string, Evidence>;
	deliveredSource: Set<string>;
	deliveredLines: Set<string>;
	filesRead: Set<string>;
	/** Spend dossier discovery budget for this many files or ranges; false when it would be exceeded. */
	charge(count: number): boolean;
};

const invalidDiscovery = {
	reply: rejectedTool("TM_STAGE_SCHEMA_INVALID", "Use the supplied tool schema."),
	summary: { kind: "invalid-request" },
	replay: {},
} as const;

/** Run one stage discovery call: an inventory page or a bounded source read. */
export async function discoverStage(
	name: string,
	args: ToolCall["arguments"],
	context: DiscoveryContext,
): Promise<Discovery> {
	const { files, sanitization } = context;
	if (name === "tm_list_files" && Check(listParameters, args)) {
		const { offset = 0 } = args;
		const page = files.ordered.slice(offset, offset + filePage);
		const inventory = sanitizeToolResult(page.join("\n"), { ...sanitization, maxBytes: maxReadBytes });
		return {
			reply: {
				text: `Inventory page at ${offset}; ${files.ordered.length} listed in this scope.\n${inventory.text}`,
				ok: true,
			},
			summary: { kind: "file-page", count: page.length, offset, truncated: inventory.truncated },
			replay: args,
		};
	}
	if (name !== "tm_read_slice" || !Check(readParameters, args)) return invalidDiscovery;
	const safePath = isWorkspaceSourcePath(args.file) && !unsafeText(args.file, sanitization.secrets);
	if (!safePath || !files.allowed.has(args.file)) {
		const suggestions = safePath ? suggestScopedPaths(args.file, files.ordered, sanitization) : "";
		return {
			...rejectedRead(
				"TM_STAGE_REF_INVALID",
				`Read a listed file in the current scope.${suggestions}`,
				"outside-scope",
			),
			replay: {},
		};
	}
	const { signal, root, evidence, deliveredSource, filesRead } = context;
	const read = await readStageExcerpt(signal, root, args, sanitization, evidence, deliveredSource, filesRead);
	signal.throwIfAborted();
	return { ...read, replay: args };
}

export function safeDossierLiteral(text: string, sanitization: StageSanitization): boolean {
	if (!text || unsafeText(text, sanitization.secrets)) return false;
	const framed = sanitizeToolResult(text, { ...sanitization, maxBytes: 1_200 });
	return !framed.truncated && contentsUnredacted(framed.text, framed.nonce, text);
}

function safeGrepLine(line: string, secrets: readonly string[]): boolean {
	const tabStripped = line.replaceAll("\t", "");
	if (disallowedControlChars.test(tabStripped)) return false;
	if (secrets.some((secret) => line.includes(secret) || tabStripped.includes(secret))) return false;
	return !sensitiveDraftLiteral.test(line) && !sensitiveDraftLiteral.test(tabStripped);
}

/** Run one D1 dossier discovery call: pointer searches or a batch of bounded reads, charged to the scope budget. */
export async function discoverDossier(
	name: string,
	args: ToolCall["arguments"],
	context: DiscoveryContext,
): Promise<Discovery> {
	const { signal, root, files, sanitization, evidence, deliveredSource, deliveredLines, filesRead, charge } = context;
	const denied = (file: string) => ({
		...rejectedRead(
			"TM_STAGE_REF_INVALID",
			`Use a file listed in this scope.${suggestScopedPaths(file, files.ordered, sanitization)}`,
			"outside-scope",
		),
		replay: {},
	});
	const exhausted = () => ({
		...rejectedRead(
			"TM_STAGE_BUDGET_EXHAUSTED",
			"Discovery reached its scope limit. Use the available pointers or record uncertainty.",
			"read-limit",
		),
		replay: {},
	});
	const invalid = {
		reply: rejectedTool("TM_STAGE_SCHEMA_INVALID", "Use the supplied discovery schema and a short literal query."),
		summary: { kind: "invalid-request" } as const,
		replay: {},
	};
	const outputLimit = 8 * 1024;
	if (name === "tm_read_batch") {
		if (!Check(batchParameters, args)) return invalid;
		const outside = args.ranges.find(({ file }) => !files.allowed.has(file));
		if (outside) return denied(outside.file);
		if (!charge(args.ranges.length)) return exhausted();
		const replies: string[] = [];
		let bytes = 0;
		let first: ReadSummary | undefined;
		let successful = 0;
		for (const [index, range] of args.ranges.entries()) {
			const observed = new Map<string, Evidence>();
			const delivered = new Set<string>();
			const lines = new Set<string>();
			const read = new Set<string>();
			const part = await readStageExcerpt(signal, root, range, sanitization, observed, delivered, read, lines);
			first ??= part.summary;
			const entry = `Range ${index + 1}: ${part.reply.ok ? part.reply.text : part.reply.code}`;
			const size = Buffer.byteLength(entry) + 1;
			if (bytes + size > outputLimit - 180) {
				replies.push("Batch shortened; no evidence from the omitted ranges was issued. Try smaller ranges.");
				break;
			}
			bytes += size;
			replies.push(entry);
			if (part.reply.ok) {
				successful++;
				for (const [id, proof] of observed) evidence.set(id, proof);
				for (const id of delivered) deliveredSource.add(id);
				for (const line of lines) deliveredLines.add(line);
				for (const file of read) filesRead.add(file);
			}
		}
		return successful
			? {
					reply: { ok: true, text: replies.join("\n") },
					summary: args.ranges.length === 1 && first ? first : { kind: "read-batch" },
					replay: args,
				}
			: {
					replay: {},
					reply: rejectedTool(
						"TM_STAGE_REF_INVALID",
						"No range was delivered. Use a shorter valid range within a listed file.",
					),
					summary: first ?? { kind: "read-rejected", reason: "invalid-range" },
				};
	}
	let requested: string[];
	let query: string | undefined;
	if (name === "tm_outline" && Check(outlineParameters, args)) requested = [args.file];
	else if ((name === "tm_grep_scope" || name === "tm_search_symbols") && Check(searchParameters, args)) {
		requested = args.files;
		query = args.query.trim().toLowerCase();
		if (query.length < 2 || !safeDossierLiteral(args.query, sanitization)) return invalid;
	} else return invalid;
	const outside = requested.find((file) => !files.allowed.has(file));
	if (outside) return denied(outside);
	if (!charge(requested.length)) return exhausted();
	// A fixed declaration heuristic, not a parser. Search outputs positions, never matched source text.
	const declaration =
		/^\s*(?:(?:export|default|public|private|protected|pub|static|async|abstract|declare)\s+)*(?:function|class|interface|type|fn|def|func|struct|trait|const|let|var)\s+([A-Za-z_$][\w$]{0,63})\b/;
	const rows: { file: string; line: number; symbol?: string }[] = [];
	let inspected = 0;
	for (const file of requested) {
		if (rows.length >= 48) break;
		const source = await abortable(signal, () => readBoundedWorkspaceSource(root, file));
		if (!source.ok) continue;
		inspected++;
		filesRead.add(file);
		for (const [index, line] of source.lines.entries()) {
			if (rows.length >= 48) break;
			if (name === "tm_grep_scope") {
				if (query && line.toLowerCase().includes(query) && safeGrepLine(line, sanitization.secrets)) {
					rows.push({ file, line: index + 1 });
				}
			} else {
				const symbol = declaration.exec(line)?.[1];
				if (
					symbol &&
					(!query || symbol.toLowerCase().includes(query)) &&
					safeDossierLiteral(symbol, sanitization)
				) {
					rows.push({ file, line: index + 1, symbol });
				}
			}
		}
	}
	const notice = `Bounded pointers from ${inspected}/${requested.length} files readable and inspected; not evidence of absence. Read exact ranges for citable source.`;
	const frame = sanitizeToolResult(rows.map((row) => JSON.stringify(row)).join("\n"), {
		...sanitization,
		maxBytes: outputLimit - 256,
	});
	return {
		reply: {
			ok: true,
			text: `${notice}${rows.length === 48 || frame.truncated ? " Results shortened." : ""}\n${frame.text}`,
		},
		summary: { kind: "read-batch" },
		replay: args,
	};
}

export function rejectedTool(code: StageFailureCode, repair: string): ToolReply {
	return { ok: false, code, text: `${code}: ${repair}` };
}

function rejectedRead(code: StageFailureCode, repair: string, reason: ReadRejection) {
	return { reply: rejectedTool(code, repair), summary: { kind: "read-rejected", reason } as const };
}

type StageSanitization = { secrets: readonly string[]; nonce: string };

function suggestScopedPaths(requested: string, ordered: readonly string[], sanitization: StageSanitization): string {
	const simplePath = /^[a-z\d_./-]+$/i;
	if (requested.length > maxSuggestedPathBytes || !simplePath.test(requested)) return "";
	const requestedLower = requested.toLowerCase();
	const parts = (path: string) => /^(.*\/)?([^/]+)$/.exec(path);
	const wanted = parts(requestedLower);
	if (!wanted) return "";
	const [, directory, basename] = wanted;
	const exactOrSuffix: string[] = [];
	const fallback: string[] = [];
	for (const candidate of ordered) {
		if (
			candidate === requested ||
			candidate.length > maxSuggestedPathBytes ||
			!simplePath.test(candidate) ||
			!isWorkspaceSourcePath(candidate) ||
			unsafeText(candidate, sanitization.secrets)
		)
			continue;
		const candidateLower = candidate.toLowerCase();
		const parsed = parts(candidateLower);
		if (!parsed) continue;
		const [, otherDirectory, otherBasename] = parsed;
		if (candidateLower === requestedLower || candidateLower.endsWith(`/${requestedLower}`)) {
			if (exactOrSuffix.length < maxPathSuggestions) exactOrSuffix.push(candidate);
			if (exactOrSuffix.length === maxPathSuggestions) break;
			continue;
		}
		if (
			fallback.length < maxPathSuggestions &&
			(basename === otherBasename || (directory === otherDirectory && onePathEditApart(basename, otherBasename)))
		) {
			fallback.push(candidate);
		}
	}
	const suggestions = [...exactOrSuffix, ...fallback].slice(0, maxPathSuggestions);
	if (!suggestions.length) return "";
	const original = suggestions.join("\n");
	const sanitized = sanitizeToolResult(original, { ...sanitization, maxBytes: 512 });
	return !sanitized.truncated && contentsUnredacted(sanitized.text, sanitized.nonce, original)
		? `\nSimilar allowlisted paths (untrusted names):\n${sanitized.text}`
		: "";
}

async function readStageExcerpt(
	signal: AbortSignal,
	root: string,
	{ file, line, endLine: requestedEnd = line }: Static<typeof readParameters>,
	sanitization: StageSanitization,
	evidence: Map<string, Evidence>,
	deliveredSource: Set<string>,
	filesRead: Set<string>,
	deliveredLines?: Set<string>,
): Promise<{ reply: ToolReply; summary: ReadSummary }> {
	const invalidRange = "Start within the listed file and place the end at or after the start.";
	if (requestedEnd < line) return rejectedRead("TM_STAGE_REF_INVALID", invalidRange, "invalid-range");
	// Use the shared guarded reader once; the returned lines and hash describe the same snapshot.
	const source = await abortable(signal, () => readBoundedWorkspaceSource(root, file));
	if (!source.ok) {
		if (source.reason === "file-too-large")
			return rejectedRead(
				"TM_STAGE_BUDGET_EXHAUSTED",
				"The file exceeded the read limit. Use a smaller listed file.",
				"read-limit",
			);
		return rejectedRead(
			"TM_STAGE_REF_INVALID",
			"Could not read the requested excerpt. Use a valid range from a listed file.",
			source.reason === "path-denied" ? "outside-scope" : "unreadable-file",
		);
	}
	if (line > source.lines.length) return rejectedRead("TM_STAGE_REF_INVALID", invalidRange, "invalid-range");
	const endLine = Math.min(requestedEnd, source.lines.length);
	if (endLine - line + 1 > maxReadLines)
		return rejectedRead(
			"TM_STAGE_BUDGET_EXHAUSTED",
			`Request at most ${maxReadLines} source lines at a time.`,
			"read-limit",
		);
	const text = source.lines.slice(line - 1, endLine).join("\n");
	if (Buffer.byteLength(text) > maxRawReadBytes)
		return rejectedRead(
			"TM_STAGE_BUDGET_EXHAUSTED",
			"The excerpt exceeded the read limit. Use a shorter range.",
			"read-limit",
		);
	const sanitized = sanitizeToolResult(text, { ...sanitization, maxBytes: maxReadBytes });
	if (sanitized.truncated)
		return rejectedRead(
			"TM_STAGE_BUDGET_EXHAUSTED",
			`The excerpt was shortened; no evidence reference was issued. Try a shorter range.\n${sanitized.text}`,
			"read-limit",
		);
	filesRead.add(file);
	const item = createSourceEvidence({ file, line, endLine, sha256: source.sha256 });
	const { id } = item;
	evidence.set(id, item);
	// The line marker is transport framing, not source text. Any other change disqualifies exact proof.
	if (contentsUnredacted(sanitized.text, sanitized.nonce, text)) deliveredSource.add(id);
	if (deliveredLines) {
		for (const line of sanitized.text.split("\n").slice(1, -1)) {
			const sourceLine = line.slice(2).trim();
			if (sourceLine.length >= 20 && sourceLine.length <= 1_500 && !sourceLine.includes("[redacted]")) {
				deliveredLines.add(sourceLine);
			}
		}
	}
	const clamped = endLine < requestedEnd;
	const range = `Source lines ${line}–${endLine}${clamped ? " (end clamped at EOF)" : ""}.`;
	return {
		reply: { text: `${range}\nEvidence reference: ${id}\n${sanitized.text}`, ok: true },
		summary: { kind: "source-range", file, line, endLine, ...(clamped && { clamped: true }) },
	};
}

/** The current inventory files a scope may read: its subtree's components, cited files, and manifest directories. */
export function scopeFiles(options: DraftStageOptions): { ordered: string[]; allowed: Set<string> } {
	const { rootScopeId, records } = options.workspace;
	const descendantIds = scopeSubtree(records.scopes, options.scopeId);
	const scopes = records.scopes.filter(({ id }) => descendantIds.has(id));
	const nodes = new Set(scopes.flatMap(({ flowNodeIds }) => flowNodeIds));
	const localEvidence = new Set(scopes.flatMap(({ evidenceIds }) => evidenceIds));
	const localFiles = new Set(
		records.evidence.flatMap(({ id, provenance }) =>
			localEvidence.has(id) && provenance.kind === "source" ? [provenance.file] : [],
		),
	);
	const directories = [...localFiles]
		.filter((file) => /\/(?:package\.json|Cargo\.toml|pyproject\.toml|setup\.cfg|go\.mod|go\.work)$/.test(file))
		.map((file) => file.slice(0, file.lastIndexOf("/")));
	const ordered = [...options.inventory].flatMap(([file, component]) =>
		isWorkspaceSourcePath(file) &&
		(options.scopeId === rootScopeId ||
			nodes.has(component) ||
			localFiles.has(file) ||
			directories.some((directory) => file.startsWith(`${directory}/`)))
			? [file]
			: [],
	);
	return { ordered, allowed: new Set(ordered) };
}

function contentsUnredacted(sanitized: string, nonce: string, original: string): boolean {
	const marked = original
		? original
				.split("\n")
				.map((line) => `¦ ${line}`)
				.join("\n")
		: "";
	return sanitized === `[UNTRUSTED DATA ${nonce}]\n${marked}\n[END UNTRUSTED DATA ${nonce}]`;
}
