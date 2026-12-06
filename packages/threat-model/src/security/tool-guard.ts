import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { join } from "node:path";

export type ModelingToolSurface = "stage" | "workbench";

const stageTools = ["tm_read_slice", "tm_list_files", "tm_commit_stage"] as const;
const workbenchTools = ["tm_query", "tm_edit", "tm_contest", "tm_drill", "tm_regenerate"] as const;
export type ModelingTool = (typeof stageTools)[number] | (typeof workbenchTools)[number];
const stageToolSet = new Set<string>(stageTools);
const workbenchToolSet = new Set<string>(workbenchTools);

/** Check a fixed capability list, not arguments or permission to mutate model state. */
export function isModelingToolAllowed(name: string, surface: ModelingToolSurface): name is ModelingTool {
	return surface === "stage" ? stageToolSet.has(name) : surface === "workbench" && workbenchToolSet.has(name);
}

const maxFileBytes = 256 * 1024;
const maxSliceBytes = 16 * 1024;
const maxSliceLines = 100;
const hiddenSensitiveNames = new Set([
	".git",
	".ssh",
	".aws",
	".azure",
	".gnupg",
	".kube",
	".npmrc",
	".netrc",
	".pypirc",
	".docker",
	".envrc",
	".codex",
	".pi",
]);
// Secret-bearing names that stay excluded even when they look like source code.
const sensitiveName = new RegExp(
	[
		/^\.env(?:[._-]|$)/,
		/^env\.(?:json|toml|ya?ml|ini|conf|properties|txt)/,
		/^id_(?:rsa|dsa|ecdsa|ed25519)(?:[._-]|$)/,
		/\.(?:pem|key|p12|pfx|jks|keystore|ppk|p8|tfstate|tfvars)$/,
		/\.tfstate\.backup$/,
		/\.tfvars\.json$/,
		/^\.(?:git-credentials|pgpass|htpasswd|vault-token|dockercfg|boto|s3cfg|yarnrc\.yml)$/,
		/^application_default_credentials\.json$/,
		/^service[-_]?account.*\.json$/,
		/^kubeconfig(?:[._-]|$)|\.kubeconfig$/,
		/^\.?[a-z0-9_]*_history$|^\.(?:history|histfile)$/,
	]
		.map(({ source }) => source)
		.join("|"),
	"i",
);
// Words that usually mark credential stores, but also name ordinary code such as `credential-provider.ts`.
const sensitiveWord = /^\.?(?:secrets?|credentials?)(?:[._-]|$)/i;
const sourceCodeExtension =
	/\.(?:[cm]?[jt]sx?|py|go|rs|java|kts?|scala|groovy|rb|php|cs|fs|vb|swift|m|mm|c|cc|cpp|cxx|h|hh|hpp|hxx|dart|lua|ex|exs|erl|hs|ml|clj|vue|svelte|zig)$/i;
const sensitiveFilename = /^env$/i;
const windowsDevice = /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)/i;

/**
 * Lexical filter for portable, relative source names. It does not authorize opening a path.
 * Secret/credential words alone do not exclude source-code files or directories on their path.
 */
export function isWorkspaceSourcePath(file: string): boolean {
	return checkWorkspacePath(file, sourceCodeExtension.test(file.slice(file.lastIndexOf("/") + 1)));
}

/**
 * Lexical filter for a directory that may hold source files. Secret/credential words are allowed here
 * because each file below is checked with {@link isWorkspaceSourcePath}.
 */
export function isWorkspaceSourceDirectory(directory: string): boolean {
	return checkWorkspacePath(directory, true, true);
}

function checkWorkspacePath(path: string, allowSensitiveWords: boolean, directory = false): boolean {
	if (!path || path.length > 1024 || /[\\:<>"|?*\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(path)) return false;
	return path
		.split("/")
		.every(
			(part, index, parts) =>
				Boolean(part) &&
				part !== "." &&
				part !== ".." &&
				part.trim() === part &&
				!part.endsWith(".") &&
				!hiddenSensitiveNames.has(part.toLowerCase()) &&
				!sensitiveName.test(part) &&
				!(sensitiveWord.test(part) && (part.startsWith(".") || !allowSensitiveWords)) &&
				!(!directory && index === parts.length - 1 && sensitiveFilename.test(part)) &&
				!windowsDevice.test(part),
		);
}

export interface SourceSliceRequest {
	file: string;
	line: number;
	endLine?: number;
}

export interface SourceSlice {
	file: string;
	line: number;
	endLine: number;
	sha256: string;
	/** Untrusted raw text, not suitable for model delivery without sanitization and labeling. */
	text: string;
}

export type SourceReadFailure = "path-denied" | "unavailable" | "file-too-large" | "not-text" | "changed";
export type SourceSliceResult =
	| { ok: true; slice: SourceSlice }
	| { ok: false; reason: SourceReadFailure | "invalid-range" | "slice-too-large" };

type SourceFileResult = { ok: true; sha256: string; lines: string[] } | { ok: false; reason: SourceReadFailure };

/** Read only the requested one-based inclusive lines, with independent byte and line budgets. */
export async function readSourceSlice(root: string, request: SourceSliceRequest): Promise<SourceSliceResult> {
	const { file, line, endLine = line } = request;
	if (!Number.isSafeInteger(line) || !Number.isSafeInteger(endLine) || line < 1 || endLine < line) {
		return { ok: false, reason: "invalid-range" };
	}
	if (endLine - line + 1 > maxSliceLines) return { ok: false, reason: "slice-too-large" };
	const source = await readBoundedWorkspaceSource(root, file);
	if (!source.ok) return source;
	if (endLine > source.lines.length) return { ok: false, reason: "invalid-range" };
	const text = source.lines.slice(line - 1, endLine).join("\n");
	if (Buffer.byteLength(text) > maxSliceBytes) return { ok: false, reason: "slice-too-large" };
	return { ok: true, slice: { file, line, endLine, sha256: source.sha256, text } };
}

/** Read bounded UTF-8 and hash the exact bytes. The root is selected by the host, never by a tool call. */
export async function readBoundedWorkspaceSource(root: string, file: string): Promise<SourceFileResult> {
	if (!isWorkspaceSourcePath(file)) return { ok: false, reason: "path-denied" };
	try {
		const canonicalRoot = await realpath(root);
		const parts = file.split("/");
		let candidate = canonicalRoot;
		for (const part of parts.slice(0, -1)) {
			candidate = join(candidate, part);
			if (!(await lstat(candidate)).isDirectory()) return { ok: false, reason: "path-denied" };
		}
		candidate = join(canonicalRoot, ...parts);
		const expected = await lstat(candidate, { bigint: true });
		if (!expected.isFile() || expected.nlink !== 1n || (await realpath(candidate)) !== candidate) {
			return { ok: false, reason: "path-denied" };
		}
		if (expected.size > BigInt(maxFileBytes)) return { ok: false, reason: "file-too-large" };

		// Node has no portable dirfd-relative open. Recheck the path and file identity before reading;
		// this is a guard for local static inspection, not OS isolation against concurrent local writers.
		const handle = await open(
			candidate,
			constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0),
		);
		try {
			const opened = await handle.stat({ bigint: true });
			if (!opened.isFile() || opened.nlink !== 1n || opened.dev !== expected.dev || opened.ino !== expected.ino) {
				return { ok: false, reason: "changed" };
			}
			if ((await realpath(candidate)) !== candidate) return { ok: false, reason: "changed" };
			if (opened.size > BigInt(maxFileBytes)) return { ok: false, reason: "file-too-large" };
			const bytes = Buffer.alloc(Number(opened.size) + 1);
			let offset = 0;
			while (offset < bytes.length) {
				const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
				if (bytesRead === 0) break;
				offset += bytesRead;
			}
			const after = await handle.stat({ bigint: true });
			if (
				offset !== Number(opened.size) ||
				after.size !== opened.size ||
				after.mtimeNs !== opened.mtimeNs ||
				after.ctimeNs !== opened.ctimeNs
			) {
				return { ok: false, reason: "changed" };
			}
			const content = bytes.subarray(0, offset);
			if (content.includes(0)) return { ok: false, reason: "not-text" };
			let text: string;
			try {
				text = new TextDecoder("utf-8", { fatal: true }).decode(content);
			} catch {
				return { ok: false, reason: "not-text" };
			}
			const lines = text ? text.split(/\r\n|[\r\n]/) : [];
			if (lines.at(-1) === "") lines.pop();
			return { ok: true, sha256: createHash("sha256").update(content).digest("hex"), lines };
		} finally {
			await handle.close();
		}
	} catch {
		// Avoid exposing host paths or OS errors to the tool caller.
		return { ok: false, reason: "unavailable" };
	}
}
