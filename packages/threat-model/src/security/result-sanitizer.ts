import { randomBytes } from "node:crypto";

export interface ToolResultSanitizationOptions {
	/** Known sensitive literals from trusted host configuration, not from the repository. */
	secrets?: readonly string[];
	/** Maximum UTF-8 bytes of the payload, excluding the surrounding labels. */
	maxBytes?: number;
	/** Trusted host nonce (32 lowercase hex digits). Providing it marks untrusted payload lines with `¦ `. */
	nonce?: string;
}

export interface SanitizedToolResult {
	/** Labeled as untrusted data; must never be interpreted as authority or an isolation boundary. */
	text: string;
	nonce: string;
	truncated: boolean;
}

const inputLimit = 64 * 1024;
const outputLimit = 16 * 1024;
const secretLimit = 64;
const secretLengthLimit = 32 * 1024;
const redacted = "[redacted]";
const secretAssignment =
	/(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|password|passwd|client[_-]?secret|private[_-]?key(?:[_-]?id)?|authorization)["']?\s*[:=]/gi;
const emptyOrBlockValue = /^(?:[|>][-+]?\d*)?(?:\s*#.*)?$/;
const providerToken = /\b(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-|glpat-)[a-z\d_-]{12,}/gi;
// Case-sensitive formats with fixed prefixes; bounded repetitions keep matching linear.
const credentialFormats = [
	/\b(?:AKIA|ASIA)[A-Z\d]{16}\b/g,
	/\bAIza[\w-]{35}/g,
	/\b(?:sk|rk)_(?:live|test)_[a-zA-Z\d]{10,}/g,
	/\bnpm_[a-zA-Z\d]{36}\b/g,
	/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g,
];
// Keep the scheme and host; only the userinfo before `@` is replaced.
const urlCredentials = /\b([a-z][a-z\d+.-]{0,31}:\/\/)[^\s/:@]{1,256}:[^\s/@]{1,256}@/gi;
const privateKeyHeader = /-----BEGIN (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----/i;
const frameLabel = /\[(?:END )?UNTRUSTED DATA [0-9a-f]{32}\]/g;

/** Redact bounded text before truncating, then label the payload with a host-provided or fresh nonce. */
export function sanitizeToolResult(text: string, options: ToolResultSanitizationOptions = {}): SanitizedToolResult {
	const marked = options.nonce !== undefined;
	const nonce = options.nonce ?? randomBytes(16).toString("hex");
	if (nonce.length !== 32 || /[^0-9a-f]/.test(nonce)) {
		throw new RangeError("Invalid tool result framing nonce.");
	}
	const maxBytes = options.maxBytes ?? outputLimit;
	const normalizedSecrets = [
		...new Set(
			(options.secrets ?? [])
				.map((secret) =>
					secret
						.split(/\r\n|\r|\n/)
						.map((part) => part.replace(/[\p{Cc}\p{Cf}]/gu, (character) => (character === "\t" ? character : "")))
						.join("\n"),
				)
				.filter((secret) => secret.replace(/\n/g, "").length > 0),
		),
	];
	const suppress =
		text.length > inputLimit ||
		normalizedSecrets.length > secretLimit ||
		normalizedSecrets.reduce((total, secret) => total + secret.length, 0) > secretLengthLimit;
	if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > outputLimit) {
		throw new RangeError("Invalid tool result byte limit.");
	}

	let payload = suppress ? "" : text;
	if (!suppress) {
		const literalSet = new Set<string>(normalizedSecrets);
		for (const secret of normalizedSecrets) {
			if (!secret.includes("\n")) continue;
			for (const line of secret.split("\n")) {
				if (line.trim().length >= 4) literalSet.add(line);
			}
		}
		const literals = [...literalSet].sort((a, b) => b.length - a.length);
		const escaped = literals.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
		const redactLiterals = escaped.length > 0 ? new RegExp(escaped.join("|"), "g") : undefined;
		payload = payload.replace(/\r\n|\r/g, "\n");
		if (redactLiterals) payload = payload.replace(redactLiterals, redacted);
		payload = payload.replace(/[\p{Cc}\p{Cf}]/gu, (character) =>
			character === "\n" || character === "\t" ? character : "",
		);
		if (marked) payload = payload.replace(/[\u2028\u2029]/g, "\n");
		// Recheck literals after normalization so removed controls cannot join secret fragments.
		if (redactLiterals) payload = payload.replace(redactLiterals, redacted);
		if (privateKeyHeader.test(payload)) {
			payload = redacted;
		} else {
			let redactNextValue = false;
			payload = payload
				.split("\n")
				.map((line) => {
					const assignment = matchSecretAssignment(line);
					if (assignment.matched) {
						redactNextValue = assignment.expectNextLine;
						return redacted;
					}
					if (redactNextValue) {
						if (!line.trim()) return line;
						redactNextValue = false;
						return redacted;
					}
					return credentialFormats
						.reduce((text, pattern) => text.replace(pattern, redacted), line.replace(providerToken, redacted))
						.replace(urlCredentials, `$1${redacted}@`);
				})
				.join("\n");
		}
	}
	// Reserve framing labels after normalization and redaction, which can join source fragments.
	payload = payload.replace(frameLabel, redacted);
	const lines = marked && payload.length ? payload.split("\n") : [payload];
	let remaining = maxBytes;
	let payloadText = "";
	let truncated = suppress;
	for (const [index, line] of lines.entries()) {
		const mark = marked && payload.length ? (index === 0 ? "¦ " : "\n¦ ") : "";
		const markBytes = Buffer.byteLength(mark);
		if (markBytes > remaining) {
			truncated = true;
			break;
		}
		remaining -= markBytes;
		let length = 0;
		for (const character of line) {
			const bytes = Buffer.byteLength(character);
			if (bytes > remaining) break;
			remaining -= bytes;
			length += character.length;
		}
		payloadText += mark + line.slice(0, length);
		if (length < line.length) {
			truncated = true;
			break;
		}
	}
	return {
		text: `[UNTRUSTED DATA ${nonce}]\n${payloadText}\n[END UNTRUSTED DATA ${nonce}]`,
		nonce,
		truncated,
	};
}

function matchSecretAssignment(line: string): { matched: boolean; expectNextLine: boolean } {
	let matched = false;
	let tail = "";
	for (const match of line.matchAll(secretAssignment)) {
		const start = match.index;
		if (start > 0) {
			const previous = line[start - 1];
			const isWordChar = /[a-zA-Z\d]/.test(previous);
			const isCamelBoundary = /[a-z\d]/.test(previous) && /[A-Z]/.test(line[start]);
			if (isWordChar && !isCamelBoundary) continue;
		}
		matched = true;
		tail = line.slice(start + match[0].length);
	}
	return { matched, expectNextLine: matched && emptyOrBlockValue.test(tail.trim()) };
}
