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

/** Redacts one text; `undefined` means the text or the secret list exceeds the processing budget and must be omitted. */
export type SecretRedactor = (text: string) => string | undefined;

const inputLimit = 64 * 1024;
const outputLimit = 16 * 1024;
const secretLimit = 64;
const secretLengthLimit = 32 * 1024;
const redacted = "[redacted]";

/** Redact bounded text before truncating, then label the payload with a host-provided or fresh nonce. */
export function sanitizeToolResult(text: string, options: ToolResultSanitizationOptions = {}): SanitizedToolResult {
	const marked = options.nonce !== undefined;
	const nonce = options.nonce ?? randomBytes(16).toString("hex");
	if (nonce.length !== 32 || /[^0-9a-f]/.test(nonce)) {
		throw new RangeError("Invalid tool result framing nonce.");
	}
	const maxBytes = options.maxBytes ?? outputLimit;
	if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > outputLimit) {
		throw new RangeError("Invalid tool result byte limit.");
	}
	// Marked payloads are framed per line, so Unicode line separators must become real lines first.
	const redactedPayload = createSecretRedactor(options.secrets)(marked ? text.replace(/[\u2028\u2029]/g, "\n") : text);
	const payload = redactedPayload ?? "";
	const lines = marked && payload.length ? payload.split("\n") : [payload];
	let remaining = maxBytes;
	let payloadText = "";
	let truncated = redactedPayload === undefined;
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

/** The redacted, clipped payload of a {@link sanitizeToolResult} result without its untrusted-data labels. */
export function unwrapUntrustedPayload({ text, nonce }: SanitizedToolResult): string {
	return text.slice(`[UNTRUSTED DATA ${nonce}]\n`.length, -`\n[END UNTRUSTED DATA ${nonce}]`.length);
}

const frameLabel = /\[(?:END )?UNTRUSTED DATA [0-9a-f]{32}\]/g;

// Control and format characters, bidi overrides included. U+200D stays only between pictographs, where it joins one
// emoji such as a family; anywhere else it is removed like any format character, so it cannot split a secret.
const displayControls =
	/\u200d(?!\p{Extended_Pictographic})|(?<!\p{Extended_Pictographic}[\u{FE0F}\u{1F3FB}-\u{1F3FF}]?)\u200d|(?!\u200d)[\p{Cc}\p{Cf}]/gu;

/**
 * Compile Pi's single secret redactor once for a list of host-known literals. The result removes those literals,
 * private-key blocks, secret assignments and credential formats, strips display controls, and reserves framing labels.
 * It does not frame or clip; callers that deliver text to a model frame it with {@link sanitizeToolResult}.
 */
export function createSecretRedactor(secrets: readonly string[] = []): SecretRedactor {
	const normalizedSecrets = [
		...new Set(
			secrets
				.map((secret) =>
					secret
						.split(/\r\n|\r|\n/)
						.map((part) => part.replace(displayControls, (character) => (character === "\t" ? character : "")))
						.join("\n"),
				)
				.filter((secret) => secret.replace(/\n/g, "").length > 0),
		),
	];
	if (
		normalizedSecrets.length > secretLimit ||
		normalizedSecrets.reduce((total, secret) => total + secret.length, 0) > secretLengthLimit
	) {
		return () => undefined;
	}
	const literalSet = new Set<string>(normalizedSecrets);
	for (const secret of normalizedSecrets) {
		if (!secret.includes("\n")) continue;
		for (const line of secret.split("\n")) {
			if (line.trim().length >= 4) literalSet.add(line);
		}
	}
	const escaped = [...literalSet]
		.sort((a, b) => b.length - a.length)
		.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
	const literals = escaped.length > 0 ? new RegExp(escaped.join("|"), "g") : undefined;
	return (text) => {
		if (text.length > inputLimit) return undefined;
		let payload = text.replace(/\r\n|\r/g, "\n");
		if (literals) payload = payload.replace(literals, redacted);
		payload = payload.replace(displayControls, (character) =>
			character === "\n" || character === "\t" ? character : "",
		);
		// Recheck literals after normalization so removed controls cannot join secret fragments.
		if (literals) payload = payload.replace(literals, redacted);
		payload = redactCredentialLines(redactPrivateKeyBlocks(payload));
		// Reserve framing labels after normalization and redaction, which can join source fragments.
		return payload.replace(frameLabel, redacted);
	};
}

// Every pattern below has bounded or class-disjoint repetition, so matching stays linear on hostile input.
const privateKeyBegin = /-----BEGIN [A-Z\d ]{0,64}PRIVATE KEY(?: BLOCK)?-----/gi;
const privateKeyEnd = /-----END [A-Z\d ]{0,64}PRIVATE KEY(?: BLOCK)?-----/gi;

/** Replace each private-key block from BEGIN through END, or through the end of the text when END is missing. */
function redactPrivateKeyBlocks(text: string): string {
	let output = "";
	let position = 0;
	privateKeyBegin.lastIndex = 0;
	for (let begin = privateKeyBegin.exec(text); begin; begin = privateKeyBegin.exec(text)) {
		output += text.slice(position, begin.index) + redacted;
		privateKeyEnd.lastIndex = privateKeyBegin.lastIndex;
		const end = privateKeyEnd.exec(text);
		position = end ? privateKeyEnd.lastIndex : text.length;
		privateKeyBegin.lastIndex = position;
		if (!end) break;
	}
	return output ? output + text.slice(position) : text;
}

const awsSecretContext = /\b(?:AKIA|ASIA)[A-Z\d]{16}\b|aws.{0,40}secret|secret.?access.?key/i;
const bareAwsSecret = /(?<![A-Za-z\d/+=])[A-Za-z\d/+]{40}(?![A-Za-z\d/+=])/g;
// A key leading a token run; tokens cannot start inside another run, so each run is scanned once.
const tokenStart = String.raw`(?<![\w-])`;
const credentialPatterns: readonly (readonly [RegExp, string])[] = [
	[
		new RegExp(
			`${tokenStart}(?:sk-|gh[pousr]_|github_pat_|xox[a-z]-|xapp-|gl(?:pat|dt|ptt|rt|oas|cbt)-|hf_|pypi-|dop_v1_|shp(?:at|ss|ca|pa)_|whsec_|GOCSPX-)[a-z\\d_-]{12,1024}`,
			"gi",
		),
		redacted,
	],
	[/\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z\d]{16}\b/g, redacted],
	[/\bAIza[\w-]{35}/g, redacted],
	[new RegExp(`${tokenStart}ya29\\.[\\w-]{20,2048}`, "g"), redacted],
	[/\b(?:sk|rk)_(?:live|test)_[a-zA-Z\d]{10,256}/g, redacted],
	[/\bnpm_[a-zA-Z\d]{36}\b/g, redacted],
	[/\bSG\.[\w-]{16,64}\.[\w-]{16,64}/g, redacted],
	[new RegExp(`${tokenStart}eyJ[\\w-]{8,4096}\\.[\\w-]{8,4096}\\.[\\w-]{8,4096}`, "g"), redacted],
	[/\b(Bearer|Basic)(\s{1,8})[A-Za-z\d._~+/-]{16,4096}=*/gi, `$1$2${redacted}`],
	[/\bhooks\.slack\.com\/(?:services|workflows|triggers)\/[\w/-]{8,512}/gi, redacted],
	[/\bdiscord(?:app)?\.com\/api\/webhooks\/[\w/-]{8,512}/gi, redacted],
	// Keep the scheme and host; only the userinfo before `@` is replaced.
	[/\b([a-z][a-z\d+.-]{0,31}:\/\/)[^\s/:@]{0,256}:[^\s/@]{1,256}@/gi, `$1${redacted}@`],
];
const queryParameter = /([?&;][\w.-]{1,96}=)[^&\s"'`#]{1,2048}/g;
const secretParameterName =
	/(?:^[?&;]|[\W_])(?:api[_-]?key|access[_-]?token|token|key|secret|client[_-]?secret|passw(?:or)?d|pwd|auth|sig|signature|credentials?)=$/i;

/** Redact credentials line by line: assignments hide the line (and a YAML block value), formats hide the token. */
function redactCredentialLines(payload: string): string {
	const lines = payload.split("\n");
	const awsContext = lines.map((line) => awsSecretContext.test(line));
	let redactNextValue = false;
	return lines
		.map((line, index) => {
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
			let result = credentialPatterns.reduce(
				(text, [pattern, replacement]) => text.replace(pattern, replacement),
				line,
			);
			result = result.replace(queryParameter, (match: string, name: string) =>
				secretParameterName.test(name) ? `${name}${redacted}` : match,
			);
			// A bare 40-character AWS secret access key is recognizable only beside its key ID or label.
			if (awsContext[index - 1] || awsContext[index] || awsContext[index + 1]) {
				result = result.replace(bareAwsSecret, redacted);
			}
			return result;
		})
		.join("\n");
}

const secretAssignment =
	/(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|password|passwd|passphrase|pwd|pass|client[_-]?secret|private[_-]?key(?:[_-]?id)?|authorization|credentials?|connection[_-]?string|dsn)["']?\s{0,16}[:=]/gi;
const emptyOrBlockValue = /^(?:[|>][-+]?\d*)?(?:\s*#.*)?$/;

function matchSecretAssignment(line: string): { matched: boolean; expectNextLine: boolean } {
	let matched = false;
	let tail = "";
	for (const match of line.matchAll(secretAssignment)) {
		const start = match.index;
		if (start > 0) {
			const previous = line[start - 1];
			// `subtoken` is a word, but `myToken` and `PGPASSWORD` end in a secret key name.
			const isCamelBoundary = /[a-z\d]/.test(previous) && /[A-Z]/.test(line[start]);
			const isUpperCaseName = /[A-Z\d]/.test(previous) && match[0] === match[0].toUpperCase();
			if (/[a-zA-Z\d]/.test(previous) && !isCamelBoundary && !isUpperCaseName) continue;
		}
		matched = true;
		tail = line.slice(start + match[0].length);
	}
	return { matched, expectNextLine: matched && emptyOrBlockValue.test(tail.trim()) };
}
