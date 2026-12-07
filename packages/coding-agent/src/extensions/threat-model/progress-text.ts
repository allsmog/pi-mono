import { disallowedControlChars } from "./draft-validation.ts";

const maxProgressBytes = 256 * 1024;
const providerTokenPattern = /\b(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]{12,}/gi;
const privateKeyHeaderPattern = /-----BEGIN (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----/i;
const privateKeyFooterPattern = /-----END (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----/i;

/** Line-buffer streamed commentary, redacting secrets and stripping terminal controls, within a byte limit. */
export function createProgressText(secrets: readonly string[], emit: (delta: string) => void) {
	const redacted = "[redacted]";
	const knownLiterals = [
		...new Set(
			secrets
				.flatMap((secret) => secret.split(/\r\n|\r|\n/))
				.flatMap((line) => [line, line.replace(/[\p{Cc}\p{Cf}]/gu, "")])
				.filter(Boolean),
		),
	].sort((a, b) => b.length - a.length);
	const escapedLiterals = knownLiterals.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
	const literals = escapedLiterals.length ? new RegExp(escapedLiterals.join("|"), "g") : undefined;
	const assignment =
		/(?<![a-z\d])(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|password|passwd|client[_-]?secret|authorization)["']?\s*[:=]/i;
	let line = "";
	let seenBytes = 0;
	let omitted = false;
	let redactNextValue = false;
	let privateKey = false;
	let leadSurrogate = "";
	let terminalState:
		| "text"
		| "start"
		| "intermediate"
		| "csi"
		| "osc"
		| "control-string"
		| "osc-end"
		| "control-string-end" = "text";

	const flush = (newline: string, clipped = false) => {
		const lineNoTabs = line.includes("\t") ? line.replaceAll("\t", "") : line;
		const beginKey = privateKeyHeaderPattern.test(lineNoTabs);
		const endKey = privateKeyFooterPattern.test(lineNoTabs);
		const hasAssignment = assignment.exec(line);
		const hide = privateKey || beginKey || (redactNextValue && Boolean(line.trim())) || hasAssignment;
		let rendered = hide ? redacted : line;
		if (!hide) {
			if (literals) rendered = rendered.replace(literals, redacted);
			rendered = rendered.replace(providerTokenPattern, redacted);
			// A cutoff can land inside a credential, even across tab indentation or stripped controls.
			if (clipped) {
				if (
					/\b(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]*$/i.test(lineNoTabs) ||
					knownLiterals.some((secret) => {
						for (let size = Math.min(lineNoTabs.length, secret.length - 1); size > 0; size--) {
							if (lineNoTabs.endsWith(secret.slice(0, size))) return true;
						}
						return false;
					})
				) {
					rendered = redacted;
				}
			}
		}
		if (hasAssignment) redactNextValue = !line.slice(hasAssignment.index + hasAssignment[0].length).trim();
		else if (line.trim()) redactNextValue = false;
		if (beginKey) privateKey = true;
		if (endKey) privateKey = false;
		line = "";
		// Tabs retain indentation, but may not split credentials, provider tokens, or key headers into visible fragments.
		if (rendered.includes("\t")) {
			const renderedNoTabs = rendered.replaceAll("\t", "");
			if (literals) literals.lastIndex = 0;
			providerTokenPattern.lastIndex = 0;
			if (
				literals?.test(renderedNoTabs) ||
				providerTokenPattern.test(renderedNoTabs) ||
				privateKeyHeaderPattern.test(renderedNoTabs)
			) {
				rendered = redacted;
			}
			if (literals) literals.lastIndex = 0;
			providerTokenPattern.lastIndex = 0;
		}
		const delta = rendered + newline;
		if (delta && !knownLiterals.some((secret) => rendered.includes(secret))) emit(delta);
	};

	const push = (delta: string) => {
		if (omitted || !delta) return;
		let text = leadSurrogate + delta;
		leadSurrogate = "";
		// A provider may split a surrogate pair between chunks.
		if (/[\uD800-\uDBFF]$/.test(text)) {
			leadSurrogate = text.slice(-1);
			text = text.slice(0, -1);
		}
		for (const character of text) {
			seenBytes += Buffer.byteLength(character);
			if (seenBytes > maxProgressBytes) {
				flush("", true);
				omitted = true;
				emit("\n[Further stage commentary omitted: 256 KiB limit.]\n");
				break;
			}
			// Strip complete terminal control sequences even when they span provider chunks.
			if (terminalState === "osc-end" || terminalState === "control-string-end") {
				if (
					character === "\\" ||
					character === "\u009c" ||
					(terminalState === "osc-end" && character === "\u0007")
				) {
					terminalState = "text";
				} else if (character !== "\u001b") {
					terminalState = terminalState === "osc-end" ? "osc" : "control-string";
				}
			} else if (terminalState === "osc" || terminalState === "control-string") {
				if (character === "\u009c" || (terminalState === "osc" && character === "\u0007")) terminalState = "text";
				else if (character === "\u001b") terminalState = terminalState === "osc" ? "osc-end" : "control-string-end";
			} else if (terminalState === "csi") {
				if (/^[\u0040-\u007e]$/.test(character)) terminalState = "text";
			} else if (terminalState === "intermediate") {
				if (/^[\u0030-\u007e]$/.test(character)) terminalState = "text";
			} else if (terminalState === "start") {
				if (character === "[") terminalState = "csi";
				else if (character === "]") terminalState = "osc";
				else if (/[PX^_]/.test(character)) terminalState = "control-string";
				else terminalState = /^[\u0020-\u002f]$/.test(character) ? "intermediate" : "text";
			} else if (character === "\u001b") terminalState = "start";
			else if (character === "\u009b") terminalState = "csi";
			else if (character === "\u009d") terminalState = "osc";
			else if (/[\u0090\u0098\u009e\u009f]/.test(character)) terminalState = "control-string";
			else if (character === "\n") flush("\n");
			else if (character === "\t" || !disallowedControlChars.test(character)) line += character;
		}
	};
	return {
		push,
		finishRound(clipped: boolean) {
			if (!omitted && !clipped && leadSurrogate) {
				leadSurrogate = "";
				push("\ufffd");
			}
			if (!omitted && line) flush("", clipped);
			line = "";
			leadSurrogate = "";
			redactNextValue = false;
			privateKey = false;
			terminalState = "text";
		},
	};
}
