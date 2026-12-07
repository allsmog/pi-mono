/** Member-call chains in masked source, such as `db.collection("x").find()`, and the names their values are bound to. */

/** Source language family whose member separators and receivers a scan uses. */
export type ChainLanguage = "js" | "python" | "rust";

/** One identifier of a chain; `call` marks an argument list right after it. */
export interface ChainSegment {
	name: string;
	call: boolean;
}

/**
 * A chain of identifiers joined by `.`, `?.` or `::`, with the argument lists between them skipped. A root
 * `this.x` or `self.x` keeps its receiver as one segment name.
 */
export interface CallChain {
	/** Offset of the root identifier, or of a preceding `new`. */
	offset: number;
	/** Offset just past the last segment or argument list. */
	end: number;
	segments: ChainSegment[];
	/** The name the chain's value is bound to; `default` for `export default` and `module.exports =`. */
	target?: string;
	/** The chain is the type of an annotated name (`db: Session`), not a value. */
	annotation: boolean;
}

/**
 * Every chain that calls something or is bound to a name, in source order. Each character is visited a bounded
 * number of times: argument lists are skipped through a precomputed parenthesis table, and backward reads for
 * an assignment stop within a few tokens.
 */
export function findCallChains(masked: string, language: ChainLanguage): CallChain[] {
	const closers = matchParentheses(masked);
	const chains: CallChain[] = [];
	for (let i = 0; i < masked.length; i++) {
		if (!isIdentifierStart(masked.charCodeAt(i)) || continuesChain(masked, i)) continue;
		let root = i;
		let end = identifierEnd(masked, i);
		if (language === "js" && masked.slice(i, end) === "new") {
			// `new Pool()` is one chain that starts at `new`, so the root is not read again as a chain of its own.
			const next = skipInlineSpace(masked, end);
			if (isIdentifierStart(masked.charCodeAt(next))) {
				root = next;
				end = identifierEnd(masked, next);
			}
		}
		const chain =
			root > i || !DECLARATION_KEYWORDS.has(masked.slice(i, end))
				? readChain(masked, i, root, language, closers)
				: undefined;
		if (chain) chains.push(chain);
		// Continue inside the chain: identifiers in its argument lists start their own chains.
		i = end - 1;
	}
	return chains;
}

const MAX_SEGMENTS = 32;
// A generic argument list such as `<User>` or `::<_, Row>` is skipped only when it closes within this many characters.
const MAX_GENERIC_LENGTH = 160;
const DECLARATION_KEYWORDS = new Set([
	"function",
	"def",
	"fn",
	"class",
	"struct",
	"enum",
	"impl",
	"trait",
	"interface",
]);
const RECEIVERS: Readonly<Record<ChainLanguage, string | undefined>> = { js: "this", python: "self", rust: undefined };

function matchParentheses(masked: string): Int32Array {
	const closers = new Int32Array(masked.length).fill(-1);
	const open: number[] = [];
	for (let i = 0; i < masked.length; i++) {
		const ch = masked[i];
		if (ch === "(") open.push(i);
		else if (ch === ")") {
			const start = open.pop();
			if (start !== undefined) closers[start] = i;
		}
	}
	return closers;
}

/** Whether the identifier at `i` is a member of an earlier chain (`.x`, `::x`) or the middle of a word. */
function continuesChain(masked: string, i: number): boolean {
	const previous = masked.charCodeAt(i - 1);
	if (isIdentifierPart(previous)) return true;
	const before = skipSpaceBackward(masked, i - 1);
	const ch = masked[before];
	return ch === "." || (ch === ":" && masked[before - 1] === ":");
}

function readChain(
	masked: string,
	start: number,
	root: number,
	language: ChainLanguage,
	closers: Int32Array,
): CallChain | undefined {
	// A declared name (`function get(`, `def get(`) is not a call of whatever an import bound to it.
	if (DECLARATION_KEYWORDS.has(wordBefore(masked, skipSpaceBackward(masked, start - 1)))) return undefined;
	let pos = identifierEnd(masked, root);
	let name = masked.slice(root, pos);
	if (name === RECEIVERS[language]) {
		const member = memberStart(masked, pos, language);
		if (member === undefined) return undefined;
		const memberEnd = identifierEnd(masked, member);
		name = `${name}.${masked.slice(member, memberEnd)}`;
		pos = memberEnd;
	}
	const segments: ChainSegment[] = [{ name, call: false }];
	while (segments.length < MAX_SEGMENTS) {
		const call = callStart(masked, pos, language);
		const last = segments[segments.length - 1];
		if (call !== undefined && last && !last.call) {
			last.call = true;
			const close = closers[call] ?? -1;
			if (close < 0) {
				pos = call + 1;
				break;
			}
			pos = close + 1;
			continue;
		}
		const member = memberStart(masked, pos, language);
		if (member === undefined) break;
		pos = identifierEnd(masked, member);
		segments.push({ name: masked.slice(member, pos), call: false });
	}
	const hasCall = segments.some((segment) => segment.call);
	const annotation = !hasCall ? annotatedName(masked, start, language) : undefined;
	const target = annotation ?? assignedName(masked, start, language) ?? withTarget(masked, pos, language);
	if (!hasCall && target === undefined) return undefined;
	return { offset: start, end: pos, segments, target, annotation: annotation !== undefined };
}

/** Offset of the `(` opening a call at `pos`, past a macro `!` or a short generic argument list. */
function callStart(masked: string, pos: number, language: ChainLanguage): number | undefined {
	let i = pos;
	if (language !== "python" && masked[i] === "<") i = genericEnd(masked, i);
	else if (language === "rust" && masked[i] === ":" && masked[i + 1] === ":" && masked[i + 2] === "<")
		i = genericEnd(masked, i + 2);
	else if (language === "rust" && masked[i] === "!") i++;
	i = skipInlineSpace(masked, i);
	return masked[i] === "(" ? i : undefined;
}

/** Offset of the member identifier after a separator at `pos`, or undefined when the chain ends there. */
function memberStart(masked: string, pos: number, language: ChainLanguage): number | undefined {
	let i = skipSpace(masked, pos);
	// Rust `?` and TypeScript `!` pass a value through before the next member.
	while (masked[i] === "?" && language === "rust") i = skipSpace(masked, i + 1);
	if (masked[i] === "!" && language === "js" && masked[i + 1] === ".") i++;
	if (masked[i] === "?" && language === "js" && masked[i + 1] === ".") i++;
	if (masked[i] === "." && masked[i + 1] !== ".") i++;
	else if (language === "rust" && masked[i] === ":" && masked[i + 1] === ":") i += 2;
	else return undefined;
	i = skipSpace(masked, i);
	return isIdentifierStart(masked.charCodeAt(i)) ? i : undefined;
}

/** Offset just past a balanced `<...>` (or `::<...>`) at `start`, or `start` when none closes nearby. */
function genericEnd(masked: string, start: number): number {
	let depth = 0;
	const limit = Math.min(masked.length, start + MAX_GENERIC_LENGTH);
	for (let i = start; i < limit; i++) {
		const ch = masked[i];
		if (ch === "<") depth++;
		else if (ch === ">" && masked[i - 1] !== "=") {
			depth--;
			if (depth === 0) return i + 1;
		} else if (ch === ";" || ch === "\n") return start;
	}
	return start;
}

/**
 * The name bound by `const NAME = chain`, `NAME: Type = chain`, `this.NAME = chain`, `exports.NAME = chain`,
 * `export default chain` or `module.exports = chain`, read backward from the chain's start.
 */
function assignedName(masked: string, start: number, language: ChainLanguage): string | undefined {
	let i = skipSpaceBackward(masked, start - 1);
	let word = wordBefore(masked, i);
	if (word === "await" && language !== "rust") {
		i = skipSpaceBackward(masked, i - word.length);
		word = wordBefore(masked, i);
	}
	if (word === "default" && language === "js") {
		return wordBefore(masked, skipSpaceBackward(masked, i - word.length)) === "export" ? "default" : undefined;
	}
	if (masked[i] !== "=" || "=!<>+-*/%&|^?:".includes(masked[i - 1] ?? "")) return undefined;
	// The left-hand side is on the line of the `=`; a `:` or `.` on an earlier line belongs to another statement.
	i = skipInlineSpaceBackward(masked, i - 1);
	let name = wordBefore(masked, i);
	if (!name) return undefined;
	i = skipInlineSpaceBackward(masked, i - name.length);
	if (masked[i] === ":" && masked[i - 1] !== ":") {
		// `NAME: Type = value`: the word read was the type.
		i = skipInlineSpaceBackward(masked, i - 1);
		name = wordBefore(masked, i);
		if (!name) return undefined;
		i = skipInlineSpaceBackward(masked, i - name.length);
	}
	if (masked[i] !== "." || !isIdentifierStart(name.charCodeAt(0)))
		return isIdentifierStart(name.charCodeAt(0)) ? name : undefined;
	const receiver = wordBefore(masked, skipInlineSpaceBackward(masked, i - 1));
	if (receiver === RECEIVERS[language]) return `${receiver}.${name}`;
	if (language === "js" && receiver === "exports") return name;
	if (language === "js" && receiver === "module" && name === "exports") return "default";
	return undefined;
}

/** The name annotated with the chain as its type: `db: Session`, `pool: &PgPool`. */
function annotatedName(masked: string, start: number, language: ChainLanguage): string | undefined {
	let i = skipInlineSpaceBackward(masked, start - 1);
	if (language === "rust") {
		if (wordBefore(masked, i) === "mut") i = skipInlineSpaceBackward(masked, i - 3);
		while (masked[i] === "&") i = skipInlineSpaceBackward(masked, i - 1);
	}
	if (masked[i] !== ":" || masked[i - 1] === ":") return undefined;
	const name = wordBefore(masked, skipInlineSpaceBackward(masked, i - 1));
	return name && isIdentifierStart(name.charCodeAt(0)) ? name : undefined;
}

/** The name bound by Python's `with chain as NAME`, read forward from the chain's end. */
function withTarget(masked: string, end: number, language: ChainLanguage): string | undefined {
	if (language !== "python") return undefined;
	const i = skipInlineSpace(masked, end);
	if (masked.slice(i, i + 2) !== "as" || !/\s/.test(masked[i + 2] ?? "")) return undefined;
	const nameStart = skipInlineSpace(masked, i + 2);
	const name = masked.slice(nameStart, identifierEnd(masked, nameStart));
	return name && isIdentifierStart(name.charCodeAt(0)) ? name : undefined;
}

/** The identifier ending at `end`, read backward; empty when `masked[end]` is not an identifier character. */
function wordBefore(masked: string, end: number): string {
	let i = end;
	while (i >= 0 && isIdentifierPart(masked.charCodeAt(i))) i--;
	return masked.slice(i + 1, end + 1);
}

function identifierEnd(masked: string, start: number): number {
	let i = start;
	while (i < masked.length && isIdentifierPart(masked.charCodeAt(i))) i++;
	return i;
}

function skipInlineSpace(masked: string, index: number): number {
	let i = index;
	while (masked[i] === " " || masked[i] === "\t") i++;
	return i;
}

function skipSpace(masked: string, index: number): number {
	let i = index;
	while (i < masked.length && isSpace(masked.charCodeAt(i))) i++;
	return i;
}

function skipInlineSpaceBackward(masked: string, index: number): number {
	let i = index;
	while (masked[i] === " " || masked[i] === "\t") i--;
	return i;
}

function skipSpaceBackward(masked: string, index: number): number {
	let i = index;
	while (i >= 0 && isSpace(masked.charCodeAt(i))) i--;
	return i;
}

function isSpace(code: number): boolean {
	return code === 32 || code === 9 || code === 10 || code === 13;
}

function isIdentifierStart(code: number): boolean {
	return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36;
}

function isIdentifierPart(code: number): boolean {
	return isIdentifierStart(code) || (code >= 48 && code <= 57);
}
