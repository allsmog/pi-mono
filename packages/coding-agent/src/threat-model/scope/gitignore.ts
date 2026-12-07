// Gitignore parsing and matching for the workspace scanners, without backtracking regular expressions.

/** Compiled rules of the ignore files in one directory; `directory` is workspace-relative, `""` for the root. */
export interface GitIgnoreScope {
	readonly directory: string;
	readonly rules: readonly GitIgnoreRule[];
}

interface GitIgnoreRule {
	readonly negated: boolean;
	readonly directoryOnly: boolean;
	/** Matched against the path relative to the scope; otherwise against the last path segment only. */
	readonly anchored: boolean;
	readonly segments: readonly GitIgnoreSegment[];
}

/** `**` as a whole segment matches any number of path segments, including none. */
type GitIgnoreSegment = { kind: "globstar" } | { kind: "name"; atoms: readonly GitIgnoreAtom[] };

type GitIgnoreAtom =
	| { kind: "literal"; char: string }
	| { kind: "any" }
	| { kind: "star" }
	| { kind: "class"; negated: boolean; ranges: readonly (readonly [string, string])[] };

type PatternToken = GitIgnoreAtom | { kind: "separator" };

/** The scope list for a directory: `inherited` plus the rules of its ignore files, within the rule limits. */
export function withGitIgnoreFiles(
	inherited: readonly GitIgnoreScope[],
	directory: string,
	texts: readonly string[],
): { scopes: readonly GitIgnoreScope[]; truncated: boolean } {
	// Every check walks every inherited rule, so the limit applies to the rules in force along one path.
	let available = MAX_RULES_PER_PATH - inherited.reduce((sum, scope) => sum + scope.rules.length, 0);
	const rules: GitIgnoreRule[] = [];
	let truncated = false;
	for (const text of texts) {
		const parsed = parseGitIgnore(text, Math.min(MAX_RULES_PER_FILE, available));
		rules.push(...parsed.rules);
		available -= parsed.rules.length;
		truncated ||= parsed.truncated;
	}
	return { scopes: rules.length > 0 ? [...inherited, { directory, rules }] : inherited, truncated };
}

const MAX_RULES_PER_FILE = 512;
const MAX_RULES_PER_PATH = 2_048;
const MAX_PATTERN_LENGTH = 256;

/** Rules of one ignore file in order, at most `limit`; `truncated` when a rule was dropped for a limit. */
export function parseGitIgnore(text: string, limit: number): { rules: GitIgnoreRule[]; truncated: boolean } {
	const rules: GitIgnoreRule[] = [];
	let truncated = false;
	for (const line of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
		if (!line || line.startsWith("#")) continue;
		if (line.length > MAX_PATTERN_LENGTH || rules.length >= limit) {
			truncated = true;
			continue;
		}
		const rule = parseRule(line);
		if (rule) rules.push(rule);
	}
	return { rules, truncated };
}

function parseRule(line: string): GitIgnoreRule | undefined {
	let body = trimTrailingSpaces(line);
	const negated = body.startsWith("!");
	if (negated) body = body.slice(1);
	const tokens = tokenize(body);
	if (!tokens) return undefined;
	let end = tokens.length;
	while (end > 0 && tokens[end - 1].kind === "separator") end--;
	const directoryOnly = end < tokens.length;
	let start = 0;
	while (start < end && tokens[start].kind === "separator") start++;
	if (start === end) return undefined;
	// Like git, any `/` before the trailing ones anchors the pattern, even one inside a bracket expression.
	const anchored = body.slice(0, body.length - (tokens.length - end)).includes("/");
	const segments: GitIgnoreSegment[] = [];
	let atoms: GitIgnoreAtom[] = [];
	for (let i = start; i <= end; i++) {
		const token = tokens[i];
		if (i < end && token.kind !== "separator") {
			atoms.push(token);
			continue;
		}
		// An empty segment (`a//b`) can never match a path.
		if (atoms.length === 0) return undefined;
		segments.push(toSegment(atoms));
		atoms = [];
	}
	// A trailing `/**` matches everything inside the directory, but not the directory itself.
	if (segments.length > 1 && segments.at(-1)?.kind === "globstar") {
		segments.splice(-1, 1, { kind: "name", atoms: [{ kind: "star" }] }, { kind: "globstar" });
	}
	return { negated, directoryOnly, anchored, segments };
}

/** Git trims trailing spaces unless the last one is escaped with a backslash. */
function trimTrailingSpaces(line: string): string {
	let end = line.length;
	while (end > 0 && line[end - 1] === " ") end--;
	if (end === line.length) return line;
	let backslashes = 0;
	while (end - backslashes > 0 && line[end - backslashes - 1] === "\\") backslashes++;
	return line.slice(0, backslashes % 2 === 1 ? end + 1 : end);
}

/** Split a pattern into atoms and separators; `undefined` when git would never match it. */
function tokenize(pattern: string): PatternToken[] | undefined {
	const tokens: PatternToken[] = [];
	for (let i = 0; i < pattern.length; i++) {
		const char = pattern[i];
		if (char === "\\") {
			// A trailing backslash makes the pattern invalid; an escaped `/` can never match within a segment.
			const escaped = pattern[++i];
			if (escaped === undefined || escaped === "/") return undefined;
			tokens.push({ kind: "literal", char: escaped });
		} else if (char === "/") tokens.push({ kind: "separator" });
		else if (char === "*") tokens.push({ kind: "star" });
		else if (char === "?") tokens.push({ kind: "any" });
		else if (char === "[") {
			const bracket = parseBracket(pattern, i);
			if (!bracket) return undefined;
			tokens.push(bracket.atom);
			i = bracket.end;
		} else tokens.push({ kind: "literal", char });
	}
	return tokens;
}

/** Git's ASCII-only POSIX classes (`wildmatch.c`), without `/`, which a bracket expression never matches. */
const POSIX_CLASSES: Readonly<Record<string, readonly (readonly [string, string])[]>> = {
	alnum: [
		["0", "9"],
		["A", "Z"],
		["a", "z"],
	],
	alpha: [
		["A", "Z"],
		["a", "z"],
	],
	blank: [
		[" ", " "],
		["\t", "\t"],
	],
	cntrl: [
		["\x00", "\x1f"],
		["\x7f", "\x7f"],
	],
	digit: [["0", "9"]],
	graph: [
		["!", "."],
		["0", "~"],
	],
	lower: [["a", "z"]],
	print: [
		[" ", "."],
		["0", "~"],
	],
	punct: [
		["!", "."],
		[":", "@"],
		["[", "`"],
		["{", "~"],
	],
	space: [
		[" ", " "],
		["\t", "\n"],
		["\r", "\r"],
	],
	upper: [["A", "Z"]],
	xdigit: [
		["0", "9"],
		["A", "F"],
		["a", "f"],
	],
};

/**
 * Scan the bracket expression at `pattern[start] === "["` like git's `wildmatch.c`: a `]` right after `[` or
 * `[!` is a member, `\` escapes a member, and an unterminated expression or unknown class never matches.
 */
function parseBracket(pattern: string, start: number): { atom: GitIgnoreAtom; end: number } | undefined {
	let i = start + 1;
	const negated = pattern[i] === "!" || pattern[i] === "^";
	if (negated) i++;
	const ranges: (readonly [string, string])[] = [];
	// The member a `-` can start a range from; none after a range or a class.
	let previous: string | undefined;
	for (;;) {
		const char = pattern[i];
		if (char === undefined) return undefined;
		if (char === "\\") {
			const escaped = pattern[++i];
			if (escaped === undefined) return undefined;
			ranges.push([escaped, escaped]);
			previous = escaped;
		} else if (char === "-" && previous !== undefined && i + 1 < pattern.length && pattern[i + 1] !== "]") {
			let to = pattern[++i];
			if (to === "\\") to = pattern[++i];
			if (to === undefined) return undefined;
			// An out-of-order range matches nothing beyond its lower bound, which is already a member.
			if (previous <= to) ranges.push([previous, to]);
			previous = undefined;
		} else if (char === "[" && pattern[i + 1] === ":") {
			const close = pattern.indexOf("]", i + 2);
			if (close === -1) return undefined;
			if (close > i + 2 && pattern[close - 1] === ":") {
				const expanded = POSIX_CLASSES[pattern.slice(i + 2, close - 1)];
				if (!expanded) return undefined;
				ranges.push(...expanded);
				previous = undefined;
				i = close;
			} else {
				ranges.push(["[", "["]);
				previous = "[";
			}
		} else {
			ranges.push([char, char]);
			previous = char;
		}
		i++;
		if (pattern[i] === "]") return { atom: { kind: "class", negated, ranges }, end: i };
	}
}

function toSegment(atoms: readonly GitIgnoreAtom[]): GitIgnoreSegment {
	if (atoms.length > 1 && atoms.every((atom) => atom.kind === "star")) return { kind: "globstar" };
	// Other runs of asterisks act as one `*`.
	return { kind: "name", atoms: atoms.filter((atom, i) => atom.kind !== "star" || atoms[i - 1]?.kind !== "star") };
}

/** Remaining comparison steps for all ignore checks of one scan. */
export interface GitIgnoreBudget {
	steps: number;
}

/** A fresh budget for one scan's ignore checks. */
export function createGitIgnoreBudget(): GitIgnoreBudget {
	return { steps: MAX_MATCH_STEPS };
}

// About a second of matching; a large repository with ordinary rules uses a small fraction of it.
const MAX_MATCH_STEPS = 64_000_000;

/**
 * Whether `path` (workspace-relative) is ignored: the last matching rule wins, deeper scopes last.
 * `over-budget` once the scan's checks have used up `budget`; the caller stops the scan.
 */
export function isGitIgnored(
	path: string,
	isDirectory: boolean,
	scopes: readonly GitIgnoreScope[],
	budget: GitIgnoreBudget,
): "ignored" | "included" | "over-budget" {
	let ignored = false;
	for (const scope of scopes) {
		const relativePath = scope.directory ? path.slice(scope.directory.length + 1) : path;
		const segments = relativePath.split("/");
		const name = segments.slice(-1);
		for (const rule of scope.rules) {
			if (rule.directoryOnly && !isDirectory) continue;
			if (ignored !== rule.negated) continue;
			if (matchSegments(rule.segments, rule.anchored ? segments : name, budget)) ignored = !rule.negated;
			if (budget.steps < 0) return "over-budget";
		}
	}
	return ignored ? "ignored" : "included";
}

function matchSegments(
	pattern: readonly GitIgnoreSegment[],
	path: readonly string[],
	budget: GitIgnoreBudget,
): boolean {
	return matchWildcard(
		pattern,
		path,
		(segment) => segment.kind === "globstar",
		(segment, name) =>
			segment.kind === "name" &&
			matchWildcard(segment.atoms, name, (atom) => atom.kind === "star", matchAtom, budget),
		budget,
	);
}

function matchAtom(atom: GitIgnoreAtom, char: string): boolean {
	switch (atom.kind) {
		case "literal":
			return atom.char === char;
		case "any":
			return true;
		case "star":
			return false;
		case "class":
			return atom.ranges.some(([low, high]) => low <= char && char <= high) !== atom.negated;
	}
}

/**
 * Greedy wildcard matching with one resume point, used for both segments and characters. Each pattern
 * and text position pair is compared at most once, so a check costs O(pattern length * path length),
 * unlike backtracking regular expressions. Even that product can reach seconds per check for hostile
 * rules and names, so every step is also charged to the scan's budget.
 */
function matchWildcard<P, T>(
	pattern: readonly P[],
	text: ArrayLike<T>,
	isStar: (atom: P) => boolean,
	matches: (atom: P, value: T) => boolean,
	budget: GitIgnoreBudget,
): boolean {
	let p = 0;
	let t = 0;
	let resumePattern = -1;
	let resumeText = 0;
	while (t < text.length) {
		if (--budget.steps < 0) return false;
		if (p < pattern.length && isStar(pattern[p])) {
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
	while (p < pattern.length && isStar(pattern[p])) p++;
	return p === pattern.length;
}
