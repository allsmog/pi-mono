/** Import statements of one source file: the modules it references and the local names they bind. */

/** One import statement's module specifier, for dependency edges. */
export interface ImportReference {
	specifier: string;
	line: number;
	evidenceText: string;
}

/**
 * A local name bound by an import: the module it comes from and the member path it names. `path` is empty for
 * the module itself (a default, namespace or whole-module import). Rust bindings keep the crate in `module`
 * and the rest of the `use` path in `path`.
 */
export interface ImportBinding {
	module: string;
	path: readonly string[];
}

/** Import specifiers in source order, each with its line's evidence text. */
export function extractImportReferences(
	language: string,
	content: string,
	masked: string,
	evidenceText: (line: number) => string,
): ImportReference[] {
	const references: ImportReference[] = [];
	const pattern =
		language === "Python" ? PYTHON_IMPORT_SOURCE : language === "Rust" ? RUST_IMPORT_SOURCE : JS_IMPORT_SOURCE;
	let line = 1;
	let cursor = 0;
	// Imports on one line share its evidence; formatting the line once per import is quadratic on long lines.
	let evidenceLine = 0;
	let evidence = "";
	for (const match of content.matchAll(pattern)) {
		const offset = match.index;
		if (!masked[offset]?.trim()) continue;
		const specifier = match[1] || match[2] || match[3];
		if (!specifier || specifier.length > 1_024) continue;
		while (cursor < offset) if (content[cursor++] === "\n") line++;
		if (line !== evidenceLine) {
			evidenceLine = line;
			evidence = evidenceText(line);
		}
		references.push({ specifier, line, evidenceText: evidence });
	}
	return references;
}

const PYTHON_IMPORT_SOURCE = /\b(?:from\s+([.\w]+)\s+import|import\s+([\w.]+))/g;
const RUST_IMPORT_SOURCE = /\b(?:use\s+([\w:]+)|mod\s+(\w+)\s*;)/g;
const JS_IMPORT_SOURCE =
	/\b(?:from\s*["']([^"']+)["']|import\s*["']([^"']+)["']|(?:import|require)\s*\(\s*["']([^"']+)["']\s*\))/g;

/** Local names bound by ES imports, CommonJS `require`, literal dynamic `import()`, Python imports and Rust `use`. */
export function extractImportBindings(language: string, content: string, masked: string): Map<string, ImportBinding> {
	const bindings = new Map<string, ImportBinding>();
	if (language === "Python") addPythonBindings(masked, bindings);
	else if (language === "Rust") addRustBindings(masked, bindings);
	else addJsBindings(content, masked, bindings);
	return bindings;
}

/** The package or top-level module an import specifier names, e.g. `@koa/router`, `node:http`, `flask`. */
export function moduleName(specifier: string, language: string): string {
	if (language === "Python") return specifier.startsWith(".") ? specifier : (specifier.split(".")[0] ?? "");
	if (language === "Rust") return specifier.split("::")[0] ?? "";
	const parts = specifier.split("/");
	return specifier.startsWith("@") ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
}

// `from "x"` ends an ES import clause; `require("x")` and `import("x")` start a CommonJS or dynamic import.
const JS_BINDING_SOURCE = /\b(?:from\s*(["'])([^"'\n]+)\1|(?:import|require)\s*\(\s*(["'])([^"'\n]+)\3\s*\))/g;

function addJsBindings(content: string, masked: string, bindings: Map<string, ImportBinding>): void {
	for (const match of content.matchAll(JS_BINDING_SOURCE)) {
		const offset = match.index;
		if (!masked[offset]?.trim()) continue;
		if (match[2] !== undefined) addEsClause(masked, offset, match[2], bindings);
		else if (match[4] !== undefined) addRequireTarget(masked, offset, offset + match[0].length, match[4], bindings);
	}
}

/**
 * Binds the clause of `import <clause> from "x"`, read backward from `from`. Reading stops at the first token
 * that cannot appear in a clause, so each scan covers only its own statement and the pass stays linear.
 */
function addEsClause(masked: string, from: number, module: string, bindings: Map<string, ImportBinding>): void {
	const tokens: string[] = [];
	let i = from - 1;
	for (;;) {
		i = skipSpaceBackward(masked, i);
		if (i < 0) return;
		const ch = masked[i] ?? "";
		if (ch === "{" || ch === "}" || ch === "," || ch === "*") {
			tokens.push(ch);
			i--;
			continue;
		}
		const start = identifierStartBackward(masked, i);
		if (start > i) return;
		const word = masked.slice(start, i + 1);
		if (word === "import") break;
		if (word === "from" || word === "export") return;
		tokens.push(word);
		i = start - 1;
	}
	tokens.reverse();
	let index = tokens[0] === "type" && tokens.length > 1 && tokens[1] !== "," ? 1 : 0;
	const bind = (local: string | undefined, path: readonly string[]): void => {
		if (local && isIdentifier(local)) bindings.set(local, { module, path });
	};
	if (tokens[index] !== "{" && tokens[index] !== "*") {
		bind(tokens[index], []);
		index++;
		if (tokens[index] !== ",") return;
		index++;
	}
	if (tokens[index] === "*") {
		if (tokens[index + 1] === "as") bind(tokens[index + 2], []);
		return;
	}
	if (tokens[index] !== "{") return;
	for (index++; index < tokens.length && tokens[index] !== "}"; index++) {
		if (tokens[index] === ",") continue;
		if (tokens[index] === "type" && tokens[index + 1] !== "," && tokens[index + 1] !== "}") index++;
		const imported = tokens[index] ?? "";
		const local = tokens[index + 1] === "as" ? tokens[index + 2] : imported;
		if (tokens[index + 1] === "as") index += 2;
		bind(local, imported === "default" ? [] : [imported]);
	}
}

/** Binds `const x = require("m")`, `const { a, b: c } = await import("m")` and `const p = require("m").member`. */
function addRequireTarget(
	masked: string,
	start: number,
	end: number,
	module: string,
	bindings: Map<string, ImportBinding>,
): void {
	let i = skipSpaceBackward(masked, start - 1);
	const awaitStart = identifierStartBackward(masked, i);
	if (masked.slice(awaitStart, i + 1) === "await") i = skipSpaceBackward(masked, awaitStart - 1);
	if (masked[i] !== "=" || "=!<>+-*/%&|^?:".includes(masked[i - 1] ?? "")) return;
	i = skipSpaceBackward(masked, i - 1);
	if (masked[i] === "}") {
		addDestructuredBindings(masked, i, module, bindings);
		return;
	}
	const nameStart = identifierStartBackward(masked, i);
	if (nameStart > i || masked[skipSpaceBackward(masked, nameStart - 1)] === ".") return;
	const member = /^\s*\.\s*([A-Za-z_$][\w$]*)/.exec(masked.slice(end, end + 256))?.[1];
	bindings.set(masked.slice(nameStart, i + 1), { module, path: member && member !== "default" ? [member] : [] });
}

function addDestructuredBindings(
	masked: string,
	close: number,
	module: string,
	bindings: Map<string, ImportBinding>,
): void {
	const tokens: string[] = [];
	let i = close - 1;
	for (;;) {
		i = skipSpaceBackward(masked, i);
		if (i < 0) return;
		const ch = masked[i] ?? "";
		if (ch === "{") break;
		if (ch === "," || ch === ":") {
			tokens.push(ch);
			i--;
			continue;
		}
		const start = identifierStartBackward(masked, i);
		if (start > i) return;
		tokens.push(masked.slice(start, i + 1));
		i = start - 1;
	}
	tokens.reverse();
	for (let index = 0; index < tokens.length; index++) {
		const exported = tokens[index] ?? "";
		if (exported === "," || exported === ":") continue;
		const renamed = tokens[index + 1] === ":";
		const local = renamed ? tokens[index + 2] : exported;
		if (renamed) index += 2;
		if (local && isIdentifier(local)) bindings.set(local, { module, path: exported === "default" ? [] : [exported] });
	}
}

const PYTHON_IMPORT_LINE = /^\s*(?:from\s+([.\w]+)\s+import\s+(.*)|import\s+(.*))$/;
const PYTHON_IMPORT_ITEM = /^([\w.]+)(?:\s+as\s+(\w+))?$/;
// A parenthesized `from x import (...)` list spans at most this many lines.
const MAX_PYTHON_IMPORT_LINES = 200;

function addPythonBindings(masked: string, bindings: Map<string, ImportBinding>): void {
	const lines = masked.split("\n");
	for (let index = 0; index < lines.length; index++) {
		const match = PYTHON_IMPORT_LINE.exec(lines[index] ?? "");
		if (!match) continue;
		let items = match[1] !== undefined ? (match[2] ?? "") : (match[3] ?? "");
		if (match[1] !== undefined && items.trimStart().startsWith("(")) {
			// Continuation lines are consumed here, so each line is read once.
			let closed = items.includes(")");
			for (let extra = 0; !closed && extra < MAX_PYTHON_IMPORT_LINES && index + 1 < lines.length; extra++) {
				index++;
				const next = lines[index] ?? "";
				items += ` ${next}`;
				closed = next.includes(")");
			}
			items = items.replace(/[()]/g, " ");
		}
		for (const item of items.split(",")) {
			const parsed = PYTHON_IMPORT_ITEM.exec(item.trim());
			if (!parsed?.[1]) continue;
			const name = parsed[1];
			const alias = parsed[2];
			if (match[1] !== undefined) {
				if (!name.includes(".")) bindings.set(alias ?? name, { module: match[1], path: [name] });
			} else if (alias) bindings.set(alias, { module: name, path: [] });
			else {
				const root = name.split(".")[0] ?? name;
				bindings.set(root, { module: root, path: [] });
			}
		}
	}
}

// `use` trees nest at most this deep; deeper groups are skipped instead of growing the parser's stack.
const MAX_USE_DEPTH = 8;

function addRustBindings(masked: string, bindings: Map<string, ImportBinding>): void {
	for (const match of masked.matchAll(/\buse\s/g)) {
		const tokens = rustUseTokens(masked, match.index + match[0].length);
		if (tokens) parseUseTree(tokens, { index: 0 }, [], 0, bindings);
	}
}

/**
 * Tokens of one `use` tree up to its `;`, or undefined when a token cannot belong to a tree. Stopping at the
 * first foreign token keeps consecutive scans from overlapping.
 */
function rustUseTokens(masked: string, start: number): string[] | undefined {
	const tokens: string[] = [];
	let i = start;
	while (i < masked.length) {
		const ch = masked[i] ?? "";
		if (/\s/.test(ch)) {
			i++;
			continue;
		}
		if (ch === ";") return tokens;
		if (ch === ":" && masked[i + 1] === ":") {
			tokens.push("::");
			i += 2;
			continue;
		}
		if (ch === "{" || ch === "}" || ch === "," || ch === "*") {
			tokens.push(ch);
			i++;
			continue;
		}
		let end = i;
		while (end < masked.length && /\w/.test(masked[end] ?? "")) end++;
		if (end === i) return undefined;
		const word = masked.slice(i, end);
		const previous = tokens.at(-1);
		if (
			word === "use" ||
			(previous && previous !== "::" && previous !== "{" && previous !== "," && word !== "as" && previous !== "as")
		)
			return undefined;
		tokens.push(word);
		i = end;
	}
	return undefined;
}

function parseUseTree(
	tokens: readonly string[],
	cursor: { index: number },
	prefix: readonly string[],
	depth: number,
	bindings: Map<string, ImportBinding>,
): void {
	const path = [...prefix];
	for (;;) {
		const token = tokens[cursor.index];
		if (token === "{") {
			cursor.index++;
			if (depth >= MAX_USE_DEPTH) {
				cursor.index = tokens.length;
				return;
			}
			while (cursor.index < tokens.length && tokens[cursor.index] !== "}") {
				const before = cursor.index;
				if (tokens[cursor.index] !== ",") parseUseTree(tokens, cursor, path, depth + 1, bindings);
				// Separators and malformed items are skipped, so every iteration advances.
				if (cursor.index === before) cursor.index++;
			}
			cursor.index++;
			return;
		}
		if (token === undefined || token === "*" || token === "," || token === "}" || token === "::") {
			if (token === "*") cursor.index++;
			return;
		}
		cursor.index++;
		if (token !== "self") path.push(token);
		if (tokens[cursor.index] === "::") {
			cursor.index++;
			continue;
		}
		let local = token === "self" ? path.at(-1) : token;
		if (tokens[cursor.index] === "as") {
			local = tokens[cursor.index + 1];
			cursor.index += 2;
		}
		const [module, ...rest] = path;
		if (local && local !== "_" && module) bindings.set(local, { module, path: rest });
		return;
	}
}

function skipSpaceBackward(text: string, index: number): number {
	let i = index;
	while (i >= 0 && /\s/.test(text[i] ?? "")) i--;
	return i;
}

/** Start of the identifier ending at `end`, or `end + 1` when `text[end]` is not an identifier character. */
function identifierStartBackward(text: string, end: number): number {
	let i = end;
	while (i >= 0 && /[\w$]/.test(text[i] ?? "")) i--;
	return i + 1;
}

function isIdentifier(text: string): boolean {
	return /^[A-Za-z_$][\w$]*$/.test(text);
}
