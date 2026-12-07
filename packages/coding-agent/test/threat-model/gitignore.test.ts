import { describe, expect, it } from "vitest";
import {
	createGitIgnoreBudget,
	type GitIgnoreScope,
	isGitIgnored,
	parseGitIgnore,
	withGitIgnoreFiles,
} from "../../src/threat-model/scope/gitignore.ts";

function matcher(...files: [directory: string, text: string][]): (path: string, isDirectory: boolean) => boolean {
	let scopes: readonly GitIgnoreScope[] = [];
	for (const [directory, text] of files) scopes = withGitIgnoreFiles(scopes, directory, [text]).scopes;
	return (path, isDirectory) => isGitIgnored(path, isDirectory, scopes, createGitIgnoreBudget()) === "ignored";
}

describe("gitignore rules", () => {
	it("keeps gitignore wildcard, anchoring, directory, negation, escape, class and double-asterisk semantics", () => {
		const ignored = matcher([
			"",
			[
				"# comment",
				"*.log",
				"!keep.log",
				"build/",
				"/root-only",
				"docs/*.md",
				"**/cache",
				"assets/**",
				"a/**/z",
				"x?z",
				"lit[1].txt",
				"[!a]bc",
				"[[:digit:]]x",
				"[]]q",
				"c[!/]d",
				"open[bracket",
				"\\*star",
				"\\#hash",
				"\\!bang",
				"trailing   ",
				"space\\ ",
			].join("\n"),
		]);
		const cases: [string, boolean, boolean][] = [
			["app.log", false, true],
			["src/deep/app.log", false, true],
			["keep.log", false, false],
			["build", true, true],
			["build", false, false],
			["src/build", true, true],
			["root-only", false, true],
			["src/root-only", false, false],
			["docs/readme.md", false, true],
			["docs/sub/readme.md", false, false],
			["cache", true, true],
			["a/b/cache", true, true],
			["assets", true, false],
			["assets/img/logo.png", false, true],
			["a/z", false, true],
			["a/b/c/z", false, true],
			["a/z/x", false, false],
			["xyz", false, true],
			["xz", false, false],
			["lit1.txt", false, true],
			["lit[1].txt", false, false],
			["bbc", false, true],
			["abc", false, false],
			["7x", false, true],
			["ax", false, false],
			["]q", false, true],
			// A `/` inside a bracket expression still anchors the pattern, as in git.
			["cxd", false, true],
			["src/cxd", false, false],
			// An unterminated bracket expression never matches.
			["open[bracket", false, false],
			["*star", false, true],
			["xstar", false, false],
			["#hash", false, true],
			["!bang", false, true],
			["trailing", false, true],
			["space ", false, true],
			["space", false, false],
			["notes.txt", false, false],
		];
		for (const [path, isDirectory, expected] of cases) {
			expect([path, isDirectory, ignored(path, isDirectory)]).toEqual([path, isDirectory, expected]);
		}
	});

	it("applies per-directory files relative to their directory, deeper files last", () => {
		const ignored = matcher(["", "*.local\nsecret/\n"], ["services", "/legacy\n!keep.local\n"]);
		expect(ignored("services/legacy", true)).toBe(true);
		expect(ignored("services/api/legacy", true)).toBe(false);
		expect(ignored("services/keep.local", false)).toBe(false);
		expect(ignored("services/other.local", false)).toBe(true);
		expect(ignored("legacy", true)).toBe(false);
	});

	it("limits rules per file, along one path, and by pattern length", () => {
		const file = (count: number) => Array.from({ length: count }, (_, i) => `rule${i}`).join("\n");
		const parsed = parseGitIgnore(`${file(600)}\n${"x".repeat(257)}`, 512);
		expect(parsed.rules).toHaveLength(512);
		expect(parsed.truncated).toBe(true);
		expect(parseGitIgnore(`${"x".repeat(257)}\nshort`, 512)).toMatchObject({ truncated: true, rules: [{}] });

		let scopes: readonly GitIgnoreScope[] = [];
		const truncated: boolean[] = [];
		for (const directory of ["", "a", "a/b", "a/b/c", "a/b/c/d"]) {
			const result = withGitIgnoreFiles(scopes, directory, [file(512)]);
			scopes = result.scopes;
			truncated.push(result.truncated);
		}
		expect(scopes.reduce((sum, scope) => sum + scope.rules.length, 0)).toBe(2_048);
		expect(truncated).toEqual([false, false, false, false, true]);
	});
});

describe("gitignore matching cost", () => {
	it("matches repeated `**/` segments in linear time", () => {
		// ignore@7.0.8 takes about 16 s for ten `**/` segments and 200 s for twelve against this path.
		const ignored = matcher(["", `a/${"**/".repeat(12)}b\n${"**/".repeat(40)}a*b*c*d*e*f!`]);
		const path = `${Array.from({ length: 30 }, () => "a").join("/")}/c`;
		const started = performance.now();
		expect(ignored(path, false)).toBe(false);
		expect(ignored(`${path}/b`, false)).toBe(true);
		expect(performance.now() - started).toBeLessThan(50);
	});

	it("matches hostile repository rules against long names in linear time", () => {
		const ignored = matcher([
			"",
			["*a*a*a*a*a*a*a*b", "**/*a*a*a*a*a*a*a*a*a*a*a*b/**/c", "a/**/**/**/**/**/**/**/**/b"].join("\n"),
		]);
		const name = "a".repeat(96);
		const deep = Array.from({ length: 12 }, () => "a".repeat(90)).join("/");
		const started = performance.now();
		for (let i = 0; i < 20; i++) {
			expect(ignored(name, false)).toBe(false);
			expect(ignored(`${name}/${name}`, true)).toBe(false);
			expect(ignored(deep, false)).toBe(false);
		}
		expect(performance.now() - started).toBeLessThan(100);
		expect(ignored(`${"a".repeat(60)}b`, false)).toBe(true);
	});

	it("reports an exhausted budget instead of finishing a check that costs seconds", () => {
		// 512 rules whose blocks almost match a 255-character name: about 150 ms per check without a budget.
		const rules = Array.from({ length: 512 }, (_, i) => `*${"a".repeat(126)}b${i}`).join("\n");
		const { scopes } = withGitIgnoreFiles([], "", [rules]);
		const budget = { steps: 1_000_000 };
		const started = performance.now();
		expect(isGitIgnored("a".repeat(255), false, scopes, budget)).toBe("over-budget");
		expect(performance.now() - started).toBeLessThan(50);
		expect(isGitIgnored("short", false, scopes, budget)).toBe("over-budget");

		const ordinary = withGitIgnoreFiles([], "", ["node_modules/\n*.log\n/dist\n"]).scopes;
		const fresh = createGitIgnoreBudget();
		const before = fresh.steps;
		expect(isGitIgnored("src/index.ts", false, ordinary, fresh)).toBe("included");
		expect(before - fresh.steps).toBeLessThan(100);
	});
});
