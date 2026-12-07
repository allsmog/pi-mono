/** Exercise source selection: the quick scanner, or the project's committed CodeBoarding analysis. */
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { analyzeProjectFlow, findCodeboardingAnalysis } from "../src/flow/project-analysis.ts";

const document = {
	metadata: { format_version: "v1", generated_at: "2026-11-20T10:00:00Z", repo_name: "fixture" },
	description: "Committed fixture analysis.",
	files: {},
	components: [],
	components_relations: [],
	edges: [],
};

it("quick scan honors project ignore files and skips oversized source", async () => {
	const project = await mkdtemp(join(tmpdir(), "pi-flow-quick-"));
	try {
		await mkdir(join(project, "src"));
		const source = "export const greeting = 'café';\n";
		for (const [file, contents] of [
			["package.json", JSON.stringify({ name: "quick-scan-fixture" })],
			[".gitignore", "git-draft.ts\n"],
			[".ignore", "local-draft.ts\n"],
			[".pi-flowignore", "flow-draft.ts\n"],
			["src/.ignore", "notes.ts\n"],
			["git-draft.ts", source],
			["local-draft.ts", source],
			["flow-draft.ts", source],
			["notes.ts", source],
			["src/notes.ts", source],
			["src/main.ts", source],
			["src/large.ts", "// A large generated comment.\n".repeat(10_000)],
		] as const) {
			await writeFile(join(project, file), contents);
		}
		const graph = await analyzeProjectFlow(project, { mode: "quick" });
		expect(graph.project).toMatchObject({ name: "quick-scan-fixture", fileCount: 2, languages: ["TypeScript"] });
		expect(graph.files.map((file) => file.path)).toEqual(["notes.ts", "src/main.ts"]);
		expect(graph.warnings).toEqual(expect.arrayContaining([expect.stringContaining("256 KiB")]));
	} finally {
		await rm(project, { recursive: true, force: true });
	}
});

describe("committed CodeBoarding analysis", () => {
	let workspace: string;
	let project: string;
	let committed: string;

	beforeEach(async () => {
		workspace = await realpath(await mkdtemp(join(tmpdir(), "pi-flow-analysis-")));
		project = join(workspace, "project");
		committed = join(project, ".codeboarding", "analysis.json");
		await mkdir(project);
		await writeFile(join(project, "main.ts"), "export const answer = 42;\n");
	});

	afterEach(async () => {
		await rm(workspace, { recursive: true, force: true });
	});

	it("the default mode is the quick scan even when an analysis is committed", async () => {
		await mkdir(join(project, ".codeboarding"));
		await writeFile(committed, JSON.stringify(document));
		const graph = await analyzeProjectFlow(project);
		expect(graph.analysis).toBeUndefined();
		expect(graph.files.map((file) => file.path)).toEqual(["main.ts"]);
	});

	it("codeboarding mode imports the committed analysis", async () => {
		await mkdir(join(project, ".codeboarding"));
		await writeFile(committed, JSON.stringify(document));
		expect(await findCodeboardingAnalysis(project)).toBe(committed);
		const graph = await analyzeProjectFlow(project, { mode: "codeboarding" });
		expect(graph.analysis).toMatchObject({ engine: "codeboarding", summary: document.description });
		expect(graph.analysis?.sourcePath).toBe(committed);
		expect(graph.warnings.join(" ")).toContain("Loaded the project's .codeboarding/analysis.json");
	});

	it("fails closed on a missing or invalid analysis", async () => {
		expect(await findCodeboardingAnalysis(project)).toBeUndefined();
		await expect(analyzeProjectFlow(project, { mode: "codeboarding" })).rejects.toThrow("no regular");
		await mkdir(join(project, ".codeboarding"));
		await writeFile(committed, "{bad-json");
		await expect(analyzeProjectFlow(project, { mode: "codeboarding" })).rejects.toThrow("not valid JSON");
	});

	it.skipIf(process.platform === "win32")("ignores a symlinked analysis file or directory", async () => {
		await writeFile(join(workspace, "outside.json"), JSON.stringify(document));
		await mkdir(join(workspace, "outside"));
		await writeFile(join(workspace, "outside", "analysis.json"), JSON.stringify(document));
		await mkdir(join(project, ".codeboarding"));
		await symlink(join(workspace, "outside.json"), committed);
		expect(await findCodeboardingAnalysis(project)).toBeUndefined();
		await expect(analyzeProjectFlow(project, { mode: "codeboarding" })).rejects.toThrow("no regular");
		await rm(join(project, ".codeboarding"), { recursive: true });
		await symlink(join(workspace, "outside"), join(project, ".codeboarding"));
		expect(await findCodeboardingAnalysis(project)).toBeUndefined();
	});
});
