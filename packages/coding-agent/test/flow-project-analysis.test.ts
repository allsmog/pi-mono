/** Exercise quick scanning and the CodeBoarding subprocess and cache with local fixtures. */
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { analyzeProjectFlow } from "../src/flow/project-analysis.ts";

const document = {
	metadata: { format_version: "v1", generated_at: "2026-11-20T10:00:00Z", repo_name: "fixture" },
	description: "Executable unit-test fixture; not a real engine analysis.",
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
		expect(graph.warnings).toEqual(expect.arrayContaining([expect.stringContaining("256 KiB per file maximum")]));
	} finally {
		await rm(project, { recursive: true, force: true });
	}
});

describe("CodeBoarding project analysis execution", () => {
	let workspace: string;
	let project: string;
	let agent: string;
	let executable: string;
	let cache: string;

	beforeEach(async () => {
		workspace = await realpath(await mkdtemp(join(tmpdir(), "pi-flow-runner-")));
		project = join(workspace, "project with spaces ; literal");
		agent = join(workspace, "agent");
		executable = join(workspace, "fixture-python");
		await mkdir(project);
		const key = createHash("sha256").update(project).digest("hex").slice(0, 24);
		cache = join(agent, "cache", "project-flow", key, "codeboarding");
		vi.stubEnv("PI_CODING_AGENT_DIR", agent);
		vi.stubEnv("PI_CODEBOARDING_PYTHON", executable);
		vi.stubEnv("PI_CODEBOARDING_TOOLS_DIR", "");
	});

	afterEach(async () => {
		vi.unstubAllEnvs();
		await rm(workspace, { recursive: true, force: true });
	});

	async function savedAnalysis(contents = JSON.stringify(document)): Promise<void> {
		await mkdir(join(project, ".codeboarding"));
		await writeFile(join(project, ".codeboarding", "analysis.json"), contents);
	}

	async function childFixture(body: string): Promise<void> {
		await writeFile(executable, `#!${process.execPath}\n${body}\n`);
		await chmod(executable, 0o700);
	}

	it("loads a project JSON artifact without starting Python and reports the saved result", async () => {
		await savedAnalysis();
		const graph = await analyzeProjectFlow(project);
		expect(graph.analysis).toMatchObject({ engine: "codeboarding", mode: "architecture" });
		expect(graph.analysis?.sourcePath).toBe(join(project, ".codeboarding", "analysis.json"));
		expect(graph.warnings.join(" ")).toContain("saved CodeBoarding analysis");
	});

	it("fails closed on invalid artifacts and skips symlinked project artifacts with a warning", async () => {
		await savedAnalysis("{bad-json");
		await expect(analyzeProjectFlow(project)).rejects.toThrow("not valid JSON");
		await rm(join(project, ".codeboarding", "analysis.json"));
		const outsideDocument = { ...document, description: "outside-symlink-target" };
		await writeFile(join(workspace, "outside.json"), JSON.stringify(outsideDocument));
		await symlink(join(workspace, "outside.json"), join(project, ".codeboarding", "analysis.json"));
		// Without an executable installed, skipping the symlink falls through instead of reading outside.json.
		await expect(analyzeProjectFlow(project)).rejects.toThrow("CodeBoarding is not installed");
		if (process.platform !== "win32") {
			await childFixture(`
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
fs.writeFileSync(path.join(args[args.indexOf('--output-dir') + 1], 'analysis.json'), ${JSON.stringify(JSON.stringify(document))});
`);
			const graph = await analyzeProjectFlow(project);
			expect(graph.analysis?.sourcePath).toBe(join(cache, "analysis.json"));
			expect(graph.analysis?.summary).toBe(document.description);
			expect(graph.analysis?.summary).not.toBe("outside-symlink-target");
			expect(graph.warnings).toEqual(
				expect.arrayContaining([expect.stringContaining("Skipped a saved CodeBoarding analysis")]),
			);
		}
	});

	it("gives an installation command instead of silently substituting the quick scanner", async () => {
		await expect(analyzeProjectFlow(project)).rejects.toThrow("python3 tools/codeboarding/setup.py");
		await savedAnalysis();
		await expect(analyzeProjectFlow(project, { refresh: true })).rejects.toThrow("CodeBoarding is not installed");
	});

	it.skipIf(process.platform === "win32")(
		"passes literal argv, uses private fresh output and reuses only validated JSON",
		async () => {
			const tools = join(workspace, "tools with spaces");
			const home = join(workspace, "user-home");
			vi.stubEnv("HOME", home);
			vi.stubEnv("USERPROFILE", home);
			vi.stubEnv("LC_ALL", "C");
			vi.stubEnv("PYTHON_DOTENV_DISABLED", "1");
			vi.stubEnv("PI_CODEBOARDING_TOOLS_DIR", tools);
			vi.stubEnv("OPENAI_API_KEY", "fixture-openai-key");
			vi.stubEnv("OPENAI_BASE_URL", "https://provider.example/v1");
			vi.stubEnv("OPENAI_UNRELATED_TOKEN", "fixture-unrelated-token");
			vi.stubEnv("GITHUB_TOKEN", "fixture-github-token");
			vi.stubEnv("CODEBOARDING_TELEMETRY", "true");
			await childFixture(`
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const {
  HOME, USERPROFILE, LC_ALL, OPENAI_API_KEY, OPENAI_BASE_URL,
  CODEBOARDING_TELEMETRY, DO_NOT_TRACK, PYTHONUNBUFFERED, NPM_CONFIG_IGNORE_SCRIPTS,
} = process.env;
const names = [
  'OPENAI_UNRELATED_TOKEN', 'GITHUB_TOKEN', 'PI_CODEBOARDING_PYTHON', 'PI_CODEBOARDING_TOOLS_DIR',
  'PYTHON_DOTENV_DISABLED',
];
const unexpected = names.filter(name => name in process.env);
fs.writeFileSync(path.join(process.cwd(), 'arguments.json'), JSON.stringify({
  args, cwd: process.cwd(), unexpected, HOME, USERPROFILE, LC_ALL, OPENAI_API_KEY, OPENAI_BASE_URL,
  CODEBOARDING_TELEMETRY, DO_NOT_TRACK, PYTHONUNBUFFERED, NPM_CONFIG_IGNORE_SCRIPTS,
}));
fs.writeFileSync(path.join(args[args.indexOf('--output-dir') + 1], 'analysis.json'), ${JSON.stringify(JSON.stringify(document))});
`);
			const graph = await analyzeProjectFlow(project);
			const record = JSON.parse(await readFile(join(project, "arguments.json"), "utf8"));
			expect(record).toMatchObject({
				cwd: project,
				unexpected: [],
				HOME: home,
				USERPROFILE: home,
				LC_ALL: "C",
				OPENAI_API_KEY: "fixture-openai-key",
				OPENAI_BASE_URL: "https://provider.example/v1",
				CODEBOARDING_TELEMETRY: "false",
				DO_NOT_TRACK: "1",
				PYTHONUNBUFFERED: "1",
				NPM_CONFIG_IGNORE_SCRIPTS: "true",
			});
			expect(record.args).toEqual([
				"-I",
				"-m",
				"codeboarding_cli.main",
				"full",
				"--local",
				project,
				"--output-dir",
				expect.stringContaining(join(cache, "run-")),
				"--force",
				"--binary-location",
				tools,
			]);
			expect(graph.analysis?.sourcePath).toBe(join(cache, "analysis.json"));
			expect(await readdir(cache)).toEqual(["analysis.json"]);
			await rm(executable);
			const cached = await analyzeProjectFlow(project);
			expect(cached.analysis?.summary).toBe(document.description);
		},
	);

	it.skipIf(process.platform === "win32")(
		"gives static analysis a private tool-cache home and no provider env",
		async () => {
			const userHome = join(workspace, "user-home");
			const analyzerHome = join(agent, "cache", "codeboarding-static-home");
			const omitted = [
				"OPENAI_API_KEY",
				"AWS_BEARER_TOKEN_BEDROCK",
				"OLLAMA_HOST",
				"AGENT_MODEL",
				"GITHUB_TOKEN",
				"XDG_CONFIG_HOME",
				"CODEBOARDING_INSTALL_DEPENDENCIES",
			];
			for (const name of omitted) vi.stubEnv(name, "fixture-env-value");
			vi.stubEnv("HOME", userHome);
			vi.stubEnv("USERPROFILE", userHome);
			vi.stubEnv("PYTHON_DOTENV_DISABLED", "0");
			vi.stubEnv("NPM_CONFIG_IGNORE_SCRIPTS", "false");
			await mkdir(join(agent, "codeboarding"), { recursive: true });
			await writeFile(join(agent, "codeboarding", "bridge.py"), "# The test executable substitutes for Python.\n");
			await childFixture(`
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const { HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED, NPM_CONFIG_IGNORE_SCRIPTS } = process.env;
const unexpected = ${JSON.stringify(omitted)}.filter(name => name in process.env);
fs.writeFileSync(path.join(process.cwd(), 'static-env.json'), JSON.stringify({
  HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED, NPM_CONFIG_IGNORE_SCRIPTS,
  unexpected, mode: fs.statSync(HOME).mode & 0o777,
}));
fs.writeFileSync(path.join(args[args.indexOf('--output-dir') + 1], 'analysis.json'), ${JSON.stringify(JSON.stringify(document))});
`);
			const graph = await analyzeProjectFlow(project, { mode: "static" });
			expect(graph.analysis).toMatchObject({ mode: "static" });
			expect(JSON.parse(await readFile(join(project, "static-env.json"), "utf8"))).toEqual({
				HOME: analyzerHome,
				USERPROFILE: analyzerHome,
				PATH: process.env.PATH,
				PYTHON_DOTENV_DISABLED: "1",
				NPM_CONFIG_IGNORE_SCRIPTS: "true",
				unexpected: [],
				mode: 0o700,
			});
		},
	);

	it.skipIf(process.platform === "win32")("aborts the child and leaves no successful or partial cache", async () => {
		await childFixture("process.stdout.write('Analyzing source\\n'); setInterval(() => {}, 1000);");
		const controller = new AbortController();
		const operation = analyzeProjectFlow(project, {
			signal: controller.signal,
			onProgress: (message) => {
				if (message.includes("is analyzing")) controller.abort();
			},
		});
		await expect(operation).rejects.toThrow(/abort/i);
		expect(await readdir(cache)).toEqual([]);
	});

	it.skipIf(process.platform === "win32")(
		"redacts credentials split across subprocess chunks and uses safe progress labels",
		async () => {
			vi.stubEnv("OPENAI_API_KEY", "test-sensitive-provider-credential");
			await childFixture(`
const key = process.env.OPENAI_API_KEY;
process.stderr.write('provider failed: ' + key.slice(0, 12));
setTimeout(() => { process.stderr.write(key.slice(12) + '\\x1b[2J'); process.exit(1); }, 250);
`);
			const progress: string[] = [];
			const failure = await analyzeProjectFlow(project, { onProgress: (value) => progress.push(value) }).catch(
				(error: unknown) => error,
			);
			expect(failure).toBeInstanceOf(Error);
			expect(String(failure)).toContain("[redacted]");
			expect(`${failure} ${progress.join(" ")}`).not.toContain("test-sensitive");
			expect(String(failure)).not.toContain("\u001b");
		},
	);

	it.skipIf(process.platform === "win32")(
		"explains the actual model requirement and the explicit static alternative",
		async () => {
			await childFixture("process.stderr.write('No LLM provider selected'); process.exit(1);");
			await expect(analyzeProjectFlow(project)).rejects.toThrow("Use /flow static");
		},
	);
});
