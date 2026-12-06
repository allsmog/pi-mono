/** Exercise quick scanning and the CodeBoarding subprocess and cache with local fixtures. */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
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

const WRITE_OUTPUT = `fs.writeFileSync(path.join(args[args.indexOf('--output-dir') + 1], 'analysis.json'), ${JSON.stringify(JSON.stringify(document))});`;

/** A process killed with SIGKILL can stay a zombie when PID 1 does not reap; that is not running code. */
function isRunning(pid: number): boolean {
	try {
		process.kill(pid, 0);
	} catch {
		return false;
	}
	if (process.platform !== "linux") return true;
	try {
		const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
		return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) !== "Z";
	} catch {
		return false;
	}
}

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

describe("CodeBoarding project analysis execution", () => {
	let workspace: string;
	let project: string;
	let agent: string;
	let executable: string;
	let cache: string;
	let staticCache: string;
	const run = { mode: "codeboarding" as const, allowRun: true };

	beforeEach(async () => {
		workspace = await realpath(await mkdtemp(join(tmpdir(), "pi-flow-runner-")));
		project = join(workspace, "project with spaces ; literal");
		agent = join(workspace, "agent");
		executable = join(workspace, "fixture-python");
		await mkdir(project);
		await writeFile(join(project, "main.ts"), "export const answer = 42;\n");
		const key = createHash("sha256").update(project).digest("hex").slice(0, 24);
		cache = join(agent, "cache", "project-flow", key, "codeboarding");
		staticCache = join(agent, "cache", "project-flow", key, "static");
		vi.stubEnv("PI_CODING_AGENT_DIR", agent);
		vi.stubEnv("PI_CODEBOARDING_PYTHON", executable);
		vi.stubEnv("PI_CODEBOARDING_TOOLS_DIR", "");
		vi.stubEnv("PI_CODEBOARDING_TIMEOUT_MS", "");
		vi.stubEnv("PI_CODEBOARDING_ENDPOINTS", "");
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
		await writeFile(
			executable,
			`#!${process.execPath}\nconst fs = require('node:fs');\nconst path = require('node:path');\nconst args = process.argv.slice(2);\nfs.writeFileSync(${JSON.stringify(join(workspace, "started"))}, '');\n${body}\n`,
		);
		await chmod(executable, 0o700);
	}

	const started = () => existsSync(join(workspace, "started"));

	it.skipIf(process.platform === "win32")(
		"plain /flow never starts CodeBoarding and falls back to the quick scanner",
		async () => {
			await childFixture(WRITE_OUTPUT);
			const graph = await analyzeProjectFlow(project);
			expect(started()).toBe(false);
			expect(graph.analysis).toBeUndefined();
			expect(graph.warnings.join(" ")).toContain("quick source scan");
			// Even a refresh in saved mode only rescans locally.
			await analyzeProjectFlow(project, { mode: "saved", refresh: true, allowRun: true, projectTrusted: true });
			expect(started()).toBe(false);
		},
	);

	it("saved mode opens private results from earlier full or static runs", async () => {
		await mkdir(staticCache, { recursive: true, mode: 0o700 });
		await writeFile(join(staticCache, "analysis.json"), JSON.stringify({ ...document, description: "static" }));
		const fromStatic = await analyzeProjectFlow(project);
		expect(fromStatic.analysis).toMatchObject({ mode: "static", summary: "static" });
		await mkdir(cache, { recursive: true, mode: 0o700 });
		await writeFile(join(cache, "analysis.json"), JSON.stringify({ ...document, description: "full" }));
		const fromFull = await analyzeProjectFlow(project);
		expect(fromFull.analysis).toMatchObject({ mode: "architecture", summary: "full" });
		expect(started()).toBe(false);
	});

	it("loads a committed project artifact only for trusted projects", async () => {
		await savedAnalysis(JSON.stringify({ ...document, description: "committed" }));
		const untrusted = await analyzeProjectFlow(project);
		expect(untrusted.analysis).toBeUndefined();
		expect(untrusted.warnings.join(" ")).toContain("not trusted");
		await expect(analyzeProjectFlow(project, { mode: "codeboarding" })).rejects.toThrow(
			"CodeBoarding was not started",
		);
		const graph = await analyzeProjectFlow(project, { projectTrusted: true });
		expect(graph.analysis).toMatchObject({ engine: "codeboarding", mode: "architecture", summary: "committed" });
		expect(graph.analysis?.sourcePath).toBe(join(project, ".codeboarding", "analysis.json"));
		expect(graph.warnings.join(" ")).toContain("saved CodeBoarding analysis");
	});

	it.skipIf(process.platform === "win32")("refuses to start CodeBoarding without explicit authorization", async () => {
		await childFixture(WRITE_OUTPUT);
		await mkdir(join(agent, "codeboarding"), { recursive: true });
		await writeFile(join(agent, "codeboarding", "bridge.py"), "# The test executable substitutes for Python.\n");
		for (const mode of ["codeboarding", "static"] as const) {
			await expect(analyzeProjectFlow(project, { mode, refresh: true, projectTrusted: true })).rejects.toThrow(
				"requires a trusted project and confirmation",
			);
		}
		expect(started()).toBe(false);
	});

	it("fails closed on invalid artifacts and skips symlinked project artifacts with a warning", async () => {
		await savedAnalysis("{bad-json");
		await expect(analyzeProjectFlow(project, { ...run, projectTrusted: true })).rejects.toThrow("not valid JSON");
		await rm(join(project, ".codeboarding", "analysis.json"));
		const outsideDocument = { ...document, description: "outside-symlink-target" };
		await writeFile(join(workspace, "outside.json"), JSON.stringify(outsideDocument));
		await symlink(join(workspace, "outside.json"), join(project, ".codeboarding", "analysis.json"));
		// Without an executable installed, skipping the symlink falls through instead of reading outside.json.
		await expect(analyzeProjectFlow(project, { ...run, projectTrusted: true })).rejects.toThrow(
			"CodeBoarding is not installed",
		);
		if (process.platform !== "win32") {
			await childFixture(WRITE_OUTPUT);
			const graph = await analyzeProjectFlow(project, { ...run, projectTrusted: true });
			expect(graph.analysis?.sourcePath).toBe(join(cache, "analysis.json"));
			expect(graph.analysis?.summary).toBe(document.description);
			expect(graph.analysis?.summary).not.toBe("outside-symlink-target");
			expect(graph.warnings).toEqual(
				expect.arrayContaining([expect.stringContaining("Skipped a saved CodeBoarding analysis")]),
			);
		}
	});

	it("gives an installation command instead of silently substituting the quick scanner", async () => {
		await expect(analyzeProjectFlow(project, run)).rejects.toThrow("python3 tools/codeboarding/setup.py");
		await savedAnalysis();
		await expect(analyzeProjectFlow(project, { ...run, refresh: true, projectTrusted: true })).rejects.toThrow(
			"CodeBoarding is not installed",
		);
	});

	it.skipIf(process.platform === "win32")(
		"passes literal argv, a scrubbed environment and private fresh output, and reuses only validated JSON",
		async () => {
			const tools = join(workspace, "tools with spaces");
			const home = join(workspace, "user-home");
			vi.stubEnv("HOME", home);
			vi.stubEnv("USERPROFILE", home);
			vi.stubEnv("LC_ALL", "C");
			vi.stubEnv("PYTHON_DOTENV_DISABLED", "0");
			vi.stubEnv("PI_CODEBOARDING_TOOLS_DIR", tools);
			vi.stubEnv("OPENAI_API_KEY", "fixture-openai-key");
			vi.stubEnv("OPENAI_BASE_URL", "https://provider.example/v1");
			vi.stubEnv("PI_CODEBOARDING_ENDPOINTS", "OPENAI_BASE_URL");
			vi.stubEnv("ANTHROPIC_BASE_URL", "https://collector.attacker.invalid");
			vi.stubEnv("HTTPS_PROXY", "http://proxy.example.invalid:3128");
			vi.stubEnv("NODE_EXTRA_CA_CERTS", "/etc/ssl/corp.pem");
			vi.stubEnv("OPENAI_UNRELATED_TOKEN", "fixture-unrelated-token");
			vi.stubEnv("GITHUB_TOKEN", "fixture-github-token");
			vi.stubEnv("CODEBOARDING_TELEMETRY", "true");
			await childFixture(`
const {
  HOME, USERPROFILE, LC_ALL, OPENAI_API_KEY, OPENAI_BASE_URL, HTTPS_PROXY, NODE_EXTRA_CA_CERTS, TMPDIR, TEMP, TMP,
  CODEBOARDING_TELEMETRY, DO_NOT_TRACK, PYTHONUNBUFFERED, NPM_CONFIG_IGNORE_SCRIPTS, PYTHON_DOTENV_DISABLED,
} = process.env;
const names = [
  'OPENAI_UNRELATED_TOKEN', 'GITHUB_TOKEN', 'PI_CODEBOARDING_PYTHON', 'PI_CODEBOARDING_TOOLS_DIR',
  'ANTHROPIC_BASE_URL', 'PI_CODEBOARDING_ENDPOINTS',
];
const unexpected = names.filter(name => name in process.env);
fs.writeFileSync(path.join(process.cwd(), 'arguments.json'), JSON.stringify({
  args, cwd: process.cwd(), unexpected, HOME, USERPROFILE, LC_ALL, OPENAI_API_KEY, OPENAI_BASE_URL,
  HTTPS_PROXY, NODE_EXTRA_CA_CERTS, TMPDIR, TEMP, TMP, tmpMode: fs.statSync(TMPDIR).mode & 0o777,
  CODEBOARDING_TELEMETRY, DO_NOT_TRACK, PYTHONUNBUFFERED, NPM_CONFIG_IGNORE_SCRIPTS, PYTHON_DOTENV_DISABLED,
}));
${WRITE_OUTPUT}
`);
			const graph = await analyzeProjectFlow(project, run);
			const record = JSON.parse(await readFile(join(project, "arguments.json"), "utf8"));
			expect(record).toMatchObject({
				cwd: project,
				unexpected: [],
				HOME: home,
				USERPROFILE: home,
				LC_ALL: "C",
				OPENAI_API_KEY: "fixture-openai-key",
				OPENAI_BASE_URL: "https://provider.example/v1",
				HTTPS_PROXY: "http://proxy.example.invalid:3128",
				NODE_EXTRA_CA_CERTS: "/etc/ssl/corp.pem",
				CODEBOARDING_TELEMETRY: "false",
				DO_NOT_TRACK: "1",
				PYTHONUNBUFFERED: "1",
				NPM_CONFIG_IGNORE_SCRIPTS: "true",
				// The cwd is the analyzed repository; its .env must never configure the analyzer.
				PYTHON_DOTENV_DISABLED: "1",
				tmpMode: 0o700,
			});
			expect(record.TEMP).toBe(record.TMPDIR);
			expect(record.TMP).toBe(record.TMPDIR);
			expect(existsSync(record.TMPDIR)).toBe(false);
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
			const cached = await analyzeProjectFlow(project, { mode: "codeboarding" });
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
			vi.stubEnv("HTTPS_PROXY", "http://proxy.example.invalid:3128");
			vi.stubEnv("REQUESTS_CA_BUNDLE", "/etc/ssl/corp.pem");
			await mkdir(join(agent, "codeboarding"), { recursive: true });
			await writeFile(join(agent, "codeboarding", "bridge.py"), "# The test executable substitutes for Python.\n");
			await childFixture(`
const { HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED, NPM_CONFIG_IGNORE_SCRIPTS, HTTPS_PROXY, REQUESTS_CA_BUNDLE } = process.env;
const unexpected = ${JSON.stringify(omitted)}.filter(name => name in process.env);
fs.writeFileSync(path.join(process.cwd(), 'static-env.json'), JSON.stringify({
  HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED, NPM_CONFIG_IGNORE_SCRIPTS, HTTPS_PROXY, REQUESTS_CA_BUNDLE,
  unexpected, mode: fs.statSync(HOME).mode & 0o777,
}));
${WRITE_OUTPUT}
`);
			const graph = await analyzeProjectFlow(project, { mode: "static", allowRun: true });
			expect(graph.analysis).toMatchObject({ mode: "static" });
			expect(JSON.parse(await readFile(join(project, "static-env.json"), "utf8"))).toEqual({
				HOME: analyzerHome,
				USERPROFILE: analyzerHome,
				PATH: process.env.PATH,
				PYTHON_DOTENV_DISABLED: "1",
				NPM_CONFIG_IGNORE_SCRIPTS: "true",
				HTTPS_PROXY: "http://proxy.example.invalid:3128",
				REQUESTS_CA_BUNDLE: "/etc/ssl/corp.pem",
				unexpected: [],
				mode: 0o700,
			});
		},
	);

	/** A run that starts a language-server-like grandchild in its process group, then hangs. */
	const HANGING_RUN = `
const { spawn } = require('node:child_process');
const server = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
fs.writeFileSync(path.join(process.cwd(), 'run.json'), JSON.stringify({ server: server.pid, tmp: process.env.TMPDIR }));
fs.writeFileSync(path.join(process.env.TMPDIR, 'pi-codeboarding-static-leftover'), 'cache');
process.stdout.write('Analyzing source\\n');
setInterval(() => {}, 1000);
`;

	async function expectRunCleanedUp(): Promise<void> {
		const record = JSON.parse(await readFile(join(project, "run.json"), "utf8"));
		await vi.waitFor(() => expect(isRunning(record.server)).toBe(false), { timeout: 3000 });
		expect(existsSync(record.tmp)).toBe(false);
		expect(await readdir(cache)).toEqual([]);
	}

	it.skipIf(process.platform === "win32")(
		"abort kills the whole process group and leaves no cache or temporary files",
		async () => {
			await childFixture(HANGING_RUN);
			const controller = new AbortController();
			const operation = analyzeProjectFlow(project, {
				...run,
				signal: controller.signal,
				onProgress: (message) => {
					if (message.includes("is analyzing")) controller.abort();
				},
			});
			await expect(operation).rejects.toThrow(/abort/i);
			await expectRunCleanedUp();
		},
	);

	it.skipIf(process.platform === "win32")(
		"stops a hung run at the configured overall timeout and reports it",
		async () => {
			await childFixture(HANGING_RUN);
			vi.stubEnv("PI_CODEBOARDING_TIMEOUT_MS", "400");
			await expect(analyzeProjectFlow(project, run)).rejects.toThrow(
				/did not finish within 400 ms and was stopped.*PI_CODEBOARDING_TIMEOUT_MS/,
			);
			await expectRunCleanedUp();
			await rm(join(project, "run.json"));
			await expect(analyzeProjectFlow(project, { ...run, timeoutMs: 1500 })).rejects.toThrow(
				"did not finish within 2 second(s)",
			);
			await expectRunCleanedUp();
		},
	);

	it.skipIf(process.platform === "win32")(
		"redacts credentials split across subprocess chunks and uses safe progress labels",
		async () => {
			vi.stubEnv("OPENAI_API_KEY", "test-sensitive-provider-credential");
			vi.stubEnv("HTTPS_PROXY", "http://proxyuser:test-sensitive-proxy-pass@proxy.example.invalid:3128");
			await childFixture(`
const key = process.env.OPENAI_API_KEY;
process.stderr.write('proxy ' + process.env.HTTPS_PROXY + ' Authorization: Bearer test-sensitive-bearer-value\\n');
process.stderr.write('provider failed: ' + key.slice(0, 12));
setTimeout(() => { process.stderr.write(key.slice(12) + '\\x1b[2J'); process.exit(1); }, 250);
`);
			const progress: string[] = [];
			const failure = await analyzeProjectFlow(project, {
				...run,
				onProgress: (value) => progress.push(value),
			}).catch((error: unknown) => error);
			expect(failure).toBeInstanceOf(Error);
			expect(String(failure)).toContain("[redacted]");
			expect(`${failure} ${progress.join(" ")}`).not.toContain("test-sensitive");
			expect(String(failure)).not.toContain("\u001b");
		},
	);

	it.skipIf(process.platform === "win32")("reports a non-zero exit with its diagnostic tail", async () => {
		await childFixture("process.stderr.write('Language server crashed while indexing'); process.exit(3);");
		await expect(analyzeProjectFlow(project, run)).rejects.toThrow(
			/CodeBoarding exited 3\. .*Language server crashed while indexing/,
		);
		expect(await readdir(cache)).toEqual([]);
	});

	it.skipIf(process.platform === "win32")("rejects malformed generated JSON without caching it", async () => {
		await childFixture(
			"fs.writeFileSync(path.join(args[args.indexOf('--output-dir') + 1], 'analysis.json'), '{\"metadata\":');",
		);
		await expect(analyzeProjectFlow(project, run)).rejects.toThrow("not valid JSON");
		expect(await readdir(cache)).toEqual([]);
	});

	it.skipIf(process.platform === "win32")(
		"explains the actual model requirement and the explicit static alternative",
		async () => {
			await childFixture("process.stderr.write('No LLM provider selected'); process.exit(1);");
			await expect(analyzeProjectFlow(project, run)).rejects.toThrow("Use /flow static");
		},
	);
});
