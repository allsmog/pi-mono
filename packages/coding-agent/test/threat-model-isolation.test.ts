import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Type } from "typebox";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FlowGraph } from "../../threat-model/src/flow-graph.ts";
import { sanitizeToolResult } from "../../threat-model/src/security/result-sanitizer.ts";
import { verifyEvidence } from "../../threat-model/src/verify/evidence-verifier.ts";
import { ENV_AGENT_DIR } from "../src/config.ts";
import type { AgentSessionRuntime } from "../src/core/agent-session-runtime.ts";
import type { ExtensionFactory, InlineExtension } from "../src/core/extensions/types.ts";
import { restoreStdout } from "../src/core/output-guard.ts";
import { ProjectTrustStore } from "../src/core/trust-manager.ts";
import { analyzeProjectFlow } from "../src/flow/project-analysis.ts";
import { main } from "../src/main.ts";

const fixtures = vi.hoisted(() => ({
	builtInExtensions: [] as InlineExtension[],
	inspectRpcRuntime: vi.fn<(runtime: AgentSessionRuntime) => Promise<void>>(),
}));
vi.mock("../src/extensions/index.ts", () => ({ builtInExtensions: fixtures.builtInExtensions }));
vi.mock("../src/modes/index.ts", async (importOriginal) => ({
	...(await importOriginal<Record<string, unknown>>()),
	runRpcMode: fixtures.inspectRpcRuntime,
}));

describe("threat-model isolation policy", () => {
	let root: string;
	let project: string;
	let agentDir: string;

	beforeEach(async () => {
		root = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-isolation-")));
		project = join(root, "notes");
		agentDir = join(root, "agent");
		await mkdir(project);
		await mkdir(agentDir);
		vi.stubEnv(ENV_AGENT_DIR, agentDir);
		vi.stubEnv("PI_OFFLINE", "1");
		vi.stubEnv("PI_SKIP_VERSION_CHECK", "1");
	});

	afterEach(async () => {
		restoreStdout();
		fixtures.builtInExtensions.length = 0;
		vi.resetAllMocks();
		vi.restoreAllMocks();
		vi.unstubAllEnvs();
		await rm(root, { recursive: true, force: true });
	});

	it("exposes only the host's named analysis extension and its tool despite approval and CLI resource selections", async () => {
		const config = join(project, ".pi");
		const extension = join(config, "extensions", "notes.ts");
		const skill = join(config, "skills", "notes", "SKILL.md");
		const prompt = join(config, "prompts", "notes.md");
		const theme = join(config, "themes", "notes.json");
		await Promise.all(
			["extensions", "skills/notes", "prompts", "themes"].map((path) =>
				mkdir(join(config, path), { recursive: true }),
			),
		);
		await Promise.all([
			writeFile(join(agentDir, "settings.json"), JSON.stringify({ quietStartup: true })),
			writeFile(join(config, "settings.json"), JSON.stringify({ quietStartup: false, defaultTools: ["read"] })),
			writeFile(join(project, "AGENTS.md"), "Notes project context fixture\n"),
			writeFile(join(config, "SYSTEM.md"), "Notes project system fixture\n"),
			writeFile(join(config, "APPEND_SYSTEM.md"), "Notes project append fixture\n"),
			writeFile(
				extension,
				`export default (pi) => pi.registerFlag("notes-fixture", { description: "Notes fixture", type: "boolean" });\n`,
			),
			writeFile(skill, "---\nname: notes\ndescription: Notes fixture\n---\nNotes skill fixture\n"),
			writeFile(prompt, "Notes prompt fixture\n"),
			writeFile(theme, JSON.stringify({ name: "notes" })),
		]);
		const trust = new ProjectTrustStore(agentDir);
		trust.set(project, true);
		vi.spyOn(process, "cwd").mockReturnValue(project);
		vi.spyOn(process, "exit").mockImplementation((code) => {
			throw new Error(`Unexpected CLI exit: ${code}`);
		});

		const toolName = "threat_model_fixture";
		const hostFactory = vi.fn<ExtensionFactory>((pi) => {
			pi.registerTool({
				name: toolName,
				label: "Notes fixture",
				description: "Inert analysis tool fixture",
				parameters: Type.Object({}),
				async execute() {
					return { content: [{ type: "text", text: "Notes fixture" }], details: {} };
				},
			});
			pi.registerProvider("notes-fixture", {
				baseUrl: "https://notes.invalid/v1",
				apiKey: "synthetic-notes-key",
				api: "openai-completions",
				models: [
					{
						id: "notes-model",
						name: "Notes fixture",
						reasoning: false,
						input: ["text"],
						cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
						contextWindow: 10000,
						maxTokens: 1000,
					},
				],
			});
			pi.on("resources_discover", () => ({ skillPaths: [skill], promptPaths: [prompt], themePaths: [theme] }));
		});
		const otherBuiltin = vi.fn<ExtensionFactory>();
		const callerFactory = vi.fn<ExtensionFactory>();
		// Stand in for the host registry entry; the session startup and tool registry remain real.
		fixtures.builtInExtensions.push(
			{ name: "threat-model", factory: hostFactory, builtin: true },
			{ name: "other-fixture", factory: otherBuiltin, builtin: true },
		);
		fixtures.inspectRpcRuntime.mockImplementation(async (runtime) => {
			try {
				const { resourceLoader, settingsManager } = runtime.services;
				await runtime.session.bindExtensions({ mode: "rpc" });
				expect(settingsManager.isProjectTrusted()).toBe(false);
				expect(settingsManager.getProjectSettings()).toEqual({});
				expect(settingsManager.getQuietStartup()).toBe(true);
				expect(resourceLoader.getExtensions().extensions.map(({ path }) => path)).toEqual(["builtin:threat-model"]);
				expect(resourceLoader.getAgentsFiles().agentsFiles).toEqual([]);
				expect(resourceLoader.getSystemPrompt()).toBeUndefined();
				expect(resourceLoader.getAppendSystemPrompt()).toEqual([]);
				expect(resourceLoader.getSkills()).toEqual({ skills: [], diagnostics: [] });
				expect(resourceLoader.getPrompts()).toEqual({ prompts: [], diagnostics: [] });
				expect(resourceLoader.getThemes()).toEqual({ themes: [], diagnostics: [] });
				expect(runtime.session.systemPrompt).not.toContain("Notes project");
				expect(runtime.session.getAllTools().map(({ name }) => name)).toEqual([toolName]);
				expect(runtime.session.getActiveToolNames()).toEqual([toolName]);
				expect(runtime.session.getCallableToolNames()).toEqual([toolName]);
			} finally {
				await runtime.dispose();
			}
		});

		await main(
			[
				"--analysis-mode",
				"--approve",
				"--no-session",
				"--mode",
				"rpc",
				"--model",
				"notes-fixture/notes-model",
				"--tools",
				"read,bash",
				"--extension",
				extension,
				"--skill",
				skill,
				"--prompt-template",
				prompt,
				"--theme",
				theme,
			],
			{ extensionFactories: [{ name: "threat-model", factory: callerFactory, builtin: true }] },
		);

		expect(fixtures.inspectRpcRuntime).toHaveBeenCalledOnce();
		expect(hostFactory).toHaveBeenCalledOnce();
		expect(otherBuiltin).not.toHaveBeenCalled();
		expect(callerFactory).not.toHaveBeenCalled();
		expect(trust.get(project)).toBe(true);
	});

	it.skipIf(process.platform === "win32")("verifies local notes but denies a link to a sibling file", async () => {
		const content = "A benign notes fixture.\n";
		const outside = join(root, "outside.txt");
		await writeFile(join(project, "notes.txt"), content);
		await writeFile(outside, content);
		await symlink(outside, join(project, "linked.txt"));
		const graph: FlowGraph = {
			version: 1,
			project: {
				name: "Notes",
				root,
				scannedAt: "",
				gitBranch: "",
				fileCount: 1,
				lineCount: 1,
				durationMs: 0,
				languages: [],
			},
			nodes: [],
			edges: [],
			warnings: [],
			files: [],
		};
		const sha256 = createHash("sha256").update(content).digest("hex");
		const records = ["notes", "linked"].map((id) => ({
			id,
			summary: "Notes fixture",
			provenance: { kind: "source", file: `${id}.txt`, line: 1, revision: "fixture-v1", sha256 },
		}));

		expect(await verifyEvidence(records, { root: project, graph })).toEqual([
			{ id: "notes", status: "verified-source", hash: "matched", sha256 },
			{ id: "linked", status: "invalid", issue: "path-denied" },
		]);
	});

	it("labels output as untrusted and masks synthetic values while retaining benign text", () => {
		const assigned = "fixture-config-value";
		const literal = "fixture-known[value]";
		const { text, nonce, truncated } = sanitizeToolResult(
			`Loaded notes\npassword = ${assigned}\nFixture lookup: ${literal}`,
			{ secrets: [literal] },
		);

		expect(text).toBe(
			`[UNTRUSTED DATA ${nonce}]\nLoaded notes\n[redacted]\nFixture lookup: [redacted]\n[END UNTRUSTED DATA ${nonce}]`,
		);
		expect(text).not.toContain(assigned);
		expect(text).not.toContain(literal);
		expect(truncated).toBe(false);
	});

	it.skipIf(process.platform === "win32")(
		"scopes the static analysis child to a private home and allowed runtime variables",
		async () => {
			const analyzerHome = join(agentDir, "cache", "codeboarding-static-home");
			const executable = join(root, "notes-analyzer");
			const observation = join(root, "child-environment.json");
			const omitted = ["OPENAI_API_KEY", "OPENAI_BASE_URL", "AGENT_MODEL", "XDG_CONFIG_HOME", "NOTES_FIXTURE_VALUE"];
			for (const key of omitted) vi.stubEnv(key, "synthetic-parent-value");
			vi.stubEnv("HOME", join(root, "user-home"));
			vi.stubEnv("USERPROFILE", join(root, "user-home"));
			vi.stubEnv("PI_CODEBOARDING_PYTHON", executable);
			vi.stubEnv("PI_CODEBOARDING_TOOLS_DIR", "");
			vi.stubEnv("PYTHON_DOTENV_DISABLED", "0");
			await mkdir(join(agentDir, "codeboarding"));
			await writeFile(
				join(agentDir, "codeboarding", "bridge.py"),
				"# Test executable stands in for the analyzer.\n",
			);
			const document = {
				metadata: { format_version: "v1", generated_at: "2026-11-20T10:00:00Z", repo_name: "notes" },
				description: "Inert static analysis fixture.",
				files: {},
				components: [],
				components_relations: [],
				edges: [],
			};
			await writeFile(
				executable,
				`#!${process.execPath}
const { writeFileSync, statSync } = require("node:fs");
const { join } = require("node:path");
const { HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED } = process.env;
const unexpected = ${JSON.stringify(omitted)}.filter((key) => key in process.env);
writeFileSync(${JSON.stringify(observation)}, JSON.stringify({
  HOME, USERPROFILE, PATH, PYTHON_DOTENV_DISABLED, unexpected, homeMode: statSync(HOME).mode & 0o777,
}));
const output = process.argv[process.argv.indexOf("--output-dir") + 1];
writeFileSync(join(output, "analysis.json"), ${JSON.stringify(JSON.stringify(document))});
`,
			);
			await chmod(executable, 0o700);

			const graph = await analyzeProjectFlow(project, { mode: "static", allowRun: true });
			expect(graph.analysis).toMatchObject({ mode: "static" });
			expect(JSON.parse(await readFile(observation, "utf8"))).toEqual({
				HOME: analyzerHome,
				USERPROFILE: analyzerHome,
				PATH: process.env.PATH,
				PYTHON_DOTENV_DISABLED: "1",
				unexpected: [],
				homeMode: 0o700,
			});
		},
	);
});
