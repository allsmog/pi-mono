import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { ENV_AGENT_DIR } from "../src/config.ts";

const cliPath = resolve(__dirname, "../src/cli.ts");
// --import takes a module specifier, not a filesystem path.
const sourceResolverUrl = pathToFileURL(resolve(__dirname, "../src/experimental/source-resolver.ts")).href;
const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
	const root = realpathSync(mkdtempSync(join(tmpdir(), "pi-builtin-switches-")));
	tempDirs.push(root);
	const agentDir = join(root, "agent");
	const projectDir = join(root, "project");
	mkdirSync(agentDir, { recursive: true });
	mkdirSync(projectDir, { recursive: true });
	return new Promise((resolve, reject) => {
		execFile(
			process.execPath,
			["--import", sourceResolverUrl, cliPath, ...args],
			{
				cwd: projectDir,
				env: { ...process.env, [ENV_AGENT_DIR]: agentDir, PI_OFFLINE: "1" },
				timeout: 20_000,
			},
			(error, stdout, stderr) => {
				if (error && typeof error.code !== "number") reject(error);
				else resolve({ code: typeof error?.code === "number" ? error.code : 0, stdout, stderr });
			},
		);
	});
}

describe("built-in extension switches", () => {
	it("--no-data-flow and --no-threat-model keep those built-ins from loading", async () => {
		const enabled = await runCli(["--help"]);
		expect(enabled.code).toBe(0);
		expect(enabled.stdout).toMatch(/^\s+--flow\s/m);
		expect(enabled.stdout).toMatch(/^\s+--threat-model\s/m);

		const disabled = await runCli(["--no-data-flow", "--no-threat-model", "--help"]);
		expect(disabled.code).toBe(0);
		expect(disabled.stdout).not.toMatch(/^\s+--flow\s/m);
		expect(disabled.stdout).not.toMatch(/^\s+--threat-model\s/m);
		expect(disabled.stdout).toContain("--no-threat-model");
	}, 60_000);

	it("rejects --analysis-mode with --no-threat-model", async () => {
		const result = await runCli(["--analysis-mode", "--no-threat-model", "--help"]);
		expect(result.code).toBe(1);
		expect(result.stderr).toContain("--analysis-mode needs the built-in threat-model extension");
		expect(result.stdout).toBe("");
	}, 30_000);
});
