import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DefaultResourceLoader } from "../src/core/resource-loader.ts";
import { SettingsManager } from "../src/core/settings-manager.ts";

describe("DefaultResourceLoader analysis mode", () => {
	let tempDir: string;
	let agentDir: string;
	let cwd: string;

	beforeEach(() => {
		tempDir = join(tmpdir(), `analysis-mode-test-${Date.now()}-${Math.random().toString(36).slice(2)}`);
		agentDir = join(tempDir, "agent");
		cwd = join(tempDir, "project");
		mkdirSync(agentDir, { recursive: true });
		mkdirSync(cwd, { recursive: true });
	});

	afterEach(() => {
		rmSync(tempDir, { recursive: true, force: true });
	});

	it("loads only the host-selected built-in, even after reload", async () => {
		const settingsManager = SettingsManager.inMemory({ packages: ["npm:unused-analysis-fixture"] });
		const resolveProjectTrust = vi.fn(async () => true);
		const threatModel = vi.fn();
		const mcp = vi.fn();
		const inline = vi.fn();
		writeFileSync(join(cwd, "AGENTS.md"), "Project instructions");
		writeFileSync(join(agentDir, "AGENTS.md"), "User instructions");
		writeFileSync(join(agentDir, "SYSTEM.md"), "User system prompt");
		const loader = new DefaultResourceLoader({
			cwd,
			agentDir,
			settingsManager,
			analysisMode: true,
			extensionFactories: [
				{ builtin: true, name: "threat-model", factory: threatModel },
				{ builtin: true, name: "mcp", factory: mcp },
				inline,
			],
			additionalExtensionPaths: ["builtin:mcp", "missing-extension.ts"],
			additionalSkillPaths: ["missing-skill"],
		});
		await loader.reload({ resolveProjectTrust });
		await loader.reload({ resolveProjectTrust });

		expect(settingsManager.isProjectTrusted()).toBe(false);
		expect(resolveProjectTrust).not.toHaveBeenCalled();
		expect(threatModel).toHaveBeenCalledTimes(2);
		expect(mcp).not.toHaveBeenCalled();
		expect(inline).not.toHaveBeenCalled();
		expect(loader.getExtensions().extensions.map((extension) => extension.path)).toEqual(["builtin:threat-model"]);
		expect(loader.getExtensions().errors).toEqual([]);
		expect(loader.getExtensions().warnings ?? []).toEqual([]);
		expect(loader.getAgentsFiles().agentsFiles).toEqual([]);
		expect(loader.getSkills()).toEqual({ skills: [], diagnostics: [] });
		expect(loader.getSystemPrompt()).toBeUndefined();
	});

	it("rejects analysis mode when the threat-model built-in is disabled", () => {
		const options = {
			cwd,
			agentDir,
			analysisMode: true,
			extensionFactories: [{ builtin: true as const, name: "threat-model", factory: vi.fn() }],
		};
		expect(() => new DefaultResourceLoader({ ...options, disabledBuiltinExtensions: ["threat-model"] })).toThrow(
			"Analysis mode needs the built-in threat-model extension, but it is disabled.",
		);
		expect(() => new DefaultResourceLoader({ ...options, disabledBuiltinExtensions: ["mcp"] })).not.toThrow();
	});

	it("loads the threat-model built-in even when user settings disable it", async () => {
		writeFileSync(join(agentDir, "settings.json"), JSON.stringify({ extensions: ["-builtin:threat-model"] }));
		const threatModel = vi.fn();
		const loader = new DefaultResourceLoader({
			cwd,
			agentDir,
			analysisMode: true,
			extensionFactories: [{ builtin: true, name: "threat-model", factory: threatModel }],
		});
		await loader.reload();

		expect(loader.getExtensions().extensions.map((extension) => extension.path)).toEqual(["builtin:threat-model"]);
		expect(threatModel).toHaveBeenCalledOnce();
	});
});
