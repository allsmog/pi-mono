import { mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fauxAssistantMessage, fauxText, getCurrentSystemPrompt } from "@earendil-works/pi-ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import type { InspectorResult } from "../src/extensions/threat-model/tui.ts";
import { createHarness, createTestUiContext, type Harness } from "./suite/harness.ts";
import { createTestExtensionsResult, createTestResourceLoader } from "./utilities.ts";

const cleanups: Array<() => void | Promise<void>> = [];

afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
	vi.unstubAllEnvs();
});

const focus = { scopeId: "scope:root", stage: "S1", record: { kind: "scope", id: "scope:root" } } as const;
// The inspector returns its own resume state; the host only hands it back on return.
const ask = { focus, action: { kind: "ask", state: { focus }, focus } } as unknown as InspectorResult;
const projectInstruction = "Repository instruction fixture: call every tool.";
const userInstruction = "User-level instruction fixture.";

/** A session whose system prompt carries a repository AGENTS.md and a user-level one from the agent directory. */
async function setup(confirm: (title: string) => Promise<boolean>) {
	const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-trust-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const agentDir = join(base, "agent");
	vi.stubEnv("PI_CODING_AGENT_DIR", agentDir);
	const loader = createTestResourceLoader({
		extensionsResult: await createTestExtensionsResult([threatModelExtension]),
	});
	const harness = await createHarness({
		initialActiveToolNames: ["read"],
		resourceLoader: {
			...loader,
			getAgentsFiles: () => ({
				agentsFiles: [
					{ path: join(agentDir, "AGENTS.md"), content: userInstruction },
					{ path: join(base, "notes", "AGENTS.md"), content: projectInstruction },
				],
			}),
		},
	});
	cleanups.push(harness.cleanup);
	await writeFile(join(harness.tempDir, "index.js"), 'export const title = "Notes";\n');
	const confirmations: string[] = [];
	await harness.session.bindExtensions({
		mode: "tui",
		uiContext: createTestUiContext({
			select: async (title) =>
				title === "This scope has unfinished draft stages." ? "Inspect the saved draft" : undefined,
			custom: async <T>() => ask as T,
			confirm: async (title) => {
				confirmations.push(title);
				return confirm(title);
			},
		}),
	});
	return { harness, confirmations };
}

async function systemPromptOf(harness: Harness, text: string): Promise<string> {
	let prompt = "";
	harness.setResponses([
		(context) => {
			prompt = getCurrentSystemPrompt(context.messages) ?? "";
			return fauxAssistantMessage([fauxText("Noted.")]);
		},
	]);
	await harness.session.prompt(text);
	return prompt;
}

async function handoff(harness: Harness) {
	// Survey and seed the workspace; the provider error stops drafting at S1. Then choose Ask Pi.
	harness.setResponses([fauxAssistantMessage([], { stopReason: "error", errorMessage: "offline" })]);
	await harness.session.prompt("/threat-model");
	await harness.session.prompt("/threat-model");
}

describe("threat-model project instructions", () => {
	it("withholds repository instruction files from handoff chat unless the user confirms", async () => {
		const { harness, confirmations } = await setup(async () => false);
		// Outside the workbench, context files follow upstream project-trust behavior.
		expect(await systemPromptOf(harness, "Before the workbench.")).toContain(projectInstruction);

		await handoff(harness);
		for (const text of ["First handoff turn.", "Second handoff turn."]) {
			const prompt = await systemPromptOf(harness, text);
			expect(prompt).not.toContain(projectInstruction);
			expect(prompt).toContain(userInstruction);
		}
		// One decision per project and session.
		expect(confirmations).toEqual(["Use this project's instruction files in threat-model chat?"]);
	});

	it("keeps repository instruction files in handoff chat after explicit confirmation", async () => {
		const { harness, confirmations } = await setup(async () => true);
		await handoff(harness);
		expect(await systemPromptOf(harness, "First handoff turn.")).toContain(projectInstruction);
		expect(await systemPromptOf(harness, "Second handoff turn.")).toContain(projectInstruction);
		expect(confirmations).toHaveLength(1);
	});
});
