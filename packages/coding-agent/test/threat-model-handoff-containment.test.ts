import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fauxAssistantMessage, fauxText, fauxToolCall } from "@earendil-works/pi-ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ExtensionUIContext } from "../src/core/extensions/types.ts";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import type { InspectorResult } from "../src/extensions/threat-model/tui.ts";
import { createHarness, createTestUiContext, getMessageText, type Harness } from "./suite/harness.ts";

const cleanups: Array<() => void | Promise<void>> = [];

afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
	vi.unstubAllEnvs();
});

const focus = { scopeId: "scope:root", stage: "S1", record: { kind: "scope", id: "scope:root" } } as const;
// The inspector returns its own resume state; the host only hands it back on return.
const ask = { focus, action: { kind: "ask", state: { focus }, focus } } as unknown as InspectorResult;

/** Open the workbench, then choose Ask Pi so chat is limited to tm_* and read-only built-ins. */
async function startHandoff(uiOverrides: Partial<ExtensionUIContext> = {}) {
	const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-handoff-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const home = join(base, "home");
	const agentDir = join(base, "agent");
	await mkdir(join(home, ".aws"), { recursive: true });
	await mkdir(agentDir);
	await writeFile(join(home, ".aws", "credentials"), "[default]\naws_secret_access_key = home-credential-fixture\n");
	await writeFile(join(agentDir, "auth.json"), '{"faux":{"type":"api_key","key":"auth-json-fixture"}}\n');
	vi.stubEnv("HOME", home);
	vi.stubEnv("PI_CODING_AGENT_DIR", agentDir);

	const harness = await createHarness({
		extensionFactories: [threatModelExtension],
		initialActiveToolNames: ["read", "grep", "find", "ls"],
	});
	cleanups.push(harness.cleanup);
	const project = harness.tempDir;
	// A sibling of the project, so `../` reaches it.
	const outsideName = `${basename(project)}-outside.txt`;
	const outside = join(dirname(project), outsideName);
	await writeFile(outside, "outside-fixture-content\n");
	cleanups.push(() => rm(outside, { force: true }));
	await writeFile(join(project, "package.json"), JSON.stringify({ name: "notes", private: true }));
	await writeFile(join(project, "index.js"), 'export const title = "Notes";\nconst apiKey = "inline-key-fixture";\n');
	await writeFile(join(project, ".env"), "NOTES_TOKEN=dotenv-fixture-value\n");
	await symlink(outside, join(project, "linked.txt"));

	await harness.session.bindExtensions({
		mode: "tui",
		uiContext: createTestUiContext({
			select: async (title) =>
				title === "This scope has unfinished draft stages." ? "Inspect the saved draft" : undefined,
			custom: async <T>() => ask as T,
			...uiOverrides,
		}),
	});
	// Survey and seed the workspace; the provider error stops drafting at S1.
	harness.setResponses([fauxAssistantMessage([], { stopReason: "error", errorMessage: "offline" })]);
	await harness.session.prompt("/threat-model");
	await harness.session.prompt("/threat-model");
	return { harness, outside, outsideName, agentDir };
}

/** Make one assistant turn call each tool, then return each result's text in order. */
async function callTools(harness: Harness, calls: Array<[name: string, args: Parameters<typeof fauxToolCall>[1]]>) {
	const before = harness.session.messages.length;
	harness.setResponses([
		fauxAssistantMessage(
			calls.map(([name, args]) => fauxToolCall(name, args)),
			{ stopReason: "toolUse" },
		),
		fauxAssistantMessage([fauxText("Done.")]),
	]);
	await harness.session.prompt("Check the project files.");
	return harness.session.messages
		.slice(before)
		.filter((message) => message.role === "toolResult")
		.map((message) => ({ isError: message.isError, text: getMessageText(message) }));
}

describe("threat-model handoff containment", () => {
	it.skipIf(process.platform === "win32")(
		"keeps read-only tools inside the project and off secret paths during the handoff",
		async () => {
			const { harness, outsideName, agentDir } = await startHandoff();
			expect([...harness.session.getActiveToolNames()].filter((name) => !name.startsWith("tm_")).sort()).toEqual([
				"find",
				"grep",
				"ls",
				"read",
			]);

			const results = await callTools(harness, [
				["read", { path: "~/.aws/credentials" }],
				["read", { path: "/etc/passwd" }],
				["read", { path: `../${outsideName}` }],
				["read", { path: "linked.txt" }],
				["read", { path: join(agentDir, "auth.json") }],
				["read", { path: ".env" }],
				["ls", { path: "~" }],
				["grep", { pattern: "fixture", path: ".." }],
				["read", { path: "index.js" }],
			]);
			expect(results).toHaveLength(9);
			for (const result of results.slice(0, 8)) {
				expect(result.isError).toBe(true);
				expect(result.text).toMatch(/Threat-model chat (?:reads only existing paths|does not read secret-looking)/);
				expect(result.text).not.toMatch(/fixture|root:/);
			}
			expect(results[8].isError).toBe(false);
			expect(results[8].text).toContain('export const title = "Notes";');
			// Output from allowed files is redacted with the shared redactor.
			expect(results[8].text).not.toContain("inline-key-fixture");
		},
	);

	it.skipIf(process.platform === "win32")(
		"drops grep matches from secret-looking files inside the project",
		async () => {
			const { harness } = await startHandoff();
			const [grep] = await callTools(harness, [["grep", { pattern: "fixture" }]]);
			expect(grep.isError).toBe(false);
			expect(grep.text).not.toContain("dotenv-fixture-value");
			expect(grep.text).not.toContain(".env");
		},
	);

	it("leaves read-only tools unrestricted outside a handoff", async () => {
		const { harness, outside } = await startHandoff();
		// Returning to the workbench ends the handoff and restores the earlier tool set.
		await harness.session.bindExtensions({ mode: "tui", uiContext: createTestUiContext() });
		await harness.session.prompt("/threat-model");
		const [result] = await callTools(harness, [["read", { path: outside }]]);
		expect(result.isError).toBe(false);
		expect(result.text).toContain("outside-fixture-content");
	});
});
