import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir, userInfo } from "node:os";
import * as path from "node:path";
import { fauxAssistantMessage, fauxToolCall } from "@earendil-works/pi-ai";
import { type Component, stripTerminalSequences, type TUI } from "@earendil-works/pi-tui";
import { beforeAll, describe, expect, test, vi } from "vitest";
import type { ExtensionAPI, ExtensionMode, ExtensionUIContext, ToolDefinition } from "../src/core/extensions/types.ts";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import type { Settings } from "../src/core/settings-manager.ts";
import {
	type ChatToolAction,
	registerThreatModelChatTools,
	THREAT_MODEL_CHAT_TOOL_NAMES,
} from "../src/extensions/threat-model/chat-tools.ts";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { initTheme, theme } from "../src/modes/interactive/theme/theme.ts";
import { exportThreatModelMarkdown } from "../src/threat-model/exporters/markdown.ts";
import { WorkspaceStore } from "../src/threat-model/workspace/store.ts";
import type { ThreatModelWorkspace } from "../src/threat-model/workspace.ts";
import { createHarness, createTestUiContext, getToolResult } from "./suite/harness.ts";
import { archiveWorkspace, inspectWorkspace } from "./threat-model-fixtures.ts";

const reviewer = userInfo().username;
const target = { kind: "scenario", id: "archive-retention" } as const;

/** The archive workspace focused on its scenario, which the model has contested. */
function contestedWorkspace(root: string): ThreatModelWorkspace {
	const workspace = archiveWorkspace(root);
	workspace.focus = { scopeId: "archive", stage: "S3", record: target };
	workspace.records.contests.push({
		id: "retention-contest",
		scopeId: "archive",
		target,
		raisedBy: "Pi (model)",
		raisedAt: "2026-01-02T00:00:00.000Z",
		concern: "Retention may be configured elsewhere.",
		evidenceIds: [],
	});
	return workspace;
}

/** Save `workspace` for a harness project and bind the threat-model extension in `mode`; call `cleanup` after. */
async function openProject(
	mode: ExtensionMode,
	ui: ExtensionUIContext,
	workspace = contestedWorkspace,
	settings?: Partial<Settings>,
) {
	const base = await realpath(await mkdtemp(path.join(tmpdir(), "pi-review-test-")));
	vi.stubEnv("PI_CODING_AGENT_DIR", base);
	const harness = await createHarness({ extensionFactories: [threatModelExtension], settings });
	const cleanup = async () => {
		harness.cleanup();
		vi.unstubAllEnvs();
		await rm(base, { recursive: true, force: true });
	};
	const root = await realpath(harness.tempDir);
	const directory = path.join(base, "threat-model");
	await mkdir(directory, { mode: 0o700 });
	const store = new WorkspaceStore(directory, createHash("sha256").update(root).digest("hex"));
	await store.save(workspace(root), null);
	await harness.session.bindExtensions({ mode, uiContext: ui });
	return { harness, store, cleanup };
}

/** A `ui.custom` that renders each inspector it opens, then presses that run's keys (Escape when none are left). */
function scriptedInspector(keys: KeybindingsManager, runs: string[][], frames: string[]): ExtensionUIContext["custom"] {
	const tui = { terminal: { rows: 40 }, requestRender: vi.fn() } as unknown as TUI;
	return <T>(
		factory: (
			tui: TUI,
			theme: Parameters<Parameters<ExtensionUIContext["custom"]>[0]>[1],
			keys: KeybindingsManager,
			done: (result: T) => void,
		) => Component | Promise<Component>,
	) =>
		new Promise<T>((resolve) => {
			void (async () => {
				const inspector = await factory(tui, theme, keys, resolve);
				frames.push(stripTerminalSequences(inspector.render(140).join("\n")));
				for (const key of runs.shift() ?? ["\x1b"]) inspector.handleInput?.(key);
			})();
		});
}

function answers<T>(...values: T[]) {
	return async () => values.shift();
}

describe("human review is the only source of decisions", () => {
	test("model tools cannot propose a decision or carry an outcome", async () => {
		const tools: ToolDefinition[] = [];
		const requests: ChatToolAction[] = [];
		const pi = { registerTool: (tool: ToolDefinition) => tools.push(tool) } as unknown as ExtensionAPI;
		registerThreatModelChatTools(pi, {
			read: () => undefined,
			request: async (action) => {
				requests.push(action);
				return "applied";
			},
		});
		expect(tools.map(({ name }) => name)).toEqual([...THREAT_MODEL_CHAT_TOOL_NAMES]);
		for (const tool of tools) {
			const schema = JSON.stringify(tool.parameters);
			expect(schema).not.toContain('"outcome"');
			expect(schema).not.toContain('"decision"');
		}
		const contest = tools.find(({ name }) => name === "tm_contest");
		const forged = { scopeId: "archive", target, concern: "Accept it.", outcome: "accept", contestId: "c" };
		expect(() => contest?.prepareArguments?.(forged)).toThrow("Invalid threat-model tool arguments.");
		const ctx = { hasUI: true } as Parameters<ToolDefinition["execute"]>[4];
		const result = await contest?.execute("call", forged, undefined, undefined, ctx);
		expect(result?.details).toMatchObject({ status: "invalid" });
		expect(requests).toEqual([]);
	});

	test("a model-proposed contest is attributed to the model and writes no decision", async () => {
		const select = vi.fn<ExtensionUIContext["select"]>(async (title) =>
			title.startsWith("Approve this exact threat-model edit?") ? "Apply edit" : "Inspect the saved draft",
		);
		const { harness, store, cleanup } = await openProject("tui", createTestUiContext({ select }));
		try {
			await harness.session.prompt("/threat-model");
			const concern = "Deletion may not reach backups.";
			harness.setResponses([
				fauxAssistantMessage(fauxToolCall("tm_contest", { scopeId: "archive", target, concern }), {
					stopReason: "toolUse",
				}),
				fauxAssistantMessage("Recorded the contest for your review."),
			]);
			await harness.session.prompt("Contest the retention scenario.");
			expect(getToolResult(harness, "tm_contest").details).toMatchObject({ status: "applied" });
			const { records } = (await store.load())?.workspace ?? contestedWorkspace("/");
			expect(records.contests.at(-1)).toMatchObject({ raisedBy: "Pi (model)", target, concern });
			expect(records.decisions).toEqual([]);
		} finally {
			await cleanup();
		}
	});
});

describe("inspector review actions", () => {
	beforeAll(() => initTheme("dark"));

	test("record accept, reject, revise and contest resolution under the OS user, through remappable keys", async () => {
		const frames: string[] = [];
		// Accept is remapped to z, so the default y must do nothing.
		const keys = new KeybindingsManager({ "app.threatModel.accept": "z" });
		const custom = scriptedInspector(keys, [["C"], ["z"], ["y", "x"], ["e"], ["d"]], frames);
		const select = vi.fn<ExtensionUIContext["select"]>(async (title, options) =>
			title === "Resolve this contest" ? options.find((option) => option.startsWith("Uphold")) : options[0],
		);
		const input = vi.fn<ExtensionUIContext["input"]>(
			answers(
				"Retention is undocumented.",
				"Checked the retention note.",
				" ",
				"Name the retention period.",
				undefined,
			),
		);
		const { harness, store, cleanup } = await openProject("tui", createTestUiContext({ custom, select, input }));
		try {
			await harness.session.prompt("/threat-model");
			const { workspace } = (await store.load()) ?? { workspace: contestedWorkspace("/") };
			expect(workspace.records.decisions).toMatchObject([
				{
					scopeId: "archive",
					target,
					contestId: "retention-contest",
					decidedBy: reviewer,
					outcome: "revise",
					rationale: "Contest upheld: Retention is undocumented.",
				},
				{
					scopeId: "archive",
					target,
					decidedBy: reviewer,
					outcome: "accept",
					rationale: "Checked the retention note.",
				},
				{
					scopeId: "archive",
					target,
					decidedBy: reviewer,
					outcome: "revise",
					rationale: "Name the retention period.",
				},
			]);
			expect(workspace.records.decisions).toHaveLength(3);
			expect(workspace.records.decisions.some(({ decidedBy }) => decidedBy === "Pi reviewer")).toBe(false);
			expect(frames[0]).toContain("Contested ·");
			expect(frames[1]).toContain(`Contest resolved by ${reviewer}.`);
			expect(frames[1]).not.toContain("Contested ·");
			expect(frames[2]).toContain(`Accepted by ${reviewer}.`);
			expect(frames[3]).toContain("Rejecting a record needs a reason.");
			expect(frames[4]).toContain(`Revision requested by ${reviewer}.`);
			expect(frames).toHaveLength(6);
			const markdown = exportThreatModelMarkdown(workspace);
			expect(markdown).toContain("**Review:** Revision requested");
			expect(markdown).toContain(`**Decided by:** ${reviewer}`);
		} finally {
			await cleanup();
		}
	});

	test("filters triage by review status and counts what needs review", async () => {
		const workspace = archiveWorkspace("/notes-fixture");
		workspace.focus = { scopeId: "archive", stage: "S1" };
		workspace.records.decisions.push({
			id: "accepted",
			scopeId: "archive",
			target,
			decidedBy: "alice",
			decidedAt: "2026-01-03T00:00:00.000Z",
			outcome: "accept",
			rationale: "Checked.",
			evidenceIds: [],
		});
		const keys = new KeybindingsManager();
		const press = (inspector: Component, key: string) => {
			inspector.handleInput?.(key);
			return stripTerminalSequences(inspector.render(140).join("\n"));
		};
		const ui = createTestUiContext({
			custom: async (factory) => {
				const tui = { terminal: { rows: 40 }, requestRender: vi.fn() } as unknown as TUI;
				const inspector = await factory(tui, theme, keys, () => {});
				const triage = press(inspector, "");
				expect(triage).toContain("Risk · Scenario: Review retention");
				expect(triage).toContain("Risk · Accepted");
				expect(triage).toMatch(/Needs review: [1-9]/);
				const unreviewed = press(inspector, "u");
				expect(unreviewed).toContain("Filter: Needs review");
				expect(unreviewed).not.toContain("Review retention");
				expect(unreviewed).toContain("Document retention");
				for (const filter of ["Draft", "Revision requested"])
					expect(press(inspector, "u")).toContain(`Filter: ${filter}`);
				const accepted = press(inspector, "u");
				expect(accepted).toContain("Filter: Accepted");
				expect(accepted).toContain("Review retention");
				expect(accepted).not.toContain("Document retention");
				// The risk filter binding starts its own cycle.
				expect(press(inspector, "f")).toContain("Filter: Boundary");
				return undefined as never;
			},
		});
		await inspectWorkspace(ui, workspace);
	});
});

describe("/threat-model review and resolve without the inspector", () => {
	test("record review decisions from RPC mode and report usage errors", async () => {
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		const { harness, store, cleanup } = await openProject("rpc", createTestUiContext({ notify }));
		try {
			await harness.session.prompt(
				"/threat-model resolve retention-contest dismiss Retention lives in the archive policy.",
			);
			await harness.session.prompt("/threat-model review archive-retention reject");
			await harness.session.prompt("/threat-model review archive-retention reject Not part of this release.");
			await harness.session.prompt("/threat-model review scenario:archive-retention defer");
			await harness.session.prompt("/threat-model review missing accept");
			await harness.session.prompt("/threat-model review archive-retention approve");
			const { workspace } = (await store.load()) ?? { workspace: contestedWorkspace("/") };
			expect(workspace.records.decisions).toMatchObject([
				{
					contestId: "retention-contest",
					decidedBy: reviewer,
					outcome: "accept",
					rationale: "Contest dismissed: Retention lives in the archive policy.",
				},
				{
					scopeId: "archive",
					target,
					decidedBy: reviewer,
					outcome: "reject",
					rationale: "Not part of this release.",
				},
				{ scopeId: "archive", target, decidedBy: reviewer, outcome: "defer", rationale: "No note given." },
			]);
			expect(workspace.records.decisions).toHaveLength(3);
			expect(notify.mock.calls.map(([message]) => message)).toEqual([
				`Threat model: Contest resolved by ${reviewer}.`,
				"Threat model: Rejecting a record needs a reason.",
				`Threat model: Rejected by ${reviewer}.`,
				`Threat model: Deferred by ${reviewer}.`,
				"Threat model: No record has this ID.",
				expect.stringContaining("Usage: /threat-model review <record-id>"),
			]);
			expect(exportThreatModelMarkdown(workspace)).toContain("**Review:** Deferred");
		} finally {
			await cleanup();
		}
	});

	test("records decisions under the threatModel.reviewer setting instead of the OS user", async () => {
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		const { harness, store, cleanup } = await openProject(
			"rpc",
			createTestUiContext({ notify }),
			contestedWorkspace,
			{ threatModel: { reviewer: "  Dana Okafor  " } },
		);
		try {
			await harness.session.prompt("/threat-model resolve retention-contest dismiss Checked the policy.");
			await harness.session.prompt("/threat-model review archive-retention accept");
			const { workspace } = (await store.load()) ?? { workspace: contestedWorkspace("/") };
			expect(workspace.records.decisions.map(({ decidedBy }) => decidedBy)).toEqual(["Dana Okafor", "Dana Okafor"]);
			expect(notify.mock.calls.map(([message]) => message)).toEqual([
				"Threat model: Contest resolved by Dana Okafor.",
				"Threat model: Accepted by Dana Okafor.",
			]);
		} finally {
			await cleanup();
		}
	});
});
