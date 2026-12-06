import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import * as path from "node:path";
import type { StreamFn } from "@earendil-works/pi-agent-core";
import { createAssistantMessageEventStream, fauxAssistantMessage, fauxToolCall } from "@earendil-works/pi-ai";
import { registerFauxProvider } from "@earendil-works/pi-ai/compat";
import { compileMermaidDfd, type ThreatModelWorkspace, WorkspaceStore } from "@earendil-works/pi-threat-model";
import {
	type AutocompleteProvider,
	CombinedAutocompleteProvider,
	stripTerminalSequences,
	visibleWidth,
} from "@earendil-works/pi-tui";
import { beforeAll, describe, expect, test, vi } from "vitest";
import { type Component, Container, type Focusable, type OverlayHandle, type TUI } from "../../tui/src/tui.ts";
import { TuiMainScreen } from "../../tui/src/tui-main-screen.ts";
import { VirtualTerminal } from "../../tui/test/virtual-terminal.ts";
import { generateBranchSummary } from "../src/core/compaction/branch-summarization.ts";
import { generateSummary } from "../src/core/compaction/compaction.ts";
import { emitSessionShutdownEvent } from "../src/core/extensions/runner.ts";
import type {
	AutocompleteProviderFactory,
	ExtensionDisplayStream,
	ExtensionUIContext,
} from "../src/core/extensions/types.ts";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import { SessionManager, sessionEntryToContextMessages } from "../src/core/session-manager.ts";
import type { QuietStartup } from "../src/core/settings-manager.ts";
import type { SourceInfo } from "../src/core/source-info.ts";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { buildStageCardMessage, createThreatModelStageDisplay } from "../src/extensions/threat-model/stream-ui.ts";
import { inspectThreatModel } from "../src/extensions/threat-model/tui.ts";
import { CustomEditor } from "../src/modes/interactive/components/custom-editor.ts";
import { formatKeyText } from "../src/modes/interactive/components/keybinding-hints.ts";
import { renderThemedMermaid } from "../src/modes/interactive/components/mermaid.ts";
import type { AuthSelectorProvider } from "../src/modes/interactive/components/oauth-selector.ts";
import type { TreeSelectorComponent } from "../src/modes/interactive/components/tree-selector.ts";
import { InteractiveMode } from "../src/modes/interactive/interactive-mode.ts";
import { getEditorTheme, initTheme, type Theme, theme } from "../src/modes/interactive/theme/theme.ts";
import { createHarness, createTestUiContext, getToolResult } from "./suite/harness.ts";
import { userMsg } from "./utilities.ts";

function renderLastLine(container: Container, width = 120): string {
	const last = container.children[container.children.length - 1];
	if (!last) return "";
	return last.render(width).join("\n");
}

function renderAll(container: Container, width = 120): string {
	return container.children.flatMap((child) => child.render(width)).join("\n");
}

class TestFocusableComponent implements Component, Focusable {
	focused = false;
	inputs: string[] = [];
	private readonly label: string;
	private text = "";

	constructor(label: string) {
		this.label = label;
	}

	handleInput(data: string): void {
		this.inputs.push(data);
	}

	getText(): string {
		return this.text;
	}

	setText(text: string): void {
		this.text = text;
	}

	render(): string[] {
		return [this.label];
	}

	invalidate(): void {}
}

async function flushTui(tui: TUI, terminal: VirtualTerminal): Promise<void> {
	tui.requestRender(true);
	await Promise.resolve();
	await terminal.waitForRender();
}

function normalizeRenderedOutput(container: Container, width = 220): string {
	return renderAll(container, width)
		.replace(/\u001b\[[0-9;]*m/g, "")
		.replace(/\\/g, "/")
		.split("\n")
		.map((line) => line.replace(/\s+$/g, ""))
		.join("\n")
		.trim();
}

/** Open a display stream that the interactive host must provide. */
function openStream(ui: ExtensionUIContext, options: { label: string; signal?: AbortSignal }): ExtensionDisplayStream {
	const stream = ui.openDisplayStream?.(options);
	if (!stream) throw new Error(`Display stream "${options.label}" was not opened`);
	return stream;
}

describe("InteractiveMode display streams", () => {
	beforeAll(() => initTheme("dark"));

	function fixture() {
		const proto = InteractiveMode.prototype;
		const context = {
			isInitialized: true,
			chatContainer: new Container(),
			outputPad: 1,
			ui: { requestRender: vi.fn() },
			settingsManager: { getCodeBlockIndent: () => "  " },
			getMarkdownThemeWithSettings: Reflect.get(proto, "getMarkdownThemeWithSettings"),
			openExtensionDisplayStream: Reflect.get(proto, "openExtensionDisplayStream"),
			sessionManager: { buildContextEntries: () => [] },
			renderSessionEntries: vi.fn(),
		};
		const createUI: (this: typeof context) => ExtensionUIContext = Reflect.get(proto, "createExtensionUIContext");
		const rebuild: (this: typeof context) => void = Reflect.get(proto, "rebuildChatFromMessages");
		return { context, ui: createUI.call(context), rebuild: () => rebuild.call(context) };
	}

	test("renders all Markdown chunks and resolved tools in place, then freezes on finish", () => {
		const { ui, context } = fixture();
		const { chatContainer } = context;
		chatContainer.addChild(new TestFocusableComponent("BEFORE"));
		const stream = openStream(ui, { label: "Display" });
		stream.appendText("# Exact hea");
		stream.appendText("ding\n\n```text\n  FIRST_LINE\n  SECOND_LINE\n```\n\n");
		stream.appendText(Array.from({ length: 100 }, (_, i) => `long stream marker ${i}\n\n`).join(""));
		const row = stream.startTool("DISPLAY_TOOL");
		expect(normalizeRenderedOutput(chatContainer)).toContain("DISPLAY_TOOL");
		const unfinished = stream.startTool("UNFINISHED_TOOL");
		stream.appendText("**AFTER_TOOL**");
		const compact = stream.startTool("COMPACT_TOOL");
		compact.finish({ summary: "one-line result", ok: true });
		row.finish({ summary: "summary one\nsummary two", ok: false });
		row.finish({ summary: "DUPLICATE", ok: true });
		chatContainer.addChild(new TestFocusableComponent("AFTER"));
		stream.finish();
		stream.appendText("LATE");
		unfinished.finish({ summary: "LATE", ok: true });
		stream.startTool("LATE").finish({ summary: "LATE", ok: true });

		const output = normalizeRenderedOutput(chatContainer);
		const markers = [
			"BEFORE",
			"Display",
			"Exact heading",
			"FIRST_LINE",
			"SECOND_LINE",
			"long stream marker 0",
			"long stream marker 99",
			"DISPLAY_TOOL",
			"summary one",
			"summary two",
			"UNFINISHED_TOOL",
			"AFTER_TOOL",
		];
		let offset = 0;
		for (const marker of markers) {
			const index = output.indexOf(marker, offset);
			expect(index, marker).toBeGreaterThanOrEqual(offset);
			offset = index + marker.length;
		}
		expect(output).toMatch(/^\s*DISPLAY_TOOL\n[ \t]*summary one\n[ \t]*summary two$/m);
		expect(output).toMatch(/^\s*COMPACT_TOOL — one-line result$/m);
		expect(output).toMatch(/AFTER_TOOL[\s\S]*\nAFTER$/);
		expect(output).not.toMatch(/LATE|DUPLICATE|\*\*AFTER_TOOL/);
		stream.dispose();
		stream.dispose();
		expect(normalizeRenderedOutput(chatContainer)).toBe("BEFORE\nAFTER");
	});

	test("drops aborted and finished blocks on rebuild, and re-attaches open ones so later updates stay visible", () => {
		const { ui, context, rebuild } = fixture();
		const controller = new AbortController();
		const stream = openStream(ui, { label: "Abort", signal: controller.signal });
		stream.appendText("output");
		stream.finish();
		const finished = openStream(ui, { label: "Finished" });
		finished.appendText("FINISHED_OUTPUT");
		finished.finish();
		const active = openStream(ui, { label: "Rebuild" });
		const tool = active.startTool("Pending");
		controller.abort();
		expect(ui.openDisplayStream?.({ label: "Already aborted", signal: controller.signal })).toBeUndefined();
		expect(normalizeRenderedOutput(context.chatContainer)).toContain("Rebuild");
		expect(normalizeRenderedOutput(context.chatContainer)).not.toContain("Abort");
		context.renderSessionEntries.mockImplementation(() => {
			context.chatContainer.addChild(new TestFocusableComponent("SESSION_ENTRY"));
		});
		rebuild();
		tool.finish({ summary: "LATE_TOOL_RESULT", ok: true });
		active.appendText("LATE_TEXT");
		active.finish();
		const output = normalizeRenderedOutput(context.chatContainer);
		expect(output).toMatch(/^SESSION_ENTRY\n[\s\S]*Rebuild[\s\S]*Pending — LATE_TOOL_RESULT[\s\S]*LATE_TEXT$/);
		expect(output).not.toMatch(/Abort|FINISHED_OUTPUT/);
		rebuild();
		expect(normalizeRenderedOutput(context.chatContainer)).toBe("SESSION_ENTRY");
		openStream(ui, { label: "New block" }).finish();
		expect(normalizeRenderedOutput(context.chatContainer)).toMatch(/^SESSION_ENTRY\n\n\s*New block$/);
	});

	test("a block disposed while the chat is rebuilt is not re-attached", () => {
		const { ui, context, rebuild } = fixture();
		const stream = openStream(ui, { label: "Disposed during rebuild" });
		context.renderSessionEntries.mockImplementation(() => stream.dispose());
		rebuild();
		stream.appendText("LATE");
		expect(context.chatContainer.children).toHaveLength(0);
	});

	test.each([
		{
			label: "unseen usage",
			metrics: { turns: 1, toolCalls: 1, retries: 0, cacheRequested: "none" },
			segments: ["1 turns · 1 calls · 0 retries", "cache request none", "usage unseen"],
		},
		{
			label: "simulated usage",
			metrics: {
				turns: 2,
				toolCalls: 3,
				retries: 1,
				cacheRequested: "short",
				usage: { source: "faux", turns: 2, totalTokens: 1_200 },
			},
			segments: [
				"2 turns · 3 calls · 1 retries",
				"cache request short",
				"simulated 1,200 tokens (2/2 turns)",
				"cache read unseen, write unseen",
			],
		},
		{
			label: "adapter usage",
			metrics: {
				turns: 3,
				toolCalls: 4,
				retries: 0,
				cacheRequested: "short",
				usage: { source: "provider", turns: 2, totalTokens: 2_500, cacheRead: 0, cacheWrite: 600 },
			},
			segments: [
				"3 turns · 4 calls · 0 retries",
				"cache request short",
				"adapter 2,500 tokens (2/3 turns)",
				"cache read 0, write 600",
			],
		},
	] as const)("renders $label as an ephemeral threat-model stage activity row", ({ metrics, segments }) => {
		const { ui, context, rebuild } = fixture();
		const activity = createThreatModelStageDisplay(ui, "S2")!;
		const event = { kind: "stage-metrics", stage: "S2", metrics } as const;
		activity.onProgress({ kind: "text-delta", stage: "S2", delta: "Reviewing notebook flows" });
		activity.onProgress({ ...event, stage: "S1" });
		expect(normalizeRenderedOutput(context.chatContainer)).not.toContain("stage activity");
		activity.onProgress(event);
		activity.finish();
		const rendered = normalizeRenderedOutput(context.chatContainer);
		expect(rendered).toContain(`Reviewing notebook flows\n stage activity — ${segments.join(" · ")}`);
		activity.onProgress(event);
		expect(normalizeRenderedOutput(context.chatContainer)).toBe(rendered);
		rebuild();
		expect(normalizeRenderedOutput(context.chatContainer)).toBe("");
	});

	test.each(["successful", "rejected"] as const)(
		"clears shutdown-created blocks during a %s direct reload",
		async (outcome) => {
			const { ui, context } = fixture();
			const output = () => normalizeRenderedOutput(context.chatContainer);
			const openedDuringShutdown = vi.fn();
			const startedAfterReload = vi.fn();
			const harness = await createHarness({
				withConfiguredAuth: false,
				extensionFactories: [
					(pi) => {
						pi.on("session_shutdown", (_event, ctx) => {
							const stream = ctx.ui.openDisplayStream?.({ label: "Shutdown block" });
							stream?.appendText("Shutdown output");
							stream?.finish();
							openedDuringShutdown(output());
						});
						pi.on("session_start", (event, ctx) => {
							if (event.reason !== "reload") return;
							ctx.ui.openDisplayStream?.({ label: "Replacement block" })?.finish();
							startedAfterReload();
						});
					},
				],
			});
			const atResourceReload = Promise.withResolvers<string>();
			const releaseReload = Promise.withResolvers<void>();
			const failure = new Error("Fixture resource reload failed");
			vi.spyOn(harness.session.resourceLoader, "reload").mockImplementation(async () => {
				atResourceReload.resolve(output());
				await releaseReload.promise;
				if (outcome === "rejected") throw failure;
			});
			try {
				await harness.session.bindExtensions({ uiContext: ui, mode: "tui" });
				const oldUI = harness.session.extensionRunner.getUIContext();
				openStream(oldUI, { label: "Original block" }).finish();
				const reload = harness.session.reload();
				const result = reload.then(
					() => undefined,
					(error: unknown) => error,
				);
				try {
					const pendingOutput = await Promise.race([atResourceReload.promise, result]);
					expect(openedDuringShutdown).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("Shutdown output"));
					expect(pendingOutput).toBe("");
					expect(oldUI.openDisplayStream?.({ label: "Stale block" })).toBeUndefined();
				} finally {
					releaseReload.resolve();
					await result;
				}
				if (outcome === "rejected") {
					expect(await result).toBe(failure);
					expect(startedAfterReload).not.toHaveBeenCalled();
					expect(output()).toBe("");
				} else {
					expect(await result).toBeUndefined();
					expect(startedAfterReload).toHaveBeenCalledOnce();
					expect(output()).toBe("Replacement block");
				}
			} finally {
				harness.cleanup();
			}
		},
	);

	test.each([
		{ outcome: "successful", status: "Navigated to selected point", cancel: false },
		{ outcome: "cancelled", status: "Navigation cancelled", cancel: true },
	])("preserves the right display block after $outcome /tree navigation", async ({ cancel, status }) => {
		const { ui, context } = fixture();
		const output = () => normalizeRenderedOutput(context.chatContainer);
		const destinationReached = vi.fn();
		const harness = await createHarness({
			withConfiguredAuth: false,
			settings: { branchSummary: { skipPrompt: true } },
			extensionFactories: [
				(pi) => {
					pi.on("session_before_tree", () => (cancel ? { cancel: true } : undefined));
					pi.on("session_tree", (event, ctx) => {
						destinationReached(event.newLeafId, output());
						ctx.ui.openDisplayStream?.({ label: "Destination block" })?.finish();
					});
				},
			],
		});
		const proto = InteractiveMode.prototype;
		const showStatus = vi.fn<(message: string) => void>();
		const showError = vi.fn();
		const selector = vi.fn<(component: TreeSelectorComponent) => void>();
		const editor = new TestFocusableComponent("Editor");
		const host = Object.assign(context, {
			session: harness.session,
			sessionManager: harness.sessionManager,
			settingsManager: harness.settingsManager,
			ui: { ...context.ui, terminal: { rows: 24 } },
			createExtensionUIContext: () => ui,
			setupAutocompleteProvider: vi.fn(),
			setupExtensionShortcuts: vi.fn(),
			showLoadedResources: vi.fn(),
			showStartupNoticesIfNeeded: vi.fn(),
			showExtensionError: vi.fn(),
			renderInitialMessages: vi.fn(),
			showSelector: (create: (done: () => void) => { component: TreeSelectorComponent }) => {
				selector(create(() => {}).component);
			},
			defaultEditor: editor,
			editor,
			showStatus,
			showError,
			flushCompactionQueue: vi.fn(),
		});
		const bind: (this: typeof host) => Promise<void> = Reflect.get(proto, "bindCurrentSessionExtensions");
		const showTree: (this: typeof host, initiallySelected: string) => void = Reflect.get(proto, "showTreeSelector");
		try {
			const root = harness.sessionManager.appendMessage(userMsg("First message"));
			const target = harness.sessionManager.appendMessage(userMsg("Destination draft"));
			const oldLeaf = harness.sessionManager.appendMessage(userMsg("Current message"));
			await bind.call(host);
			openStream(harness.session.extensionRunner.getUIContext(), { label: "Original block" }).finish();
			showTree.call(host, target);
			expect(selector).toHaveBeenCalledOnce();
			selector.mock.calls[0][0].handleInput("\r");
			await vi.waitFor(() => expect(showStatus).toHaveBeenCalledExactlyOnceWith(status));
			expect(showError).not.toHaveBeenCalled();
			expect(host.showExtensionError).not.toHaveBeenCalled();
			if (cancel) {
				expect(harness.sessionManager.getLeafId()).toBe(oldLeaf);
				expect(host.renderInitialMessages).not.toHaveBeenCalled();
				expect(destinationReached).not.toHaveBeenCalled();
				expect(output()).toBe("Original block");
			} else {
				expect(harness.sessionManager.getLeafId()).toBe(root);
				expect(host.renderInitialMessages).toHaveBeenCalledOnce();
				expect(destinationReached).toHaveBeenCalledExactlyOnceWith(root, "");
				expect(output()).toBe("Destination block");
				expect(editor.getText()).toBe("Destination draft");
			}
		} finally {
			harness.cleanup();
		}
	});
});

type ExtensionFixture = {
	path: string;
	sourceInfo?: SourceInfo;
};

describe("InteractiveMode.showStatus", () => {
	beforeAll(() => {
		// showStatus uses the global theme instance
		initTheme("dark");
	});

	test("coalesces immediately-sequential status messages", () => {
		const fakeThis: any = {
			chatContainer: new Container(),
			ui: { requestRender: vi.fn() },
			lastStatusSpacer: undefined,
			lastStatusText: undefined,
		};

		(InteractiveMode as any).prototype.showStatus.call(fakeThis, "STATUS_ONE");
		expect(fakeThis.chatContainer.children).toHaveLength(2);
		expect(renderLastLine(fakeThis.chatContainer)).toContain("STATUS_ONE");

		(InteractiveMode as any).prototype.showStatus.call(fakeThis, "STATUS_TWO");
		// second status updates the previous line instead of appending
		expect(fakeThis.chatContainer.children).toHaveLength(2);
		expect(renderLastLine(fakeThis.chatContainer)).toContain("STATUS_TWO");
		expect(renderLastLine(fakeThis.chatContainer)).not.toContain("STATUS_ONE");
	});

	test("appends a new status line if something else was added in between", () => {
		const fakeThis: any = {
			chatContainer: new Container(),
			ui: { requestRender: vi.fn() },
			lastStatusSpacer: undefined,
			lastStatusText: undefined,
		};

		(InteractiveMode as any).prototype.showStatus.call(fakeThis, "STATUS_ONE");
		expect(fakeThis.chatContainer.children).toHaveLength(2);

		// Something else gets added to the chat in between status updates
		fakeThis.chatContainer.addChild({ render: () => ["OTHER"], invalidate: () => {} });
		expect(fakeThis.chatContainer.children).toHaveLength(3);

		(InteractiveMode as any).prototype.showStatus.call(fakeThis, "STATUS_TWO");
		// adds spacer + text
		expect(fakeThis.chatContainer.children).toHaveLength(5);
		expect(renderLastLine(fakeThis.chatContainer)).toContain("STATUS_TWO");
	});
});

describe("InteractiveMode.showManagedToolStatus", () => {
	beforeAll(() => initTheme("dark"));

	test("renders tool updates as one contiguous group", () => {
		const fakeThis: any = {
			chatContainer: new Container(),
			ui: { requestRender: vi.fn() },
			managedToolStatusStarted: false,
			lastStatusSpacer: undefined,
			lastStatusText: undefined,
		};
		const showManagedToolStatus = (InteractiveMode as any).prototype.showManagedToolStatus;

		showManagedToolStatus.call(fakeThis, { type: "info", message: "fd downloading" });
		showManagedToolStatus.call(fakeThis, { type: "info", message: "rg downloading" });
		showManagedToolStatus.call(fakeThis, { type: "warning", message: "rg failed" });

		expect(fakeThis.chatContainer.children).toHaveLength(4);
		expect(normalizeRenderedOutput(fakeThis.chatContainer)).toBe(
			"fd downloading\n rg downloading\n Warning: rg failed",
		);
	});
});

describe("InteractiveMode.setToolsExpanded", () => {
	test("applies expansion state to the active header and chat entries", () => {
		const header = { setExpanded: vi.fn() };
		const loadedResourcesChild = { setExpanded: vi.fn() };
		const chatChild = { setExpanded: vi.fn() };
		const fakeThis: any = {
			toolOutputExpanded: false,
			customHeader: undefined,
			builtInHeader: header,
			loadedResourcesContainer: { children: [loadedResourcesChild] },
			chatContainer: { children: [chatChild] },
			pendingMessagesContainer: { children: [] },
			ui: { requestRender: vi.fn() },
			showStatus: vi.fn(),
		};

		(InteractiveMode as any).prototype.setToolsExpanded.call(fakeThis, true);

		expect(fakeThis.toolOutputExpanded).toBe(true);
		expect(header.setExpanded).toHaveBeenCalledWith(true);
		expect(loadedResourcesChild.setExpanded).toHaveBeenCalledWith(true);
		expect(chatChild.setExpanded).toHaveBeenCalledWith(true);
		expect(fakeThis.showStatus).toHaveBeenCalledWith("Tool output: expanded");
	});
});

// Regression tests for https://github.com/earendil-works/pi/issues/11875
describe("InteractiveMode pending user bash output", () => {
	function createPendingBashComponent() {
		return { render: () => [], invalidate: () => {}, setExpanded: vi.fn() };
	}

	function createContext(pendingBashComponents: ReturnType<typeof createPendingBashComponent>[]) {
		const pendingMessagesContainer = new Container();
		for (const component of pendingBashComponents) pendingMessagesContainer.addChild(component);
		const fakeThis: any = {
			isInitialized: true,
			toolOutputExpanded: false,
			loadedResourcesContainer: new Container(),
			chatContainer: new Container(),
			pendingMessagesContainer,
			pendingBashComponents,
			compactionQueuedMessages: [],
			session: { getSteeringMessages: () => ["steer"], getFollowUpMessages: () => [] },
			footer: { invalidate: vi.fn() },
			programStatus: { handleEvent: vi.fn() },
			ui: { requestRender: vi.fn() },
			showStatus: vi.fn(),
			checkShutdownRequested: vi.fn(async () => {}),
			getAppKeyDisplay: () => "alt+up",
		};
		for (const name of [
			"setToolsExpanded",
			"updatePendingMessagesDisplay",
			"getAllQueuedMessages",
			"flushPendingBashComponents",
			"handleEvent",
		]) {
			fakeThis[name] = (InteractiveMode as any).prototype[name].bind(fakeThis);
		}
		return fakeThis;
	}

	beforeAll(() => {
		initTheme("dark");
	});

	test("ctrl+o expands user bash output in the pending area", () => {
		const component = createPendingBashComponent();
		const fakeThis = createContext([component]);

		fakeThis.setToolsExpanded(true);

		expect(component.setExpanded).toHaveBeenCalledWith(true);
	});

	test("queued message updates keep user bash output in the pending area", () => {
		const component = createPendingBashComponent();
		const fakeThis = createContext([component]);

		fakeThis.updatePendingMessagesDisplay();
		fakeThis.setToolsExpanded(true);

		expect(fakeThis.pendingMessagesContainer.children).toContain(component);
		expect(renderAll(fakeThis.pendingMessagesContainer)).toContain("Steering: steer");
		expect(component.setExpanded).toHaveBeenCalledWith(true);
	});

	test("settling the agent run moves user bash output to the chat", async () => {
		const component = createPendingBashComponent();
		const fakeThis = createContext([component]);

		await fakeThis.handleEvent({ type: "agent_settled", aborted: false });

		expect(fakeThis.pendingMessagesContainer.children).not.toContain(component);
		expect(fakeThis.chatContainer.children).toEqual([component]);
		expect(fakeThis.pendingBashComponents).toEqual([]);
	});
});

describe("InteractiveMode.createExtensionUIContext setTheme", () => {
	test("persists theme changes to settings manager", () => {
		initTheme("dark");

		let currentTheme = "dark";
		const settingsManager = {
			getTheme: vi.fn(() => currentTheme),
			setTheme: vi.fn((theme: string) => {
				currentTheme = theme;
			}),
		};
		const fakeThis: any = {
			session: { settingsManager },
			settingsManager,
			themeController: {
				setThemeInstance: vi.fn(() => ({ success: true })),
				setThemeName: vi.fn(() => {
					fakeThis.ui.requestRender();
					return { success: true };
				}),
			},
			ui: { requestRender: vi.fn() },
		};

		const uiContext = (InteractiveMode as any).prototype.createExtensionUIContext.call(fakeThis);
		const result = uiContext.setTheme("light");

		expect(result.success).toBe(true);
		expect(fakeThis.themeController.setThemeName).toHaveBeenCalledWith("light");
		expect(settingsManager.setTheme).toHaveBeenCalledWith("light");
		expect(currentTheme).toBe("light");
		expect(fakeThis.ui.requestRender).toHaveBeenCalledTimes(1);
	});

	test("does not persist invalid theme names", () => {
		initTheme("dark");

		const settingsManager = {
			getTheme: vi.fn(() => "dark"),
			setTheme: vi.fn(),
		};
		const fakeThis: any = {
			session: { settingsManager },
			settingsManager,
			themeController: {
				setThemeInstance: vi.fn(() => ({ success: true })),
				setThemeName: vi.fn(() => ({ success: false, error: "Theme not found" })),
			},
			ui: { requestRender: vi.fn() },
		};

		const uiContext = (InteractiveMode as any).prototype.createExtensionUIContext.call(fakeThis);
		const result = uiContext.setTheme("__missing_theme__");

		expect(result.success).toBe(false);
		expect(fakeThis.themeController.setThemeName).toHaveBeenCalledWith("__missing_theme__");
		expect(settingsManager.setTheme).not.toHaveBeenCalled();
		expect(fakeThis.ui.requestRender).not.toHaveBeenCalled();
	});
});

describe("InteractiveMode.showExtensionCustom", () => {
	beforeAll(() => {
		initTheme("dark");
	});

	// Inline custom components go through the extension dialog stack.
	const extensionDialogState = () => ({
		extensionDialogs: [],
		extensionOverlays: new Map(),
		programStatus: { setBlocked: vi.fn() },
		pushExtensionDialog: (InteractiveMode as any).prototype.pushExtensionDialog,
		removeExtensionDialog: (InteractiveMode as any).prototype.removeExtensionDialog,
		showTopExtensionDialog: (InteractiveMode as any).prototype.showTopExtensionDialog,
	});

	test("overlay custom UI reclaims input after non-overlay custom UI closes", async () => {
		const terminal = new VirtualTerminal(80, 24);
		const ui: TUI = new TuiMainScreen(terminal);
		const editorContainer = new Container();
		const editor = new TestFocusableComponent("EDITOR");
		const palette = new TestFocusableComponent("PALETTE");
		const overlay = new TestFocusableComponent("OVERLAY");
		const replacement = new TestFocusableComponent("REPLACEMENT");
		let closeOverlay: (value: string) => void = () => {
			throw new Error("closeOverlay was not initialized");
		};
		let closeReplacement: (value: string) => void = () => {
			throw new Error("closeReplacement was not initialized");
		};
		const fakeThis = {
			editor,
			editorContainer,
			keybindings: {},
			ui,
			disposeActiveSelector: vi.fn(),
			...extensionDialogState(),
		};
		const showExtensionCustom = <T>(
			factory: (tui: TUI, theme: unknown, keybindings: unknown, done: (result: T) => void) => Component,
			options?: { overlay?: boolean },
		): Promise<T> =>
			(InteractiveMode as any).prototype.showExtensionCustom.call(fakeThis, factory, options) as Promise<T>;

		editorContainer.addChild(editor);
		ui.addChild(editorContainer);
		ui.addChild(palette);
		ui.setFocus(palette);
		ui.start();
		try {
			const overlayPromise = showExtensionCustom<string>(
				(_tui, _theme, _keybindings, done) => {
					closeOverlay = done;
					return overlay;
				},
				{ overlay: true },
			);
			await flushTui(ui, terminal);
			expect(overlay.focused).toBe(true);

			const replacementPromise = showExtensionCustom<string>((_tui, _theme, _keybindings, done) => {
				closeReplacement = done;
				return replacement;
			});
			await flushTui(ui, terminal);
			expect(replacement.focused).toBe(true);

			closeReplacement("done");
			await replacementPromise;
			await flushTui(ui, terminal);
			terminal.sendInput("x");
			await flushTui(ui, terminal);

			expect(overlay.inputs).toEqual(["x"]);
			expect(editor.inputs).toEqual([]);
			expect(overlay.focused).toBe(true);

			closeOverlay("closed");
			await overlayPromise;
		} finally {
			ui.stop();
		}
	});

	// Regression test for #10648: closing a lower overlay removed the topmost overlay instead.
	test.each([
		{ lowerKind: "capturing", nonCapturing: false },
		{ lowerKind: "non-capturing", nonCapturing: true },
	])(
		"closing a lower $lowerKind overlay custom UI removes its own overlay, not the topmost one",
		async ({ nonCapturing }) => {
			const terminal = new VirtualTerminal(80, 24);
			const ui: TUI = new TuiMainScreen(terminal);
			const editorContainer = new Container();
			const editor = new TestFocusableComponent("EDITOR");
			const lower = new TestFocusableComponent("LOWER");
			const upper = new TestFocusableComponent("UPPER");
			let closeLower: (value: string) => void = () => {
				throw new Error("closeLower was not initialized");
			};
			let closeUpper: (value: string) => void = () => {
				throw new Error("closeUpper was not initialized");
			};
			const fakeThis = {
				editor,
				editorContainer,
				keybindings: {},
				ui,
				disposeActiveSelector: vi.fn(),
				...extensionDialogState(),
			};
			const showExtensionCustom = <T>(
				factory: (tui: TUI, theme: unknown, keybindings: unknown, done: (result: T) => void) => Component,
				options?: { overlay?: boolean; overlayOptions?: { nonCapturing?: boolean } },
			): Promise<T> =>
				(InteractiveMode as any).prototype.showExtensionCustom.call(fakeThis, factory, options) as Promise<T>;

			editorContainer.addChild(editor);
			ui.addChild(editorContainer);
			ui.setFocus(editor);
			ui.start();
			try {
				const lowerPromise = showExtensionCustom<string>(
					(_tui, _theme, _keybindings, done) => {
						closeLower = done;
						return lower;
					},
					{ overlay: true, overlayOptions: { nonCapturing } },
				);
				await flushTui(ui, terminal);
				const upperPromise = showExtensionCustom<string>(
					(_tui, _theme, _keybindings, done) => {
						closeUpper = done;
						return upper;
					},
					{ overlay: true },
				);
				await flushTui(ui, terminal);
				expect(upper.focused).toBe(true);

				closeLower("lower closed");
				await expect(lowerPromise).resolves.toBe("lower closed");
				await flushTui(ui, terminal);

				const viewport = terminal.getViewport().join("\n");
				expect(viewport).toContain("UPPER");
				expect(viewport).not.toContain("LOWER");
				terminal.sendInput("x");
				await flushTui(ui, terminal);
				expect(upper.inputs).toEqual(["x"]);
				expect(lower.inputs).toEqual([]);

				closeUpper("upper closed");
				await expect(upperPromise).resolves.toBe("upper closed");
				await flushTui(ui, terminal);
				expect(ui.hasOverlay()).toBe(false);
				expect(editor.focused).toBe(true);
			} finally {
				ui.stop();
			}
		},
	);

	// Regression: reset hid only the topmost overlay, so lower extension overlays stayed and kept input.
	test("resetExtensionUI removes every extension overlay but keeps pi's own overlays", async () => {
		const terminal = new VirtualTerminal(80, 24);
		const ui: TUI = new TuiMainScreen(terminal);
		const editorContainer = new Container();
		const editor = new TestFocusableComponent("EDITOR");
		const internal = new TestFocusableComponent("INTERNAL");
		const lower = Object.assign(new TestFocusableComponent("LOWER"), { dispose: vi.fn() });
		const hidden = Object.assign(new TestFocusableComponent("HIDDEN"), { dispose: vi.fn() });
		const upper = Object.assign(new TestFocusableComponent("UPPER"), { dispose: vi.fn() });
		const fakeThis = {
			editor,
			editorContainer,
			keybindings: {},
			ui,
			disposeActiveSelector: vi.fn(),
			...extensionDialogState(),
			// The rest of resetExtensionUI is not under test here.
			clearExtensionTerminalInputListeners: vi.fn(),
			setExtensionFooter: vi.fn(),
			setExtensionHeader: vi.fn(),
			clearExtensionWidgets: vi.fn(),
			footerDataProvider: { clearExtensionStatuses: vi.fn() },
			footer: { invalidate: vi.fn() },
			setCustomEditorComponent: vi.fn(),
			setupAutocompleteProvider: vi.fn(),
			defaultEditor: {},
			updateTerminalTitle: vi.fn(),
			setWorkingIndicator: vi.fn(),
			setHiddenThinkingLabel: vi.fn(),
		};
		const showOverlay = (component: Component, onHandle?: (handle: OverlayHandle) => void): Promise<unknown> =>
			(InteractiveMode as any).prototype.showExtensionCustom.call(fakeThis, () => component, {
				overlay: true,
				onHandle,
			}) as Promise<unknown>;

		editorContainer.addChild(editor);
		ui.addChild(editorContainer);
		ui.setFocus(editor);
		ui.start();
		try {
			// A pi-internal overlay (for example the header easter egg) opened below the extension overlays.
			ui.showOverlay(internal);
			void showOverlay(lower);
			void showOverlay(hidden, (handle) => handle.setHidden(true));
			void showOverlay(upper);
			await flushTui(ui, terminal);
			expect(upper.focused).toBe(true);

			(InteractiveMode as any).prototype.resetExtensionUI.call(fakeThis);
			await flushTui(ui, terminal);

			const viewport = terminal.getViewport().join("\n");
			expect(viewport).toContain("INTERNAL");
			expect(viewport).not.toContain("LOWER");
			expect(viewport).not.toContain("UPPER");
			expect(lower.dispose).toHaveBeenCalledOnce();
			expect(hidden.dispose).toHaveBeenCalledOnce();
			expect(upper.dispose).toHaveBeenCalledOnce();
			terminal.sendInput("x");
			await flushTui(ui, terminal);
			expect(internal.inputs).toEqual(["x"]);
			expect(lower.inputs).toEqual([]);

			ui.hideOverlay();
			expect(ui.hasOverlay()).toBe(false);
			expect(editor.focused).toBe(true);
		} finally {
			ui.stop();
		}
	});
});

describe("InteractiveMode.createExtensionUIContext addAutocompleteProvider", () => {
	test("stores wrapper factories and rebuilds autocomplete immediately", () => {
		const wrapper: AutocompleteProviderFactory = (current) => current;
		const fakeThis = {
			autocompleteProviderWrappers: [] as AutocompleteProviderFactory[],
			setupAutocompleteProvider: vi.fn(),
		};

		const uiContext = (InteractiveMode as any).prototype.createExtensionUIContext.call(fakeThis);
		uiContext.addAutocompleteProvider(wrapper);

		expect(fakeThis.autocompleteProviderWrappers).toEqual([wrapper]);
		expect(fakeThis.setupAutocompleteProvider).toHaveBeenCalledTimes(1);
	});
});

describe("InteractiveMode.setupAutocompleteProvider", () => {
	test("stacks wrapper factories over a fresh base provider", () => {
		const defaultEditor = { setAutocompleteProvider: vi.fn() };
		const customEditor = { setAutocompleteProvider: vi.fn() };
		const calls: string[] = [];

		const wrap1: AutocompleteProviderFactory = (current): AutocompleteProvider => ({
			async getSuggestions(lines, cursorLine, cursorCol, options) {
				calls.push("getSuggestions:wrap1");
				return current.getSuggestions(lines, cursorLine, cursorCol, options);
			},
			applyCompletion(lines, cursorLine, cursorCol, item, prefix) {
				calls.push("applyCompletion:wrap1");
				return current.applyCompletion(lines, cursorLine, cursorCol, item, prefix);
			},
			shouldTriggerFileCompletion(lines, cursorLine, cursorCol) {
				calls.push("shouldTrigger:wrap1");
				return current.shouldTriggerFileCompletion?.(lines, cursorLine, cursorCol) ?? true;
			},
		});
		const wrap2: AutocompleteProviderFactory = (current): AutocompleteProvider => ({
			async getSuggestions(lines, cursorLine, cursorCol, options) {
				calls.push("getSuggestions:wrap2");
				return current.getSuggestions(lines, cursorLine, cursorCol, options);
			},
			applyCompletion(lines, cursorLine, cursorCol, item, prefix) {
				calls.push("applyCompletion:wrap2");
				return current.applyCompletion(lines, cursorLine, cursorCol, item, prefix);
			},
			shouldTriggerFileCompletion(lines, cursorLine, cursorCol) {
				calls.push("shouldTrigger:wrap2");
				return current.shouldTriggerFileCompletion?.(lines, cursorLine, cursorCol) ?? true;
			},
		});

		const fakeThis = {
			createBaseAutocompleteProvider: () => new CombinedAutocompleteProvider([], "/tmp/project", undefined),
			defaultEditor,
			editor: customEditor,
			autocompleteProviderWrappers: [wrap1, wrap2],
		};

		(InteractiveMode as any).prototype.setupAutocompleteProvider.call(fakeThis);

		expect(defaultEditor.setAutocompleteProvider).toHaveBeenCalledTimes(1);
		expect(customEditor.setAutocompleteProvider).toHaveBeenCalledTimes(1);
		const provider = defaultEditor.setAutocompleteProvider.mock.calls[0]?.[0] as AutocompleteProvider;
		expect(provider).toBe(customEditor.setAutocompleteProvider.mock.calls[0]?.[0]);
		expect(provider.shouldTriggerFileCompletion?.(["foo"], 0, 3)).toBe(true);
		expect(calls).toEqual(["shouldTrigger:wrap2", "shouldTrigger:wrap1"]);
	});

	test("merges triggerCharacters from wrapper factories", () => {
		const defaultEditor = { setAutocompleteProvider: vi.fn() };
		const customEditor = { setAutocompleteProvider: vi.fn() };
		const passThrough =
			(triggerCharacters: string[]): AutocompleteProviderFactory =>
			(current) => ({
				triggerCharacters,
				getSuggestions: (lines, cursorLine, cursorCol, options) =>
					current.getSuggestions(lines, cursorLine, cursorCol, options),
				applyCompletion: (lines, cursorLine, cursorCol, item, prefix) =>
					current.applyCompletion(lines, cursorLine, cursorCol, item, prefix),
			});

		const fakeThis = {
			createBaseAutocompleteProvider: () => new CombinedAutocompleteProvider([], "/tmp/project", undefined),
			defaultEditor,
			editor: customEditor,
			autocompleteProviderWrappers: [passThrough(["$"]), passThrough(["!"])],
		};

		(
			InteractiveMode as unknown as {
				prototype: { setupAutocompleteProvider: (this: typeof fakeThis) => void };
			}
		).prototype.setupAutocompleteProvider.call(fakeThis);

		const provider = defaultEditor.setAutocompleteProvider.mock.calls[0]?.[0] as AutocompleteProvider;
		expect(provider.triggerCharacters).toEqual(["$", "!"]);
	});
});

describe("InteractiveMode.createBaseAutocompleteProvider", () => {
	test("matches model command arguments across provider/model order", async () => {
		type TestModel = { id: string; provider: string; name: string };
		type FakeInteractiveMode = {
			session: {
				scopedModels: Array<{ model: TestModel }>;
				modelRuntime: { getAvailableSnapshot: () => TestModel[] };
				promptTemplates: [];
				extensionRunner: { getRegisteredCommands: () => [] };
				resourceLoader: { getSkills: () => { skills: [] } };
			};
			settingsManager: { getEnableSkillCommands: () => boolean };
			skillCommands: Map<string, string>;
			sessionManager: { getCwd: () => string };
			fdPath: null;
		};

		const createBaseAutocompleteProvider = (
			InteractiveMode as unknown as {
				prototype: { createBaseAutocompleteProvider(this: FakeInteractiveMode): AutocompleteProvider };
			}
		).prototype.createBaseAutocompleteProvider;
		const models = [
			{ id: "gpt-5.2-codex", provider: "github-copilot", name: "GPT-5.2 Codex" },
			{ id: "gpt-5.5", provider: "openai-codex", name: "GPT-5.5" },
		];
		const fakeThis: FakeInteractiveMode = {
			session: {
				scopedModels: [],
				modelRuntime: { getAvailableSnapshot: () => models },
				promptTemplates: [],
				extensionRunner: { getRegisteredCommands: () => [] },
				resourceLoader: { getSkills: () => ({ skills: [] }) },
			},
			settingsManager: { getEnableSkillCommands: () => false },
			skillCommands: new Map(),
			sessionManager: { getCwd: () => "/tmp" },
			fdPath: null,
		};

		const provider = createBaseAutocompleteProvider.call(fakeThis);
		const line = "/model codexgpt";
		const suggestions = await provider.getSuggestions([line], 0, line.length, {
			signal: new AbortController().signal,
		});

		expect(suggestions?.items.map((item) => item.value)).toEqual([
			"openai-codex/gpt-5.5",
			"github-copilot/gpt-5.2-codex",
		]);
	});

	test("matches login command arguments by provider id and name", async () => {
		type FakeInteractiveMode = {
			session: {
				scopedModels: [];
				modelRuntime: { getAvailableSnapshot: () => [] };
				promptTemplates: [];
				extensionRunner: { getRegisteredCommands: () => [] };
				resourceLoader: { getSkills: () => { skills: [] } };
			};
			settingsManager: { getEnableSkillCommands: () => boolean };
			skillCommands: Map<string, string>;
			sessionManager: { getCwd: () => string };
			fdPath: null;
			getLoginProviderOptions: () => AuthSelectorProvider[];
		};

		const createBaseAutocompleteProvider = (
			InteractiveMode as unknown as {
				prototype: { createBaseAutocompleteProvider(this: FakeInteractiveMode): AutocompleteProvider };
			}
		).prototype.createBaseAutocompleteProvider;
		const fakeThis: FakeInteractiveMode = {
			session: {
				scopedModels: [],
				modelRuntime: { getAvailableSnapshot: () => [] },
				promptTemplates: [],
				extensionRunner: { getRegisteredCommands: () => [] },
				resourceLoader: { getSkills: () => ({ skills: [] }) },
			},
			settingsManager: { getEnableSkillCommands: () => false },
			skillCommands: new Map(),
			sessionManager: { getCwd: () => "/tmp" },
			fdPath: null,
			getLoginProviderOptions: () => [
				{ id: "anthropic", name: "Anthropic", authType: "oauth", subscription: true },
				{ id: "anthropic", name: "Anthropic", authType: "api_key", subscription: true },
				{ id: "openai", name: "OpenAI", authType: "api_key" },
				{ id: "radius", name: "Radius", authType: "oauth", subscription: false },
			],
		};

		const provider = createBaseAutocompleteProvider.call(fakeThis);
		const line = "/login subscription anthrop";
		const suggestions = await provider.getSuggestions([line], 0, line.length, {
			signal: new AbortController().signal,
		});

		expect(suggestions?.items).toEqual([
			{
				value: "anthropic",
				label: "anthropic",
				description: "Anthropic · subscription/API key",
			},
		]);

		// OAuth sign-in without a subscription, such as Radius, is an account.
		const radiusLine = "/login radius";
		const radiusSuggestions = await provider.getSuggestions([radiusLine], 0, radiusLine.length, {
			signal: new AbortController().signal,
		});
		expect(radiusSuggestions?.items).toEqual([{ value: "radius", label: "radius", description: "Radius · account" }]);
	});
});
describe("InteractiveMode.showLoadedResources", () => {
	beforeAll(() => {
		initTheme("dark");
	});

	function createShowLoadedResourcesThis(options: {
		quietStartup: QuietStartup;
		verbose?: boolean;
		toolOutputExpanded?: boolean;
		cwd?: string;
		contextFiles?: Array<{ path: string; content?: string }>;
		systemPromptSource?: { path: string };
		appendSystemPromptSources?: Array<{ path: string }>;
		extensions?: ExtensionFixture[];
		skills?: Array<{ filePath: string; name: string }>;
		skillDiagnostics?: Array<{ type: "warning" | "error" | "collision"; message: string }>;
		useRealScopeGroups?: boolean;
	}) {
		const fakeThis: any = {
			options: { verbose: options.verbose ?? false },
			toolOutputExpanded: options.toolOutputExpanded ?? false,
			loadedResourcesContainer: new Container(),
			chatContainer: new Container(),
			settingsManager: {
				getQuietStartup: () => options.quietStartup,
			},
			sessionManager: {
				getCwd: () => options.cwd ?? "/tmp/project",
			},
			session: {
				promptTemplates: [],
				extensionRunner: {
					getCommandDiagnostics: () => [],
					getShortcutDiagnostics: () => [],
				},
				resourceLoader: {
					getPathMetadata: () => new Map(),
					getAgentsFiles: () => ({ agentsFiles: options.contextFiles ?? [] }),
					getSystemPromptSource: () => options.systemPromptSource,
					getAppendSystemPromptSources: () => options.appendSystemPromptSources ?? [],
					getSkills: () => ({
						skills: options.skills ?? [],
						diagnostics: options.skillDiagnostics ?? [],
					}),
					getPrompts: () => ({ prompts: [], diagnostics: [] }),
					getExtensions: () => ({ extensions: options.extensions ?? [], errors: [], runtime: {} }),
					getThemes: () => ({ themes: [], diagnostics: [] }),
				},
			},
			formatDisplayPath: (p: string) => (InteractiveMode as any).prototype.formatDisplayPath.call(fakeThis, p),
			formatExtensionDisplayPath: (p: string) =>
				(InteractiveMode as any).prototype.formatExtensionDisplayPath.call(fakeThis, p),
			formatContextPath: (p: string) => (InteractiveMode as any).prototype.formatContextPath.call(fakeThis, p),
			getStartupExpansionState: () => (InteractiveMode as any).prototype.getStartupExpansionState.call(fakeThis),
			shouldShowStartupDetails: () => (InteractiveMode as any).prototype.shouldShowStartupDetails.call(fakeThis),
			buildScopeGroups: () => [],
			formatScopeGroups: () => "resource-list",
			isPackageSource: (sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.isPackageSource.call(fakeThis, sourceInfo),
			getShortPath: (p: string, sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.getShortPath.call(fakeThis, p, sourceInfo),
			getCompactPathLabel: (p: string, sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.getCompactPathLabel.call(fakeThis, p, sourceInfo),
			getCompactPackageSourceLabel: (sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.getCompactPackageSourceLabel.call(fakeThis, sourceInfo),
			getCompactExtensionLabel: (p: string, sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.getCompactExtensionLabel.call(fakeThis, p, sourceInfo),
			getCompactDisplayPathSegments: (p: string) =>
				(InteractiveMode as any).prototype.getCompactDisplayPathSegments.call(fakeThis, p),
			getCompactNonPackageExtensionLabel: (
				p: string,
				index: number,
				allPaths: Array<{ path: string; segments: string[] }>,
			) => (InteractiveMode as any).prototype.getCompactNonPackageExtensionLabel.call(fakeThis, p, index, allPaths),
			getCompactExtensionLabels: (extensions: ExtensionFixture[]) =>
				(InteractiveMode as any).prototype.getCompactExtensionLabels.call(fakeThis, extensions),
			formatDiagnostics: () => "diagnostics",
			getBuiltInCommandConflictDiagnostics: () => [],
		};

		if (options.useRealScopeGroups) {
			fakeThis.getScopeGroup = (sourceInfo?: SourceInfo) =>
				(InteractiveMode as any).prototype.getScopeGroup.call(fakeThis, sourceInfo);
			fakeThis.buildScopeGroups = (items: Array<{ path: string; sourceInfo?: SourceInfo }>) =>
				(InteractiveMode as any).prototype.buildScopeGroups.call(fakeThis, items);
			fakeThis.formatScopeGroups = (groups: unknown, formatOptions: unknown) =>
				(InteractiveMode as any).prototype.formatScopeGroups.call(fakeThis, groups, formatOptions);
		}

		return fakeThis;
	}

	function createSourceInfo(
		filePath: string,
		options: {
			source: string;
			scope: "user" | "project" | "temporary";
			origin: "package" | "top-level";
			baseDir?: string;
		},
	): SourceInfo {
		return {
			path: filePath,
			source: options.source,
			scope: options.scope,
			origin: options.origin,
			baseDir: options.baseDir,
		};
	}

	function createExtensionFixtures(): ExtensionFixture[] {
		return [
			{
				path: "/tmp/project/.pi/extensions/answer.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/extensions/answer.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/project/.pi/extensions",
				}),
			},
			{
				path: "/tmp/project/.pi/extensions/local-index/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/extensions/local-index/index.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/project/.pi/extensions",
				}),
			},
			{
				path: "/tmp/agent/extensions/user-index/index.ts",
				sourceInfo: createSourceInfo("/tmp/agent/extensions/user-index/index.ts", {
					source: "local",
					scope: "user",
					origin: "top-level",
					baseDir: "/tmp/agent/extensions",
				}),
			},
			{
				path: "/tmp/project/.pi/npm/node_modules/pi-markdown-preview/extensions/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/npm/node_modules/pi-markdown-preview/extensions/index.ts", {
					source: "npm:pi-markdown-preview",
					scope: "project",
					origin: "package",
					baseDir: "/tmp/project/.pi/npm/node_modules/pi-markdown-preview",
				}),
			},
			{
				path: "/tmp/project/.pi/npm/node_modules/@scope/pi-scoped/extensions/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/npm/node_modules/@scope/pi-scoped/extensions/index.ts", {
					source: "npm:@scope/pi-scoped",
					scope: "project",
					origin: "package",
					baseDir: "/tmp/project/.pi/npm/node_modules/@scope/pi-scoped",
				}),
			},
			{
				path: "/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents/extensions/index.ts",
				sourceInfo: createSourceInfo(
					"/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents/extensions/index.ts",
					{
						source: "git:github.com/HazAT/pi-interactive-subagents",
						scope: "project",
						origin: "package",
						baseDir: "/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents",
					},
				),
			},
			{
				path: "/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents/extensions/subagents/index.ts",
				sourceInfo: createSourceInfo(
					"/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents/extensions/subagents/index.ts",
					{
						source: "git:github.com/HazAT/pi-interactive-subagents",
						scope: "project",
						origin: "package",
						baseDir: "/tmp/project/.pi/git/github.com/HazAT/pi-interactive-subagents",
					},
				),
			},
			{
				path: "/tmp/temp/cli-extension.ts",
				sourceInfo: createSourceInfo("/tmp/temp/cli-extension.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/temp",
				}),
			},
		];
	}

	test("shows a compact resource listing by default", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer);
		expect(output).toContain("[Skills]");
		expect(output).toContain("commit");
		expect(output).not.toContain("resource-list");
	});

	test("shows full resource listing when expanded", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			toolOutputExpanded: true,
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer);
		expect(output).toContain("[Skills]");
		expect(output).toContain("resource-list");
		expect(output).not.toContain("commit");
	});

	test("shows full resource listing on verbose startup even when tool output is collapsed", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: true,
			verbose: true,
			toolOutputExpanded: false,
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer);
		expect(output).toContain("[Skills]");
		expect(output).toContain("resource-list");
		expect(output).not.toContain("commit");
	});

	test("abbreviates extensions in compact listing", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions: [{ path: "/tmp/extensions/answer.ts" }, { path: "/tmp/extensions/btw.ts" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer);
		expect(output).toContain("[Extensions]");
		expect(output).toContain("answer.ts, btw.ts");
		expect(output).not.toContain("extensions/answer.ts");
	});

	test("captures mixed extension layouts in compact output", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions: createExtensionFixtures(),
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  @scope/pi-scoped, answer.ts, cli-extension.ts, HazAT/pi-interactive-subagents, HazAT/pi-interactive-subagents:subagents, local-index, pi-markdown-preview, user-index"`);
	});

	test("adds more parent folders until local extension labels are unique", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/alpha/one/index.ts",
				sourceInfo: createSourceInfo("/tmp/alpha/one/index.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/alpha",
				}),
			},
			{
				path: "/tmp/beta/one/index.ts",
				sourceInfo: createSourceInfo("/tmp/beta/one/index.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/beta",
				}),
			},
			{
				path: "/tmp/gamma/one/index.ts",
				sourceInfo: createSourceInfo("/tmp/gamma/one/index.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/gamma",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  alpha/one, beta/one, gamma/one"`);
	});

	test("strips index.ts from local extension label, showing parent dir", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/extensions/plan-mode/index.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/plan-mode/index.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  plan-mode"`);
	});

	test("strips index.js from local extension label, showing parent dir", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/extensions/plan-mode/index.js",
				sourceInfo: createSourceInfo("/tmp/extensions/plan-mode/index.js", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  plan-mode"`);
	});

	test("mixed single-file and subdirectory index.ts extensions strip index.ts", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/extensions/webfetch.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/webfetch.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
			{
				path: "/tmp/extensions/plan-mode/index.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/plan-mode/index.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  plan-mode, webfetch.ts"`);
	});

	test("multiple index.ts with unique parent dirs need no disambiguation", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/extensions/foo/index.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/foo/index.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
			{
				path: "/tmp/extensions/bar/index.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/bar/index.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  bar, foo"`);
	});

	test("multiple index.ts with same parent dir name disambiguated with grandparent", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/alpha/tools/index.ts",
				sourceInfo: createSourceInfo("/tmp/alpha/tools/index.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/alpha",
				}),
			},
			{
				path: "/tmp/beta/tools/index.ts",
				sourceInfo: createSourceInfo("/tmp/beta/tools/index.ts", {
					source: "cli",
					scope: "temporary",
					origin: "top-level",
					baseDir: "/tmp/beta",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  alpha/tools, beta/tools"`);
	});

	test("non-index file in subdirectory stays as filename", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/extensions/my-ext/main.ts",
				sourceInfo: createSourceInfo("/tmp/extensions/my-ext/main.ts", {
					source: "local",
					scope: "project",
					origin: "top-level",
					baseDir: "/tmp/extensions",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  main.ts"`);
	});

	test("package extensions still strip index.ts correctly (regression guard)", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/project/.pi/npm/node_modules/pi-markdown-preview/extensions/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/npm/node_modules/pi-markdown-preview/extensions/index.ts", {
					source: "npm:pi-markdown-preview",
					scope: "project",
					origin: "package",
					baseDir: "/tmp/project/.pi/npm/node_modules/pi-markdown-preview",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  pi-markdown-preview"`);
	});

	test("labels npm sibling extensions relative to the declaring package", () => {
		const extensions: ExtensionFixture[] = [
			{
				path: "/tmp/project/.pi/npm/node_modules/primary-package/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/npm/node_modules/primary-package/index.ts", {
					source: "npm:primary-package",
					scope: "project",
					origin: "package",
					baseDir: "/tmp/project/.pi/npm/node_modules/primary-package",
				}),
			},
			{
				path: "/tmp/project/.pi/npm/node_modules/sibling-package/index.ts",
				sourceInfo: createSourceInfo("/tmp/project/.pi/npm/node_modules/sibling-package/index.ts", {
					source: "npm:primary-package",
					scope: "project",
					origin: "package",
					baseDir: "/tmp/project/.pi/npm/node_modules/primary-package",
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  primary-package, primary-package:../sibling-package"`);
	});

	test("labels Windows npm sibling extensions relative to the declaring package", () => {
		const primaryPath = "C:\\Users\\me\\.pi\\agent\\npm\\node_modules\\primary-package\\index.ts";
		const siblingPath = "C:\\Users\\me\\.pi\\agent\\npm\\node_modules\\sibling-package\\index.ts";
		const baseDir = "C:\\Users\\me\\.pi\\agent\\npm\\node_modules\\primary-package";
		const extensions: ExtensionFixture[] = [
			{
				path: primaryPath,
				sourceInfo: createSourceInfo(primaryPath, {
					source: "npm:primary-package",
					scope: "user",
					origin: "package",
					baseDir,
				}),
			},
			{
				path: siblingPath,
				sourceInfo: createSourceInfo(siblingPath, {
					source: "npm:primary-package",
					scope: "user",
					origin: "package",
					baseDir,
				}),
			},
		];

		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			extensions,
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  primary-package, primary-package:../sibling-package"`);
	});

	test("captures mixed extension layouts in expanded output", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			toolOutputExpanded: true,
			extensions: createExtensionFixtures(),
			useRealScopeGroups: true,
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(normalizeRenderedOutput(fakeThis.loadedResourcesContainer)).toMatchInlineSnapshot(`
"[Extensions]
  project
    /tmp/project/.pi/extensions/answer.ts
    /tmp/project/.pi/extensions/local-index
    git:github.com/HazAT/pi-interactive-subagents
      extensions
      extensions/subagents
    npm:@scope/pi-scoped
      extensions
    npm:pi-markdown-preview
      extensions
  user
    /tmp/agent/extensions/user-index
  path
    /tmp/temp/cli-extension.ts"`);
	});

	test("shows context paths relative to cwd while preserving full external paths", () => {
		const home = homedir();
		const cwd = path.join(home, "Development", "pi-mono");
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			cwd,
			contextFiles: [{ path: path.join(home, ".pi", "agent", "AGENTS.md") }, { path: path.join(cwd, "AGENTS.md") }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer).replace(/\\/g, "/");
		expect(output).toContain("[Context]");
		expect(output).toContain("~/.pi/agent/AGENTS.md, AGENTS.md");
		expect(output).not.toContain(`${cwd.replace(/\\/g, "/")}/AGENTS.md`);
	});

	test("shows system prompt context paths before project context files", () => {
		const cwd = "/tmp/project";
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			cwd,
			systemPromptSource: { path: path.join(cwd, ".pi", "SYSTEM.md") },
			appendSystemPromptSources: [{ path: path.join(cwd, ".pi", "APPEND_SYSTEM.md") }],
			contextFiles: [{ path: path.join(cwd, "AGENTS.md") }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer).replace(/\\/g, "/");
		expect(output).toContain("[Context]");
		expect(output).toContain(".pi/SYSTEM.md, .pi/APPEND_SYSTEM.md, AGENTS.md");
	});

	test("shows full context paths when expanded", () => {
		const home = homedir();
		const cwd = path.join(home, "Development", "pi-mono");
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: false,
			toolOutputExpanded: true,
			cwd,
			contextFiles: [{ path: path.join(home, ".pi", "agent", "AGENTS.md") }, { path: path.join(cwd, "AGENTS.md") }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer).replace(/\\/g, "/");
		expect(output).toContain("[Context]");
		expect(output).toContain("~/.pi/agent/AGENTS.md");
		expect(output).toContain("~/Development/pi-mono/AGENTS.md");
		expect(output).not.toContain("~/.pi/agent/AGENTS.md, AGENTS.md");
	});

	test("does not show verbose listing on quiet startup during reload", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: true,
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			extensions: [{ path: "/tmp/ext/index.ts" }],
			force: false,
			showDiagnosticsWhenQuiet: true,
		});

		expect(fakeThis.loadedResourcesContainer.children).toHaveLength(0);
	});

	test("hides resource listing but keeps the startup header with header-only quiet startup", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: "header",
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
		});

		expect(fakeThis.loadedResourcesContainer.children).toHaveLength(0);
		expect((InteractiveMode as any).prototype.shouldShowStartupHeader.call(fakeThis)).toBe(true);
		expect((InteractiveMode as any).prototype.shouldShowStartupDetails.call(fakeThis)).toBe(false);
	});

	test("hides the startup header with full quiet startup unless verbose", () => {
		const quiet = createShowLoadedResourcesThis({ quietStartup: true });
		expect((InteractiveMode as any).prototype.shouldShowStartupHeader.call(quiet)).toBe(false);
		const verbose = createShowLoadedResourcesThis({ quietStartup: "header", verbose: true });
		expect((InteractiveMode as any).prototype.shouldShowStartupDetails.call(verbose)).toBe(true);
	});

	test("still shows diagnostics on quiet startup when requested", () => {
		const fakeThis = createShowLoadedResourcesThis({
			quietStartup: true,
			skills: [{ filePath: "/tmp/skill/SKILL.md", name: "commit" }],
			skillDiagnostics: [{ type: "warning", message: "duplicate skill name" }],
		});

		(InteractiveMode as any).prototype.showLoadedResources.call(fakeThis, {
			force: false,
			showDiagnosticsWhenQuiet: true,
		});

		const output = renderAll(fakeThis.loadedResourcesContainer);
		expect(output).toContain("[Skill warnings]");
		expect(output).not.toContain("[Skills]");
	});
});

function notesWorkspace(root: string): ThreatModelWorkspace {
	return {
		version: 1,
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root,
				scannedAt: "2026-01-02T00:00:00.000Z",
				gitBranch: "main",
				fileCount: 0,
				lineCount: 0,
				durationMs: 0,
				languages: [],
			},
			nodes: [],
			edges: [],
			files: [],
			warnings: [],
		},
		rootScopeId: "notes",
		focus: { scopeId: "notes", stage: "S1", record: { kind: "scope", id: "notes" } },
		records: {
			scopes: [
				{
					id: "notes",
					title: "Notes",
					description: "Notebook",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "archive",
					parentId: "notes",
					title: "Archive",
					description: "Archived notes",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			trustZones: [
				{
					id: "local",
					scopeId: "notes",
					title: "Local notebook",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			objectives: [],
			dataFlows: [],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [],
			contests: [],
			decisions: [],
		},
		snapshots: [],
	};
}

async function openNotesWorkbench(ui: ExtensionUIContext, createWorkspace = notesWorkspace) {
	const base = await realpath(await mkdtemp(path.join(tmpdir(), "pi-host-test-")));
	const directory = path.join(base, "threat-model");
	vi.stubEnv("PI_CODING_AGENT_DIR", base);
	const harness = await createHarness({
		extensionFactories: [threatModelExtension],
		settings: { compaction: { enabled: false, keepRecentTokens: 1 } },
	});
	const cleanup = async () => {
		harness.cleanup();
		await rm(base, { recursive: true, force: true });
	};
	try {
		const root = await realpath(harness.tempDir);
		await mkdir(directory, { mode: 0o700 });
		const store = new WorkspaceStore(directory, createHash("sha256").update(root).digest("hex"));
		const saved = await store.save(createWorkspace(root), null);
		const errors: string[] = [];
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui, onError: ({ error }) => errors.push(error) });
		return { harness, store, saved, errors, cleanup };
	} catch (error) {
		await cleanup();
		throw error;
	}
}

function jumpWorkspace(root: string): ThreatModelWorkspace {
	const workspace = notesWorkspace(root);
	workspace.focus = { scopeId: "notes", stage: "S1" };
	workspace.records.trustZones.push({
		...workspace.records.trustZones[0],
		id: "archive-tray",
		scopeId: "archive",
		title: "Archive tray",
	});
	for (const [id, scopeId, zoneId] of [
		["draft-local", "notes", "local"],
		["draft-archive", "archive", "archive-tray"],
	]) {
		workspace.records.dataFlows.push({
			id,
			scopeId,
			title: "Draft copy",
			sourceZoneId: zoneId,
			targetZoneId: zoneId,
			dataCategories: ["Notes"],
			flowEdgeIds: [],
			evidenceIds: [],
		});
	}
	workspace.records.scenarios.push({
		id: "archive-retention",
		scopeId: "archive",
		title: "Review retention",
		concern: "Archived notes have no stated retention period.",
		architecturalAssumptions: [],
		objectiveIds: [],
		trustZoneIds: ["archive-tray"],
		dataFlowIds: ["draft-archive"],
		evidenceIds: [],
	});
	workspace.records.mitigationPriorities.push({
		id: "document-retention",
		scenarioId: "archive-retention",
		recommendation: "Document retention",
		priority: "unranked",
		rationale: "Confirm the desired retention period first.",
		controlObservationIds: [],
		impactAssessmentIds: [],
		evidenceIds: [],
	});
	return workspace;
}

describe("Threat model host in interactive mode", () => {
	beforeAll(() => initTheme("dark"));

	test("opens unselected live focus in Triage and keeps numeric view navigation", async () => {
		const workspace = jumpWorkspace("/notes-fixture");
		const width = 80;
		const tui = new TuiMainScreen(new VirtualTerminal(width, 24));
		const ui = createTestUiContext({
			custom: async (factory) => {
				const done = vi.fn();
				const inspector = await factory(tui, theme, new KeybindingsManager(), done);
				const frame = () => stripTerminalSequences(inspector.render(width).join("\n"));
				const initial = frame();
				expect(initial).toContain("Threat model · Triage");
				expect(initial).toContain("[0 Triage]");
				expect(initial).toContain("Unknown · Flow");
				inspector.handleInput?.(":");
				expect(frame()).toContain("Threat model · Jump");
				inspector.handleInput?.("\x1b");
				expect(frame()).toBe(initial);
				for (const [key, view] of [
					["1", "Scopes"],
					["2", "DFD"],
					["3", "Scenarios"],
					["4", "Mitigations"],
					["5", "Decisions"],
					["0", "Triage"],
				]) {
					inspector.handleInput?.(key);
					const rendered = frame();
					expect(rendered).toContain(`Threat model · ${view}`);
					expect(rendered).toContain(`[${key} ${view}]`);
				}
				expect(done).not.toHaveBeenCalled();
				inspector.handleInput?.("\x1b");
				expect(done).toHaveBeenCalledExactlyOnceWith({ focus: workspace.focus });
				return done.mock.calls[0][0];
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		try {
			await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
			expect(await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {})).toEqual({
				focus: workspace.focus,
			});
		} finally {
			harness.cleanup();
		}
	});

	test.each([
		{ query: "@archive", view: "Scopes", stage: "S1", kind: "scope", id: "archive" },
		{ query: "#draft-archive", view: "DFD", stage: "S2", kind: "data-flow", id: "draft-archive" },
		{ query: "!archive-retention", view: "Scenarios", stage: "S3", kind: "scenario", id: "archive-retention" },
		{
			query: "+document-retention",
			view: "Mitigations",
			stage: "S6",
			kind: "mitigation-priority",
			id: "document-retention",
		},
	])("jumps locally to the exact canonical record for $query", async ({ query, view, stage, kind, id }) => {
		const width = 96;
		const height = 30;
		const tui = new TuiMainScreen(new VirtualTerminal(width, height));
		const keys = new KeybindingsManager({ "app.threatModel.jump": "p" });
		const focus = { scopeId: "archive", stage, record: { kind, id } };
		const select = vi.fn<ExtensionUIContext["select"]>().mockResolvedValue("Inspect the saved draft");
		const input = vi.fn<ExtensionUIContext["input"]>();
		const confirm = vi.fn<ExtensionUIContext["confirm"]>();
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		let store: WorkspaceStore;
		let beforeJump: Awaited<ReturnType<WorkspaceStore["load"]>>;
		const ui = createTestUiContext({
			select,
			input,
			confirm,
			notify,
			custom: async (factory) => {
				// Opening the workbench can refresh the static survey before browsing starts.
				beforeJump = await store.load();
				const done = vi.fn();
				const inspector = await factory(tui, theme, keys, done);
				const press = (...inputs: string[]) => {
					for (const key of inputs) inspector.handleInput?.(key);
					const lines = inspector.render(width);
					expect(lines.length).toBeLessThanOrEqual(height - 4);
					expect(lines.every((line) => visibleWidth(line) <= width)).toBe(true);
					return lines.map(stripTerminalSequences).join("\n");
				};
				const initial = press();
				expect(initial).toContain("p jump");
				expect(press(":")).toBe(initial);
				expect(press("p", ...">regenerate", "\r")).toContain("No matching records or commands.");
				expect(press("\x1b")).toBe(initial);
				const command = press("p", ...">decisions");
				expect(command).toContain("→ command · Decisions");
				expect(command).toContain("Local navigation");
				expect(press("\r")).toContain("Threat model · Decisions");

				if (kind === "data-flow") {
					const duplicates = press("p", ..."#Draft copy");
					expect(duplicates).toContain("→ flow · Draft copy · Notes");
					expect(duplicates).toContain("flow · Draft copy · Archive");
					expect(press("\x1b[B")).toContain("Archive · draft-archive");
					expect(press("\x1b")).toContain("Threat model · Decisions");
				}
				const preview = press("p", ...query);
				expect(preview).toContain(`Archive · ${id}`);
				const opened = press("\r");
				expect(opened).toContain(`Threat model · ${view}`);
				expect(opened).toContain("Notes › Archive");
				expect(opened).toContain(`${kind} ${id} ·`);
				expect(done).not.toHaveBeenCalled();
				press("\x1b"); // Close record details without closing the inspector.
				expect(done).not.toHaveBeenCalled();
				press("\x1b");
				expect(done).toHaveBeenCalledExactlyOnceWith({ focus });
				return done.mock.calls[0][0];
			},
		});
		const { harness, store: workbenchStore, errors, cleanup } = await openNotesWorkbench(ui, jumpWorkspace);
		store = workbenchStore;
		const modelTurn = vi.fn(() => fauxAssistantMessage("Unexpected model turn while browsing."));
		try {
			harness.setResponses([modelTurn]);
			await harness.session.prompt("/threat-model");
			expect(select).toHaveBeenCalledOnce();
			expect(input).not.toHaveBeenCalled();
			expect(confirm).not.toHaveBeenCalled();
			expect(notify).not.toHaveBeenCalled();
			expect(modelTurn).not.toHaveBeenCalled();
			expect(beforeJump).toBeDefined();
			expect((await store.load())?.workspace).toEqual({ ...beforeJump?.workspace, focus });
			expect(errors).toEqual([]);
		} finally {
			await cleanup();
		}
	});

	test("opens an editable unsent threat-model chat draft and returns to the exact snapshot record", async () => {
		const terminal = new VirtualTerminal(96, 30);
		const ui: TUI = new TuiMainScreen(terminal);
		const keybindings = new KeybindingsManager({ "app.threatModel.ask": "q" });
		const editor = new CustomEditor(ui, getEditorTheme(), keybindings);
		const onSubmit = vi.fn<(text: string) => void>();
		editor.onSubmit = onSubmit;
		const editorContainer = new Container();
		const widgetContainerAbove = new Container();
		const proto = InteractiveMode.prototype;
		const host = {
			ui,
			editor,
			editorContainer,
			keybindings,
			widgetContainerAbove,
			widgetContainerBelow: new Container(),
			extensionWidgetsAbove: new Map<string, Component>(),
			extensionWidgetsBelow: new Map<string, Component>(),
			extensionDialogs: [],
			programStatus: { setBlocked: vi.fn() },
			disposeActiveSelector: Reflect.get(proto, "disposeActiveSelector"),
			pushExtensionDialog: Reflect.get(proto, "pushExtensionDialog"),
			removeExtensionDialog: Reflect.get(proto, "removeExtensionDialog"),
			showTopExtensionDialog: Reflect.get(proto, "showTopExtensionDialog"),
			showExtensionCustom: Reflect.get(proto, "showExtensionCustom"),
			setExtensionWidget: Reflect.get(proto, "setExtensionWidget"),
			renderWidgets: Reflect.get(proto, "renderWidgets"),
			renderWidgetContainer: Reflect.get(proto, "renderWidgetContainer"),
		};
		const createUI: (this: typeof host) => ExtensionUIContext = Reflect.get(proto, "createExtensionUIContext");
		const { custom, setWidget, getEditorText, setEditorText } = createUI.call(host);
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		const workbenchUI = createTestUiContext({
			custom,
			setWidget,
			getEditorText,
			setEditorText,
			notify,
			select: async () => "Inspect the saved draft",
		});
		const snapshotId = "notes-review";
		const { harness, store, errors, cleanup } = await openNotesWorkbench(workbenchUI, (root) => {
			const workspace = jumpWorkspace(root);
			const [selected] = workspace.records.scenarios;
			workspace.records.scenarios.unshift({ ...selected, id: "other-retention", concern: "A second notebook." });
			workspace.snapshots.push({
				id: snapshotId,
				scopeId: "archive",
				stage: "S1",
				revision: 1,
				capturedAt: workspace.flowGraph.project.scannedAt,
				records: structuredClone(workspace.records),
			});
			selected.title = "Live retention notes";
			workspace.focus = { scopeId: "archive", stage: "S1", record: { kind: "scope", id: "archive" }, snapshotId };
			return workspace;
		});
		const modelTurn = vi.fn(() => fauxAssistantMessage("Unexpected model turn while drafting."));
		const press = (...keys: string[]) => {
			for (const key of keys) terminal.sendInput(key);
		};
		const frame = () => normalizeRenderedOutput(editorContainer, terminal.columns);
		const waitForInspector = () => vi.waitFor(() => expect(frame()).toContain("Read-only snapshot"));
		editorContainer.addChild(editor);
		ui.addChild(widgetContainerAbove);
		ui.addChild(editorContainer);
		ui.setFocus(editor);
		ui.start();
		try {
			harness.setResponses([modelTurn]);
			const entries = structuredClone(harness.sessionManager.getBranch());
			const open = harness.session.prompt("/threat-model");
			await waitForInspector();
			const before = await store.load();
			press(":", ..."!archive-retention", "\r");
			expect(frame()).toContain("scenario archive-retention ·");
			press("f", "f", "f", "/", ..."stated retention", "\r", "\r");
			const inspected = frame();
			expect(inspected).toContain("Threat model · Scenarios");
			expect(inspected).toContain("Notes › Archive");
			expect(inspected).toContain("Filter: Unknown · Search: stated retention");
			expect(inspected).toContain("scenario archive-retention ·");
			expect(inspected).toContain("Archived notes have no stated retention period.");
			expect(inspected).not.toContain("Live retention notes");
			press("a");
			expect(frame()).toBe(inspected);
			press("q");
			await open;

			const coordinates = [
				"Scope ID: archive",
				"Stage: S3",
				"Record: scenario archive-retention",
				`Snapshot ID: ${snapshotId} (read-only)`,
			];
			const draft = [
				"What should I check in this snapshot? Model queries use live data.",
				"Threat model coordinates (identifiers only):",
				...coordinates,
			].join("\n");
			expect(editor.getText()).toBe(draft);
			await flushTui(ui, terminal);
			const chat = terminal.getViewport().join("\n");
			expect(chat).toContain("Threat model · Chat draft (not sent)");
			for (const line of coordinates) expect(chat).toContain(line);
			expect(chat).not.toContain("Archived notes have no stated retention period.");
			press(..." Please review.");
			const editedDraft = `${draft} Please review.`;
			expect(editor.getText()).toBe(editedDraft);
			expect(await store.load()).toEqual(before);

			const resume = harness.session.prompt("/threat-model");
			await waitForInspector();
			expect(frame()).toBe(inspected);
			expect(normalizeRenderedOutput(widgetContainerAbove)).not.toContain("Chat draft");
			press("\x1b", "\x1b", "\x1b"); // Details, filters, then the inspector.
			await resume;
			expect(editor.getText()).toBe(editedDraft);
			expect(await store.load()).toEqual(before);
			expect(harness.sessionManager.getBranch()).toEqual(entries);
			expect(onSubmit).not.toHaveBeenCalled();
			expect(modelTurn).not.toHaveBeenCalled();
			expect(notify).not.toHaveBeenCalled();
			expect(errors).toEqual([]);
		} finally {
			ui.stop();
			await cleanup();
		}
	});

	test("clears queued threat-model navigation when the chat run is aborted", async () => {
		const select = vi.fn<ExtensionUIContext["select"]>();
		select.mockResolvedValueOnce("Inspect the saved draft").mockResolvedValueOnce("Approve");
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		const { harness, store, saved, errors, cleanup } = await openNotesWorkbench(
			createTestUiContext({ select, notify }),
		);
		const followUp = Promise.withResolvers<void>();
		try {
			await harness.session.prompt("/threat-model");
			const opened = await store.load();
			expect(opened?.workspace.focus).toEqual(saved.workspace.focus);
			expect(opened?.workspace.records).toEqual(saved.workspace.records);
			expect(opened?.workspace.snapshots).toEqual(saved.workspace.snapshots);
			const streaming = vi.fn();
			harness.setResponses([
				fauxAssistantMessage(fauxToolCall("tm_drill", { scopeId: "archive" }), { stopReason: "toolUse" }),
				async () => {
					streaming();
					await followUp.promise;
					return fauxAssistantMessage("The archive is ready to review.");
				},
			]);
			const prompt = harness.session.prompt("Open the Archive scope after this turn.");
			try {
				await vi.waitFor(() => expect(streaming).toHaveBeenCalledOnce());
				expect(getToolResult(harness, "tm_drill").details).toMatchObject({ status: "queued" });
			} finally {
				const abort = harness.session.abort();
				followUp.resolve();
				await Promise.all([abort, prompt]);
			}
			expect(harness.eventsOfType("agent_settled").at(-1)?.aborted).toBe(true);
			expect(await store.load()).toEqual(opened);
			expect(notify).not.toHaveBeenCalled();

			// The workbench must be available immediately, before another chat run can clear pending work.
			select.mockResolvedValueOnce("Inspect the saved draft");
			await harness.session.prompt("/threat-model");
			expect(select).toHaveBeenCalledTimes(3);
			expect(notify).not.toHaveBeenCalled();

			select.mockResolvedValueOnce("Decline");
			harness.setResponses([
				fauxAssistantMessage(fauxToolCall("tm_drill", { scopeId: "archive" }), { stopReason: "toolUse" }),
				fauxAssistantMessage("The notebook stays open."),
			]);
			await harness.session.prompt("Ask again before opening the Archive scope.");
			expect(select).toHaveBeenCalledTimes(4);
			expect(getToolResult(harness, "tm_drill").details).toMatchObject({ status: "declined" });
			expect(harness.eventsOfType("agent_settled").at(-1)?.aborted).toBe(false);
			expect(await store.load()).toEqual(opened);
			expect(notify).not.toHaveBeenCalled();
			expect(errors).toEqual([]);
		} finally {
			await cleanup();
		}
	});

	test.each(["quit", "resume"] as const)(
		"persists the highlighted DFD record after selecting DFD and pressing Escape, then clears status on %s",
		async (reason) => {
			const terminal = new VirtualTerminal(100, 24);
			const tui: TUI = new TuiMainScreen(terminal);
			const frames: string[] = [];
			const keys = new KeybindingsManager();
			const setStatus = vi.fn<ExtensionUIContext["setStatus"]>();
			const ui = createTestUiContext({
				setStatus,
				select: async () => "Inspect the saved draft",
				custom: async <T>(
					factory: (
						tui: TUI,
						theme: Theme,
						keys: KeybindingsManager,
						done: (result: T) => void,
					) => Component | Promise<Component>,
				) => {
					const done = vi.fn<(result: T) => void>();
					const inspector = await factory(tui, theme, keys, done);
					tui.addChild(inspector);
					tui.setFocus(inspector);
					tui.start();
					try {
						await flushTui(tui, terminal);
						frames.push(terminal.getViewport().join("\n"));
						terminal.sendInput("2");
						await flushTui(tui, terminal);
						frames.push(terminal.getViewport().join("\n"));
						terminal.sendInput("\x1b");
						await vi.waitFor(() => expect(done).toHaveBeenCalledOnce());
						return done.mock.calls[0][0];
					} finally {
						tui.stop();
					}
				},
			});
			const { harness, store, saved, errors, cleanup } = await openNotesWorkbench(ui);
			try {
				await harness.session.prompt("/threat-model");
				expect(frames[0]).toContain("→ Scope: Notes");
				expect(frames[1]).toContain("Threat model · DFD");
				expect(frames[1]).toContain("→ Zone · Unlinked: Local notebook");
				const after = await store.load();
				expect(after?.workspace).toMatchObject({
					rootScopeId: saved.workspace.rootScopeId,
					records: saved.workspace.records,
					snapshots: saved.workspace.snapshots,
					surveyFingerprints: [],
					focus: { scopeId: "notes", stage: "S2", record: { kind: "trust-zone", id: "local" } },
				});
				expect(setStatus).toHaveBeenLastCalledWith("threat-model", "TM · DFD · local · pending");
				await emitSessionShutdownEvent(harness.session.extensionRunner, { type: "session_shutdown", reason });
				expect(setStatus).toHaveBeenLastCalledWith("threat-model", undefined);
				if (reason === "resume") {
					setStatus.mockClear();
					await harness.session.extensionRunner.emit({ type: "session_start", reason });
					expect(setStatus).not.toHaveBeenCalled();
				}
				expect(errors).toEqual([]);
			} finally {
				await cleanup();
			}
		},
	);

	test("uses remapped DFD controls and restores selection after local filters and Escape", async () => {
		const workspace = notesWorkspace("/notes-fixture");
		const [local] = workspace.records.trustZones;
		workspace.records.trustZones.push({ ...local, id: "archive-zone", title: "Archive tray" });
		for (const [id, title, targetZoneId] of [
			["edit", "Local edit", local.id],
			["share", "Shared copy", "archive-zone"],
			["retain", "Private copy", "archive-zone"],
		]) {
			workspace.records.dataFlows.push({
				id,
				title,
				scopeId: "notes",
				sourceZoneId: local.id,
				targetZoneId,
				dataCategories: ["Notes"],
				flowEdgeIds: [],
				evidenceIds: [],
			});
		}
		const width = 120;
		const tui = new TuiMainScreen(new VirtualTerminal(width, 40));
		const keys = new KeybindingsManager({
			"app.threatModel.dfd": "d",
			"app.threatModel.rowDown": "n",
			"app.threatModel.help": "h",
			"app.threatModel.search": "s",
			"app.threatModel.facet": "v",
			"app.threatModel.clearFacet": "q",
			"app.threatModel.mode": "z",
		});
		const ui = createTestUiContext({
			custom: async (factory) => {
				const done = vi.fn();
				const inspector = await factory(tui, theme, keys, done);
				const press = (...inputs: string[]) => {
					for (const input of inputs) inspector.handleInput?.(input);
					return stripTerminalSequences(inspector.render(width).join("\n"));
				};
				const selected = /→ Boundary · Unlinked: [^\n]*Private copy/u;
				expect(press("2")).toContain("[1 Scopes]");
				const overview = press("d");
				expect(overview).toContain("[d DFD]");
				expect(overview).toContain("Level 1 · Zones");
				for (const hint of ["h help", "z mode", "s search", "v filter"]) expect(overview).toContain(hint);
				expect(press("h")).toContain("keyboard help");
				expect(press("\x1b")).toBe(overview);
				expect(press("n", "n")).toMatch(selected);

				const boundary = press("v");
				expect(boundary).toContain("Filter: Boundary");
				expect(boundary).toMatch(selected);
				expect(boundary).not.toContain("Local edit");
				expect(press("/")).toBe(boundary);
				expect(press("s", ..."discard")).toContain("! excludes): discard");
				expect(press("\x1b")).toBe(boundary);
				const excluded = press("s", ..."!private", "\r");
				expect(excluded).toContain("Search: !private");
				expect(excluded).toMatch(/→ Boundary · Unlinked: [^\n]*Shared copy/u);
				expect(excluded).not.toContain("Private copy");
				const searchOnly = press("q");
				expect(searchOnly).toContain("Search: !private");
				expect(searchOnly).toContain("Local edit");
				expect(searchOnly).not.toContain("Filter: Boundary");
				expect(press("\x1b")).toMatch(selected);

				expect(press("z")).toContain("Level 2 · Scope");
				expect(press("\r")).toContain("data-flow retain");
				const withoutDetails = press("\x1b");
				expect(withoutDetails).toContain("Level 2 · Scope");
				expect(withoutDetails).not.toContain("data-flow retain");
				const restored = press("\x1b");
				expect(restored).toContain("Level 1 · Zones");
				expect(restored).toMatch(selected);
				expect(done).not.toHaveBeenCalled();
				press("\x1b");
				expect(done).toHaveBeenCalledExactlyOnceWith({
					focus: { scopeId: "notes", stage: "S2", record: { kind: "data-flow", id: "retain" } },
				});
				return undefined as never;
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		try {
			await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
			await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
		} finally {
			harness.cleanup();
		}
	});

	test("renders canonical DFD art in LR and TD, pans clipped art, and keeps the narrow record list", async () => {
		const workspace = notesWorkspace("/notes-fixture");
		const components = ["Notebook writer", "Local indexing process", "Archive storage"];
		const nodes = components.map((label, index) => ({
			id: `component-${index}`,
			label,
			kind: "process" as const,
			boundary: "project" as const,
			description: "Local notes",
			files: [],
			technologies: [],
		}));
		workspace.flowGraph.nodes = nodes;
		workspace.records.scopes[0].flowNodeIds = nodes.map(({ id }) => id);
		workspace.records.trustZones[0].flowNodeIds = [nodes[0].id, nodes[1].id];
		workspace.records.trustZones.push(
			{
				id: "store",
				scopeId: "notes",
				title: "Archive",
				flowNodeIds: [nodes[2].id],
				trustAssumptions: [],
				evidenceIds: [],
			},
			{
				id: "remote",
				scopeId: "notes",
				title: "Offline review",
				flowNodeIds: [],
				trustAssumptions: [],
				evidenceIds: [],
			},
		);
		for (const [index, title] of ["Write notebook", "Store review notes"].entries()) {
			const id = `write-${index}`;
			workspace.flowGraph.edges.push({
				id,
				label: title,
				source: nodes[index].id,
				target: nodes[index + 1].id,
				kind: "write",
				confidence: "detected",
				count: 1,
				evidence: [],
			});
			workspace.records.dataFlows.push({
				id,
				title,
				scopeId: "notes",
				sourceZoneId: "local",
				targetZoneId: index === 0 ? "local" : "store",
				dataCategories: ["Notes"],
				flowEdgeIds: [id],
				evidenceIds: [],
			});
		}
		workspace.focus = { scopeId: "notes", stage: "S2", record: { kind: "data-flow", id: "write-1" } };
		const [shard] = compileMermaidDfd(workspace.flowGraph, workspace.records, "notes");
		const lr = renderThemedMermaid(shard.source, theme)!;
		const td = renderThemedMermaid(shard.source.replace(/^flowchart LR/u, "flowchart TD"), theme)!;
		expect(lr.warnings).toEqual([]);
		expect(td.warnings).toEqual([]);
		const tdWidth = Math.max(64, td.width);
		expect(lr.width).toBeGreaterThan(tdWidth);
		const terminal = { rows: 120 };
		const tui = { terminal, requestRender: vi.fn() } as unknown as TUI;
		const keys = new KeybindingsManager({
			"app.tree.foldOrUp": "b",
			"app.tree.unfoldOrDown": "f",
			"app.threatModel.facet": "v",
		});
		const ui = createTestUiContext({
			custom: async (factory) => {
				const result: unknown[] = [];
				const inspector = await factory(tui, theme, keys, (value) => result.push(value));
				for (const key of ["m", "m", "m"]) inspector.handleInput?.(key);
				const frame = (width: number) => {
					const lines = inspector.render(width);
					expect(Math.max(...lines.map(visibleWidth))).toBeLessThanOrEqual(width);
					return stripTerminalSequences(lines.join("\n"));
				};
				const wide = frame(lr.width + 8);
				expect(wide).not.toMatch(
					/Pending|Coverage unavailable|stale evidence|unavailable evidence|unverified evidence|unknown controls|project warnings/,
				);
				expect(wide).toContain("DFD 1/1 · Model only · Selected flow shown");
				expect(wide).toContain("→ Boundary: Local notebook → Archive");
				const art = (lines: string[]) => stripTerminalSequences(lines.join("\n"));
				expect(wide).toContain(art(lr.lines));
				expect(frame(tdWidth)).toContain(art(td.lines));
				// Reduce height until only the horizontal art fits, then pan its column window.
				let clipped = "";
				for (let rows = 10; rows < 120; rows++) {
					terminal.rows = rows;
					clipped = frame(tdWidth);
					if (clipped.includes("cols 1–") && !clipped.includes(" · rows ")) break;
				}
				expect(clipped).toContain(`cols 1–${tdWidth}/${lr.width}`);
				const panHint = `${formatKeyText("alt+left")}/${formatKeyText("alt+right")} pan`;
				expect(clipped).toContain(panHint);
				expect(clipped).not.toContain("b/f pan");
				// Remapped tree fold/unfold bindings must not hijack threat-model horizontal pan.
				inspector.handleInput?.("f");
				expect(frame(tdWidth)).toBe(clipped);
				inspector.handleInput?.("\x1b[1;3C");
				expect(frame(tdWidth)).not.toContain("cols 1–");
				inspector.handleInput?.("\x1b[1;3D");
				expect(frame(tdWidth)).toBe(clipped);
				terminal.rows = 40;
				const narrow = frame(63);
				expect(narrow).toContain("Resize terminal to show DFD");
				expect(narrow).toContain("→ Boundary: Local notebook → Archive");
				expect(narrow).toContain("Zone · Unlinked: Offline review");
				expect(narrow).not.toContain("No flow or zone records");
				inspector.handleInput?.("\x1b");
				expect(result).toEqual([]);
				inspector.handleInput?.("\x1b");
				expect(result).toEqual([{ focus: workspace.focus }]);
				return result[0] as never;
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		try {
			await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
			await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
		} finally {
			harness.cleanup();
		}
	});

	test("scrolls a tall DFD with configured keys without moving the selected record", async () => {
		const workspace = notesWorkspace("/notes-fixture");
		const [local] = workspace.records.trustZones;
		for (let i = 1; i <= 7; i++) {
			const id = `archive-${i}`;
			workspace.records.trustZones.push({ ...local, id, title: `Archive ${i}` });
			workspace.records.dataFlows.push({
				id: `save-${i}`,
				title: `Save notebook ${i}`,
				scopeId: "notes",
				sourceZoneId: i === 1 ? local.id : `archive-${i - 1}`,
				targetZoneId: id,
				dataCategories: [],
				flowEdgeIds: [],
				evidenceIds: [],
			});
		}
		workspace.focus = { scopeId: "notes", stage: "S2", record: { kind: "data-flow", id: "save-1" } };
		const width = 96;
		const height = 17;
		const tui: TUI = new TuiMainScreen(new VirtualTerminal(width, height));
		const keys = new KeybindingsManager({ "app.threatModel.panUp": "u", "app.threatModel.panDown": "d" });
		const ui = createTestUiContext({
			custom: async (factory) => {
				const done = vi.fn();
				const inspector = await factory(tui, theme, keys, done);
				for (const key of ["m", "m", "m"]) inspector.handleInput?.(key);
				const frame = () => {
					const lines = inspector.render(width);
					expect(lines.length).toBeLessThanOrEqual(height - 4);
					expect(lines.every((line) => visibleWidth(line) <= width)).toBe(true);
					return stripTerminalSequences(lines.join("\n"));
				};
				const start = frame();
				expect(start).toMatch(/DFD 1\/1 · rows 1–\d+\/\d+/u);
				expect(start).toContain("┌");
				expect(start).toContain("u/d scroll");
				expect(start).not.toContain("Resize terminal");
				inspector.handleInput?.("d");
				const down = frame();
				expect(down).toMatch(/DFD 1\/1 · rows (?:[2-9]|\d{2,})–\d+\/\d+/u);
				expect(down).toContain("→ Boundary · Unlinked: Local notebook → Archive 1");
				inspector.handleInput?.("u");
				expect(frame()).toBe(start);
				inspector.handleInput?.("\x1b");
				expect(done).not.toHaveBeenCalled();
				inspector.handleInput?.("\x1b");
				expect(done).toHaveBeenCalledExactlyOnceWith({ focus: workspace.focus });
				return undefined as never;
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		try {
			await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
			await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
		} finally {
			harness.cleanup();
		}
	});

	test("renders escaped zone-only DFD labels without decoding literal entities twice", async () => {
		const workspace = notesWorkspace("/notes-fixture");
		const [local] = workspace.records.trustZones;
		local.title = "(notes) [v1]";
		workspace.records.trustZones.push({ ...local, id: "archive", title: '"Draft" #40;tag#41;' });
		workspace.records.dataFlows.push({
			id: "save-draft",
			title: "Save draft",
			scopeId: "notes",
			sourceZoneId: "local",
			targetZoneId: "archive",
			dataCategories: ["Notes"],
			flowEdgeIds: [],
			evidenceIds: [],
		});
		workspace.focus = { scopeId: "notes", stage: "S2", record: { kind: "data-flow", id: "save-draft" } };
		const [shard] = compileMermaidDfd(workspace.flowGraph, workspace.records, "notes");
		expect(shard.source).toContain("#40;zone only#41;");

		const width = 96;
		const tui: TUI = new TuiMainScreen(new VirtualTerminal(width, 40));
		const ui = createTestUiContext({
			custom: async (factory) => {
				const inspector = await factory(tui, theme, new KeybindingsManager(), () => {});
				for (const key of ["m", "m", "m"]) inspector.handleInput?.(key);
				const lines = inspector.render(width);
				expect(Math.max(...lines.map(visibleWidth))).toBeLessThanOrEqual(width);
				const frame = lines.map(stripTerminalSequences);
				const header = frame.findIndex((line) => line.startsWith("DFD 1/1 · Model only · Selected flow shown"));
				const firstRecord = frame.findIndex((line) => line.startsWith("→ Boundary · Unlinked:"));
				expect(header).toBeGreaterThanOrEqual(0);
				expect(firstRecord).toBeGreaterThan(header + 1);
				const art = frame.slice(header + 1, firstRecord).join("\n");
				expect(art).toContain("(zone only)");
				expect(art).toContain("(notes)");
				expect(art).toContain("[v1]");
				expect(art).toContain('"Draft"');
				expect(art).toContain("#40;tag#41;");
				expect(art).not.toContain("(tag)");
				expect(art).not.toContain("#40;zone only#41;");
				return undefined as never;
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		try {
			await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
			await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
		} finally {
			harness.cleanup();
		}
	});

	test.each(["compaction", "branch"] as const)(
		"excludes saved UI-only receipts from %s summary requests",
		async (kind) => {
			const session = SessionManager.inMemory();
			const receipt = buildStageCardMessage({ kind: "stage-complete", stage: "S2", filesRead: 17 });
			const conversation = "Review the local notebook architecture.";
			const annotation = "Ordinary extension context about the notebook.";
			session.appendMessage({ role: "user", content: conversation, timestamp: 1 });
			session.appendCustomEntry(receipt.customType, { content: receipt.content });
			session.appendCustomMessageEntry("notes-context", annotation, true);
			const entries = session.getBranch();
			expect(entries[1]).toMatchObject({
				type: "custom",
				customType: receipt.customType,
				data: { content: receipt.content },
			});
			const faux = registerFauxProvider();
			const streamFn = vi.fn<StreamFn>((model, _context) => {
				const response = {
					...fauxAssistantMessage("Notebook architecture summary"),
					api: model.api,
					provider: model.provider,
					model: model.id,
				};
				const stream = createAssistantMessageEventStream();
				stream.push({ type: "done", reason: "stop", message: response });
				return stream;
			});
			try {
				const model = faux.getModel();
				if (kind === "compaction") {
					const summary = await generateSummary(
						entries.flatMap(sessionEntryToContextMessages),
						model,
						undefined,
						undefined,
						undefined,
						undefined,
						undefined,
						undefined,
						undefined,
						streamFn,
					);
					expect(summary).toBe("Notebook architecture summary");
				} else {
					const result = await generateBranchSummary(entries, {
						model,
						streamFn,
						signal: new AbortController().signal,
					});
					expect(result.summary).toContain("Notebook architecture summary");
				}
				expect(streamFn).toHaveBeenCalledOnce();
				const request = JSON.stringify(streamFn.mock.calls[0][1].messages);
				expect(request).toContain(conversation);
				expect(request).toContain(annotation);
				expect(request).not.toContain(receipt.content);
			} finally {
				faux.unregister();
			}
		},
	);
});
