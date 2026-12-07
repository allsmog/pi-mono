import * as util from "node:util";
import { beforeAll, describe, expect, test, vi } from "vitest";
import { type Component, Container } from "../../tui/src/tui.ts";
import type { ExtensionDisplayStream, ExtensionUIContext } from "../src/core/extensions/types.ts";
import type { TreeSelectorComponent } from "../src/modes/interactive/components/tree-selector.ts";
import { InteractiveMode } from "../src/modes/interactive/interactive-mode.ts";
import { initTheme } from "../src/modes/interactive/theme/theme.ts";
import { createHarness } from "./suite/harness.ts";
import { userMsg } from "./utilities.ts";

// Count how much text the display stream cleans, to check that each chunk is not re-cleaned with all earlier text.
vi.mock("node:util", async (importOriginal) => {
	const actual = await importOriginal<typeof util>();
	return { ...actual, stripVTControlCharacters: vi.fn(actual.stripVTControlCharacters) };
});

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

/** Open a display stream that the interactive host must provide. */
function openStream(ui: ExtensionUIContext, options: { label: string; signal?: AbortSignal }): ExtensionDisplayStream {
	const stream = ui.openDisplayStream?.(options);
	if (!stream) throw new Error(`Display stream "${options.label}" was not opened`);
	return stream;
}

function renderedText(container: Container): string {
	return container
		.render(200)
		.map((line) => util.stripVTControlCharacters(line).trimEnd())
		.join("\n")
		.trim();
}

class TextComponent implements Component {
	private text: string;

	constructor(text: string) {
		this.text = text;
	}

	getText(): string {
		return this.text;
	}

	setText(text: string): void {
		this.text = text;
	}

	render(): string[] {
		return [this.text];
	}

	invalidate(): void {}
}

describe("InteractiveMode display stream text", () => {
	beforeAll(() => initTheme("dark"));

	test("cleans each appended chunk with only its open line, not the whole segment", () => {
		const strip = vi.mocked(util.stripVTControlCharacters);
		const stream = openStream(fixture().ui, { label: "Display" });
		strip.mockClear();
		const chunk = "word ".repeat(10);
		let appended = 0;
		for (let i = 0; i < 2_000; i++) {
			const delta = i % 4 === 3 ? `${chunk}\n` : chunk;
			stream.appendText(delta);
			appended += delta.length;
		}
		const cleaned = strip.mock.calls.reduce((total, [text]) => total + text.length, 0);
		// Re-cleaning the segment on every chunk would clean about appended * 1000 characters.
		expect(cleaned).toBeLessThan(appended * 4);
	});

	test("handles control sequences and CRLF split across chunks like whole text", () => {
		const whole =
			"# Head\r\nred \u001b[31mtext\u001b[0m and \u001b]8;;https://x\u0007link\u001b]8;;\u0007\r\nlast \u0007line";
		const split = fixture();
		const splitStream = openStream(split.ui, { label: "Display" });
		for (const delta of [
			"# He",
			"ad\r",
			"\nred \u001b[3",
			"1mtext\u001b",
			"[0m and \u001b]8;;htt",
			"ps://x\u0007link\u001b]8",
			";;\u0007\r",
			"\nlast \u0007",
			"line",
		]) {
			splitStream.appendText(delta);
		}
		const once = fixture();
		openStream(once.ui, { label: "Display" }).appendText(whole);

		const output = renderedText(split.context.chatContainer);
		expect(output).toBe(renderedText(once.context.chatContainer));
		expect(output).toContain("red text and link");
		expect(output).toContain("last line");
		expect(output).not.toMatch(/\[3|1m|8;;|https/);
	});
});

describe("InteractiveMode display stream blocks", () => {
	beforeAll(() => initTheme("dark"));

	test("renders all Markdown chunks and resolved tools in place, then freezes on finish", () => {
		const { ui, context } = fixture();
		const { chatContainer } = context;
		chatContainer.addChild(new TextComponent("BEFORE"));
		const stream = openStream(ui, { label: "Display" });
		stream.appendText("# Exact hea");
		stream.appendText("ding\n\n```text\n  FIRST_LINE\n  SECOND_LINE\n```\n\n");
		stream.appendText(Array.from({ length: 100 }, (_, i) => `long stream marker ${i}\n\n`).join(""));
		const row = stream.startTool("DISPLAY_TOOL");
		expect(renderedText(chatContainer)).toContain("DISPLAY_TOOL");
		const unfinished = stream.startTool("UNFINISHED_TOOL");
		stream.appendText("**AFTER_TOOL**");
		const compact = stream.startTool("COMPACT_TOOL");
		compact.finish({ summary: "one-line result", ok: true });
		row.finish({ summary: "summary one\nsummary two", ok: false });
		row.finish({ summary: "DUPLICATE", ok: true });
		chatContainer.addChild(new TextComponent("AFTER"));
		stream.finish();
		stream.appendText("LATE");
		unfinished.finish({ summary: "LATE", ok: true });
		stream.startTool("LATE").finish({ summary: "LATE", ok: true });

		const output = renderedText(chatContainer);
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
		expect(renderedText(chatContainer)).toBe("BEFORE\nAFTER");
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
		expect(renderedText(context.chatContainer)).toContain("Rebuild");
		expect(renderedText(context.chatContainer)).not.toContain("Abort");
		context.renderSessionEntries.mockImplementation(() => {
			context.chatContainer.addChild(new TextComponent("SESSION_ENTRY"));
		});
		rebuild();
		tool.finish({ summary: "LATE_TOOL_RESULT", ok: true });
		active.appendText("LATE_TEXT");
		active.finish();
		const output = renderedText(context.chatContainer);
		expect(output).toMatch(/^SESSION_ENTRY\n[\s\S]*Rebuild[\s\S]*Pending — LATE_TOOL_RESULT[\s\S]*LATE_TEXT$/);
		expect(output).not.toMatch(/Abort|FINISHED_OUTPUT/);
		rebuild();
		expect(renderedText(context.chatContainer)).toBe("SESSION_ENTRY");
		openStream(ui, { label: "New block" }).finish();
		expect(renderedText(context.chatContainer)).toMatch(/^SESSION_ENTRY\n\n\s*New block$/);
	});

	test("a block disposed while the chat is rebuilt is not re-attached", () => {
		const { ui, context, rebuild } = fixture();
		const stream = openStream(ui, { label: "Disposed during rebuild" });
		context.renderSessionEntries.mockImplementation(() => stream.dispose());
		rebuild();
		stream.appendText("LATE");
		expect(context.chatContainer.children).toHaveLength(0);
	});

	test.each(["successful", "rejected"] as const)(
		"clears shutdown-created blocks during a %s direct reload",
		async (outcome) => {
			const { ui, context } = fixture();
			const output = () => renderedText(context.chatContainer);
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
		const output = () => renderedText(context.chatContainer);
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
		const editor = new TextComponent("");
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
