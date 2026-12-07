import type { StreamFn } from "@earendil-works/pi-agent-core";
import { createAssistantMessageEventStream, fauxAssistantMessage, fauxToolCall } from "@earendil-works/pi-ai";
import { registerFauxProvider } from "@earendil-works/pi-ai/compat";
import { stripTerminalSequences } from "@earendil-works/pi-tui";
import { beforeAll, describe, expect, test, vi } from "vitest";
import { type Component, Container, type TUI } from "../../tui/src/tui.ts";
import { TuiMainScreen } from "../../tui/src/tui-main-screen.ts";
import { VirtualTerminal } from "../../tui/test/virtual-terminal.ts";
import { generateBranchSummary } from "../src/core/compaction/branch-summarization.ts";
import { generateSummary } from "../src/core/compaction/compaction.ts";
import { emitSessionShutdownEvent } from "../src/core/extensions/runner.ts";
import type { ExtensionUIContext } from "../src/core/extensions/types.ts";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import { SessionManager, sessionEntryToContextMessages } from "../src/core/session-manager.ts";
import { buildStageCardMessage, createThreatModelStageDisplay } from "../src/extensions/threat-model/stream-ui.ts";
import { CustomEditor } from "../src/modes/interactive/components/custom-editor.ts";
import { InteractiveMode } from "../src/modes/interactive/interactive-mode.ts";
import { getEditorTheme, initTheme, type Theme, theme } from "../src/modes/interactive/theme/theme.ts";
import { createTestUiContext, getToolResult } from "./suite/harness.ts";
import { archiveWorkspace, inspectWorkspace, notesWorkspace, openWorkbench } from "./threat-model-fixtures.ts";

function renderedText(container: Container, width = 220): string {
	return container
		.render(width)
		.map((line) => stripTerminalSequences(line).trimEnd())
		.join("\n")
		.trim();
}

async function flushTui(tui: TUI, terminal: VirtualTerminal): Promise<void> {
	tui.requestRender(true);
	await Promise.resolve();
	await terminal.waitForRender();
}

/** Bind the interactive host's display streams to a bare chat container. */
function displayHost() {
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
	return { chatContainer: context.chatContainer, ui: createUI.call(context), rebuild: () => rebuild.call(context) };
}

describe("threat-model stage activity rows", () => {
	beforeAll(() => initTheme("dark"));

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
	] as const)("renders $label as an ephemeral stage activity row", ({ metrics, segments }) => {
		const { ui, chatContainer, rebuild } = displayHost();
		const activity = createThreatModelStageDisplay(ui, "S2")!;
		const event = { kind: "stage-metrics", stage: "S2", metrics } as const;
		activity.onProgress({ kind: "text-delta", stage: "S2", delta: "Reviewing notebook flows" });
		activity.onProgress({ ...event, stage: "S1" });
		expect(renderedText(chatContainer)).not.toContain("stage activity");
		activity.onProgress(event);
		activity.finish();
		const rendered = renderedText(chatContainer);
		expect(rendered).toContain(`Reviewing notebook flows\n stage activity — ${segments.join(" · ")}`);
		activity.onProgress(event);
		expect(renderedText(chatContainer)).toBe(rendered);
		rebuild();
		expect(renderedText(chatContainer)).toBe("");
	});
});

describe("threat-model workbench in interactive mode", () => {
	beforeAll(() => initTheme("dark"));

	test("opens unselected live focus in Triage and keeps numeric view navigation", async () => {
		const workspace = archiveWorkspace("/notes-fixture");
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
		expect(await inspectWorkspace(ui, workspace)).toEqual({ focus: workspace.focus });
	});

	test("opens an editable unsent chat draft and returns to the exact record", async () => {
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
		const { harness, store, errors, cleanup } = await openWorkbench(workbenchUI, (root) => {
			const workspace = archiveWorkspace(root);
			const [selected] = workspace.records.scenarios;
			workspace.records.scenarios.unshift({ ...selected, id: "other-retention", concern: "A second notebook." });
			workspace.focus = { scopeId: "archive", stage: "S1", record: { kind: "scope", id: "archive" } };
			return workspace;
		});
		const modelTurn = vi.fn(() => fauxAssistantMessage("Unexpected model turn while drafting."));
		const press = (...keys: string[]) => {
			for (const key of keys) terminal.sendInput(key);
		};
		const frame = () => renderedText(editorContainer, terminal.columns);
		const waitForInspector = () => vi.waitFor(() => expect(frame()).toMatch(/Threat model · (Scopes|Scenarios)/));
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
			// Select the second scenario first: leaving the filters restores the selection they started from.
			press("3", "\x1b[B", "f", "f", "f", "/", ..."stated retention", "\r", "\r");
			const inspected = frame();
			expect(inspected).toContain("Threat model · Scenarios");
			expect(inspected).toContain("Notes › Archive");
			expect(inspected).toContain("Filter: Unknown · Search: stated retention");
			expect(inspected).toContain("scenario archive-retention ·");
			expect(inspected).toContain("Archived notes have no stated retention period.");
			press("a");
			expect(frame()).toBe(inspected);
			press("q");
			await open;

			const coordinates = ["Scope ID: archive", "Stage: S3", "Record: scenario archive-retention", "Model: live"];
			const draft = [
				"What should I clarify about this model item?",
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
			expect(renderedText(widgetContainerAbove)).not.toContain("Chat draft");
			press("\x1b", "\x1b", "\x1b"); // Details, filters, then the inspector.
			await resume;
			expect(editor.getText()).toBe(editedDraft);
			expect((await store.load())?.workspace).toEqual({
				...before?.workspace,
				focus: { scopeId: "archive", stage: "S3", record: { kind: "scenario", id: "archive-retention" } },
			});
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

	test("clears queued navigation when the chat run is aborted", async () => {
		const select = vi.fn<ExtensionUIContext["select"]>();
		select.mockResolvedValueOnce("Inspect the saved draft").mockResolvedValueOnce("Approve");
		const notify = vi.fn<ExtensionUIContext["notify"]>();
		const { harness, store, saved, errors, cleanup } = await openWorkbench(createTestUiContext({ select, notify }));
		const followUp = Promise.withResolvers<void>();
		try {
			await harness.session.prompt("/threat-model");
			const opened = await store.load();
			expect(opened?.workspace.focus).toEqual(saved.workspace.focus);
			expect(opened?.workspace.records).toEqual(saved.workspace.records);
			expect(opened?.workspace.completions).toEqual(saved.workspace.completions);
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
			const { harness, store, saved, errors, cleanup } = await openWorkbench(ui);
			try {
				await harness.session.prompt("/threat-model");
				expect(frames[0]).toContain("→ Scope: Notes");
				expect(frames[1]).toContain("Threat model · DFD");
				expect(frames[1]).toContain("→ Zone · Unlinked: Local notebook");
				const after = await store.load();
				expect(after?.workspace).toMatchObject({
					rootScopeId: saved.workspace.rootScopeId,
					records: saved.workspace.records,
					completions: saved.workspace.completions,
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
		await inspectWorkspace(ui, workspace);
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
