import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readdir, readFile, realpath, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
	fauxAssistantMessage,
	fauxText,
	fauxThinking,
	fauxToolCall,
	getCurrentSystemPrompt,
	getCurrentTools,
	type TranscriptContext,
} from "@earendil-works/pi-ai";
import { type FauxResponseFactory, type FauxResponseStep, registerFauxProvider } from "@earendil-works/pi-ai/compat";
import {
	applyWorkspaceEdit,
	type ControlObservation,
	checkWorkspaceFreshness,
	completedStagesForScope,
	type ModelRecords,
	type Scope,
	type ThreatModelWorkspace,
	WorkspaceStore,
} from "@earendil-works/pi-threat-model";
import { Container, getKeybindings, setKeybindings, stripTerminalSequences, type TUI } from "@earendil-works/pi-tui";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { emitSessionShutdownEvent } from "../src/core/extensions/runner.ts";
import type { ExtensionUIContext, TerminalInputHandler } from "../src/core/extensions/types.ts";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import { SessionManager } from "../src/core/session-manager.ts";
import { renderFocusGrounding } from "../src/extensions/threat-model/compaction.ts";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { THREAT_MODEL_STAGE_ENTRY_TYPE } from "../src/extensions/threat-model/stream-ui.ts";
import { inspectThreatModel } from "../src/extensions/threat-model/tui.ts";
import { ExtensionSelectorComponent } from "../src/modes/interactive/components/extension-selector.ts";
import { InteractiveMode } from "../src/modes/interactive/interactive-mode.ts";
import { initTheme, theme } from "../src/modes/interactive/theme/theme.ts";
import { createHarness, createTestUiContext, getMessageText, getToolResult, type Harness } from "./suite/harness.ts";

const stages = ["S1", "S2", "S3", "S4", "S5", "S6"] as const;
const checkpoints = [...stages, "S7"];
const rootCheckpoints = ["S1", ...checkpoints];
type DraftStage = (typeof stages)[number];
type Inventory = { focus: string; scopes: Scope[]; regeneratingRecordIds: string[] };
const discoveryTools = ["tm_commit_stage", "tm_list_files", "tm_read_slice"];
const root = "scope:root";
const intake = "scope:order-intake";
const parsing = "scope:json-parsing";
const sourceFile = "src/http/body.js";
const providerFailure =
	"TM_PROVIDER_ERROR: The selected provider could not complete the request. Check its configuration or try another direct model.";
const objective = {
	id: "reliable-intake",
	title: "Reliable order intake",
	description: "Keep ordering available.",
	evidenceIds: [],
};
const scenario = {
	id: "request-handling",
	scopeId: root,
	title: "Keep request handling predictable",
	concern: "Review request resource limits for the deployed service.",
	architecturalAssumptions: ["Deployment policy has not been reviewed."],
	objectiveIds: [objective.id],
	trustZoneIds: [],
	dataFlowIds: [],
	evidenceIds: [],
};
const bodyControl: ControlObservation = {
	id: "body-budget",
	scenarioId: scenario.id,
	control: "Request body budget",
	state: "present",
	rationale: "The JSON handler has a static body size limit.",
	evidenceIds: [],
};
const parsingControl: ControlObservation = {
	id: "json-format-check",
	scenarioId: scenario.id,
	control: "JSON request format check",
	state: "present",
	rationale: "The body reader checks the request format.",
	evidenceIds: [],
};
const impact = {
	id: "order-availability",
	scenarioId: scenario.id,
	objectiveIds: [objective.id],
	level: "high" as const,
	consequence: "Reduced availability would interrupt order intake.",
	evidenceIds: [],
};
const mitigation = {
	id: "review-intake-limits",
	scenarioId: scenario.id,
	controlObservationIds: [bodyControl.id],
	impactAssessmentIds: [impact.id],
	recommendation: "Document and review consistent request limits.",
	priority: "unranked" as const,
	rationale: "Qualitative draft pending host ranking.",
	evidenceIds: [],
};
const leafScenario = {
	...scenario,
	id: "parsing-error-handling",
	scopeId: parsing,
	title: "Keep parsing errors consistent",
};
const cleanups: Array<() => void | Promise<void>> = [];

beforeAll(() => initTheme("dark"));
afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function createWorkbench(
	fixture: "orders" | "reports" = "orders",
	bindings?: ConstructorParameters<typeof KeybindingsManager>[0],
	transport: "standalone" | "paired" = "standalone",
) {
	const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-e2e-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const project = join(base, fixture === "orders" ? "flow-orders" : "reports");
	if (fixture === "orders") {
		await cp(fileURLToPath(new URL("../../../examples/flow-orders/", import.meta.url)), project, { recursive: true });
	} else {
		await mkdir(project);
		await writeFile(join(project, "package.json"), JSON.stringify({ name: "reports", private: true }));
		await writeFile(join(project, "index.js"), 'export const title = "Order reports";\n');
	}
	const config = join(base, "agent");
	vi.stubEnv("PI_CODING_AGENT_DIR", config);
	const storeDir = join(config, "threat-model");
	const workspaceKey = createHash("sha256").update(project).digest("hex");
	const store = new WorkspaceStore(storeDir, workspaceKey);
	// The harness's generated faux API exercises the standalone compatibility path.
	const pairedFaux = transport === "paired" ? registerFauxProvider({ api: "faux", provider: "faux" }) : undefined;
	if (pairedFaux) cleanups.push(pairedFaux.unregister);
	const sessionDir = join(base, "sessions");
	const screens: string[] = [];
	const detailScreens: string[] = [];
	const alerts: string[] = [];
	const terminalInput = new Set<TerminalInputHandler>();
	const input: Array<Array<string | ((screen: string) => Promise<void>)>> = [];
	const approvals: Array<{ title: string; options: string[] }> = [];
	const choices: string[] = [];
	const selectionKeys: string[][] = [];
	const concerns: string[] = [];
	const scriptFailures: unknown[] = [];
	const receiptReads: Promise<void>[] = [];
	let observingReceipts = false;
	const flushReceiptReads = () => Promise.all(receiptReads.splice(0));
	const keys = new KeybindingsManager(bindings);
	const previousKeys = getKeybindings();
	setKeybindings(keys);
	cleanups.push(() => setKeybindings(previousKeys));
	const chatContainer = new Container();
	const statuses: string[] = [];
	const streams: Array<{ label: string; finished: boolean }> = [];
	let editorText = "";
	const proto = InteractiveMode.prototype;
	const displayHost = {
		isInitialized: true,
		chatContainer,
		outputPad: 1,
		ui: { requestRender: vi.fn() },
		settingsManager: { getCodeBlockIndent: () => "  " },
		getMarkdownThemeWithSettings: Reflect.get(proto, "getMarkdownThemeWithSettings"),
	};
	const openNativeDisplay: (
		this: typeof displayHost,
		options: Parameters<NonNullable<ExtensionUIContext["openDisplayStream"]>>[0],
	) => ReturnType<NonNullable<ExtensionUIContext["openDisplayStream"]>> = Reflect.get(
		proto,
		"openExtensionDisplayStream",
	);
	const tui = { terminal: { rows: 40 }, requestRender: vi.fn() } as unknown as TUI;
	const custom: ExtensionUIContext["custom"] = async (factory) => {
		const result: unknown[] = [];
		const inspector = await factory(tui, theme, keys, (value) => result.push(value));
		const render = () => stripTerminalSequences(inspector.render(120).join("\n"));
		for (const key of input.shift() ?? ["\x1b"]) {
			if (typeof key === "function") {
				await key(render());
				continue;
			}
			inspector.handleInput?.(key);
			// Details are local: the first Escape closes the detail and the second exits.
			if (key === "\r" && result.length === 0) detailScreens.push(render());
		}
		screens.push(render());
		expect(result).toHaveLength(1);
		// `factory` is generic; only its typed `done` callback can supply the result.
		return result[0] as never;
	};
	const ui = createTestUiContext({
		custom,
		getEditorText: () => editorText,
		setEditorText: (value) => {
			editorText = value;
		},
		onTerminalInput(handler) {
			terminalInput.add(handler);
			return () => terminalInput.delete(handler);
		},
		openDisplayStream(options) {
			const native = openNativeDisplay.call(displayHost, options);
			if (!native) throw new Error("Expected an interactive display stream");
			const activity = { label: options.label, finished: false };
			streams.push(activity);
			return {
				...native,
				finish() {
					activity.finished = true;
					native.finish();
				},
			};
		},
		setStatus(_key, text) {
			if (text !== undefined) statuses.push(text);
		},
		notify: (message, level) => alerts.push(`${level}: ${message}`),
		input: async (label) => {
			expect(label).toBe("Describe the concern about this model record");
			return concerns.shift();
		},
		select: async (title, options) => {
			approvals.push({ title, options });
			const keys = selectionKeys.shift();
			if (keys) {
				let selected: string | undefined;
				const selector = new ExtensionSelectorComponent(
					title,
					options,
					(choice) => {
						selected = choice;
					},
					() => {},
				);
				try {
					for (const key of keys) selector.handleInput(key);
					expect(options).toContain(selected);
					return selected;
				} finally {
					selector.dispose();
				}
			}
			const choice = choices.shift();
			expect(options).toContain(choice);
			return choice;
		},
	});
	async function open(sessionManager = SessionManager.create(project, sessionDir)) {
		const harness = await createHarness({
			sessionManager,
			extensionFactories: [
				threatModelExtension,
				(pi) => {
					if (!pairedFaux) return;
					const model = pairedFaux.getModel();
					pi.registerProvider(model.provider, {
						baseUrl: model.baseUrl,
						apiKey: "faux-key",
						api: pairedFaux.api,
						models: [model],
					});
				},
			],
			initialActiveToolNames: ["read"],
			settings: { compaction: { enabled: false, keepRecentTokens: 1 } },
		});
		cleanups.push(harness.cleanup);
		// The harness allocates a new cwd for each session. Both point at the same temp checkout for real resume.
		await rm(harness.tempDir, { recursive: true });
		await symlink(project, harness.tempDir, "junction");
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui, onError: ({ error }) => alerts.push(error) });
		if (pairedFaux) expect(harness.session.model?.api).toBe("faux");
		return harness;
	}
	return {
		open,
		resume: (file: string) => open(SessionManager.open(file, sessionDir, project)),
		project,
		storeDir,
		screens,
		detailScreens,
		alerts,
		approvals,
		choices,
		selectionKeys,
		concerns,
		store,
		input,
		statuses,
		streams,
		get editorText() {
			return editorText;
		},
		setEditorText(value: string) {
			editorText = value;
		},
		interrupt() {
			for (const handler of terminalInput) expect(handler("\x1b")).toEqual({ consume: true });
		},
		renderStream(width = 120) {
			return stripTerminalSequences(chatContainer.render(width).join("\n"));
		},
		async load() {
			const stored = await store.load();
			expect(stored, alerts.join("\n")).toBeDefined();
			if (!stored) throw new Error("No workspace saved");
			return stored;
		},
		observeReceipts(harness: Harness) {
			if (!observingReceipts) {
				observingReceipts = true;
				const save = WorkspaceStore.prototype.save;
				const spy = vi.spyOn(WorkspaceStore.prototype, "save").mockImplementation(async function (
					this: WorkspaceStore,
					workspace,
					token,
				) {
					// Snapshot the store as each receipt arrives before allowing the next write (including S7).
					await flushReceiptReads();
					return save.call(this, workspace, token);
				});
				cleanups.push(() => void spy.mockRestore());
			}
			const receipts: Array<{ content: string; savedStages: string[] }> = [];
			cleanups.push(
				harness.session.subscribe((event) => {
					if (
						event.type !== "entry_appended" ||
						event.entry.type !== "custom" ||
						event.entry.customType !== THREAT_MODEL_STAGE_ENTRY_TYPE
					)
						return;
					const receipt = { content: stageCardContent(event.entry.data), savedStages: [] as string[] };
					receipts.push(receipt);
					receiptReads.push(
						store.load().then(
							(stored) => {
								if (!stored)
									scriptFailures.push(new Error("Receipt was sent before the workspace was created"));
								else receipt.savedStages = stored.workspace.snapshots.map(({ stage }) => stage);
							},
							(error) => void scriptFailures.push(error),
						),
					);
				}),
			);
			return receipts;
		},
		get turns() {
			if (!pairedFaux) throw new Error("Use the paired faux transport to measure turns");
			return pairedFaux.state.callCount;
		},
		async prompt(harness: Harness, text: string, steps: FauxResponseStep[] = [], expectedErrors: string[] = []) {
			const alertStart = alerts.length;
			const responses = pairedFaux ?? harness;
			responses.setResponses(
				steps.map((step) =>
					typeof step === "function"
						? async (...args: Parameters<FauxResponseFactory>) => {
								try {
									return await step(...args);
								} catch (error) {
									scriptFailures.push(error);
									throw error;
								}
							}
						: step,
				),
			);
			await harness.session.prompt(text);
			await flushReceiptReads();
			if (scriptFailures.length) throw scriptFailures.shift();
			expect(alerts.slice(alertStart).filter((alert) => alert.startsWith("error:"))).toEqual(expectedErrors);
			expect(responses.getPendingResponseCount(), text).toBe(0);
		},
	};
}

function stageCardContent(data: unknown): string {
	if (typeof data !== "object" || data === null || !("content" in data) || typeof data.content !== "string")
		throw new Error("Malformed stage card entry");
	return data.content;
}

function call(tool: string, args: Parameters<typeof fauxToolCall>[1]) {
	return fauxAssistantMessage(fauxToolCall(tool, args), { stopReason: "toolUse" });
}

function stageSteps(
	stage: DraftStage,
	scopeId: string,
	draft: (inventory: Inventory, evidenceId?: string) => Partial<ModelRecords>,
	options: { source?: string; targetIds?: string[] | ((ids: string[]) => void); privateChat?: string } = {},
): FauxResponseStep[] {
	let inventory: Inventory;
	const commitOnly = stage === "S5" || stage === "S6";
	if (commitOnly && options.source) throw new Error(`${stage} does not support source discovery`);
	const checkRequest = (context: TranscriptContext) => {
		const prompt = getCurrentSystemPrompt(context.messages);
		expect(prompt, getMessageText(context.messages.find(({ role }) => role === "user")).slice(0, 500)).toContain(
			`Defensive architecture workbench — ${stage}`,
		);
		expect(prompt).not.toContain("Threat model focus:");
		expect(
			getCurrentTools(context.messages)
				.map(({ name }) => name)
				.sort(),
		).toEqual(commitOnly ? ["tm_commit_stage"] : discoveryTools);
		if (options.privateChat) expect(JSON.stringify(context.messages)).not.toContain(options.privateChat);
	};
	const first: FauxResponseFactory = (context) => {
		checkRequest(context);
		const userMessages = context.messages.filter(({ role }) => role === "user");
		expect(userMessages).toHaveLength(1);
		expect(context.messages.filter(({ role }) => role === "toolResult")).toHaveLength(0);
		const text = getMessageText(userMessages[0]);
		const payload = /\[UNTRUSTED DATA ([a-f0-9]{32})\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(text);
		if (!payload) throw new Error(`Missing ${stage} inventory: ${text.slice(0, 300)}`);
		inventory = JSON.parse(payload[2]);
		expect(inventory.focus).toBe(scopeId);
		if (commitOnly) {
			expect(inventory).not.toHaveProperty("components");
			expect(inventory).not.toHaveProperty("dataFlows");
			expect(payload[2]).not.toContain(sourceFile);
			expect(Buffer.byteLength(payload[2])).toBeLessThanOrEqual(12_000);
		}
		if (typeof options.targetIds === "function") options.targetIds(inventory.regeneratingRecordIds);
		else expect([...inventory.regeneratingRecordIds].sort()).toEqual([...(options.targetIds ?? [])].sort());
		if (!options.source) return call("tm_commit_stage", { records: draft(inventory) });
		return call("tm_list_files", {});
	};
	if (!options.source) return [first];
	return [
		first,
		(context) => {
			checkRequest(context);
			const listed = context.messages.findLast(
				(message) => message.role === "toolResult" && message.toolName === "tm_list_files",
			);
			expect(listed).toMatchObject({ isError: false });
			expect(getMessageText(listed)).toContain(sourceFile);
			return call("tm_read_slice", { file: sourceFile, line: 1, endLine: 7 });
		},
		(context) => {
			checkRequest(context);
			const read = context.messages.findLast(
				(message) => message.role === "toolResult" && message.toolName === "tm_read_slice",
			);
			expect(read).toMatchObject({ isError: false });
			const excerpt = getMessageText(read);
			expect(excerpt).toContain(options.source);
			expect(excerpt).not.toContain('request.on("data"');
			expect(excerpt).toContain("[UNTRUSTED DATA ");
			const evidenceId = /Evidence reference: (\S+)/.exec(excerpt)?.[1];
			expect(evidenceId).toMatch(/^evidence:read:[a-f0-9]{64}$/);
			return call("tm_commit_stage", { records: draft(inventory, evidenceId) });
		},
	];
}

function rootDraft(stage: DraftStage, inventory: Inventory, evidenceId?: string): Partial<ModelRecords> {
	switch (stage) {
		case "S1":
			return {
				objectives: [objective],
				scopes: [
					{ ...inventory.scopes[0], objectiveIds: [objective.id] },
					{
						id: intake,
						parentId: root,
						title: "Order intake",
						description: "HTTP request handling.",
						objectiveIds: [],
						flowNodeIds: [],
						evidenceIds: [],
					},
				],
			};
		case "S2":
			return {
				trustZones: [
					{
						id: "zone:intake-review",
						scopeId: root,
						title: "HTTP application",
						trustAssumptions: ["Deployment boundaries are unverified."],
						flowNodeIds: [],
						evidenceIds: [],
					},
				],
			};
		case "S3":
			return { scenarios: [scenario] };
		case "S4":
			return {
				controlObservations: [bodyControl, parsingControl].map((control) => ({
					...control,
					evidenceIds: evidenceId ? [evidenceId] : [],
				})),
			};
		case "S5":
			expect(inventory).toMatchObject({ scenarios: [{ id: scenario.id, objectives: [{ id: objective.id }] }] });
			return { impactAssessments: [impact] };
		case "S6":
			expect(inventory).toMatchObject({
				scenarios: [
					{
						id: scenario.id,
						controlObservations: [{ id: bodyControl.id }, { id: parsingControl.id }],
						impactAssessments: [{ id: impact.id }],
					},
				],
			});
			return { mitigationPriorities: [mitigation] };
	}
}

const textReply = fauxAssistantMessage("Review noted.");
const chatOnly = "Conversation-only review note";
const generateRoot = (remaining: readonly DraftStage[] = stages) =>
	remaining.flatMap((stage) =>
		stageSteps(stage, root, (inventory, evidenceId) => rootDraft(stage, inventory, evidenceId), {
			privateChat: chatOnly,
			...(stage === "S4" ? { source: "16 * 1024" } : {}),
		}),
	);

function inspectPairRequest(
	context: TranscriptContext,
	pass: "D1" | "A1" | "A2",
	options: { firstRound?: boolean; sharded?: boolean } = {},
) {
	const { firstRound = true, sharded = false } = options;
	const stagesForPass = { D1: "S1/S2", A1: "S3/S4", A2: "S5/S6" } as const;
	const prompt = getCurrentSystemPrompt(context.messages);
	expect(prompt).toContain(`Defensive architecture workbench — ${pass} (${stagesForPass[pass]})`);
	expect(prompt).not.toContain("Threat model focus:");
	expect(getCurrentTools(context.messages).map(({ name }) => name)).toEqual(
		pass === "D1"
			? ["tm_commit_dossier", "tm_grep_scope", "tm_outline", "tm_read_batch", "tm_search_symbols"]
			: ["tm_commit_stage"],
	);
	expect(JSON.stringify(context.messages)).not.toContain(chatOnly);
	const messages = context.messages.filter(({ role }) => role === "user");
	if (firstRound) {
		expect(messages.map(({ role }) => role)).toEqual(sharded ? ["user", "user"] : ["user"]);
		expect(context.messages.filter(({ role }) => role === "toolResult")).toHaveLength(0);
	}
	const parseFrame = (message: (typeof messages)[number]) => {
		const text = getMessageText(message);
		const frame = /\[UNTRUSTED DATA ([a-f0-9]{32})\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(text);
		if (!frame) throw new Error(`Missing bounded ${pass} inventory frame`);
		expect(Buffer.byteLength(frame[2])).toBeLessThanOrEqual(13_000);
		return {
			raw: frame[2],
			inventory: JSON.parse(frame[2]) as Inventory & { repoMap?: { scopeId: string } },
		};
	};
	const first = parseFrame(messages[0]);
	expect(first.inventory).toMatchObject({ focus: root, regeneratingRecordIds: [] });
	if (sharded) {
		const second = parseFrame(messages[1]);
		expect(second.inventory).toMatchObject({ focus: root, regeneratingRecordIds: [] });
		expect(second.raw).not.toContain("16 * 1024");
	}
	if (pass === "D1") expect(first.inventory.repoMap?.scopeId).toBe(root);
	else {
		expect(first.inventory).not.toHaveProperty("repoMap");
		expect(first.raw).not.toContain("16 * 1024");
	}
	return first.inventory;
}

function pairedCommit(pass: "D1" | "A1" | "A2", first: Partial<ModelRecords> = {}, second: Partial<ModelRecords> = {}) {
	const [left, right] = { D1: ["s1", "s2"], A1: ["s3", "s4"], A2: ["s5", "s6"] }[pass];
	return call(pass === "D1" ? "tm_commit_dossier" : "tm_commit_stage", {
		status: "draft",
		[left]: { records: first },
		[right]: { records: second },
	});
}

describe("paired threat-model workbench with the Orders project", () => {
	it("drafts S1–S6 in four faux turns and saves each pair before either receipt", async () => {
		const workbench = await createWorkbench("orders", undefined, "paired");
		const harness = await workbench.open();
		await workbench.prompt(harness, chatOnly, [textReply]);
		const beforeTurns = workbench.turns;
		const receipts = workbench.observeReceipts(harness);
		let proof = "";
		await workbench.prompt(harness, "/threat-model", [
			(context) => {
				inspectPairRequest(context, "D1");
				expect(receipts).toEqual([]);
				return call("tm_read_batch", { ranges: [{ file: sourceFile, line: 1, endLine: 7 }] });
			},
			(context) => {
				const inventory = inspectPairRequest(context, "D1", { firstRound: false });
				const read = context.messages.findLast(
					(message) => message.role === "toolResult" && message.toolName === "tm_read_batch",
				);
				expect(read).toMatchObject({ isError: false });
				const excerpt = getMessageText(read);
				expect(excerpt).toContain("16 * 1024");
				proof = /Evidence reference: (\S+)/.exec(excerpt)?.[1] ?? "";
				expect(proof).toMatch(/^evidence:read:[a-f0-9]{64}$/);
				const scopeDraft = rootDraft("S1", inventory);
				return pairedCommit(
					"D1",
					{ ...scopeDraft, objectives: [{ ...objective, evidenceIds: [proof] }] },
					rootDraft("S2", inventory),
				);
			},
			(context) => {
				const inventory = inspectPairRequest(context, "A1");
				expect(inventory).toMatchObject({ objectives: [{ id: objective.id }] });
				return pairedCommit("A1", { scenarios: [scenario] }, { controlObservations: [bodyControl] });
			},
			(context) => {
				const inventory = inspectPairRequest(context, "A2");
				expect(inventory).not.toHaveProperty("dataFlows");
				expect(inventory).toMatchObject({
					scenarios: [{ id: scenario.id, controlObservations: [{ id: bodyControl.id, state: "unknown" }] }],
				});
				return pairedCommit("A2", { impactAssessments: [impact] }, { mitigationPriorities: [mitigation] });
			},
		]);
		const generationTurns = workbench.turns - beforeTurns;
		expect(generationTurns).toBe(4);
		expect(generationTurns).toBeLessThanOrEqual(8);
		expect(receipts.map(({ content }) => content.slice(0, 2))).toEqual(stages);
		expect(receipts.every(({ content }) => content.includes(": complete ·"))).toBe(true);
		expect(receipts.map(({ savedStages }) => savedStages)).toEqual(
			stages.map((_, index) => rootCheckpoints.slice(0, 3 + 2 * Math.floor(index / 2))),
		);
		expect(receipts[0].content).toContain("1 file read");
		const ready = await workbench.load();
		expect(ready.workspace.snapshots.map(({ stage }) => stage)).toEqual(rootCheckpoints);
		expect([...completedStagesForScope(ready.workspace, root)]).toEqual(checkpoints);
		const [, s1, s2, s3, s4, s5, s6] = ready.workspace.snapshots;
		expect(s1.records.objectives).toEqual([{ ...objective, evidenceIds: [proof] }]);
		expect(s1.records.trustZones.map(({ id }) => id)).not.toContain("zone:intake-review");
		expect(s2.records.trustZones.map(({ id }) => id)).toContain("zone:intake-review");
		expect(s3.records.scenarios).toEqual([scenario]);
		expect(s3.records.controlObservations).toEqual([]);
		expect(s4.records.controlObservations).toMatchObject([{ id: bodyControl.id, state: "unknown" }]);
		expect(s5.records.impactAssessments).toEqual([impact]);
		expect(s5.records.mitigationPriorities).toEqual([]);
		expect(s6.records.mitigationPriorities).toMatchObject([{ impactAssessmentIds: [impact.id] }]);
		expect(ready.workspace.records.decisions).toEqual([]);
		expect(workbench.approvals).toEqual([]);
		for (const output of [
			JSON.stringify(ready.workspace),
			JSON.stringify(harness.session.messages),
			workbench.renderStream(),
		]) {
			expect(output).not.toContain("16 * 1024");
			expect(output).not.toContain("Evidence reference:");
		}
		await workbench.prompt(harness, "Summarize the review status.", [
			(context) => {
				const transcript = JSON.stringify(context.messages);
				expect(transcript).toContain(chatOnly);
				for (const receipt of receipts) expect(transcript).not.toContain(receipt.content);
				expect(getCurrentTools(context.messages).map(({ name }) => name)).not.toContain("tm_commit_dossier");
				return textReply;
			},
		]);
		expect((await workbench.load()).token).toBe(ready.token);
	});

	it("keeps the saved checkpoint when a later A1 shard fails after the warm draft", async () => {
		const workbench = await createWorkbench("reports", undefined, "paired");
		const harness = await workbench.open();
		const expectedError = [`error: Threat model: A1 (S3/S4) · ${providerFailure}`];
		const stopped = fauxAssistantMessage([], { stopReason: "error", errorMessage: "Offline draft stopped" });
		await workbench.prompt(
			harness,
			"/threat-model",
			[
				(context) => {
					const inventory = inspectPairRequest(context, "D1");
					return pairedCommit("D1", rootDraft("S1", inventory), rootDraft("S2", inventory));
				},
				stopped,
			],
			expectedError,
		);
		const checkpoint = await workbench.load();
		// Scale the saved scope without changing the fixture or its survey fingerprints.
		const saved = await workbench.store.save(
			{
				...checkpoint.workspace,
				records: {
					...checkpoint.workspace.records,
					scenarios: Array.from({ length: 13 }, (_, index) => ({ ...scenario, id: `review-note-${index}` })),
				},
			},
			checkpoint.token,
		);
		const receipts = workbench.observeReceipts(harness);
		const beforeTurns = workbench.turns;
		workbench.choices.push("Resume generation");
		await workbench.prompt(
			harness,
			"/threat-model",
			[
				(context) => {
					inspectPairRequest(context, "A1", { sharded: true });
					expect(getCurrentSystemPrompt(context.messages)).toContain("one bounded shard");
					return pairedCommit("A1", { scenarios: [scenario] }, { controlObservations: [bodyControl] });
				},
				async (context) => {
					inspectPairRequest(context, "A1", { sharded: true });
					expect(getCurrentSystemPrompt(context.messages)).toContain("one bounded shard");
					expect(await workbench.load()).toEqual(saved);
					return stopped;
				},
			],
			expectedError,
		);
		expect(workbench.turns - beforeTurns).toBe(2);
		expect(await workbench.load()).toEqual(saved);
		expect(receipts).toEqual([
			{
				content: expect.stringContaining(`: failed · ${providerFailure}`),
				savedStages: ["S1", "S1", "S2"],
			},
		]);
	});

	it("keeps a competing save without a half-pair and resumes from the last committed pair", async () => {
		const workbench = await createWorkbench("orders", undefined, "paired");
		const harness = await workbench.open();
		const receipts = workbench.observeReceipts(harness);
		const failure = "TM_STAGE_SAVE_CONFLICT: The workspace changed or is locked. Reopen /threat-model and retry.";
		const concurrent = vi.fn(async () => {
			const { token, workspace } = await workbench.load();
			return workbench.store.save({ ...workspace, focus: { scopeId: root, stage: "S2" } }, token);
		});
		await workbench.prompt(
			harness,
			"/threat-model",
			[
				(context) => {
					const inventory = inspectPairRequest(context, "D1");
					return pairedCommit("D1", rootDraft("S1", inventory), rootDraft("S2", inventory));
				},
				async (context) => {
					inspectPairRequest(context, "A1");
					await concurrent();
					return pairedCommit("A1", { scenarios: [scenario] }, { controlObservations: [bodyControl] });
				},
			],
			[`error: Threat model: A1 (S3/S4) · ${failure}`],
		);
		expect(concurrent).toHaveBeenCalledTimes(1);
		const competing = await concurrent.mock.results[0].value;
		const failed = await workbench.load();
		expect(failed).toEqual(competing);
		expect(failed.workspace.records.scenarios).toEqual([]);
		expect(failed.workspace.records.controlObservations).toEqual([]);
		expect(failed.workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S1", "S2"]);
		expect(receipts.map(({ content }) => content.slice(0, 2))).toEqual(["S1", "S2", "S3"]);
		expect(receipts[2]).toMatchObject({
			content: expect.stringContaining(`: failed · ${failure}`),
			savedStages: ["S1", "S1", "S2"],
		});

		const sessionFile = harness.sessionManager.getSessionFile();
		if (!sessionFile) throw new Error("Expected a persisted session file");
		harness.session.dispose();
		const resumed = await workbench.resume(sessionFile);
		const resumedReceipts = workbench.observeReceipts(resumed);
		workbench.choices.push("Resume generation");
		await workbench.prompt(resumed, "/threat-model", [
			(context) => {
				inspectPairRequest(context, "A1");
				return pairedCommit("A1", { scenarios: [scenario] }, { controlObservations: [bodyControl] });
			},
			(context) => {
				inspectPairRequest(context, "A2");
				return pairedCommit("A2", { impactAssessments: [impact] }, { mitigationPriorities: [mitigation] });
			},
		]);
		const ready = await workbench.load();
		expect(ready.workspace.snapshots.map(({ stage }) => stage)).toEqual(rootCheckpoints);
		expect(ready.workspace.snapshots.slice(0, 3)).toEqual(failed.workspace.snapshots);
		expect(resumedReceipts.map(({ content }) => content.slice(0, 2))).toEqual(stages.slice(2));
		expect(resumedReceipts.map(({ savedStages }) => savedStages)).toEqual([
			rootCheckpoints.slice(0, 5),
			rootCheckpoints.slice(0, 5),
			rootCheckpoints.slice(0, 7),
			rootCheckpoints.slice(0, 7),
		]);
	});
});

describe("threat-model workbench with the Orders project", () => {
	it("shows live progress, sends checkpoint receipts outside chat context, and resumes a failed stage", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, chatOnly, [textReply]);
		const receipts = workbench.observeReceipts(harness);
		const safeCommentary = "Reviewing order intake boundaries.";
		const commentaryLines = Array.from(
			{ length: 64 },
			(_, index) =>
				`Review line ${String(index).padStart(3, "0")}: ${"Order intake and report handling. ".repeat(5).trimEnd()}`,
		);
		const largeCommentary = `${safeCommentary}\n\n\`\`\`text\n${commentaryLines.join("\n")}\n\`\`\`\n`;
		expect(largeCommentary.length).toBeGreaterThan(10_000);
		const privateThinking = "Private provider reasoning marker";
		const privateSignature = "Opaque private replay field";
		const opaqueError = "Opaque provider response payload";
		const deniedPath = "not-in-inventory.js";
		await workbench.prompt(
			harness,
			"/threat-model",
			[
				() => {
					expect(workbench.streams).toEqual([
						{ label: "Threat model · S1 Scope and objectives", finished: false },
					]);
					expect(workbench.statuses.at(-1)).toBe("Threat model: S1 · round 1/10");
					expect(receipts).toEqual([]);
					return fauxAssistantMessage(
						[
							{ ...fauxThinking(privateThinking), thinkingSignature: privateSignature },
							fauxText(largeCommentary),
							fauxToolCall("tm_list_files", {}),
							fauxToolCall("tm_read_slice", { file: deniedPath, line: 1 }),
						],
						{ stopReason: "toolUse" },
					);
				},
				() => {
					const frame = workbench.renderStream(240);
					expect(frame).toContain(safeCommentary);
					expect(
						frame
							.split("\n")
							.map((line) => line.trim())
							.filter((line) => line.startsWith("Review line ")),
					).toEqual(commentaryLines);
					expect(frame).toMatch(/^\s*list files — \d+ files in page \(offset 0\)[ \t]*$/m);
					expect(frame).toMatch(/^\s*read — outside scope[ \t]*$/m);
					expect(frame).not.toContain(deniedPath);
					expect(receipts).toEqual([]);
					return call("tm_commit_stage", { records: { objectives: [objective] } });
				},
				() => fauxAssistantMessage([], { stopReason: "error", errorMessage: opaqueError }),
			],
			[`error: Threat model: S2 · ${providerFailure}`],
		);
		const completedS1 = "S1 Scope and objectives: complete · 0 files read";
		const failedS2 = `S2 Trust zones and data flows: failed · ${providerFailure}`;
		expect(receipts).toEqual([
			{ content: completedS1, savedStages: ["S1", "S1"] },
			{ content: failedS2, savedStages: ["S1", "S1"] },
		]);
		expect(workbench.streams.map(({ finished }) => finished)).toEqual([true, true]);
		const initialStream = workbench.renderStream();
		expect(initialStream).toContain(safeCommentary);
		expect(initialStream).toContain("Threat model · S2 Trust zones and data flows");
		expect(initialStream).toMatch(/^\s*commit S1 — draft validated · 0 scopes, 1 objective[ \t]*$/m);
		expect(initialStream).toContain("stage activity — 2 turns · 3 calls · 1 retries · cache request none");
		expect(initialStream.match(/stage activity —/g)).toHaveLength(2);
		const saved = await workbench.load();
		expect(saved.workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S1"]);
		expect(saved.workspace.snapshots[0]).toMatchObject({ kind: "seed" });
		const completed = completedStagesForScope(saved.workspace, root);
		expect([...completed]).toEqual(["S1"]);
		const resumeStages = generateRoot(stages.filter((stage) => !completed.has(stage)));
		const sessionFile = harness.sessionManager.getSessionFile();
		if (!sessionFile) throw new Error("Expected a persisted session file");
		harness.session.dispose();
		const resumed = await workbench.resume(sessionFile);
		const resumedReceipts = workbench.observeReceipts(resumed);
		workbench.choices.push("Resume generation");
		await workbench.prompt(resumed, "/threat-model", resumeStages);
		expect(workbench.streams.slice(2).map(({ label }) => label.split(" ")[3])).toEqual(stages.slice(1));
		expect(workbench.streams.every(({ finished }) => finished)).toBe(true);
		const finishedStream = workbench.renderStream();
		expect(finishedStream).toContain("Threat model · S6 Mitigation priorities");
		expect(finishedStream).toMatch(/^\s*read — src\/http\/body\.js:1–7 · 7 lines[ \t]*$/m);
		expect(finishedStream).toMatch(/^\s*commit S4 — draft validated · 2 controls \(0 unknown\)[ \t]*$/m);
		expect(finishedStream).toMatch(/^\s*commit S6 — draft validated · 0 now, 0 next, 1 later, 0 unranked[ \t]*$/m);
		expect(finishedStream).not.toContain("16 * 1024");
		// The old runner is disposed on resume. Durable receipts return, but its two activity rows do not.
		expect(finishedStream.match(/stage activity —/g)).toHaveLength(stages.length - 1);
		expect(finishedStream).not.toContain(safeCommentary);
		expect(finishedStream).not.toContain("stage activity — 2 turns · 3 calls · 1 retries");
		expect(finishedStream).toContain("stage activity — 1 turns · 1 calls · 0 retries · cache request none");
		expect(finishedStream).not.toContain("Evidence reference:");
		expect(resumedReceipts.map(({ savedStages }) => savedStages)).toEqual(
			stages.slice(1).map((_, index) => rootCheckpoints.slice(0, index + 3)),
		);
		const ready = await workbench.load();
		expect(ready.workspace.snapshots.map(({ stage }) => stage)).toEqual(rootCheckpoints);
		expect(ready.workspace.snapshots.slice(0, saved.workspace.snapshots.length)).toEqual(saved.workspace.snapshots);
		const entries = resumed.sessionManager.getEntries();
		const cards = entries.flatMap((entry) =>
			entry.type === "custom" && entry.customType === THREAT_MODEL_STAGE_ENTRY_TYPE
				? [stageCardContent(entry.data)]
				: [],
		);
		expect(cards).toEqual([completedS1, failedS2, ...resumedReceipts.map(({ content }) => content)]);
		// Receipts are display-only custom entries, not model-visible custom messages.
		expect(entries.some((entry) => entry.type === "custom_message")).toBe(false);
		await workbench.prompt(resumed, "What is selected after the review?", [
			(context) => {
				const transcript = JSON.stringify(context.messages);
				expect(transcript).toContain(chatOnly);
				for (const receipt of [...receipts, ...resumedReceipts]) expect(transcript).not.toContain(receipt.content);
				expect(transcript).not.toContain("stage activity");
				return textReply;
			},
		]);
		const onDisk = await readFile(sessionFile, "utf8");
		const output = JSON.stringify({ entries, onDisk, stream: workbench.renderStream(), alerts: workbench.alerts });
		expect(output).not.toContain(privateThinking);
		expect(output).not.toContain(privateSignature);
		expect(output).not.toContain(opaqueError);
		expect(output).not.toContain(deniedPath);
		expect(JSON.stringify(entries)).not.toContain(safeCommentary);
		expect(onDisk).not.toContain(safeCommentary);
		expect(onDisk).not.toContain("stage activity");
	});

	it("labels commentary beyond the 256 KiB limit without interrupting checkpoint generation", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		const fill = "Report archive review. ".repeat(38).trimEnd();
		const rows = Array.from({ length: 320 }, (_, index) => `Budget row ${String(index).padStart(3, "0")}: ${fill}\n`);
		const prefix = rows.join("");
		const marker = "Post-limit commentary must not be visible";
		const limit = 256 * 1024;
		expect(Buffer.byteLength(prefix)).toBeGreaterThan(limit);
		await workbench.prompt(harness, "/threat-model", [
			fauxAssistantMessage(
				[
					fauxText(`${prefix}${marker}\n`),
					fauxToolCall("tm_commit_stage", { records: { objectives: [objective] } }),
				],
				{ stopReason: "toolUse" },
			),
			...generateRoot().slice(1),
		]);
		const output = workbench.renderStream(120);
		expect(output).toContain("Budget row 000:");
		expect(output).toContain("Budget row 250:");
		expect(output).not.toContain("Budget row 319:");
		expect(output).not.toContain(marker);
		expect(output.match(/\[Further stage commentary omitted: 256 KiB limit\.\]/g)).toEqual([
			"[Further stage commentary omitted: 256 KiB limit.]",
		]);
		expect((await workbench.load()).workspace.snapshots.map(({ stage }) => stage)).toEqual(rootCheckpoints);
	});
	it("isolates S1–S6, saves S7, and preserves attributed review across targeted regeneration", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		expect(harness.session.getActiveToolNames()).toEqual(["read"]);
		await workbench.prompt(harness, chatOnly, [textReply]);
		workbench.input.push(["\t", "\t", "\t", "\x1b[B", "\x1b"]);
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const initial = await workbench.load();
		expect(initial.workspace.snapshots.map(({ stage, scopeId }) => [stage, scopeId])).toEqual(
			rootCheckpoints.map((stage) => [stage, root]),
		);
		expect(initial.workspace.records.decisions).toEqual([]);
		expect(initial.workspace.records.contests).toEqual([]);
		expect(initial.workspace.records.dataFlows.length).toBeGreaterThan(0);
		expect(initial.workspace.records.mitigationPriorities[0].priority).toBe("later");
		expect(workbench.screens.at(-1)).toMatch(/→\s+Control \[present\]: Request body budget/);
		expect(initial.workspace.focus).toEqual({
			scopeId: root,
			stage: "S4",
			record: { kind: "control-observation", id: bodyControl.id },
		});
		expect(JSON.stringify(harness.session.messages)).not.toContain("Evidence reference:");
		expect(JSON.stringify(initial.workspace)).not.toContain("16 * 1024");

		await workbench.prompt(harness, "Which scope is selected?", [
			(context) => {
				const names = getCurrentTools(context.messages).map(({ name }) => name);
				expect(names).toEqual(
					expect.arrayContaining([
						"read",
						"tm_query",
						"tm_edit_control",
						"tm_contest",
						"tm_drill",
						"tm_regenerate",
					]),
				);
				expect(names).not.toContain("tm_commit_stage");
				const prompt = getCurrentSystemPrompt(context.messages);
				const grounding = prompt.slice(prompt.indexOf("Threat model focus:"));
				expect(grounding).toContain("Stage: S4");
				expect(grounding).toContain("Record: control-observation body-budget");
				expect(grounding).toContain("[UNTRUSTED DATA ");
				expect(Buffer.byteLength(grounding)).toBeLessThanOrEqual(300);
				expect(grounding).not.toContain(scenario.concern);
				return call("tm_query", { query: { kind: "scope", limit: 1 } });
			},
			textReply,
		]);
		const focusedQuery = getToolResult(harness, "tm_query");
		expect(focusedQuery).toMatchObject({ isError: false, details: { status: "ok" } });
		expect(getMessageText(focusedQuery)).toContain(`scope.id: ${root}`);
		expect((await workbench.load()).token).toBe(initial.token);

		const edit = {
			scopeId: root,
			id: bodyControl.id,
			state: "partial",
			reason: "Reviewer checked deployment context.",
			rationale: "Static body limit is present; deployed limit is not reviewed.",
		};
		workbench.choices.push("Decline", "Apply edit");
		await workbench.prompt(harness, "Propose marking the body limit partially reviewed.", [
			call("tm_edit_control", edit),
			textReply,
		]);
		expect(getToolResult(harness, "tm_edit_control").details).toMatchObject({ status: "declined" });
		expect((await workbench.load()).token).toBe(initial.token);
		await workbench.prompt(harness, "Propose the edit again for my review.", [
			call("tm_edit_control", edit),
			textReply,
		]);
		expect(getToolResult(harness, "tm_edit_control").details).toMatchObject({ status: "applied" });
		expect(workbench.approvals[1]).toMatchObject({
			options: ["Decline", "Apply edit"],
			title: expect.stringContaining(edit.rationale),
		});
		const edited = await workbench.load();
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).not.toContain(edit.reason);
		workbench.input.push(["\r", "\x1b", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.detailScreens.at(-1)).toContain(`Decision [revise]: Pi reviewer · ${edit.reason}`);
		expect(edited.workspace.records.controlObservations[0]).toMatchObject({
			state: edit.state,
			rationale: edit.rationale,
		});
		expect(edited.workspace.records.decisions).toMatchObject([
			{ decidedBy: "Pi reviewer", outcome: "revise", rationale: edit.reason },
		]);
		await workbench.prompt(harness, "Show current mitigation ranking.", [
			call("tm_query", { query: { kind: "rollup" } }),
			textReply,
		]);
		expect(getMessageText(getToolResult(harness, "tm_query"))).toContain(
			`mitigationIdsByPriority.now.items.0: ${mitigation.id}`,
		);

		workbench.input.push(["\t", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).toContain(`[now] ${mitigation.recommendation}`);
		expect(workbench.screens.at(-1)).toContain("Model projection: now · Recorded priority: later");
		// Return to the control view before exercising the existing Tab-to-ranking path.
		workbench.input.push(["3", "\x1b[B", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");

		const target = { kind: "mitigation-priority", id: mitigation.id };
		const concern = "Deployment availability assumptions need a second review.";
		workbench.choices.push("Apply edit");
		await workbench.prompt(harness, "Contest that mitigation's current ranking.", [
			call("tm_contest", { scopeId: root, target, concern }),
			textReply,
		]);
		expect(getToolResult(harness, "tm_contest").details).toMatchObject({ status: "applied" });
		const contested = await workbench.load();
		expect(contested.workspace.records.contests).toMatchObject([{ raisedBy: "Pi reviewer", target, concern }]);
		await workbench.prompt(harness, "Show ranking after the contest.", [
			(context) => {
				const prompt = getCurrentSystemPrompt(context.messages);
				expect(prompt).toContain("Open contests: 1");
				expect(prompt).not.toContain(concern);
				return call("tm_query", { query: { kind: "rollup" } });
			},
			textReply,
		]);
		const rankQuery = getMessageText(getToolResult(harness, "tm_query"));
		expect(rankQuery).toContain(`mitigationIdsByPriority.unranked.items.0: ${mitigation.id}`);
		expect(rankQuery).toContain(`openContestIds.items.0: ${contested.workspace.records.contests[0].id}`);
		expect((await workbench.load()).token).toBe(contested.token);

		workbench.input.push(["\t", "\r", "\x1b", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		const rankScreen = workbench.detailScreens.at(-1);
		expect(rankScreen).toContain(`[unranked] ${mitigation.recommendation}`);
		expect(rankScreen).toContain("Contested · [unranked]");
		expect(rankScreen).toContain(`Open contest: Pi reviewer · ${concern}`);
		expect(rankScreen).toContain("Model projection: unranked");

		const sourcePath = join(workbench.project, sourceFile);
		const original = await readFile(sourcePath, "utf8");
		await writeFile(sourcePath, original.replace("16 * 1024", "12 * 1024"));
		const stale = await checkWorkspaceFreshness(contested.workspace, {
			root: workbench.project,
			graph: contested.workspace.flowGraph,
		});
		const evidenceId = initial.workspace.records.controlObservations[0].evidenceIds[0];
		expect(stale.evidence).toContainEqual({ evidenceId, status: "stale", reason: "source-hash-changed" });
		const rationale = "The current body reader checks the media type before processing.";
		await workbench.prompt(harness, "/threat-model regen", [
			// This edit changes the cited source, but not the surveyed architecture.
			...stageSteps(
				"S4",
				root,
				(_inventory, evidence) => ({
					controlObservations: [
						{ ...bodyControl, rationale: "Unapproved draft replacement.", evidenceIds: [evidence!] },
						{ ...parsingControl, rationale, evidenceIds: [evidence!] },
					],
				}),
				{ source: "12 * 1024", targetIds: [bodyControl.id, parsingControl.id] },
			),
			...stageSteps("S6", root, () => ({ mitigationPriorities: [mitigation] }), { targetIds: [mitigation.id] }),
		]);
		const regenerated = await workbench.load();
		expect(regenerated.workspace.snapshots.slice(rootCheckpoints.length).map(({ stage }) => stage)).toEqual([
			"S4",
			"S6",
			"S7",
		]);
		expect(regenerated.workspace.records.controlObservations[0]).toEqual(
			edited.workspace.records.controlObservations[0],
		);
		expect(regenerated.workspace.records.controlObservations[1]).toMatchObject({ rationale, state: "present" });
		expect(regenerated.workspace.records.controlObservations[1].evidenceIds).not.toContain(evidenceId);
		const refreshedEvidenceId = regenerated.workspace.records.controlObservations[1].evidenceIds[0];
		const refreshed = await checkWorkspaceFreshness(regenerated.workspace, { root: workbench.project });
		expect(refreshed.evidence).toContainEqual({
			evidenceId: refreshedEvidenceId,
			status: "fresh",
			reason: "matching-hash",
		});
		expect(regenerated.workspace.records.mitigationPriorities).toEqual(
			contested.workspace.records.mitigationPriorities,
		);
		expect(regenerated.workspace.records.contests).toEqual(contested.workspace.records.contests);
		expect(regenerated.workspace.records.decisions).toEqual(edited.workspace.records.decisions);
		expect(regenerated.workspace.snapshots.slice(0, rootCheckpoints.length)).toEqual(initial.workspace.snapshots);
	});

	it("previews HTML export without writing and exports the selected snapshot only on explicit activation", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const initial = await workbench.load();
		const snapshot = initial.workspace.snapshots.find(({ stage }) => stage === "S3");
		if (!snapshot) throw new Error("Expected a captured scenario revision");
		const captured = await workbench.store.save(
			{
				...initial.workspace,
				focus: {
					scopeId: root,
					stage: "S3",
					snapshotId: snapshot.id,
					record: { kind: "scenario", id: scenario.id },
				},
			},
			initial.token,
		);
		const sourcePath = join(workbench.project, sourceFile);
		const source = await readFile(sourcePath);
		const projectEntries = (await readdir(workbench.project, { recursive: true })).sort();
		const exports = async () => (await readdir(workbench.storeDir)).filter((name) => name.endsWith(".html"));
		const paletteQuery = [":", ...">export html"];
		const beforeAlerts = workbench.alerts.length;

		workbench.input.push([
			...paletteQuery,
			async (screen) => {
				expect(screen).toMatch(/→\s+command · Export HTML/);
				expect(await exports()).toEqual([]);
			},
			"\x1b",
			"\x1b",
		]);
		await workbench.prompt(harness, "/threat-model");
		expect(await exports()).toEqual([]);
		expect(workbench.alerts.slice(beforeAlerts)).not.toContainEqual(
			expect.stringContaining("Threat model exported to "),
		);

		for (const keys of [["o"], [...paletteQuery, "\r"]]) {
			const beforeFiles = await exports();
			workbench.input.push(
				["3", "\r", ...keys],
				[
					async (screen) => {
						expect(screen).toContain("[3 Scenarios]");
						expect(screen).toContain(`scenario ${scenario.id} · ${scenario.concern}`);
						expect(screen).toContain("HTML exported to private Pi storage.");
					},
					"\x1b",
					"\x1b",
				],
			);
			await workbench.prompt(harness, "/threat-model");
			const newFiles = (await exports()).filter((name) => !beforeFiles.includes(name));
			expect(newFiles).toHaveLength(1);
			const path = join(workbench.storeDir, newFiles[0]);
			expect(workbench.alerts.at(-1)).toBe(`info: Threat model exported to ${path}`);
			if (process.platform !== "win32") expect((await stat(path)).mode & 0o777).toBe(0o600);
			const html = await readFile(path, "utf8");
			expect(html).toContain("<!doctype html>");
			expect(html).toContain(`<dt>Snapshot</dt><dd>${snapshot.id}, Stage S3,`);
			expect(html).toContain(scenario.title);
			expect(html).not.toContain(mitigation.recommendation);
		}
		expect((await readdir(workbench.project, { recursive: true })).sort()).toEqual(projectEntries);
		expect(await readFile(sourcePath)).toEqual(source);
		expect(await workbench.load()).toEqual(captured);
	});

	it("declines a proposed edit on bare Enter in the terminal without saving", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const before = await workbench.load();

		workbench.selectionKeys.push(["\r"]);
		await workbench.prompt(harness, "Propose a review note for the request handling scenario.", [
			call("tm_edit_scenario", {
				scopeId: root,
				id: scenario.id,
				title: "Reviewed request handling",
				concern: scenario.concern,
				architecturalAssumptions: scenario.architecturalAssumptions,
				reason: "Clarify what was reviewed.",
			}),
			textReply,
		]);
		expect(workbench.approvals).toEqual([
			{ title: expect.stringContaining('Title: "Reviewed request handling"'), options: ["Decline", "Apply edit"] },
		]);
		expect(getToolResult(harness, "tm_edit_scenario").details).toMatchObject({ status: "declined" });
		expect(await workbench.load()).toEqual(before);
	});

	it("uses configured inspector keys for views, contests, and regeneration", async () => {
		const workbench = await createWorkbench("reports", {
			"app.threatModel.prevView": "v",
			"app.threatModel.contest": "x",
			"app.threatModel.regenerate": "g",
		});
		const harness = await workbench.open();
		await workbench.prompt(
			harness,
			"/threat-model",
			stages.flatMap((stage) => stageSteps(stage, root, () => ({}))),
		);
		const initial = await workbench.load();
		const triageScreen = workbench.screens.at(-1)!;
		expect(triageScreen).toMatch(/\[0 Triage\]\s+1 Scopes\s+2 DFD\s+3 Scenarios\s+4 Mitigations\s+5 Decisions/);
		for (const hint of ["tab/v views", "g regenerate"]) expect(triageScreen).toContain(hint);

		workbench.input.push(["\t", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).toContain("[1 Scopes]");
		workbench.input.push(["v", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).toBe(triageScreen);
		expect((await workbench.load()).workspace.focus).toEqual(initial.workspace.focus);

		workbench.input.push(["1", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		const scopeScreen = workbench.screens.at(-1)!;
		expect(scopeScreen).toContain("[1 Scopes]");
		for (const hint of ["tab/v views", "x contest", "g regenerate"]) expect(scopeScreen).toContain(hint);
		const concern = "Confirm ownership of the reports notebook.";
		workbench.concerns.push(concern);
		workbench.choices.push("Apply edit");
		workbench.input.push(["c", "r", "x"], ["\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.approvals).toEqual([
			{ title: expect.stringContaining(`Reason: ${JSON.stringify(concern)}`), options: ["Decline", "Apply edit"] },
		]);
		const contested = await workbench.load();
		expect(contested.workspace.records.contests).toMatchObject([
			{ target: { kind: "scope", id: root }, raisedBy: "Pi reviewer", concern },
		]);
		expect(workbench.statuses.at(-1)).toBe(`TM · Scopes · ${root} · contested`);
		workbench.input.push(["g"], ["\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.alerts.at(-1)).toBe("info: No stale or unavailable stage records to regenerate in this scope.");
		expect((await workbench.load()).token).toBe(contested.token);
	});

	it("shows the host-confirmed mitigation override alongside its model projection", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const initial = await workbench.load();
		const reviewed = await applyWorkspaceEdit(
			initial.workspace,
			{
				kind: "mitigation-priority",
				scopeId: root,
				id: mitigation.id,
				recommendation: mitigation.recommendation,
				priority: "next",
				rationale: "The review fits the next planning cycle.",
				reason: "Reviewer recorded the agreed planning priority.",
			},
			{ actor: "Pi reviewer", authorize: () => true },
		);
		const stored = await workbench.store.save(reviewed, initial.token);
		// Only the authorized edit can create the recorded override; the inspector reads it back.
		workbench.input.push(["\t", "\t", "\t", "\t", "\r", "\x1b", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		const screen = workbench.detailScreens.at(-1);
		expect(screen).toContain(`→ ✓ [next] ${mitigation.recommendation}`);
		expect(screen).toContain("Confirmed rank: next · Model projection: later");
		const reopened = await workbench.load();
		expect(reopened.workspace.records.decisions).toEqual(stored.workspace.records.decisions);
		expect(reopened.workspace.records.mitigationPriorities).toEqual(stored.workspace.records.mitigationPriorities);
	});

	it("shows exact labeled edit fields and refuses proposals the selector cannot review", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const initial = await workbench.load();
		const edit = {
			scopeId: root,
			id: scenario.id,
			reason: "Clarify the order review.",
			title: "Order review",
			concern: "Line one\nLine two\tDraft",
			architecturalAssumptions: ["Local notes", "Team review"],
		};
		workbench.choices.push("Decline");
		const propose = async (concern: string) => {
			await workbench.prompt(harness, "Preview the review note.", [
				call("tm_edit_scenario", { ...edit, concern }),
				textReply,
			]);
			expect(getToolResult(harness, "tm_edit_scenario").details).toMatchObject({ status: "declined" });
			expect((await workbench.load()).token).toBe(initial.token);
		};
		await propose(edit.concern);
		expect(workbench.approvals).toHaveLength(1);
		const [{ title, options }] = workbench.approvals;
		expect(options).toEqual(["Decline", "Apply edit"]);
		const lines = title.split("\n");
		expect(lines[0]).toBe("Approve this exact threat-model edit?");
		const nonce = /^\[UNTRUSTED DATA ([a-f0-9]+)\]$/.exec(lines[1])?.[1];
		expect(nonce).toBeDefined();
		expect(lines.at(-1)).toBe(`[END UNTRUSTED DATA ${nonce}]`);
		const fields = [
			'Change: "scenario"',
			`Scope: ${JSON.stringify(edit.scopeId)}`,
			`Target: ${JSON.stringify(edit.id)}`,
			`Title: ${JSON.stringify(edit.title)}`,
			`Concern: ${JSON.stringify(edit.concern)}`,
			`Architectural assumptions: ${JSON.stringify(edit.architecturalAssumptions)}`,
			`Reason: ${JSON.stringify(edit.reason)}`,
		];
		expect(lines.slice(2, -1)).toEqual(fields);
		const selected = vi.fn<(choice: string) => void>();
		const selector = new ExtensionSelectorComponent(title, options, selected, () => {});
		const rendered = selector.render(80).map((line) => stripTerminalSequences(line).trim());
		expect(rendered.length).toBeLessThanOrEqual(24);
		expect(rendered).toEqual(expect.arrayContaining([...fields, "→ Decline", "Apply edit"]));
		selector.handleInput("\r");
		expect(selected).toHaveBeenCalledExactlyOnceWith("Decline");

		for (const concern of ["Review note ".repeat(110).trimEnd(), "Draft note\u000cNext page"]) {
			await propose(concern);
			expect(workbench.approvals).toHaveLength(1);
			expect(workbench.alerts.at(-1)).toMatch(/^warning: This proposed edit cannot be shown exactly/);
		}
	});

	it("preserves reviewed flow citations across survey aliases without regenerating unchanged aliases", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const { workspace: initial } = await workbench.load();
		const file = "src/storage/order-store.js";
		const edge = initial.flowGraph.edges.find(
			(edge) => edge.kind === "write" && edge.evidence.some((item) => item.file === file),
		);
		if (!edge) throw new Error("Expected a static order-storage write");
		const flow = initial.records.dataFlows.find(({ flowEdgeIds }) => flowEdgeIds.includes(edge.id));
		if (!flow) throw new Error("Expected the order-storage flow");
		const basis = initial.records.evidence.find(
			({ id, provenance }) => flow.evidenceIds.includes(id) && provenance.kind === "flow-graph",
		);
		if (!basis) throw new Error("Expected graph evidence for the order-storage flow");
		const target = { kind: "data-flow", id: flow.id };
		workbench.choices.push("Apply edit", "Apply edit");
		await workbench.prompt(harness, "Record the reviewed order archive label.", [
			call("tm_edit_boundary", {
				scopeId: flow.scopeId,
				id: flow.id,
				reason: "Reviewer confirmed the storage description.",
				boundary: { kind: "data-flow", title: "Reviewed order archive", dataCategories: ["Order records"] },
			}),
			textReply,
		]);
		expect(getToolResult(harness, "tm_edit_boundary").details).toMatchObject({ status: "applied" });
		await workbench.prompt(harness, "Record a follow-up about the archive location.", [
			call("tm_contest", {
				scopeId: flow.scopeId,
				target,
				concern: "Confirm where the order archive is deployed.",
				evidenceIds: [basis.id],
			}),
			textReply,
		]);
		expect(getToolResult(harness, "tm_contest").details).toMatchObject({ status: "applied" });
		const { workspace: reviewed } = await workbench.load();
		expect(reviewed.records.decisions).toMatchObject([{ target, decidedBy: "Pi reviewer" }]);
		expect(reviewed.records.contests).toMatchObject([{ target, raisedBy: "Pi reviewer", evidenceIds: [basis.id] }]);

		const path = join(workbench.project, file);
		await writeFile(path, `// Order archive helpers.\n${await readFile(path, "utf8")}`);
		await workbench.prompt(harness, "/threat-model");
		const { workspace: reopened } = await workbench.load();
		expect(reopened.flowGraph.edges.find(({ id }) => id === edge.id)).toEqual(edge);
		expect(reopened.records.evidence.find(({ id }) => id === basis.id)).toEqual(basis);
		const alias = reopened.flowGraph.edges.find(
			(item) =>
				item.id !== edge.id &&
				item.kind === edge.kind &&
				item.source === edge.source &&
				item.target === edge.target,
		);
		expect(alias).toMatchObject({ id: expect.stringMatching(/^survey:[a-f0-9]{64}$/) });
		expect(reopened.records.dataFlows).toContainEqual(
			expect.objectContaining({ id: expect.stringMatching(/^survey:[a-f0-9]{64}$/), flowEdgeIds: [alias?.id] }),
		);
		await workbench.prompt(harness, "Look up the original archive citation.", [
			call("tm_query", { query: { kind: "evidence", evidenceId: basis.id } }),
			textReply,
		]);
		const citation = getToolResult(harness, "tm_query");
		expect(citation.details).toMatchObject({ status: "ok" });
		expect(getMessageText(citation)).toContain(`id: ${basis.id}`);
		expect(getMessageText(citation)).toContain("freshness: stale");

		await workbench.prompt(harness, "/threat-model regen", [
			...stageSteps("S2", root, () => ({}), { targetIds: (ids) => expect(ids).toContain(flow.id) }),
		]);
		const regenerated = await workbench.load();
		expect(regenerated.workspace.records.dataFlows.find(({ id }) => id === flow.id)).toEqual(
			reviewed.records.dataFlows.find(({ id }) => id === flow.id),
		);
		expect(regenerated.workspace.records.decisions).toEqual(reviewed.records.decisions);
		expect(regenerated.workspace.records.contests).toEqual(reviewed.records.contests);
		await workbench.prompt(harness, "/threat-model regen");
		expect(workbench.alerts.at(-1)).toBe("info: No stale or unavailable stage records to regenerate in this scope.");
		expect((await workbench.load()).token).toBe(regenerated.token);
	});

	it("bounds focus IDs after normalizing ordinary display text", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const { workspace } = await workbench.load();
		const displayText = "Résumé ";
		const formattedId = "Résumé\r ".repeat(12);
		const grounding = renderFocusGrounding({ ...workspace, focus: { scopeId: formattedId, stage: "S1" } });
		const scopeLine = grounding.split("\n").find((line) => line.startsWith("Scope: "));
		// UTF-8 clipping fills all 80 bytes after removing the carriage returns.
		expect(scopeLine).toBe(`Scope: ${displayText.repeat(8)}Résumé`);
		expect(Buffer.byteLength(scopeLine!)).toBe(87);
	});

	it("keeps additions pending across reopen and interrupted regeneration until each stage saves", async () => {
		const workbench = await createWorkbench("reports");
		const harness = await workbench.open();
		await workbench.prompt(
			harness,
			"/threat-model",
			stages.flatMap((stage) => stageSteps(stage, root, () => ({}))),
		);
		const initial = await workbench.load();
		expect(initial.workspace.records.dataFlows).toEqual([]);
		const initialReceipts = initial.workspace.surveyFingerprints;
		expect(initialReceipts).toMatchObject([
			{ scopeId: root, stage: "S1", fingerprint: expect.stringMatching(/^[a-f0-9]{64}$/) },
			{ scopeId: root, stage: "S2", fingerprint: expect.stringMatching(/^[a-f0-9]{64}$/) },
		]);

		const directory = join(workbench.project, "packages", "report-notes");
		const child = "scope:module:packages/report-notes";
		await mkdir(directory, { recursive: true });
		await writeFile(join(directory, "package.json"), JSON.stringify({ name: "report-notes", private: true }));
		await writeFile(join(directory, "index.js"), 'export const reportHeading = "Order report";\n');
		workbench.input.push(["1", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).toContain("Child scope: report-notes");
		const reopened = await workbench.load();
		expect(reopened.workspace.records.scopes).toContainEqual(expect.objectContaining({ id: child, parentId: root }));
		expect(reopened.workspace.snapshots).toEqual(initial.workspace.snapshots);
		expect(reopened.workspace.surveyFingerprints).toEqual(initialReceipts);

		await workbench.prompt(
			harness,
			"/threat-model regen",
			[
				...stageSteps(
					"S1",
					root,
					({ scopes }) => {
						expect(scopes).toContainEqual(expect.objectContaining({ id: child }));
						return {};
					},
					{ targetIds: [root] },
				),
				(context) => {
					expect(getCurrentSystemPrompt(context.messages)).toContain("Defensive architecture workbench — S2");
					return fauxAssistantMessage([], { stopReason: "error", errorMessage: "Report draft stopped" });
				},
			],
			[`error: Threat model: S2 · ${providerFailure}`],
		);
		const half = await workbench.load();
		const fingerprint = (stored: typeof half, stage: "S1" | "S2") =>
			stored.workspace.surveyFingerprints?.find((receipt) => receipt.scopeId === root && receipt.stage === stage)
				?.fingerprint;
		expect(fingerprint(half, "S1")).toMatch(/^[a-f0-9]{64}$/);
		expect(fingerprint(half, "S1")).not.toBe(fingerprint(initial, "S1"));
		expect(fingerprint(half, "S2")).toBe(fingerprint(initial, "S2"));
		expect(half.workspace.snapshots.slice(rootCheckpoints.length).map(({ stage }) => stage)).toEqual(["S1"]);

		await workbench.prompt(harness, "/threat-model regen", [
			(context) => {
				expect(getCurrentSystemPrompt(context.messages)).toContain("Defensive architecture workbench — S2");
				workbench.interrupt();
				return textReply;
			},
		]);
		expect(workbench.alerts.at(-1)).toBe(
			"info: TM_STAGE_CANCELLED: Generation cancelled. Reopen /threat-model to inspect or resume.",
		);
		expect((await workbench.load()).token).toBe(half.token);

		await workbench.prompt(
			harness,
			"/threat-model regen",
			stageSteps("S2", root, () => ({})),
		);
		const regenerated = await workbench.load();
		expect(fingerprint(regenerated, "S1")).toBe(fingerprint(half, "S1"));
		expect(fingerprint(regenerated, "S2")).toMatch(/^[a-f0-9]{64}$/);
		expect(fingerprint(regenerated, "S2")).not.toBe(fingerprint(half, "S2"));
		expect(regenerated.workspace.snapshots.slice(rootCheckpoints.length).map(({ stage }) => stage)).toEqual([
			"S1",
			"S2",
			"S7",
		]);

		await workbench.prompt(harness, "Compare parent and child pending work.", [
			(context) => {
				const prompt = getCurrentSystemPrompt(context.messages);
				expect(prompt).toContain(`Scope: ${root}`);
				expect(prompt).not.toContain("Pending regen:");
				return call("tm_query", { query: { kind: "rollup", scopeId: root } });
			},
			textReply,
		]);
		const parentRollup = getMessageText(getToolResult(harness, "tm_query"));
		expect(parentRollup).toContain(`scopeId: ${root}`);
		expect(parentRollup).not.toContain("coverageSummary.pendingStages.0:");
		await workbench.prompt(harness, "Show pending work for the report-notes child.", [
			call("tm_query", { query: { kind: "rollup", scopeId: child } }),
			textReply,
		]);
		const childRollup = getMessageText(getToolResult(harness, "tm_query"));
		expect(childRollup).toContain(`scopeId: ${child}`);
		for (const [index, stage] of checkpoints.entries()) {
			expect(childRollup).toContain(`coverageSummary.pendingStages.${index}: ${stage}`);
		}

		await workbench.prompt(
			harness,
			`/threat-model drill ${child}`,
			stages.flatMap((stage) => stageSteps(stage, child, () => ({}))),
		);
		const drilled = await workbench.load();
		expect(drilled.workspace.focus?.scopeId).toBe(child);
		expect([...completedStagesForScope(drilled.workspace, child)]).toEqual(checkpoints);
		expect(workbench.screens.at(-1)).toContain("› report-notes");
	});

	it("drills two levels, rolls child concerns up to the root, and reopens the compacted focus", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		const drill = async (scopeId: string, drafts: Partial<Record<DraftStage, Partial<ModelRecords>>>) => {
			workbench.choices.push("Approve");
			await workbench.prompt(harness, `Drill into ${scopeId}.`, [
				call("tm_drill", { scopeId }),
				textReply,
				...stages.flatMap((stage) => stageSteps(stage, scopeId, () => drafts[stage] ?? {})),
			]);
			expect(getToolResult(harness, "tm_drill").details).toMatchObject({ status: "queued" });
			const { workspace } = await workbench.load();
			expect(workspace.snapshots.filter((entry) => entry.scopeId === scopeId).map(({ stage }) => stage)).toEqual(
				checkpoints,
			);
		};
		await drill(intake, {
			S1: {
				scopes: [
					{
						id: parsing,
						parentId: intake,
						title: "JSON parsing",
						description: "Interpret order request bodies.",
						objectiveIds: [],
						flowNodeIds: [],
						evidenceIds: [],
					},
				],
			},
		});
		await drill(parsing, { S3: { scenarios: [leafScenario] } });
		workbench.input.push(["\t", "\t", "\t", "\x1b[B", "\x1b[A", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.screens.at(-1)).toContain("Order intake › JSON parsing");
		expect(workbench.screens.at(-1)).toContain(`→ Scenario: ${leafScenario.title}`);
		const selected = await workbench.load();
		expect(selected.workspace.focus).toEqual({
			scopeId: parsing,
			stage: "S3",
			record: { kind: "scenario", id: leafScenario.id },
		});
		await workbench.prompt(harness, "Show the parent rollup.", [
			call("tm_query", { query: { kind: "rollup", scopeId: root } }),
			textReply,
		]);
		const rollup = getMessageText(getToolResult(harness, "tm_query"));
		expect(rollup).toContain(`scopeId: ${root}`);
		expect(rollup).toMatch(new RegExp(`scenarioIds\\.items\\.\\d+: ${leafScenario.id}`));
		expect(rollup).toContain(`scenariosWithoutMitigationIds.items.0: ${leafScenario.id}`);
		await workbench.prompt(harness, "What objective applies in this child?", [
			call("tm_query", { query: { kind: "scope" } }),
			textReply,
		]);
		const scope = getMessageText(getToolResult(harness, "tm_query"));
		expect(scope).toContain(`scope.id: ${parsing}`);
		expect(scope).toContain(`objectives.items.0.id: ${objective.id}`);

		harness.setResponses([
			fauxAssistantMessage("Reviewed the architectural draft."),
			fauxAssistantMessage("The final turn asked about the inherited objective."),
		]);
		await harness.session.compact();
		expect(harness.getPendingResponseCount()).toBe(0);
		const file = harness.sessionManager.getSessionFile();
		if (!file) throw new Error("Expected a persisted session file");
		harness.session.dispose();
		const resumed = await workbench.resume(file);
		const entries = resumed.sessionManager.getEntries();
		expect(entries.some(({ type }) => type === "compaction")).toBe(true);
		// Focus lives in the private workspace store; compaction writes no session pointer.
		expect(entries.some((entry) => entry.type === "custom" && entry.customType === "threat-model-focus")).toBe(false);
		expect((await workbench.load()).token).toBe(selected.token);
		await workbench.prompt(resumed, "/threat-model");
		expect(workbench.screens.at(-1)).toContain(`→ Scenario: ${leafScenario.title}`);
		await workbench.prompt(resumed, "What is selected after resuming?", [
			(context) => {
				const prompt = getCurrentSystemPrompt(context.messages);
				expect(prompt).toContain(`Scope: ${parsing}`);
				expect(prompt).toContain(`Record: scenario ${leafScenario.id}`);
				return call("tm_query", { query: { kind: "scope" } });
			},
			textReply,
		]);
		expect(getMessageText(getToolResult(resumed, "tm_query"))).toContain(`scope.id: ${parsing}`);
		expect((await workbench.load()).token).toBe(selected.token);
	});

	it("supports multi-word fuzzy jump across labels, IDs, scope labels, zones, contests, and decisions", async () => {
		const workspace: ThreatModelWorkspace = {
			version: 1,
			flowGraph: {
				version: 1,
				project: {
					name: "Orders",
					root: "/orders-jump-fixture",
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
			rootScopeId: root,
			focus: { scopeId: root, stage: "S1" },
			records: {
				scopes: [
					{
						id: root,
						title: "Orders",
						description: "Root orders scope.",
						objectiveIds: [],
						flowNodeIds: [],
						evidenceIds: [],
					},
					{
						id: "scope:billing",
						parentId: root,
						title: "Billing service",
						description: "Billing ledger handling.",
						objectiveIds: [],
						flowNodeIds: [],
						evidenceIds: [],
					},
				],
				trustZones: [
					{
						id: "zone:payment-vault",
						scopeId: root,
						title: "Payment vault",
						trustAssumptions: ["Vault keys stay isolated."],
						flowNodeIds: [],
						evidenceIds: [],
					},
					{
						id: "zone:billing-ledger",
						scopeId: "scope:billing",
						title: "Ledger store",
						trustAssumptions: ["Ledger writes are append-only."],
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
				contests: [
					{
						id: "contest:vault-audit",
						scopeId: root,
						target: { kind: "trust-zone", id: "zone:payment-vault" },
						raisedBy: "Pi reviewer",
						raisedAt: "2026-01-02T00:00:00.000Z",
						concern: "Confirm encryption boundary",
						evidenceIds: [],
					},
				],
				decisions: [
					{
						id: "decision:vault-accept",
						scopeId: root,
						target: { kind: "trust-zone", id: "zone:payment-vault" },
						decidedBy: "Pi reviewer",
						decidedAt: "2026-01-02T00:00:00.000Z",
						outcome: "revise",
						rationale: "Accepted vault scope",
						evidenceIds: [],
					},
				],
			},
			snapshots: [],
		};
		const tui = { terminal: { rows: 30 }, requestRender: vi.fn() } as unknown as TUI;
		const keys = new KeybindingsManager();
		const ui = createTestUiContext({
			custom: async (factory) => {
				const done = vi.fn();
				const inspector = await factory(tui, theme, keys, done);
				const press = (...inputs: string[]) => {
					for (const key of inputs) inspector.handleInput?.(key);
					return stripTerminalSequences(inspector.render(110).join("\n"));
				};
				// Multi-word fuzzy match across scopeLabel ("Billing service") + label/displayId ("Ledger store").
				const multiWord = press(":", ..."billing ledger", "\r");
				expect(multiWord).toContain("Threat model · DFD");
				expect(multiWord).toContain("Orders › Billing service");
				expect(multiWord).toContain("trust-zone zone:billing-ledger ·");

				// Trust zone (~), contest (?), and decision (=) categories in Jump.
				const zoneScreen = press(":", ..."~payment vault", "\r");
				expect(zoneScreen).toContain("Threat model · DFD");
				expect(zoneScreen).toContain("trust-zone zone:payment-vault ·");

				const contestScreen = press(":", ..."?encryption boundary", "\r");
				expect(contestScreen).toContain("Threat model · Decisions");
				expect(contestScreen).toContain("Confirm encryption boundary");

				const decisionScreen = press(":", ..."=accepted vault", "\r");
				expect(decisionScreen).toContain("Threat model · Decisions");
				expect(decisionScreen).toContain("Accepted vault scope");

				press("\x1b", "\x1b");
				expect(done).toHaveBeenCalledOnce();
				return done.mock.calls[0][0];
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		cleanups.push(harness.cleanup);
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
		await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
	});

	it("scrolls Ego navigation past the viewport cap and navigates Mermaid shards with Left/Right without popping scope", async () => {
		const childScopeId = "scope:hub-child";
		const peerCount = 30;
		const peerNodes = Array.from({ length: peerCount }, (_, index) => {
			const suffix = String(index + 1).padStart(2, "0");
			return {
				id: `node:peer-${suffix}`,
				label: `Peer ${suffix}`,
				kind: "process" as const,
				boundary: "project" as const,
				description: `Peer component ${suffix}`,
				files: [],
				technologies: [],
			};
		});
		const hubNode = {
			id: "node:hub",
			label: "Hub",
			kind: "process" as const,
			boundary: "project" as const,
			description: "Central hub component",
			files: [],
			technologies: [],
		};
		const edges = peerNodes.map((peer, index) => {
			const suffix = String(index + 1).padStart(2, "0");
			return {
				id: `edge:hub-${suffix}`,
				label: `Write ${suffix}`,
				source: hubNode.id,
				target: peer.id,
				kind: "write" as const,
				confidence: "detected" as const,
				count: 1,
				evidence: [],
			};
		});
		const dataFlows = edges.map((edge, index) => {
			const suffix = String(index + 1).padStart(2, "0");
			return {
				id: `flow:hub-${suffix}`,
				scopeId: childScopeId,
				title: `Hub flow ${suffix}`,
				sourceZoneId: "zone:hub",
				targetZoneId: "zone:peers",
				dataCategories: ["Events"],
				flowEdgeIds: [edge.id],
				evidenceIds: [],
			};
		});
		const workspace: ThreatModelWorkspace = {
			version: 1,
			flowGraph: {
				version: 1,
				project: {
					name: "Hub",
					root: "/hub-ego-fixture",
					scannedAt: "2026-01-02T00:00:00.000Z",
					gitBranch: "main",
					fileCount: 0,
					lineCount: 0,
					durationMs: 0,
					languages: [],
				},
				nodes: [hubNode, ...peerNodes],
				edges,
				files: [],
				warnings: [],
			},
			rootScopeId: root,
			focus: { scopeId: childScopeId, stage: "S2", record: { kind: "data-flow", id: "flow:hub-01" } },
			records: {
				scopes: [
					{
						id: root,
						title: "Root",
						description: "Root scope",
						objectiveIds: [],
						flowNodeIds: [],
						evidenceIds: [],
					},
					{
						id: childScopeId,
						parentId: root,
						title: "Hub child",
						description: "Child scope with many one-hop peers",
						objectiveIds: [],
						flowNodeIds: [hubNode.id, ...peerNodes.map(({ id }) => id)],
						evidenceIds: [],
					},
				],
				trustZones: [
					{
						id: "zone:hub",
						scopeId: childScopeId,
						title: "Hub zone",
						trustAssumptions: [],
						flowNodeIds: [hubNode.id],
						evidenceIds: [],
					},
					{
						id: "zone:peers",
						scopeId: childScopeId,
						title: "Peer zone",
						trustAssumptions: [],
						flowNodeIds: peerNodes.map(({ id }) => id),
						evidenceIds: [],
					},
				],
				objectives: [],
				dataFlows,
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
		const tui = { terminal: { rows: 24 }, requestRender: vi.fn() } as unknown as TUI;
		const keys = new KeybindingsManager();
		const ui = createTestUiContext({
			custom: async (factory) => {
				const done = vi.fn();
				const inspector = await factory(tui, theme, keys, done);
				const press = (...inputs: string[]) => {
					for (const key of inputs) inspector.handleInput?.(key);
					return stripTerminalSequences(inspector.render(110).join("\n"));
				};
				// Child scopes open DFD in Level 2 Scope; pressing "m" once enters Ego mode.
				const egoStart = press("m");
				expect(egoStart).toContain("Ego · one hop");
				expect(egoStart).toContain("Root › Hub child");
				// Scroll down across all 30 one-hop flows, well past the ~10-row diagram viewport cap.
				const egoEnd = press(...Array.from({ length: peerCount - 1 }, () => "\x1b[B"));
				expect(egoEnd).toContain("→ Boundary: Hub zone → Peer zone · Hub flow 30");

				// Enter Mermaid mode (31 nodes > 20 => 2 shards) and step shards with Right/Left without leaving Hub child.
				const mermaidInitial = press("m");
				expect(mermaidInitial).toContain("Threat model · DFD · Mermaid");
				expect(mermaidInitial).toContain("Root › Hub child");
				const initialShard = /DFD (\d+)\/(\d+)/.exec(mermaidInitial);
				expect(initialShard).not.toBeNull();
				expect(Number(initialShard?.[2])).toBeGreaterThanOrEqual(2);

				const afterRight = press("\x1b[C");
				expect(afterRight).toContain("Root › Hub child");
				expect(/DFD (\d+)\/(\d+)/.exec(afterRight)?.[1]).not.toBe(initialShard?.[1]);

				const afterLeft = press("\x1b[D");
				expect(afterLeft).toContain("Root › Hub child");
				expect(/DFD (\d+)\/(\d+)/.exec(afterLeft)?.[1]).toBe(initialShard?.[1]);

				press("\x1b", "\x1b");
				expect(done).toHaveBeenCalledOnce();
				return done.mock.calls[0][0];
			},
		});
		const harness = await createHarness({ withConfiguredAuth: false });
		cleanups.push(harness.cleanup);
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
		await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
	});

	it("skips focus grounding on Ask Pi Turn 1, restores it on Turn 2, and resumes or refreshes /threat-model by token", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());

		// Open Scenarios, apply search + details, then hand off to Chat via Ask Pi ("a").
		workbench.input.push(["3", "/", ..."predictable", "\r", "\r", "a"]);
		await workbench.prompt(harness, "/threat-model");
		const draft = workbench.editorText;
		expect(draft).toContain("Threat model coordinates (identifiers only):");
		expect(draft).toContain(`Record: scenario ${scenario.id}`);
		workbench.setEditorText("");

		// Turn 1 skips focus grounding (coordinates are already in the submitted draft).
		await workbench.prompt(harness, draft, [
			(context) => {
				expect(getCurrentSystemPrompt(context.messages)).not.toContain("Threat model focus:");
				return textReply;
			},
		]);

		// Turn 2 receives focus grounding again.
		await workbench.prompt(harness, "Follow-up question about request handling.", [
			(context) => {
				const prompt = getCurrentSystemPrompt(context.messages);
				expect(prompt).toContain("Threat model focus:");
				expect(prompt).toContain(`Scope: ${root}`);
				return textReply;
			},
		]);

		// Reopening /threat-model while token is unchanged resumes exact search + details, then hands off again.
		workbench.input.push([
			async (screen) => {
				expect(screen).toContain("[3 Scenarios]");
				expect(screen).toContain("Search: predictable");
				expect(screen).toContain(`scenario ${scenario.id} ·`);
			},
			"a",
		]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.editorText).toContain(`Record: scenario ${scenario.id}`);
		workbench.setEditorText("");

		// Mutating the workspace from Chat advances the token, so /threat-model refreshes instead of resuming stale state.
		workbench.choices.push("Apply edit");
		await workbench.prompt(harness, "Update the scenario title.", [
			call("tm_edit_scenario", {
				scopeId: root,
				id: scenario.id,
				title: "Updated request handling",
				concern: scenario.concern,
				architecturalAssumptions: scenario.architecturalAssumptions,
				reason: "Clarify updated scope.",
			}),
			textReply,
		]);
		expect(getToolResult(harness, "tm_edit_scenario").details).toMatchObject({ status: "applied" });

		workbench.input.push([
			async (screen) => {
				expect(screen).toContain("[0 Triage]");
				expect(screen).not.toContain("Search: predictable");
			},
			"3",
			async (screen) => {
				expect(screen).not.toContain("Search: predictable");
				expect(screen).toContain("Updated request handling");
			},
			"\x1b",
		]);
		await workbench.prompt(harness, "/threat-model");
	});

	it("limits Ask Pi handoff chat to threat-model and read-only tools until the handoff ends", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		harness.session.setActiveToolsByName([...harness.session.getActiveToolNames(), "bash", "edit", "write", "grep"]);
		const before = harness.session.getActiveToolNames();
		expect(before).toEqual(expect.arrayContaining(["bash", "edit", "write", "grep", "read", "tm_edit_scenario"]));
		const limited = before.filter((name) => name.startsWith("tm_") || ["read", "grep"].includes(name)).sort();

		workbench.input.push(["3", "/", ..."predictable", "\r", "\r", "a"]);
		await workbench.prompt(harness, "/threat-model");
		const draft = workbench.editorText;
		expect(draft).toContain(`Record: scenario ${scenario.id}`);
		expect([...harness.session.getActiveToolNames()].sort()).toEqual(limited);
		workbench.setEditorText("");

		// Repository text reached through tm_query cannot steer the handoff chat to shell or file-write tools.
		for (const text of [draft, "Follow-up question about request handling."]) {
			await workbench.prompt(harness, text, [
				(context) => {
					expect(
						getCurrentTools(context.messages)
							.map(({ name }) => name)
							.sort(),
					).toEqual(limited);
					return textReply;
				},
			]);
		}

		// Returning to the workbench ends the handoff and restores the previous tool set.
		workbench.input.push(["\x1b", "\x1b", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect([...harness.session.getActiveToolNames()].sort()).toEqual([...before].sort());
	});

	it("uses the warm reopen fast-path when unchanged and rescans when files are modified or added", async () => {
		const workbench = await createWorkbench("reports");
		const harness = await workbench.open();
		await workbench.prompt(
			harness,
			"/threat-model",
			stages.flatMap((stage) => stageSteps(stage, root, () => ({}))),
		);
		const baseline = await workbench.load();

		// Unchanged reopen hits the fast-path without triggering a full static rescan.
		const beforeWarm = workbench.statuses.length;
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.statuses.slice(beforeWarm)).not.toContain("Threat model: surveying static architecture");
		expect((await workbench.load()).token).toBe(baseline.token);

		// Modifying an existing file invalidates the probe and triggers a rescan.
		await writeFile(join(workbench.project, "index.js"), 'export const title = "Updated order reports fixture";\n');
		const beforeModify = workbench.statuses.length;
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.statuses.slice(beforeModify)).toContain("Threat model: surveying static architecture");

		// Adding a new workspace package is detected cleanly on the next reopen.
		const addedDir = join(workbench.project, "packages", "added-note");
		await mkdir(addedDir, { recursive: true });
		await writeFile(join(addedDir, "package.json"), JSON.stringify({ name: "added-note", private: true }));
		await writeFile(join(addedDir, "index.js"), 'export const note = "Added package";\n');
		const beforeAdd = workbench.statuses.length;
		workbench.input.push(["1", "\x1b"]);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.statuses.slice(beforeAdd)).toContain("Threat model: surveying static architecture");
		expect(workbench.screens.at(-1)).toContain("Child scope: added-note");
		expect((await workbench.load()).workspace.records.scopes).toContainEqual(
			expect.objectContaining({ id: "scope:module:packages/added-note", parentId: root }),
		);
	});

	it("rejects invalid edit targets without prompting, restores state across contest/regenerate, and removes tm_* tools on reset", async () => {
		const workbench = await createWorkbench();
		const harness = await workbench.open();
		await workbench.prompt(harness, "/threat-model", generateRoot());
		expect(harness.session.getActiveToolNames()).toEqual(
			expect.arrayContaining(["read", "tm_query", "tm_edit_control", "tm_contest", "tm_drill", "tm_regenerate"]),
		);

		// Invalid edit/contest targets fail with "unavailable" inside authorize before prompting ctx.ui.select.
		const approvalsBefore = workbench.approvals.length;
		await workbench.prompt(harness, "Try editing and contesting missing records.", [
			call("tm_edit_scenario", {
				scopeId: root,
				id: "missing-scenario-id",
				title: "Should not prompt",
				concern: "Should not prompt.",
				architecturalAssumptions: [],
				reason: "Missing target.",
			}),
			call("tm_contest", {
				scopeId: root,
				target: { kind: "scenario", id: "missing-scenario-id" },
				concern: "Missing contest target.",
			}),
			textReply,
		]);
		expect(getToolResult(harness, "tm_edit_scenario").details).toMatchObject({ status: "unavailable" });
		expect(getToolResult(harness, "tm_contest").details).toMatchObject({ status: "unavailable" });
		expect(workbench.approvals).toHaveLength(approvalsBefore);

		// Contest and regenerate actions preserve view, search filter, and open details when returning to the inspector.
		const contestNote = "Confirm body limit policy.";
		workbench.concerns.push(contestNote);
		workbench.choices.push("Apply edit");
		workbench.input.push(
			["3", "/", ..."predictable", "\r", "\r", "c"],
			[
				async (screen) => {
					expect(screen).toContain("[3 Scenarios]");
					expect(screen).toContain("Search: predictable");
					expect(screen).toContain(`Open contest: Pi reviewer · ${contestNote}`);
				},
				"r",
			],
			[
				async (screen) => {
					expect(screen).toContain("[3 Scenarios]");
					expect(screen).toContain("Search: predictable");
					expect(screen).toContain(`Open contest: Pi reviewer · ${contestNote}`);
				},
				"\x1b",
				"\x1b",
				"\x1b",
			],
		);
		await workbench.prompt(harness, "/threat-model");
		expect(workbench.alerts.at(-1)).toBe("info: No stale or unavailable stage records to regenerate in this scope.");

		// Session shutdown runs reset() and strips all tm_* tools from active tools.
		await emitSessionShutdownEvent(harness.session.extensionRunner, { type: "session_shutdown", reason: "quit" });
		expect(harness.session.getActiveToolNames()).toEqual(["read"]);
	});
});
