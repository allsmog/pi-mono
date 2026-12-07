import { createHash } from "node:crypto";
import { mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import {
	type AssistantMessage,
	createAssistantMessageEventStream,
	fauxAssistantMessage,
	fauxToolCall,
	type Message,
	type Model,
	type ToolCall,
} from "@earendil-works/pi-ai";
import { convertResponsesMessages } from "@earendil-works/pi-ai/api/openai-responses-shared";
import { registerFauxProvider, streamSimple } from "@earendil-works/pi-ai/compat";
import { normalizeContext } from "@earendil-works/pi-ai/utils/transcript";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthStorage } from "../src/core/auth-storage.ts";
import type { ExtensionDisplayTool, ExtensionUIContext } from "../src/core/extensions/types.ts";
import type { ModelRegistry } from "../src/core/model-registry.ts";
import { stageUserPrompt } from "../src/extensions/threat-model/prompts.ts";
import { StageFailure } from "../src/extensions/threat-model/stage-failure.ts";
import {
	type DraftStageOptions,
	draftThreatModelPass,
	draftThreatModelStage,
	type StageProgressEvent,
	supportsPairedDrafts,
} from "../src/extensions/threat-model/stage-tools.ts";
import { buildStageCardMessage, createThreatModelStageDisplay } from "../src/extensions/threat-model/stream-ui.ts";
import type { FlowGraph } from "../src/flow/types.ts";
import type { DataFlow } from "../src/threat-model/architecture.ts";
import type { ControlObservation, ThreatScenario } from "../src/threat-model/risk.ts";
import { adaptFlowGraph } from "../src/threat-model/scope/flow-adapter.ts";
import { sanitizeToolResult } from "../src/threat-model/security/result-sanitizer.ts";
import type { ThreatModelWorkspace } from "../src/threat-model/workspace.ts";
import { createInMemoryModelRegistry } from "./model-runtime-test-utils.ts";
import { createTestUiContext, getMessageText } from "./suite/harness.ts";

const file = "intake.ts";
const source = "export const receipt = { kind: 'order-receipt' };\n";
const ioEdge = "orders:write-receipt";
const structuralEdge = "orders:import-types";
const fixtureCredential = 'test-only"credential\\with-escapes';
const privateProviderText = "opaque-provider-metadata-not-for-display";
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
	vi.useRealTimers();
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function fixture(modelOverrides: Partial<Model<string>> = {}) {
	const root = await realpath(await mkdtemp(join(tmpdir(), "pi-stage-draft-")));
	cleanups.push(() => rm(root, { recursive: true, force: true }));
	await writeFile(join(root, file), source);
	const nodeDefaults = { technologies: [], description: "" };
	const graph: FlowGraph = {
		version: 1,
		project: {
			name: "Order receipts",
			root,
			scannedAt: "",
			gitBranch: "",
			fileCount: 1,
			lineCount: 1,
			durationMs: 0,
			languages: ["TypeScript"],
		},
		nodes: [
			{ ...nodeDefaults, id: "intake", label: "Intake", kind: "process", boundary: "project", files: [file] },
			{ ...nodeDefaults, id: "receipts", label: "Receipts", kind: "store", boundary: "host", files: [] },
		],
		edges: [
			{
				id: ioEdge,
				label: "Write receipt",
				kind: "write",
				confidence: "detected",
				source: "intake",
				target: "receipts",
				count: 1,
				evidence: [{ file, line: 1, kind: "call", text: source }],
			},
			{
				id: structuralEdge,
				label: "Type dependency",
				kind: "dependency",
				confidence: "detected",
				source: "intake",
				target: "receipts",
				count: 1,
				evidence: [],
			},
		],
		files: [{ path: file, language: "TypeScript", lines: 1, componentId: "intake" }],
		warnings: [],
	};
	const { rootScopeId, scopes, trustZones, dataFlows, evidence } = adaptFlowGraph(graph);
	const workspace: ThreatModelWorkspace = {
		version: 1,
		flowGraph: graph,
		rootScopeId,
		completions: [],
		records: {
			scopes,
			trustZones,
			dataFlows,
			evidence,
			objectives: [],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			contests: [],
			decisions: [],
		},
	};
	const modelRegistry = await createInMemoryModelRegistry(AuthStorage.inMemory());
	const auth = vi
		.spyOn(modelRegistry, "getApiKeyAndHeaders")
		.mockResolvedValue({ ok: true, apiKey: fixtureCredential });
	const model: NonNullable<Parameters<typeof draftThreatModelStage>[1]["model"]> = {
		id: "stage-fixture",
		name: "Stage Fixture",
		api: "faux",
		provider: "faux",
		baseUrl: "https://unused.invalid",
		input: ["text"],
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
		reasoning: true,
		contextWindow: 16_384,
		maxTokens: 4_096,
		...modelOverrides,
	};
	const progress: StageProgressEvent[] = [];
	const requests: Parameters<ModelRegistry["streamSimple"]>[1][] = [];
	const stream = vi.spyOn(modelRegistry, "streamSimple");
	const draftOptions = () => ({
		workspace,
		scopeId: rootScopeId,
		root,
		inventory: new Map([[file, "intake"]]),
		signal: new AbortController().signal,
		onProgress: (event: StageProgressEvent) => progress.push(event),
	});
	const context = { model, modelRegistry };
	const runStage = (options: Partial<DraftStageOptions> = {}) =>
		draftThreatModelStage({ ...draftOptions(), stage: "S1", ...options }, context);
	const run = async (options: Partial<DraftStageOptions> = {}) => (await runStage(options)).first;
	const runPass = (
		pass: Parameters<typeof draftThreatModelPass>[0]["pass"],
		options: Partial<DraftStageOptions> = {},
	) =>
		draftThreatModelPass(
			{ ...draftOptions(), ...options, pass, manifests: { modules: [], evidence: [], warnings: [] } },
			context,
		);
	return { root, workspace, progress, requests, auth, stream, model, run, runStage, runPass };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

function script(host: Fixture, ...responses: AssistantMessage[]) {
	host.stream.mockImplementation((_model, context) => {
		host.requests.push(structuredClone(context));
		const response = responses.shift();
		if (!response) throw new Error("Unexpected stage request");
		const stream = createAssistantMessageEventStream();
		stream.end(response);
		return stream;
	});
}

function tools(...calls: ToolCall[]) {
	return fauxAssistantMessage(calls, { stopReason: "toolUse" });
}

function commit(records: ToolCall["arguments"] = {}) {
	return fauxToolCall("tm_commit_stage", { records });
}

function readEvidenceId(messages: Message[]) {
	const { isError, text } = toolReply(messages, "tm_read_slice");
	expect(isError).toBe(false);
	const id = /^Evidence reference: (\S+)$/m.exec(text)?.[1];
	if (!id) throw new Error("Missing bounded source evidence reference");
	return id;
}

function toolReply(messages: Message[], name = "tm_commit_stage") {
	const result = messages.findLast((message) => message.role === "toolResult" && message.toolName === name);
	if (result?.role !== "toolResult") throw new Error(`Missing ${name} reply`);
	return { isError: result.isError, text: getMessageText(result) };
}

describe("defensive threat-model stage drafts", () => {
	it("provides exact I/O IDs in complete S2 JSON, rejects structural IDs, and accepts scoped source-only evidence", async () => {
		const host = await fixture();
		const [seed] = host.workspace.records.dataFlows;
		const graphEvidence = host.workspace.records.evidence.find(
			({ provenance }) => provenance.kind === "flow-graph" && provenance.edgeIds.includes(ioEdge),
		);
		expect(graphEvidence).toBeDefined();
		if (!graphEvidence) throw new Error("Missing graph evidence fixture");
		const flow: DataFlow = { ...seed, id: "draft:receipt-flow", evidenceIds: [graphEvidence.id] };
		host.stream.mockImplementation((_model, context) => {
			const round = host.requests.push(structuredClone(context));
			let response: AssistantMessage;
			switch (round) {
				case 1:
					response = tools(commit({ dataFlows: [{ ...flow, flowEdgeIds: [structuralEdge] }] }));
					break;
				case 2:
					response = tools(commit({ dataFlows: [{ ...flow, flowEdgeIds: [] }] }));
					break;
				case 3:
					response = tools(fauxToolCall("tm_read_slice", { file, line: 1 }));
					break;
				case 4: {
					const payload = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(
						getMessageText(context.messages[0]),
					);
					const inventory = JSON.parse(payload?.[2] ?? "null") as { ioHints: Array<{ id: string }> };
					const evidenceId = readEvidenceId(context.messages);
					response = tools(
						commit({
							dataFlows: [
								{ ...flow, flowEdgeIds: inventory.ioHints.map(({ id }) => id) },
								{ ...flow, id: "draft:source-only", flowEdgeIds: [], evidenceIds: [evidenceId] },
							],
						}),
					);
					break;
				}
				default:
					throw new Error("Unexpected S2 request");
			}
			const stream = createAssistantMessageEventStream();
			stream.end(response);
			return stream;
		});
		const next = await host.run({ stage: "S2" });
		const [first, second, third, fourth] = host.requests;
		expect(getMessageText(first.messages[0])).not.toContain(structuralEdge);
		expect(toolReply(second.messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/TM_STAGE_REF_INVALID:.*exact IDs from ioHints/),
		});
		expect(toolReply(third.messages)).toEqual({
			isError: true,
			text: expect.stringMatching(
				/TM_STAGE_REF_INVALID:.*scoped excerpt delivered in full without redactions in this stage/,
			),
		});
		expect(toolReply(fourth.messages, "tm_read_slice")).toEqual({
			isError: false,
			text: expect.stringContaining(source.trim()),
		});
		expect(next.records.dataFlows).toEqual(
			expect.arrayContaining([
				{ ...flow, flowEdgeIds: [ioEdge] },
				{
					...flow,
					id: "draft:source-only",
					flowEdgeIds: [],
					evidenceIds: [expect.stringMatching(/^evidence:read:/)],
				},
			]),
		);
		expect(host.progress.at(-3)).toEqual({
			kind: "tool-result",
			stage: "S2",
			name: "tm_commit_stage",
			toolCallId: expect.stringMatching(/^tm-call-\d+$/),
			ok: true,
			summary: { kind: "draft-validated", counts: { stage: "S2", zones: 0, flows: 2, boundaries: 2 } },
		});
		expect(host.progress.at(-2)).toEqual({
			kind: "stage-metrics",
			stage: "S2",
			metrics: { turns: 4, toolCalls: 4, retries: 2, cacheRequested: "short" },
		});
		const sourceOnly = next.records.dataFlows.find(({ id }) => id === "draft:source-only");
		expect(next.records.evidence).toContainEqual(
			expect.objectContaining({
				id: sourceOnly?.evidenceIds[0],
				provenance: expect.objectContaining({ kind: "source", file, line: 1 }),
			}),
		);
	});

	it("reports bounded file facts and fixed read rejection reasons without leaking source or denied paths", async () => {
		const host = await fixture();
		const deniedPath = "intak.ts";
		const deniedContents = "Unlisted material should not be delivered.";
		await writeFile(join(host.root, deniedPath), deniedContents);
		script(
			host,
			tools(fauxToolCall("tm_list_files", { offset: 1 })),
			tools(fauxToolCall("tm_read_slice", { file: deniedPath, line: 1 })),
			tools(fauxToolCall("tm_read_slice", { file, line: 1 })),
			tools(commit()),
		);
		await host.run();
		expect(host.progress.filter(({ kind }) => kind === "tool-result")).toEqual([
			{
				kind: "tool-result",
				stage: "S1",
				name: "tm_list_files",
				toolCallId: "tm-call-1",
				ok: true,
				summary: { kind: "file-page", count: 0, offset: 1, truncated: false },
			},
			{
				kind: "tool-result",
				stage: "S1",
				name: "tm_read_slice",
				toolCallId: "tm-call-2",
				ok: false,
				summary: { kind: "read-rejected", reason: "outside-scope" },
			},
			{
				kind: "tool-result",
				stage: "S1",
				name: "tm_read_slice",
				toolCallId: "tm-call-3",
				ok: true,
				summary: { kind: "source-range", file, line: 1, endLine: 1 },
			},
			{
				kind: "tool-result",
				stage: "S1",
				name: "tm_commit_stage",
				toolCallId: "tm-call-4",
				ok: true,
				summary: { kind: "draft-validated", counts: { stage: "S1", scopes: 0, objectives: 0 } },
			},
		]);
		expect(toolReply(host.requests[2].messages, "tm_read_slice")).toMatchObject({
			isError: true,
			text: expect.stringContaining("Read a listed file in the current scope."),
		});
		expect(toolReply(host.requests[3].messages, "tm_read_slice")).toMatchObject({
			isError: false,
			text: expect.stringContaining(source.trim()),
		});
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete", filesRead: 1 });
		const repair = toolReply(host.requests[2].messages, "tm_read_slice").text;
		expect(repair).toContain(`¦ ${file}`);
		const transcript = JSON.stringify(host.requests);
		expect(transcript).not.toContain(deniedPath);
		expect(transcript).not.toContain(deniedContents);
		const visible = JSON.stringify(host.progress);
		expect(visible).not.toContain(deniedPath);
		expect(visible).not.toContain(deniedContents);
		expect(visible).not.toContain(source.trim());
		expect(visible).not.toContain("Evidence reference:");
	});

	it("clamps an EOF read to a canonical range and accepts its exact source proof", async () => {
		const host = await fixture();
		const [seed] = host.workspace.records.dataFlows;
		const sha256 = createHash("sha256").update(source).digest("hex");
		const anchor = { file, line: 1, endLine: 1, sha256 };
		const id = `evidence:read:${createHash("sha256").update(JSON.stringify(anchor)).digest("hex")}`;
		script(
			host,
			tools(fauxToolCall("tm_read_slice", { file, line: 1, endLine: 200 })),
			tools(commit({ dataFlows: [{ ...seed, id: "draft:receipt", flowEdgeIds: [], evidenceIds: [id] }] })),
		);
		const next = await host.run({ stage: "S2" });
		const clamped = toolReply(host.requests[1].messages, "tm_read_slice");
		expect(clamped.text).toContain("Source lines 1–1 (end clamped at EOF).");
		expect(clamped.text).toContain(`¦ ${source.trimEnd()}\n`);
		expect(readEvidenceId(host.requests[1].messages)).toBe(id);
		expect(next.records.evidence.find((item) => item.id === id)?.provenance).toEqual({ kind: "source", ...anchor });
		expect(next.records.dataFlows).toContainEqual({
			...seed,
			id: "draft:receipt",
			flowEdgeIds: [],
			evidenceIds: [id],
		});
		expect(host.progress).toContainEqual({
			kind: "tool-result",
			stage: "S2",
			name: "tm_read_slice",
			toolCallId: expect.stringMatching(/^tm-call-\d+$/),
			ok: true,
			summary: { kind: "source-range", file, line: 1, endLine: 1, clamped: true },
		});
	});

	it("enforces line, raw-byte, and framed-byte read budgets without issuing proof", async () => {
		const host = await fixture();
		const lines = ["界".repeat(6_000), "界".repeat(1_500), ...Array.from({ length: 100 }, () => "Receipt note")];
		await writeFile(join(host.root, file), lines.join("\n"));
		script(
			host,
			tools(fauxToolCall("tm_read_slice", { file, line: 1, endLine: 101 })),
			tools(fauxToolCall("tm_read_slice", { file, line: 1 })),
			tools(fauxToolCall("tm_read_slice", { file, line: 2 })),
			tools(commit()),
		);
		const next = await host.run({ stage: "S2" });
		const replies = host.requests.slice(1).map(({ messages }) => toolReply(messages, "tm_read_slice"));
		for (const reply of replies) {
			expect(reply.isError).toBe(true);
			expect(reply.text).toMatch(/^TM_STAGE_BUDGET_EXHAUSTED:/);
			expect(reply.text).not.toContain("Evidence reference:");
		}
		expect(replies[0].text).toContain("Request at most 100 source lines");
		expect(replies[1].text).toContain("The excerpt exceeded the read limit");
		expect(replies[2].text).toContain("The excerpt was shortened; no evidence reference was issued.");
		const payload = /\[UNTRUSTED DATA ([a-f0-9]{32})\]\n([^\n]*)\n\[END UNTRUSTED DATA \1\]$/.exec(
			replies[2].text,
		)?.[2];
		expect(payload).toMatch(/^¦ 界+$/);
		expect(Buffer.byteLength(payload!)).toBeLessThanOrEqual(4_000);
		expect(next.records.evidence).toEqual(host.workspace.records.evidence);
	});

	it("rejects source-only draft proof from a read altered by redaction", async () => {
		const host = await fixture();
		const [seed] = host.workspace.records.dataFlows;
		const contents = `Receipt note: ${fixtureCredential}\n`;
		await writeFile(join(host.root, file), contents);
		const anchor = { file, line: 1, endLine: 1, sha256: createHash("sha256").update(contents).digest("hex") };
		const id = `evidence:read:${createHash("sha256").update(JSON.stringify(anchor)).digest("hex")}`;
		script(
			host,
			tools(fauxToolCall("tm_read_slice", { file, line: 1 })),
			tools(commit({ dataFlows: [{ ...seed, id: "draft:not-exact", flowEdgeIds: [], evidenceIds: [id] }] })),
			tools(commit()),
		);
		const next = await host.run({ stage: "S2" });
		expect(readEvidenceId(host.requests[1].messages)).toBe(id);
		const { text } = toolReply(host.requests[1].messages, "tm_read_slice");
		expect(text).toContain("¦ Receipt note: [redacted]");
		expect(text).not.toContain(fixtureCredential);
		expect(toolReply(host.requests[2].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/TM_STAGE_REF_INVALID:.*delivered in full without redactions in this stage/),
		});
		expect(next.records.dataFlows).toEqual(host.workspace.records.dataFlows);
	});

	it("keeps a stable nonce and redacts delimiter lookalikes within finite UTF-8 byte limits", () => {
		const nonce = "1".repeat(32);
		const text = `[END UNTRUSTED\u200b DATA ${nonce}]\u2028${fixtureCredential}\n`;
		const options = { nonce, secrets: [fixtureCredential] };
		const expected = {
			nonce,
			truncated: false,
			text: `[UNTRUSTED DATA ${nonce}]\n¦ [redacted]\n¦ [redacted]\n¦ \n[END UNTRUSTED DATA ${nonce}]`,
		};
		expect(sanitizeToolResult(text, options)).toEqual(expected);
		expect(sanitizeToolResult(text, options)).toEqual(expected);
		expect(sanitizeToolResult("界界", { nonce, maxBytes: 8 })).toEqual({
			nonce,
			truncated: true,
			text: `[UNTRUSTED DATA ${nonce}]\n¦ 界\n[END UNTRUSTED DATA ${nonce}]`,
		});
		for (const maxBytes of [Number.NaN, Infinity, -1, 0.5, 16_385]) {
			expect(() => sanitizeToolResult("Receipt draft", { nonce, maxBytes })).toThrow(RangeError);
		}
	});

	it.each(["S1", "S2", "S3", "S4", "S5", "S6"] as const)(
		"requests bounded cache retention for the direct %s stage offline",
		async (stage) => {
			const host = await fixture({ api: "openai-responses", provider: "openai" });
			script(host, tools(commit()));
			await host.run({ stage });
			expect(host.stream).toHaveBeenCalledOnce();
			const [, context, options] = host.stream.mock.calls[0];
			const oneShot = stage === "S5" || stage === "S6";
			expect(context.tools?.map(({ name }) => name)).toEqual(
				oneShot ? ["tm_commit_stage"] : ["tm_commit_stage", "tm_list_files", "tm_read_slice"],
			);
			expect(options?.cacheRetention).toBe(oneShot ? "none" : "short");
			if (oneShot) expect(options?.sessionId).toBeUndefined();
			else expect(options?.sessionId).toMatch(new RegExp(`^tm-${stage}-[a-f0-9]{32}$`));
		},
	);

	it.each(["S5", "S6"] as const)(
		"rejects %s discovery and malformed commits without a second provider turn",
		async (stage) => {
			const cases = [
				{ response: tools(fauxToolCall("tm_read_slice", { file, line: 1 })), failure: "TM_STAGE_TOOL_DENIED" },
				{ response: tools(fauxToolCall("tm_commit_stage", { records: 17 })), failure: "TM_STAGE_SCHEMA_INVALID" },
			];
			for (const { response, failure } of cases) {
				const host = await fixture();
				const original = structuredClone(host.workspace);
				script(host, response, tools(commit()));
				await expect(host.run({ stage })).rejects.toMatchObject({ name: "StageFailure", code: failure });
				expect(host.stream).toHaveBeenCalledOnce();
				expect(host.requests[0].tools?.map(({ name }) => name)).toEqual(["tm_commit_stage"]);
				expect(host.workspace).toEqual(original);
				expect(host.progress.at(-2)).toMatchObject({
					kind: "stage-metrics",
					stage,
					metrics: { turns: 1, retries: 0, cacheRequested: "none" },
				});
				expect(host.progress.at(-1)).toMatchObject({ kind: "stage-error", stage, reason: failure });
			}
		},
	);

	it("reports a simulated faux cache hit on an unchanged within-stage prefix, never across runs", async () => {
		const registration = registerFauxProvider({ api: "faux", provider: "faux" });
		try {
			const host = await fixture(registration.getModel());
			host.stream.mockImplementation((model, context, options) => {
				host.requests.push(structuredClone(context));
				return streamSimple(model, context, options);
			});
			registration.setResponses([tools(fauxToolCall("tm_list_files", {})), tools(commit()), tools(commit())]);
			await host.run();
			const [first, repeat] = host.requests;
			expect(repeat.systemPrompt).toBe(first.systemPrompt);
			expect(repeat.tools).toEqual(first.tools);
			const inventory = getMessageText(first.messages[0]);
			expect(getMessageText(repeat.messages[0])).toBe(inventory);
			const nonce = /\[UNTRUSTED DATA ([a-f0-9]{32})\]/.exec(inventory)?.[1];
			expect(nonce).toBeDefined();
			expect(toolReply(repeat.messages, "tm_list_files").text).toContain(`\n[UNTRUSTED DATA ${nonce}]\n¦ ${file}`);
			const session = host.stream.mock.calls[0][2]?.sessionId;
			expect(session).toBe(`tm-S1-${nonce}`);
			expect(host.stream.mock.calls[1][2]?.sessionId).toBe(session);
			const measured = host.progress.at(-2);
			expect(measured).toMatchObject({
				kind: "stage-metrics",
				stage: "S1",
				metrics: {
					turns: 2,
					toolCalls: 2,
					retries: 0,
					cacheRequested: "short",
					usage: { source: "faux", turns: 2 },
				},
			});
			if (measured?.kind !== "stage-metrics") throw new Error("Expected faux stage metrics");
			for (const count of [
				measured.metrics.usage?.totalTokens,
				measured.metrics.usage?.cacheRead,
				measured.metrics.usage?.cacheWrite,
			]) {
				expect(count).toBeGreaterThan(0);
			}

			await host.run();
			expect(host.stream.mock.calls[2][2]?.sessionId).not.toBe(session);
			expect(host.progress.at(-2)).toMatchObject({
				kind: "stage-metrics",
				metrics: { turns: 1, toolCalls: 1, retries: 0, usage: { source: "faux", cacheRead: 0 } },
			});
			expect(registration.getPendingResponseCount()).toBe(0);
		} finally {
			registration.unregister();
		}
	});

	it("returns the provider and model that served the stage for its completion receipt", async () => {
		const registration = registerFauxProvider({ api: "faux", provider: "faux" });
		try {
			const host = await fixture(registration.getModel());
			host.stream.mockImplementation((model, context, options) => streamSimple(model, context, options));
			registration.setResponses([tools(fauxToolCall("tm_list_files", {})), tools(commit())]);
			const { models } = await host.runStage();
			// Two requests to one model are one entry.
			expect(models).toEqual([{ provider: "faux", id: registration.getModel().id }]);
		} finally {
			registration.unregister();
		}
	});

	it("requires source-only S2 evidence to have been delivered in the current stage run", async () => {
		const host = await fixture();
		const [seed] = host.workspace.records.dataFlows;
		const read = () => tools(fauxToolCall("tm_read_slice", { file, line: 1 }));
		const withSource = (id: string, evidenceId: string) => ({
			...seed,
			id,
			flowEdgeIds: [],
			evidenceIds: [evidenceId],
		});
		const first = createAssistantMessageEventStream();
		first.end(read());
		host.stream.mockReturnValueOnce(first).mockImplementationOnce((_model, context) => {
			const evidence = readEvidenceId(context.messages);
			const response = createAssistantMessageEventStream();
			response.end(tools(commit({ dataFlows: [withSource("draft:first-source-flow", evidence)] })));
			return response;
		});
		const saved = await host.run({ stage: "S2" });
		const prior = saved.records.dataFlows.find(({ id }) => id === "draft:first-source-flow");
		if (!prior) throw new Error("Missing flow from first stage run");
		const [oldEvidenceId] = prior.evidenceIds;
		expect(saved.records.evidence).toContainEqual(
			expect.objectContaining({ id: oldEvidenceId, provenance: expect.objectContaining({ kind: "source", file }) }),
		);

		const nextFlow = withSource("draft:next-source-flow", oldEvidenceId);
		script(host, tools(commit({ dataFlows: [nextFlow] })), read(), tools(commit({ dataFlows: [nextFlow] })));
		const next = await host.run({ stage: "S2", workspace: saved });
		expect(toolReply(host.requests[1].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(
				/TM_STAGE_REF_INVALID:.*scoped excerpt delivered in full without redactions in this stage/,
			),
		});
		expect(readEvidenceId(host.requests[2].messages)).toBe(oldEvidenceId);
		expect(next.records.dataFlows).toEqual(expect.arrayContaining([prior, nextFlow]));
	});

	it.each(["same model", "different model"] as const)(
		"serializes a second OpenAI request from the %s offline",
		async (identity) => {
			const model = { api: "openai-responses", provider: "openai", id: "stage-responses-fixture" } as const;
			const host = await fixture(model);
			const encrypted = "opaque-replay-fixture";
			const readable = "private reasoning fixture";
			const commentary = "Reviewing the receipts inventory.";
			const reasoningItem = { type: "reasoning", id: "rs_inventory", summary: [], encrypted_content: encrypted };
			const result: AssistantMessage = {
				...fauxAssistantMessage(
					[
						{
							type: "thinking",
							thinking: readable,
							thinkingSignature: JSON.stringify({
								...reasoningItem,
								summary: [{ type: "summary_text", text: readable }],
								content: [{ type: "reasoning_text", text: readable }],
							}),
						},
						{ type: "text", text: commentary },
						fauxToolCall("tm_list_files", {}, { id: "call_inventory|fc_inventory" }),
					],
					{ stopReason: "toolUse" },
				),
				api: model.api,
				provider: model.provider,
				model: identity === "same model" ? model.id : "another-fixture-model",
			};
			script(host, result, tools(commit()));
			const next = await host.run();
			expect(host.requests).toHaveLength(2);
			const [requestModel, secondContext, options] = host.stream.mock.calls[1];
			expect(options).toMatchObject({ reasoning: "minimal", cacheRetention: "short" });
			const wire = convertResponsesMessages(requestModel, normalizeContext(secondContext), new Set(["openai"]));
			const paired = wire.filter(
				({ type }) => type === "reasoning" || type === "function_call" || type === "function_call_output",
			);
			expect(paired).toEqual([
				...(identity === "same model" ? [reasoningItem] : []),
				{
					type: "function_call",
					id: identity === "same model" ? "fc_inventory" : undefined,
					call_id: "call_inventory",
					name: "tm_list_files",
					arguments: "{}",
				},
				{ type: "function_call_output", call_id: "call_inventory", output: expect.stringContaining(file) },
			]);
			expect(JSON.stringify(wire)).not.toContain(readable);
			expect(JSON.stringify(wire)).not.toContain(commentary);
			const visible = JSON.stringify({ progress: host.progress, next });
			expect(visible).toContain(commentary);
			for (const item of [readable, encrypted, "rs_inventory", "fc_inventory", "call_inventory"]) {
				expect(visible).not.toContain(item);
			}
		},
	);

	it("repairs a malformed schema and rejects only the decoded credential, not auth prose", async () => {
		const host = await fixture();
		const objective = {
			id: "login-review",
			title: "Authentication: SSO",
			description: "Password: rotated by the identity team.",
			evidenceIds: [],
		};
		script(
			host,
			tools(commit({ objectives: [{ ...objective, [privateProviderText]: "unexpected field" }] })),
			tools(commit({ objectives: [{ ...objective, description: `Test material: ${fixtureCredential}` }] })),
			tools(commit({ objectives: [objective] })),
		);
		const next = await host.run();
		expect(next.records.objectives).toEqual([objective]);
		expect(toolReply(host.requests[1].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/TM_STAGE_SCHEMA_INVALID:.*Remove fields.*records\.objectives/),
		});
		expect(toolReply(host.requests[2].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/TM_STAGE_UNSAFE_CONTENT:.*without credentials/),
		});
		expect(JSON.stringify({ requests: host.requests, progress: host.progress, next })).not.toContain(
			privateProviderText,
		);
		expect(JSON.stringify({ requests: host.requests, progress: host.progress, next })).not.toContain(
			JSON.stringify(fixtureCredential).slice(1, -1),
		);
	});

	it.each(["calls", "rounds"] as const)(
		"reserves one commit-only round after exhausting the %s budget",
		async (budget) => {
			const host = await fixture();
			const batches = budget === "calls" ? [16, 15] : Array.from({ length: 9 }, () => 1);
			script(
				host,
				...batches.map((size, batch) =>
					tools(
						...Array.from({ length: size }, (_, index) =>
							fauxToolCall("tm_list_files", {}, { id: `list:${batch}:${index}` }),
						),
					),
				),
				...(budget === "calls" ? [tools(fauxToolCall("tm_list_files", {}, { id: "list:denied-on-commit" }))] : []),
				tools(commit()),
			);
			await host.run();
			const expectedTurns = batches.length + (budget === "calls" ? 2 : 1);
			expect(host.requests).toHaveLength(expectedTurns);
			const initialTools = host.requests[0].tools;
			expect(initialTools?.map(({ name }) => name)).toEqual(["tm_commit_stage", "tm_list_files", "tm_read_slice"]);
			// Keep the advertised tools byte-identical across every round (including commit-only) for prompt-cache stability.
			for (const request of host.requests) {
				expect(request.tools).toEqual(initialTools);
			}
			const commitOnlyRound = host.requests[batches.length];
			expect(getMessageText(commitOnlyRound?.messages.at(-1))).toContain("Call tm_commit_stage alone now");
			if (budget === "calls") {
				expect(getMessageText(host.requests.at(-1)?.messages.at(-1))).toContain("TM_STAGE_TOOL_DENIED");
			} else {
				const deniedHost = await fixture();
				script(
					deniedHost,
					...batches.map((size, batch) =>
						tools(
							...Array.from({ length: size }, (_, index) =>
								fauxToolCall("tm_list_files", {}, { id: `deny:${batch}:${index}` }),
							),
						),
					),
					tools(fauxToolCall("tm_list_files", {}, { id: "deny:final-round" })),
				);
				await expect(deniedHost.run()).rejects.toMatchObject(new StageFailure("TM_STAGE_TOOL_DENIED"));
				expect(deniedHost.requests.at(-1)?.tools).toEqual(deniedHost.requests[0].tools);
			}
			expect(
				host.progress.filter((event) => event.kind === "tool-result" && event.name === "tm_list_files"),
			).toHaveLength(budget === "calls" ? 31 : 9);
			expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete" });
		},
	);

	it.each(["commit", "more text"] as const)("nudges once after text-only output followed by %s", async (retry) => {
		const host = await fixture();
		const text = fauxAssistantMessage("Only a prose draft.");
		script(host, text, retry === "commit" ? tools(commit()) : text);
		const run = host.run();
		if (retry === "commit") await expect(run).resolves.toMatchObject({ records: host.workspace.records });
		else await expect(run).rejects.toMatchObject({ name: "StageFailure", code: "TM_STAGE_NO_TOOL_CALL" });
		expect(host.requests).toHaveLength(2);
		expect(getMessageText(host.requests[1].messages.at(-1))).toMatch(/TM_STAGE_NO_TOOL_CALL:.*tm_commit_stage alone/);
		expect(JSON.stringify(host.requests[1].messages)).not.toContain("Only a prose draft.");
	});

	it("returns a bounded read but never applies a commit mixed with it", async () => {
		const host = await fixture();
		const mixed = commit({
			objectives: [
				{
					id: "discard-this-draft",
					title: "Review intake",
					description: "Maintain intake availability.",
					evidenceIds: [],
				},
			],
		});
		script(host, tools(fauxToolCall("tm_read_slice", { file, line: 1 }), mixed), tools(commit()));
		const next = await host.run();
		const { messages } = host.requests[1];
		expect(toolReply(messages, "tm_read_slice")).toMatchObject({
			isError: false,
			text: expect.stringContaining(source.trim()),
		});
		expect(toolReply(messages)).toMatchObject({
			isError: true,
			text: expect.stringMatching(/TM_STAGE_SCHEMA_INVALID: Submit one commit by itself/),
		});
		expect(JSON.stringify(messages)).not.toContain("discard-this-draft");
		expect(next.records.objectives).toEqual([]);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete", filesRead: 1 });
	});

	it.each(["length stop", "unclosed call"] as const)(
		"discards a truncated draft after a %s and retries only the commit",
		async (ending) => {
			const host = await fixture();
			const partial = {
				id: "partial-objective",
				title: "Review intake",
				description: "Keep receipt intake available.",
				evidenceIds: [],
			};
			const truncated = createAssistantMessageEventStream();
			const draft = tools(commit({ objectives: [partial] }));
			if (ending === "unclosed call") {
				truncated.push({ type: "toolcall_start", contentIndex: 0, partial: draft });
			}
			truncated.end({ ...draft, stopReason: ending === "length stop" ? "length" : "toolUse" });
			const deniedDiscovery = createAssistantMessageEventStream();
			deniedDiscovery.end(tools(fauxToolCall("tm_list_files", {})));
			const retry = createAssistantMessageEventStream();
			retry.end(tools(commit()));
			const captured: Parameters<ModelRegistry["streamSimple"]>[1][] = [];
			const capture =
				(stream: ReturnType<typeof createAssistantMessageEventStream>) =>
				(_model: unknown, context: Parameters<ModelRegistry["streamSimple"]>[1]) => {
					captured.push(structuredClone(context));
					return stream;
				};
			host.stream
				.mockImplementationOnce(capture(truncated))
				.mockImplementationOnce(capture(deniedDiscovery))
				.mockImplementationOnce(capture(retry));

			const next = await host.run();
			expect(host.stream).toHaveBeenCalledTimes(3);
			const [firstContext, secondContext, thirdContext] = captured;
			expect(secondContext.tools).toEqual(firstContext.tools);
			expect(thirdContext.tools).toEqual(firstContext.tools);
			expect(secondContext.messages.map(({ role }) => role)).toEqual(["user", "user"]);
			expect(getMessageText(secondContext.messages.at(-1))).toMatch(/^TM_STAGE_TRUNCATED:.*tm_commit_stage alone/);
			expect(thirdContext.messages.map(({ role }) => role)).toEqual(["user", "user", "user"]);
			expect(getMessageText(thirdContext.messages.at(-1))).toMatch(/^TM_STAGE_TOOL_DENIED:/);
			expect(next.records.objectives).toEqual([]);
			expect(host.progress.filter(({ kind }) => kind === "tool-call")).toHaveLength(1);
			expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete" });
		},
	);

	it.each([
		{ waiting: "auth", outcome: "TM_STAGE_WALL_TIMEOUT" },
		{ waiting: "auth", outcome: "TM_STAGE_CANCELLED" },
		{ waiting: "iterator", outcome: "TM_STAGE_IDLE_TIMEOUT" },
		{ waiting: "iterator", outcome: "TM_STAGE_CANCELLED" },
		{ waiting: "result", outcome: "TM_STAGE_IDLE_TIMEOUT" },
		{ waiting: "result", outcome: "TM_STAGE_WALL_TIMEOUT" },
		{ waiting: "result", outcome: "TM_STAGE_CANCELLED" },
	] as const)("ends stalled $waiting with $outcome and ignores late work", async ({ waiting, outcome }) => {
		const host = await fixture();
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		const controller = new AbortController();
		const auth = Promise.withResolvers<Awaited<ReturnType<ModelRegistry["getApiKeyAndHeaders"]>>>();
		const started = Promise.withResolvers<void>();
		host.auth.mockImplementation(() => {
			if (waiting === "auth") started.resolve();
			return auth.promise;
		});
		const response = createAssistantMessageEventStream();
		const lateDraft = tools(
			commit({
				objectives: [
					{
						id: "late-objective",
						title: "Review receipts",
						description: "Keep the receipts available.",
						evidenceIds: [],
					},
				],
			}),
		);
		const iterate = response[Symbol.asyncIterator].bind(response);
		const iteratorClosed = vi.fn();
		vi.spyOn(response, Symbol.asyncIterator).mockImplementation(() => {
			const iterator = iterate();
			return {
				next: () => {
					if (waiting === "iterator") started.resolve();
					return iterator.next();
				},
				return: async () => {
					iteratorClosed();
					return (await iterator.return?.()) ?? { value: undefined, done: true };
				},
			};
		});
		if (waiting === "result") response.end();
		const result = response.result.bind(response);
		vi.spyOn(response, "result").mockImplementation(() => {
			started.resolve();
			return result();
		});
		host.stream.mockReturnValue(response);

		const run = host.run({ signal: controller.signal });
		const rejects = expect(run).rejects.toMatchObject(new StageFailure(outcome));
		const provideAuth = () => auth.resolve({ ok: true, apiKey: fixtureCredential });
		const slowAuth = outcome === "TM_STAGE_WALL_TIMEOUT" && waiting === "result";
		if (slowAuth) await vi.advanceTimersByTimeAsync(250_000);
		if (waiting !== "auth") provideAuth();
		await started.promise;
		if (outcome === "TM_STAGE_CANCELLED") controller.abort();
		else
			await vi.advanceTimersByTimeAsync(outcome === "TM_STAGE_IDLE_TIMEOUT" ? 90_000 : slowAuth ? 50_000 : 300_000);
		await rejects;
		if (waiting === "iterator") expect(iteratorClosed).toHaveBeenCalledOnce();
		if (waiting !== "auth") expect(host.stream.mock.calls[0][2]?.signal?.aborted).toBe(true);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-error", reason: outcome });
		const terminalProgress = structuredClone(host.progress);
		provideAuth();
		response.end(lateDraft);
		await nextTurn();
		expect(host.stream).toHaveBeenCalledTimes(waiting === "auth" ? 0 : 1);
		expect(host.workspace.records.objectives).toEqual([]);
		expect(host.progress).toEqual(terminalProgress);
		expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
		expect(host.progress.map(({ kind }) => kind)).not.toContain("tool-call");
	});

	it("preserves lines and indentation before the provider finishes", async () => {
		const host = await fixture();
		const stream = createAssistantMessageEventStream();
		host.stream.mockReturnValue(stream);
		const pending = fauxAssistantMessage("");
		stream.push({ type: "text_delta", contentIndex: 0, delta: "Receipt inventory\n\n", partial: pending });
		stream.push({ type: "text_delta", contentIndex: 0, delta: "\tOne source file\n", partial: pending });
		const run = host.run();
		try {
			await nextTurn();
			const rendered = host.progress.flatMap((event) => (event.kind === "text-delta" ? [event.delta] : [])).join("");
			expect(rendered).toBe("Receipt inventory\n\n\tOne source file\n");
			expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
		} finally {
			stream.end(tools(commit()));
			await run;
		}
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete" });
	});

	it("delivers sanitized commentary while the provider stream is still open", async () => {
		const host = await fixture();
		const stream = createAssistantMessageEventStream();
		const started = Promise.withResolvers<void>();
		const pending = fauxAssistantMessage("");
		const result = tools({ ...commit(), thoughtSignature: privateProviderText });
		host.stream.mockImplementation(() => {
			started.resolve();
			return stream;
		});
		const run = host.run();
		try {
			await started.promise;
			stream.push({ type: "start", partial: pending });
			stream.push({ type: "thinking_delta", contentIndex: 1, delta: privateProviderText, partial: pending });
			const fragments = [fixtureCredential.slice(0, 11), fixtureCredential.slice(11)];
			for (const delta of [
				`${fragments[0]}\u0007`,
				`${fragments[1]}\n`,
				"Reviewing\u200b receipt boundaries.\n\tOrder receipts.\n",
			]) {
				stream.push({ type: "text_delta", contentIndex: 0, delta, partial: pending });
			}
			// Give queued deltas an event-loop turn without releasing the final result.
			await nextTurn();
			expect(host.progress.map(({ kind }) => kind)).not.toContain("tool-result");
			expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
			const rendered = host.progress.flatMap((event) => (event.kind === "text-delta" ? [event.delta] : [])).join("");
			expect(rendered).toContain("Reviewing receipt boundaries.\n\tOrder receipts.\n");
			expect(rendered.replace(/[\n\t]/g, "")).not.toMatch(/[\p{Cc}\p{Cf}]/u);
			for (const fragment of fragments) expect(rendered).not.toContain(fragment);
		} finally {
			stream.push({ type: "done", reason: "toolUse", message: result });
			await run;
		}
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete" });
		expect(JSON.stringify(host.progress)).not.toContain(privateProviderText);
	});
});

function dossier(s1: ToolCall["arguments"] = {}, s2: ToolCall["arguments"] = {}) {
	return fauxToolCall("tm_commit_dossier", { status: "draft", s1: { records: s1 }, s2: { records: s2 } });
}

function receiptScenario(host: Fixture, id: string): ThreatScenario {
	return {
		id,
		scopeId: host.workspace.rootScopeId,
		title: "Receipt retention",
		concern: "Retention requirements are not established.",
		architecturalAssumptions: [],
		objectiveIds: [],
		trustZoneIds: [],
		dataFlowIds: [],
		evidenceIds: [],
	};
}

async function architectureFixture(rows: number) {
	const host = await fixture();
	host.workspace.records.scenarios = Array.from({ length: rows }, (_, index) =>
		receiptScenario(host, `saved:receipt-${String(rows - index).padStart(2, "0")}`),
	);
	return host;
}

function unknownControl(scenarioId: string, id = `control:${scenarioId}`): ControlObservation {
	return {
		id,
		scenarioId,
		control: "Retention policy review",
		state: "unknown",
		rationale: "The inventory did not establish the retention policy.",
		evidenceIds: [],
	};
}

/** A1 draft adding one new scenario, with an unknown control for it and for each shown scenario. */
function architectureDraft(host: Fixture, label: string, shownIds: readonly string[] = []) {
	const scenario = receiptScenario(host, `draft:receipt-${label}`);
	return tools(
		fauxToolCall("tm_commit_stage", {
			status: "draft",
			s3: { records: { scenarios: [scenario] } },
			s4: {
				records: {
					controlObservations: [
						unknownControl(scenario.id, `control:receipt-${label}`),
						...shownIds.map((id) => unknownControl(id)),
					],
				},
			},
		}),
	);
}

/** Answer requests in order; each responder sees the scenario IDs its inventory actually showed. */
function respondInOrder(host: Fixture, ...responders: Array<(shownIds: string[]) => AssistantMessage>) {
	host.stream.mockImplementation((_model, context) => {
		host.requests.push(structuredClone(context));
		const responder = responders.shift();
		if (!responder) throw new Error("Unexpected stage request");
		const stream = createAssistantMessageEventStream();
		stream.end(responder(untrustedFrame(getMessageText(context.messages[0]))));
		return stream;
	});
}

function openArchitectureRun(host: Fixture, labels: string[], controller: AbortController) {
	const streams = labels.map(() => createAssistantMessageEventStream());
	const contexts: Parameters<ModelRegistry["streamSimple"]>[1][] = [];
	host.stream.mockImplementation((_model, context) => {
		const stream = streams[contexts.length];
		if (!stream) throw new Error("Unexpected A1 request");
		contexts.push(context);
		return stream;
	});
	const run = host.runPass("A1", { signal: controller.signal });
	void run.catch(() => {}); // Attach a handler while the test is driving open streams.
	return {
		streams,
		contexts,
		run,
		finish: (shard: number) =>
			streams[shard].end(
				architectureDraft(host, labels[shard], untrustedFrame(getMessageText(contexts[shard].messages[0]))),
			),
		async close() {
			controller.abort();
			for (const stream of streams) stream.end(fauxAssistantMessage(""));
			await run.catch(() => {});
		},
	};
}

function untrustedFrame(text: string): string[] {
	const frame = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(text);
	if (!frame) throw new Error("Missing inventory frame");
	return (JSON.parse(frame[2]) as { scenarios: Array<{ id: string }> }).scenarios.map(({ id }) => id);
}

/** Answer each request with a draft built from the scenario IDs its inventory actually showed. */
function respondPerScenario(host: Fixture, draft: (scenarioIds: string[]) => ToolCall) {
	host.stream.mockImplementation((_model, context) => {
		host.requests.push(structuredClone(context));
		const stream = createAssistantMessageEventStream();
		stream.end(tools(draft(untrustedFrame(getMessageText(context.messages[0])))));
		return stream;
	});
}

function impactFor(scenarioId: string) {
	return {
		id: `impact:${scenarioId}`,
		scenarioId,
		objectiveIds: [],
		level: "moderate",
		consequence: "Receipt retention gap could delay audits.",
		evidenceIds: [],
	};
}

function mitigationFor(scenarioId: string) {
	return {
		id: `mitigation:${scenarioId}`,
		scenarioId,
		controlObservationIds: [],
		impactAssessmentIds: [`impact:${scenarioId}`],
		recommendation: "Document and enforce retention windows.",
		priority: "unranked",
		rationale: "Reduces audit exposure for this scenario.",
		evidenceIds: [],
	};
}

describe("defensive threat-model paired drafts", () => {
	it("returns at most 48 scoped discovery pointers without source bodies, credentials, or evidence IDs", async () => {
		const host = await fixture();
		const scopeId = "scope:receipt-intake";
		host.workspace.records.scopes.push({
			id: scopeId,
			parentId: host.workspace.rootScopeId,
			title: "Receipt intake",
			description: "Review receipt intake separately.",
			flowNodeIds: ["intake"],
			objectiveIds: [],
			evidenceIds: [],
		});
		const outside = "storage-implementation.ts";
		const outsideBody = "export const receiptStorage = 'other scope';";
		const credentialLine = `// receipt review note: ${fixtureCredential}`;
		const declarations = Array.from({ length: 49 }, (_, index) => `export const receipt${index} = 'fixture body';`);
		await writeFile(join(host.root, file), [credentialLine, ...declarations].join("\n"));
		await writeFile(join(host.root, outside), outsideBody);
		script(
			host,
			tools(
				fauxToolCall("tm_grep_scope", { query: "RECEIPT", files: [file] }),
				fauxToolCall("tm_outline", { file }),
				fauxToolCall("tm_search_symbols", { query: "RECEIPT", files: [file] }),
			),
			tools(
				fauxToolCall("tm_grep_scope", { query: "receipt", files: [file, outside] }),
				fauxToolCall("tm_outline", { file: outside }),
				fauxToolCall("tm_read_batch", {
					ranges: [
						{ file, line: 2 },
						{ file: outside, line: 1 },
					],
				}),
				fauxToolCall("tm_search_symbols", { query: "receipt", files: [outside] }),
			),
			tools(dossier()),
		);
		await host.runPass("D1", {
			scopeId,
			inventory: new Map([
				[file, "intake"],
				[outside, "receipts"],
			]),
		});
		const names = ["tm_grep_scope", "tm_outline", "tm_search_symbols"];
		expect(host.requests[0].tools?.map(({ name }) => name)).toEqual([
			"tm_commit_dossier",
			"tm_grep_scope",
			"tm_outline",
			"tm_read_batch",
			"tm_search_symbols",
		]);
		for (const name of names) {
			const reply = toolReply(host.requests[1].messages, name);
			expect(reply.isError).toBe(false);
			expect(reply.text).toContain("not evidence of absence");
			expect(reply.text).toContain("Results shortened.");
			expect(reply.text).not.toContain("Evidence reference:");
			const pointers = declarations.slice(0, 48).map((_, index) => ({
				file,
				line: index + 2,
				...(name !== "tm_grep_scope" && { symbol: `receipt${index}` }),
			}));
			const lines = reply.text.split("\n").filter((line) => line.startsWith("¦ {"));
			expect(lines).toEqual(pointers.map((row) => `¦ ${JSON.stringify(row)}`));
		}
		for (const name of [...names, "tm_read_batch"]) {
			expect(toolReply(host.requests[2].messages, name)).toEqual({
				isError: true,
				text: expect.stringMatching(/^TM_STAGE_REF_INVALID: Use a file listed in this scope\./),
			});
		}
		const visible = JSON.stringify({ requests: host.requests, progress: host.progress });
		for (const privateText of [
			outside,
			outsideBody,
			"fixture body",
			JSON.stringify(fixtureCredential).slice(1, -1),
		]) {
			expect(visible).not.toContain(privateText);
		}
	});

	it("caps D1 at eight ranges per call, 24 per pass, and four turns with a reserved commit", async () => {
		const host = await fixture();
		const ranges = Array.from({ length: 8 }, () => ({ file, line: 1 }));
		const batch = () => fauxToolCall("tm_read_batch", { ranges });
		script(
			host,
			tools(batch(), fauxToolCall("tm_read_batch", { ranges: [...ranges, ranges[0]] })),
			tools(batch(), batch(), fauxToolCall("tm_outline", { file })),
			tools(fauxToolCall("tm_grep_scope", { query: "r".repeat(81), files: [file] })),
			tools(dossier()),
		);
		await host.runPass("D1");
		const replies = host.requests[3].messages.flatMap((message) =>
			message.role === "toolResult" ? [getMessageText(message)] : [],
		);
		expect(replies.map((text) => text.split(/[:\n]/, 1)[0])).toEqual([
			"Range 1",
			"TM_STAGE_SCHEMA_INVALID",
			"Range 1",
			"Range 1",
			"TM_STAGE_BUDGET_EXHAUSTED",
			"TM_STAGE_SCHEMA_INVALID",
		]);
		for (const text of [replies[0], replies[2], replies[3]]) {
			expect(text.match(/^Range \d+:/gm)).toHaveLength(8);
		}
		expect(host.requests).toHaveLength(4);
		expect(host.requests[3].tools).toEqual(host.requests[0].tools);
		expect(host.requests[3].tools?.map(({ name }) => name)).toEqual([
			"tm_commit_dossier",
			"tm_grep_scope",
			"tm_outline",
			"tm_read_batch",
			"tm_search_symbols",
		]);
		expect(getMessageText(host.requests[3].messages.at(-1))).toContain("Call tm_commit_dossier alone now");
		expect(host.progress.at(-2)).toMatchObject({
			kind: "stage-metrics",
			metrics: { turns: 4, toolCalls: 7, retries: 3, cacheRequested: "short" },
		});
	});

	it("reserves the twelfth tool call for a dossier commit even before the fourth turn", async () => {
		const host = await fixture();
		script(
			host,
			tools(...Array.from({ length: 11 }, () => fauxToolCall("tm_outline", { file }))),
			tools(fauxToolCall("tm_outline", { file })),
			tools(dossier()),
		);
		await host.runPass("D1");
		expect(host.requests).toHaveLength(3);
		expect(host.requests[1].tools).toEqual(host.requests[0].tools);
		expect(host.requests[2].tools).toEqual(host.requests[0].tools);
		expect(getMessageText(host.requests[1].messages.at(-1))).toContain("Call tm_commit_dossier alone now");
		expect(getMessageText(host.requests[2].messages.at(-1))).toContain("TM_STAGE_TOOL_DENIED");
		expect(host.progress.at(-2)).toMatchObject({
			kind: "stage-metrics",
			metrics: { turns: 3, toolCalls: 12, retries: 1 },
		});
	});

	it.each(["redacted", "omitted"] as const)(
		"rejects %s evidence as exact source proof and discards both halves of the rejected dossier",
		async (proof) => {
			const host = await fixture();
			const secretLine = `Receipt configuration: ${fixtureCredential}`;
			const longLine = "界".repeat(1_200);
			const contents = [secretLine, longLine, longLine, longLine].join("\n");
			await writeFile(join(host.root, file), contents);
			const before = structuredClone(host.workspace);
			const line = proof === "redacted" ? 1 : 4;
			const sha256 = createHash("sha256").update(contents).digest("hex");
			const anchor = { file, line, endLine: line, sha256 };
			const id = `evidence:read:${createHash("sha256").update(JSON.stringify(anchor)).digest("hex")}`;
			const objective = {
				id: "draft:discarded-objective",
				title: "Receipt retention",
				description: "Retain proof of intake.",
				evidenceIds: [],
			};
			const [seed] = host.workspace.records.dataFlows;
			const flow: DataFlow = { ...seed, id: "draft:discarded-flow", flowEdgeIds: [], evidenceIds: [id] };
			script(
				host,
				tools(fauxToolCall("tm_read_batch", { ranges: [1, 2, 3, 4].map((line) => ({ file, line })) })),
				tools(dossier({ objectives: [objective] }, { dataFlows: [flow] })),
				tools(dossier()),
			);
			const result = await host.runPass("D1");
			const batch = toolReply(host.requests[1].messages, "tm_read_batch");
			expect(batch.isError).toBe(false);
			expect(Buffer.byteLength(batch.text)).toBeLessThanOrEqual(8 * 1024);
			expect(batch.text).toContain("¦ Receipt configuration: [redacted]");
			expect(batch.text).not.toContain(fixtureCredential);
			expect(batch.text).toContain("Batch shortened; no evidence from the omitted ranges was issued.");
			expect(batch.text.match(/^Evidence reference:/gm)).toHaveLength(3);
			if (proof === "redacted") expect(batch.text).toContain(`Evidence reference: ${id}`);
			else expect(batch.text).not.toContain(id);
			expect(toolReply(host.requests[2].messages, "tm_commit_dossier")).toEqual({
				isError: true,
				text: expect.stringMatching(
					proof === "redacted"
						? /^TM_STAGE_REF_INVALID:.*delivered in full without redactions/
						: /^TM_STAGE_REF_INVALID: Use exact scoped IDs in evidenceIds/,
				),
			});
			expect(host.workspace).toEqual(before);
			expect(result).toEqual({ first: before, second: before, models: [{ provider: "faux", id: "faux-1" }] });
			expect(JSON.stringify(host.progress)).not.toContain(secretLine);
		},
	);

	it("distinguishes an explicit refusal from a validated unknown in a one-shot paired review", async () => {
		const host = await fixture();
		const before = structuredClone(host.workspace);
		const scenario: ThreatScenario = {
			id: "draft:receipt-retention",
			scopeId: host.workspace.rootScopeId,
			title: "Receipt retention",
			concern: "Retention requirements are not established.",
			architecturalAssumptions: [],
			objectiveIds: [],
			trustZoneIds: [],
			dataFlowIds: [],
			evidenceIds: [],
		};
		const control: ControlObservation = {
			id: "draft:retention-review",
			scenarioId: scenario.id,
			control: "Retention policy review",
			state: "absent",
			rationale: "The inventory did not show a retention policy.",
			evidenceIds: [],
		};
		const malformed = () =>
			tools(fauxToolCall("tm_commit_stage", { status: "draft", s3: { records: { scenarios: [scenario] } } }));
		const valid = () =>
			tools(
				fauxToolCall("tm_commit_stage", {
					status: "draft",
					s3: { records: { scenarios: [scenario] } },
					s4: { records: { controlObservations: [control] } },
				}),
			);
		script(
			host,
			tools(fauxToolCall("tm_commit_stage", { status: "refused" })),
			malformed(),
			malformed(),
			malformed(),
			valid(),
		);
		await expect(host.runPass("A1")).rejects.toMatchObject(new StageFailure("TM_STAGE_REFUSED"));
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-error", reason: "TM_STAGE_REFUSED" });
		// A1 allows one bounded repair round before rejecting repeated malformed drafts.
		await expect(host.runPass("A1")).rejects.toMatchObject(new StageFailure("TM_STAGE_SCHEMA_INVALID"));
		// A single malformed attempt followed by a valid draft recovers within the bounded repair round.
		const { first, second } = await host.runPass("A1");
		expect(host.requests.map(({ tools }) => tools?.map(({ name }) => name))).toEqual([
			["tm_commit_stage"],
			["tm_commit_stage"],
			["tm_commit_stage"],
			["tm_commit_stage"],
			["tm_commit_stage"],
		]);
		expect(toolReply(host.requests[4].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_SCHEMA_INVALID:/),
		});
		expect(first.records.scenarios).toEqual([scenario]);
		expect(first.records.controlObservations).toEqual([]);
		expect(second.records.controlObservations).toEqual([
			{
				...control,
				state: "unknown",
				rationale: `${control.rationale} (Unverified: no source excerpt was read in this pass.)`,
			},
		]);
		expect(host.workspace).toEqual(before);
		expect(host.progress.filter(({ kind }) => kind === "stage-complete")).toHaveLength(1);
	});

	it("keeps A1 at one uncached request for twelve eligible rows", async () => {
		const host = await architectureFixture(12);
		respondInOrder(host, (ids) => architectureDraft(host, "intake", ids));
		await host.runPass("A1");
		expect(host.stream).toHaveBeenCalledOnce();
		expect(untrustedFrame(getMessageText(host.requests[0].messages[0]))).toHaveLength(12);
		expect(host.stream.mock.calls[0][2]).toMatchObject({ cacheRetention: "none" });
		expect(host.stream.mock.calls[0][2]?.sessionId).toBeUndefined();
	});

	it("drafts A1 in four disjoint ten-row batches, then covers the remainder in a further wave", async () => {
		const host = await architectureFixture(45);
		const before = structuredClone(host.workspace);
		const labels = ["intake", "index", "archive", "review", "remainder"];
		respondInOrder(host, ...labels.map((label) => (ids: string[]) => architectureDraft(host, label, ids)));
		const { first, second } = await host.runPass("A1");
		const shown = host.requests.map(({ messages, systemPrompt }) => {
			expect(messages.map(({ role }) => role)).toEqual(["user"]);
			expect(systemPrompt).toContain("one bounded batch");
			return untrustedFrame(getMessageText(messages[0]));
		});
		const sorted = before.records.scenarios.map(({ id }) => id).sort();
		const selected = sorted.slice(0, 40);
		expect(shown.slice(0, 4).map((ids) => ids.toSorted())).toEqual(
			Array.from({ length: 4 }, (_, shard) => selected.filter((_, index) => index % 4 === shard)),
		);
		// No saved scenario is silently dropped: the five rows past the first wave get their own bounded request.
		expect(shown.slice(4).map((ids) => ids.toSorted())).toEqual([sorted.slice(40)]);
		expect(new Set(shown.flat()).size).toBe(45);
		for (const draft of [first, second]) {
			expect(draft.records.scenarios.slice(0, 45)).toEqual(before.records.scenarios);
			expect(draft.records.scenarios.slice(45).map(({ id }) => id)).toEqual(
				labels.map((label) => `draft:receipt-${label}`),
			);
		}
		const controlled = new Set(second.records.controlObservations.map(({ scenarioId }) => scenarioId));
		expect(controlled).toEqual(new Set(second.records.scenarios.map(({ id }) => id)));
		expect(host.progress.filter(({ kind }) => kind === "stage-start")).toMatchObject(
			labels.map((_, index) => ({ round: index + 1 })),
		);
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			counts: { stage: "S3", scenarios: 5 },
			pairedCounts: { stage: "S4", controls: 50 },
		});
		expect(host.progress.at(-1)).not.toHaveProperty("uncovered");
		expect(host.workspace).toEqual(before);
	});

	it("returns each distinct model that served a pass's batches, as the responses reported them", async () => {
		const host = await architectureFixture(45);
		const labels = ["intake", "index", "archive", "review", "remainder"];
		// A router may report the concrete model it chose; batches without a report count as the requested model.
		const reported = ["routed-a", undefined, "routed-a", "routed-b", undefined];
		respondInOrder(
			host,
			...labels.map((label, index) => (ids: string[]) => {
				const response = architectureDraft(host, label, ids);
				const responseModel = reported[index];
				return responseModel ? { ...response, responseModel } : response;
			}),
		);
		const { models } = await host.runPass("A1");
		expect(models.toSorted((a, b) => a.id.localeCompare(b.id))).toEqual([
			{ provider: "faux", id: "faux-1" },
			{ provider: "faux", id: "routed-a" },
			{ provider: "faux", id: "routed-b" },
		]);
	});

	it("starts A1 batches concurrently and merges them in plan order", async () => {
		const host = await architectureFixture(31);
		const before = structuredClone(host.workspace);
		// Deliberately neither lexical nor completion order.
		const labels = ["intake", "review", "archive", "index"];
		const controller = new AbortController();
		const { finish, run, close } = openArchitectureRun(host, labels, controller);
		try {
			await nextTurn();
			// None of these streams has returned a response, so opening all four demonstrates overlap.
			expect(host.stream).toHaveBeenCalledTimes(4);
			expect(host.progress.map(({ kind }) => kind)).toEqual(Array(4).fill("stage-start"));
			for (const [, context, options] of host.stream.mock.calls) {
				// A one-shot request has no later round to reuse a provider cache.
				expect(options).toMatchObject({ cacheRetention: "none" });
				expect(options?.sessionId).toBeUndefined();
				expect(context.messages.map(({ role }) => role)).toEqual(["user"]);
				expect(context.tools?.map(({ name }) => name)).toEqual(["tm_commit_stage"]);
			}
			for (const shard of [3, 2, 0, 1]) {
				finish(shard);
				await nextTurn();
				if (shard !== 1) expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
			}
			const { first, second } = await run;
			const scenarioIds = labels.map((label) => `draft:receipt-${label}`);
			expect(first.records.scenarios.slice(31).map(({ id }) => id)).toEqual(scenarioIds);
			expect(second.records.scenarios).toEqual(first.records.scenarios);
			expect(first.records.controlObservations).toEqual([]);
			expect(
				second.records.controlObservations.flatMap(({ scenarioId }) =>
					scenarioId.startsWith("draft:") ? [scenarioId] : [],
				),
			).toEqual(scenarioIds);
			expect(second.records.controlObservations).toHaveLength(35);
			expect(host.workspace).toEqual(before);
			expect(host.progress.filter(({ kind }) => kind === "stage-complete")).toHaveLength(1);
		} finally {
			await close();
		}
	});

	it.each([
		{ outcome: "parent abort", code: "TM_STAGE_CANCELLED" },
		{ outcome: "sibling refusal", code: "TM_STAGE_REFUSED" },
	] as const)("discards all A1 drafts after $outcome", async ({ outcome, code }) => {
		const host = await architectureFixture(31);
		const before = structuredClone(host.workspace);
		const controller = new AbortController();
		const { streams, finish, run, close } = openArchitectureRun(
			host,
			["intake", "review", "archive", "index"],
			controller,
		);
		try {
			await nextTurn();
			finish(0);
			await nextTurn();
			expect(host.stream).toHaveBeenCalledTimes(4);
			finish(1);
			await nextTurn();
			expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
			expect(host.workspace).toEqual(before);

			const rejected = expect(run).rejects.toMatchObject(new StageFailure(code));
			if (outcome === "parent abort") controller.abort();
			else streams[2].end(tools(fauxToolCall("tm_commit_stage", { status: "refused" })));
			await rejected;
			expect(host.stream.mock.calls[3][2]?.signal?.aborted).toBe(true);
			expect(host.progress.slice(-2)).toMatchObject([
				{ kind: "stage-metrics", metrics: { toolCalls: outcome === "parent abort" ? 2 : 3 } },
				{ kind: "stage-error", reason: code },
			]);
			const terminal = structuredClone(host.progress);
			finish(3);
			await nextTurn();
			expect(host.progress).toEqual(terminal);
			expect(host.progress.map(({ kind }) => kind)).not.toContain("stage-complete");
			expect(host.workspace).toEqual(before);
		} finally {
			await close();
		}
	});

	it("keeps the standalone schema for an unrecognized adapter", async () => {
		const host = await fixture({ api: "unrecognized-stage-fixture" });
		expect(supportsPairedDrafts(host.model)).toBe(false);
		expect(supportsPairedDrafts({ ...host.model, api: "faux" })).toBe(true);
		script(host, tools(commit()));
		await host.run();
		expect(host.requests[0].tools?.map(({ name }) => name)).toEqual([
			"tm_commit_stage",
			"tm_list_files",
			"tm_read_slice",
		]);
		expect(host.stream.mock.calls[0][2]?.cacheRetention).toBe("none");
	});

	it("strips Bearer/Basic prefixes from auth headers and ignores short or trivial heuristic secrets", async () => {
		const host = await fixture();
		const bearerSecret = "bearer-secret-token-value-99";
		const basicSecret = "dXNlcjpzZWNyZXQtdG9rZW4=";
		const envSecret = "env-secret-token-value-42";
		host.auth.mockResolvedValue({
			ok: true,
			apiKey: fixtureCredential,
			headers: {
				Authorization: `Bearer ${bearerSecret}`,
				"X-Proxy-Auth": `Basic ${basicSecret}`,
				"X-Auth-Enabled": "true",
				"X-Token-Flag": "false",
				"X-Key-Zero": "0",
				"X-Key-One": "1",
				"X-Short-Token": "abc123",
			},
			env: {
				API_SECRET_TOKEN: envSecret,
				AUTH_DEBUG_FLAG: "true",
				SHORT_AUTH_KEY: "1234567",
			},
		});
		await writeFile(
			join(host.root, file),
			`export const sample = { scheme: "Bearer", mode: "Basic", ok: true, off: false, zero: "0", one: "1", short: "abc123", a: "${bearerSecret}", b: "${basicSecret}", c: "${envSecret}" };\n`,
		);
		const objective = {
			id: "auth-headers-review",
			title: "Bearer and Basic header policy",
			description: "Flags true, false, 0, 1, abc123, and 1234567 remain readable prose.",
			evidenceIds: [],
		};
		script(
			host,
			tools(fauxToolCall("tm_read_slice", { file, line: 1 })),
			tools(commit({ objectives: [{ ...objective, description: `Leaked ${bearerSecret}` }] })),
			tools(commit({ objectives: [objective] })),
		);
		const next = await host.run();
		const readText = toolReply(host.requests[1].messages, "tm_read_slice").text;
		expect(readText).toContain('scheme: "Bearer"');
		expect(readText).toContain('mode: "Basic"');
		expect(readText).toContain("ok: true");
		expect(readText).toContain('short: "abc123"');
		for (const secret of [bearerSecret, basicSecret, envSecret]) {
			expect(readText).not.toContain(secret);
		}
		expect(toolReply(host.requests[2].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_UNSAFE_CONTENT:/),
		});
		expect(next.records.objectives).toEqual([objective]);
	});

	it("re-requests A2 scenarios the model dropped once, then reports them uncovered instead of covered", async () => {
		const host = await architectureFixture(25);
		const before = structuredClone(host.workspace);
		host.stream.mockImplementation((_model, context) => {
			host.requests.push(structuredClone(context));
			const frame = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(
				getMessageText(context.messages[0]),
			);
			if (!frame) throw new Error("Missing A2 inventory frame");
			const payload = JSON.parse(frame[2]) as { scenarios: Array<{ id: string }> };
			const firstScenario = payload.scenarios[0];
			if (!firstScenario) throw new Error("Expected batch scenarios");
			const impactId = `impact:${firstScenario.id}`;
			const mitigationId = `mitigation:${firstScenario.id}`;
			const response = tools(
				fauxToolCall("tm_commit_stage", {
					status: "draft",
					s5: {
						records: {
							impactAssessments: [
								{
									id: impactId,
									scenarioId: firstScenario.id,
									objectiveIds: [],
									level: "moderate",
									consequence: "Receipt retention gap could delay audits.",
									evidenceIds: [],
								},
							],
						},
					},
					s6: {
						records: {
							mitigationPriorities: [
								{
									id: mitigationId,
									scenarioId: firstScenario.id,
									controlObservationIds: [],
									impactAssessmentIds: [impactId],
									recommendation: "Document and enforce retention windows.",
									priority: "unranked",
									rationale: "Reduces audit exposure for this batch.",
									evidenceIds: [],
								},
							],
						},
					},
				}),
			);
			const stream = createAssistantMessageEventStream();
			stream.end(response);
			return stream;
		});

		const { first, second } = await host.runPass("A2");
		// Each response drafts only its first scenario. Every dropped scenario is requested once more, then reported.
		const batches = host.requests.map(({ messages }) => untrustedFrame(getMessageText(messages[0])));
		expect(batches.map((ids) => ids.length)).toEqual([9, 8, 8, 8, 7, 7]);
		const ids = before.records.scenarios.map(({ id }) => id).sort();
		expect(batches.slice(0, 3).flat().sort()).toEqual(ids);
		const drafted = batches.slice(0, 3).map(([id]) => id);
		expect(batches.slice(3).flat().sort()).toEqual(ids.filter((id) => !drafted.includes(id)));
		expect(first.records.impactAssessments).toHaveLength(6);
		expect(second.records.mitigationPriorities).toHaveLength(6);
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			stage: "S5",
			counts: { stage: "S5", impacts: 6 },
			pairedCounts: { stage: "S6" },
			uncovered: 19,
			summary: "Drafts validated in 6 batches; 0 source files read; 19 rows not covered by the model.",
		});
		expect(host.workspace).toEqual(before);
	});

	it("covers every scenario of a 55-scenario scope in A2 with a further bounded wave", async () => {
		const host = await architectureFixture(55);
		const before = structuredClone(host.workspace);
		respondPerScenario(host, (ids) =>
			fauxToolCall("tm_commit_stage", {
				status: "draft",
				s5: { records: { impactAssessments: ids.map(impactFor) } },
				s6: { records: { mitigationPriorities: ids.map(mitigationFor) } },
			}),
		);
		const { first, second } = await host.runPass("A2");
		// Four ten-row batches, then two batches for the remaining fifteen; never a silent 40-row cap.
		const batches = host.requests.map(({ messages }) => untrustedFrame(getMessageText(messages[0])));
		expect(batches.map((ids) => ids.length)).toEqual([10, 10, 10, 10, 8, 7]);
		const ids = before.records.scenarios.map(({ id }) => id).sort();
		expect(batches.flat().sort()).toEqual(ids);
		expect(first.records.impactAssessments.map(({ scenarioId }) => scenarioId).sort()).toEqual(ids);
		expect(first.records.mitigationPriorities).toEqual([]);
		expect(second.records.impactAssessments).toEqual(first.records.impactAssessments);
		expect(second.records.mitigationPriorities.map(({ scenarioId }) => scenarioId).sort()).toEqual(ids);
		expect(host.progress.filter(({ kind }) => kind === "stage-complete")).toHaveLength(1);
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			counts: { stage: "S5", impacts: 55 },
			pairedCounts: { stage: "S6" },
		});
		expect(host.workspace).toEqual(before);
	});

	it("covers every scenario in standalone S4 batches instead of the first ten", async () => {
		const host = await architectureFixture(25);
		const before = structuredClone(host.workspace);
		respondPerScenario(host, (ids) =>
			commit({
				controlObservations: ids.map((scenarioId) => ({
					id: `control:${scenarioId}`,
					scenarioId,
					control: "Retention policy review",
					state: "present",
					rationale: "The repository says this is audited.",
					evidenceIds: [],
				})),
			}),
		);
		const next = await host.run({ stage: "S4" });
		const batches = host.requests.map(({ messages }) => untrustedFrame(getMessageText(messages[0])));
		expect(batches.map((ids) => ids.length)).toEqual([9, 8, 8]);
		expect(new Set(batches.flat())).toEqual(new Set(before.records.scenarios.map(({ id }) => id)));
		for (const request of host.requests) {
			expect(request.tools?.map(({ name }) => name)).toEqual(["tm_commit_stage", "tm_list_files", "tm_read_slice"]);
		}
		expect(next.records.controlObservations.map(({ scenarioId }) => scenarioId).sort()).toEqual(
			before.records.scenarios.map(({ id }) => id).sort(),
		);
		// No excerpt was read, so a claimed state stays unknown.
		expect(new Set(next.records.controlObservations.map(({ state }) => state))).toEqual(new Set(["unknown"]));
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			counts: { stage: "S4", controls: 25, unknowns: 25 },
			summary: "Drafts validated in 3 batches; 0 source files read.",
		});
		expect(host.workspace).toEqual(before);
	});

	it("stops at the request bound with its validated drafts, and a resume covers the rest", async () => {
		const host = await architectureFixture(161);
		const before = structuredClone(host.workspace);
		respondPerScenario(host, (ids) =>
			fauxToolCall("tm_commit_stage", {
				status: "draft",
				s5: { records: { impactAssessments: ids.map(impactFor) } },
				s6: { records: { mitigationPriorities: ids.map(mitigationFor) } },
			}),
		);
		const failure = await host.runPass("A2").catch((error: unknown) => error);
		expect(failure).toBeInstanceOf(StageFailure);
		if (!(failure instanceof StageFailure)) throw failure;
		expect(failure.code).toBe("TM_STAGE_ROUND_LIMIT");
		// The message names both ways forward.
		expect(failure.message).toContain("Resume generation");
		expect(failure.message).toContain("/threat-model drill <scope-id>");
		expect(host.stream).toHaveBeenCalledTimes(16);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-error", reason: "TM_STAGE_ROUND_LIMIT" });
		expect(failure.partial?.records.impactAssessments).toHaveLength(160);
		expect(failure.partial?.records.mitigationPriorities).toHaveLength(160);
		expect(host.workspace).toEqual(before);

		// Coverage is read from the saved records, so the next bounded round drafts only the remaining scenario.
		const { second } = await host.runPass("A2", { workspace: failure.partial });
		expect(host.stream).toHaveBeenCalledTimes(17);
		expect(untrustedFrame(getMessageText(host.requests[16].messages[0]))).toHaveLength(1);
		expect(second.records.impactAssessments).toHaveLength(161);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete", counts: { impacts: 1 } });
	});

	it("reports a scenario that cannot fit any bounded request as uncovered, not covered", async () => {
		const host = await architectureFixture(1);
		const [scenario] = host.workspace.records.scenarios;
		scenario.architecturalAssumptions = Array.from({ length: 20 }, (_, index) => `${index} ${"a".repeat(800)}`);
		const before = structuredClone(host.workspace);
		script(host, tools(commit()), tools(commit()));
		const next = await host.run({ stage: "S4" });
		// One request, then one more for the row that got no record; it then stays open for review.
		expect(host.stream).toHaveBeenCalledTimes(2);
		expect(next.records.controlObservations).toEqual([]);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete", uncovered: 1 });
		expect(host.workspace).toEqual(before);
	});

	it("does not retry a scenario whose ID redaction always withholds", async () => {
		const host = await architectureFixture(0);
		host.workspace.records.scenarios = [receiptScenario(host, "draft:session-token:expiry")];
		script(
			host,
			tools(fauxToolCall("tm_commit_stage", { status: "draft", s5: { records: {} }, s6: { records: {} } })),
		);
		await host.runPass("A2");
		expect(host.stream).toHaveBeenCalledOnce();
		expect(untrustedFrame(getMessageText(host.requests[0].messages[0]))).toEqual([]);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete" });
	});

	it("renames a new ID that two parallel A1 batches mint for different records, with its links", async () => {
		const host = await architectureFixture(31);
		const before = structuredClone(host.workspace);
		const shared = (title: string, control: string) => (ids: string[]) =>
			tools(
				fauxToolCall("tm_commit_stage", {
					status: "draft",
					s3: { records: { scenarios: [{ ...receiptScenario(host, "draft:receipt-shared"), title }] } },
					s4: {
						records: {
							controlObservations: [
								{
									id: "control:receipt-shared",
									scenarioId: "draft:receipt-shared",
									control,
									state: "unknown",
									rationale: "The inventory did not establish the policy.",
									evidenceIds: [],
								},
								...ids.map((id) => unknownControl(id)),
							],
						},
					},
				}),
			);
		respondInOrder(
			host,
			shared("Retention window", "Retention review"),
			shared("Deletion window", "Deletion review"),
			(ids) => architectureDraft(host, "archive", ids),
			(ids) => architectureDraft(host, "index", ids),
		);
		const { first, second } = await host.runPass("A1");
		// Both drafts are kept after one paid round per batch, without a collision failure or a repair request.
		expect(host.stream).toHaveBeenCalledTimes(4);
		expect(first.records.scenarios.slice(31).map(({ id, title }) => [id, title])).toEqual([
			["draft:receipt-shared", "Retention window"],
			["draft:receipt-shared-2", "Deletion window"],
			["draft:receipt-archive", "Receipt retention"],
			["draft:receipt-index", "Receipt retention"],
		]);
		expect(
			second.records.controlObservations.flatMap(({ id, scenarioId, control }) =>
				scenarioId.startsWith("draft:") ? [[id, scenarioId, control]] : [],
			),
		).toEqual([
			["control:receipt-shared", "draft:receipt-shared", "Retention review"],
			["control:receipt-shared-2", "draft:receipt-shared-2", "Deletion review"],
			["control:receipt-archive", "draft:receipt-archive", "Retention policy review"],
			["control:receipt-index", "draft:receipt-index", "Retention policy review"],
		]);
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			counts: { stage: "S3", scenarios: 4 },
			pairedCounts: { stage: "S4", controls: 35 },
		});
		expect(host.workspace).toEqual(before);
	});

	it("ranks trust-boundary and unknown-posture flows ahead of verified same-zone flows before A1 batching", async () => {
		const host = await fixture();
		const [zoneA, zoneB] = host.workspace.records.trustZones;
		if (!zoneA || !zoneB) throw new Error("Expected two fixture trust zones");
		const sourceEvidence = {
			id: "evidence:source:verified-flow",
			summary: "Verified source excerpt.",
			provenance: {
				kind: "source" as const,
				file,
				line: 1,
				endLine: 1,
				sha256: createHash("sha256").update(source).digest("hex"),
			},
		};
		host.workspace.records.evidence.push(sourceEvidence);
		host.workspace.records.dataFlows = [];
		host.workspace.records.scenarios = [];
		host.workspace.records.controlObservations = [];
		// 42 alphabetically early same-zone flows with verified posture and source evidence.
		for (let index = 1; index <= 42; index++) {
			const suffix = String(index).padStart(2, "0");
			const flowId = `flow:aaa-${suffix}`;
			const scenarioId = `scenario:aaa-${suffix}`;
			host.workspace.records.dataFlows.push({
				id: flowId,
				scopeId: host.workspace.rootScopeId,
				title: `Internal flow ${suffix}`,
				sourceZoneId: zoneA.id,
				targetZoneId: zoneA.id,
				dataCategories: ["Notes"],
				flowEdgeIds: [],
				evidenceIds: [sourceEvidence.id],
			});
			host.workspace.records.scenarios.push({
				...receiptScenario(host, scenarioId),
				dataFlowIds: [flowId],
			});
			host.workspace.records.controlObservations.push({
				id: `control:aaa-${suffix}`,
				scenarioId,
				control: "Verified check",
				state: "present",
				rationale: "Observed in source.",
				evidenceIds: [sourceEvidence.id],
			});
		}
		// Alphabetically late critical flows that must make the first 40-flow wave.
		const criticalFlows: DataFlow[] = [
			{
				id: "flow:zzz-boundary-1",
				scopeId: host.workspace.rootScopeId,
				title: "Cross-boundary egress 1",
				sourceZoneId: zoneA.id,
				targetZoneId: zoneB.id,
				dataCategories: ["Receipts"],
				flowEdgeIds: [],
				evidenceIds: [sourceEvidence.id],
			},
			{
				id: "flow:zzz-boundary-2",
				scopeId: host.workspace.rootScopeId,
				title: "Cross-boundary egress 2",
				sourceZoneId: zoneA.id,
				targetZoneId: zoneB.id,
				dataCategories: ["Receipts"],
				flowEdgeIds: [],
				evidenceIds: [sourceEvidence.id],
			},
			{
				id: "flow:zzz-unknown-1",
				scopeId: host.workspace.rootScopeId,
				title: "Unverified same-zone flow",
				sourceZoneId: zoneA.id,
				targetZoneId: zoneA.id,
				dataCategories: ["Receipts"],
				flowEdgeIds: [],
				evidenceIds: [sourceEvidence.id],
			},
		];
		host.workspace.records.dataFlows.push(...criticalFlows);
		script(host, ...["s1", "s2", "s3", "s4", "s5"].map((label) => architectureDraft(host, label)));
		await host.runPass("A1");
		const shownFlowIds = host.requests.map(({ messages }) => {
			const frame = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(
				getMessageText(messages[0]),
			);
			const parsed = JSON.parse(frame?.[2] ?? "{}") as { dataFlows: Array<{ id: string }> };
			return parsed.dataFlows.map(({ id }) => id);
		});
		const firstWave = shownFlowIds.slice(0, 4).flat();
		expect(firstWave).toHaveLength(40);
		expect(firstWave).toContain("flow:zzz-boundary-1");
		expect(firstWave).toContain("flow:zzz-boundary-2");
		expect(firstWave).toContain("flow:zzz-unknown-1");
		// The five lowest-ranked flows are still drafted, in a second wave.
		expect(shownFlowIds).toHaveLength(5);
		expect(new Set(shownFlowIds.flat())).toEqual(new Set(host.workspace.records.dataFlows.map(({ id }) => id)));
	});

	it("allows tabs in grep and newlines in draft prose, excludes truncated batch reads from filesRead, and formats stream-ui paired summaries", async () => {
		const host = await fixture();
		const hugeFile = "huge.ts";
		await writeFile(
			join(host.root, file),
			[
				"\tconst password = validateReceipt(input);",
				'export const receiptCtrl = "bad\u0007char";',
				`export const receiptSecret = "${fixtureCredential}";`,
			].join("\n"),
		);
		await writeFile(join(host.root, hugeFile), `${"界".repeat(1_500)}\n`);
		script(
			host,
			tools(
				fauxToolCall("tm_grep_scope", { query: "receipt", files: [file] }),
				fauxToolCall("tm_read_batch", {
					ranges: [
						{ file, line: 1 },
						{ file: hugeFile, line: 1 },
					],
				}),
			),
			tools(
				dossier({
					objectives: [
						{
							id: "multiline-prose-ok",
							title: "Multiline objective",
							description: "Line one of prose.\nLine two of prose.",
							evidenceIds: [],
						},
					],
				}),
			),
		);
		const { first } = await host.runPass("D1", {
			inventory: new Map([
				[file, "intake"],
				[hugeFile, "intake"],
			]),
		});
		const grepReply = toolReply(host.requests[1].messages, "tm_grep_scope");
		expect(grepReply.isError).toBe(false);
		expect(grepReply.text).toContain(JSON.stringify({ file, line: 1 }));
		expect(grepReply.text).not.toContain(JSON.stringify({ file, line: 2 }));
		expect(grepReply.text).not.toContain(JSON.stringify({ file, line: 3 }));
		expect(first.records.objectives).toContainEqual(
			expect.objectContaining({ id: "multiline-prose-ok", description: "Line one of prose.\nLine two of prose." }),
		);
		// Truncated read of huge.ts must not be counted in filesRead.
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			filesRead: 1,
			counts: { stage: "S1", scopes: 0, objectives: 1 },
			pairedCounts: { stage: "S2", zones: 0, flows: 0, boundaries: 0 },
		});

		// Standalone S1 verifies IDs, non-prose fields, and read paths reject control/format chars while prose allows \n.
		const s1Host = await fixture();
		script(
			s1Host,
			tools(fauxToolCall("tm_read_slice", { file: "intake\u200b.ts", line: 1 })),
			tools(
				commit({
					objectives: [{ id: "bad\u200bid", title: "Invalid ID", description: "Format char", evidenceIds: [] }],
				}),
			),
			tools(
				commit({
					objectives: [{ id: "bad\nid", title: "Newline ID", description: "Control char", evidenceIds: [] }],
				}),
			),
			tools(
				commit({
					objectives: [
						{ id: "bad-title", title: "Bad\ntitle", description: "Non-prose newline", evidenceIds: [] },
					],
				}),
			),
			tools(
				commit({
					objectives: [
						{
							id: "prose-newline-ok",
							title: "Single-line title",
							description: "First line.\nSecond line.",
							evidenceIds: [],
						},
					],
				}),
			),
		);
		const s1Next = await s1Host.run({ stage: "S1" });
		expect(toolReply(s1Host.requests[1].messages, "tm_read_slice")).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_REF_INVALID:/),
		});
		expect(toolReply(s1Host.requests[2].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_UNSAFE_CONTENT:/),
		});
		expect(toolReply(s1Host.requests[3].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_UNSAFE_CONTENT:/),
		});
		expect(toolReply(s1Host.requests[4].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_UNSAFE_CONTENT:/),
		});
		expect(s1Next.records.objectives).toContainEqual(
			expect.objectContaining({ id: "prose-newline-ok", description: "First line.\nSecond line." }),
		);

		// Verify stream-ui formatting for read-batch and paired stage counts.
		const finishedTools: Array<{ label: string; ok: boolean; summary: string }> = [];
		const mockUi: ExtensionUIContext = createTestUiContext({
			openDisplayStream: () => ({
				appendText: () => {},
				startTool: (label: string): ExtensionDisplayTool => ({
					finish: ({ ok, summary }) => {
						finishedTools.push({ label, ok, summary });
					},
				}),
				finish: () => {},
				dispose: () => {},
			}),
		});
		const display = createThreatModelStageDisplay(mockUi, "S1")!;
		display.onProgress({ kind: "tool-call", stage: "S1", name: "tm_read_slice", toolCallId: "read" });
		display.onProgress({
			kind: "tool-result",
			stage: "S1",
			name: "tm_read_slice",
			toolCallId: "read",
			ok: true,
			summary: { kind: "read-batch" },
		});
		display.onProgress({ kind: "tool-call", stage: "S1", name: "tm_commit_stage", toolCallId: "commit" });
		display.onProgress({
			kind: "tool-result",
			stage: "S1",
			name: "tm_commit_stage",
			toolCallId: "commit",
			ok: true,
			summary: {
				kind: "draft-validated",
				counts: { stage: "S1", scopes: 1, objectives: 2 },
				pairedCounts: { stage: "S2", zones: 2, flows: 3, boundaries: 1 },
			},
		});
		display.finish();
		expect(finishedTools).toEqual([
			{ label: "read", ok: true, summary: "scoped source batch read" },
			{
				label: "commit S1",
				ok: true,
				summary: "draft validated · S1: 1 scope, 2 objectives · S2: 2 zones, 3 flows, 1 crossing a boundary",
			},
		]);
		expect(
			buildStageCardMessage({
				kind: "stage-complete",
				stage: "S3",
				filesRead: 0,
				counts: { stage: "S3", scenarios: 2 },
				pairedCounts: { stage: "S4", controls: 3, unknowns: 1 },
			}).content,
		).toBe("S3 Design concerns: complete · 0 files read · S3: 2 scenarios · S4: 3 controls (1 unknown)");
	});

	it("keeps child-scope prompt-visible evidence IDs identical to referenceIds", async () => {
		const host = await fixture();
		const otherFile = "other.ts";
		const otherSource = "export const otherModule = true;\n";
		await writeFile(join(host.root, otherFile), otherSource);
		host.workspace.flowGraph.nodes.push({
			id: "other",
			label: "Other",
			kind: "process",
			boundary: "project",
			description: "",
			files: [otherFile],
			technologies: [],
		});
		host.workspace.flowGraph.files.push({ path: otherFile, language: "TypeScript", lines: 1, componentId: "other" });
		const inScopeEvidence = {
			id: "evidence:source:intake",
			summary: "In-scope intake file excerpt.",
			provenance: {
				kind: "source" as const,
				file,
				line: 1,
				endLine: 1,
				sha256: createHash("sha256").update(source).digest("hex"),
			},
		};
		const outOfScopeEvidence = {
			id: "evidence:source:other",
			summary: "Out-of-scope module excerpt.",
			provenance: {
				kind: "source" as const,
				file: otherFile,
				line: 1,
				endLine: 1,
				sha256: createHash("sha256").update(otherSource).digest("hex"),
			},
		};
		host.workspace.records.evidence.push(inScopeEvidence, outOfScopeEvidence);
		host.workspace.records.objectives.push({
			id: "obj:shared-retention",
			title: "Shared retention objective",
			description: "Applies to child scopes.",
			evidenceIds: [inScopeEvidence.id, outOfScopeEvidence.id],
		});
		host.workspace.records.scopes[0].objectiveIds.push("obj:shared-retention");
		const childScopeId = "scope:child-intake";
		host.workspace.records.scopes.push({
			id: childScopeId,
			parentId: host.workspace.rootScopeId,
			title: "Child intake",
			description: "Narrow child scope owning only intake.ts.",
			flowNodeIds: ["intake"],
			objectiveIds: [],
			evidenceIds: [inScopeEvidence.id],
		});
		const prompt = stageUserPrompt(host.workspace, childScopeId, "S4", [], [], new Set([file]), { pass: "A1" });
		expect(prompt.text).toContain(inScopeEvidence.id);
		expect(prompt.text).not.toContain(outOfScopeEvidence.id);
		expect(prompt.referenceIds.has(inScopeEvidence.id)).toBe(true);
		expect(prompt.referenceIds.has(outOfScopeEvidence.id)).toBe(false);
		const frame = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(prompt.text);
		expect(frame).not.toBeNull();
		const parsed: unknown = JSON.parse(frame![2]);
		const visibleIds: string[] = [];
		const collectEvidenceIds = (value: unknown): void => {
			if (Array.isArray(value)) {
				for (const item of value) collectEvidenceIds(item);
				return;
			}
			if (!value || typeof value !== "object") return;
			for (const [key, entry] of Object.entries(value)) {
				if (key === "evidenceIds" && Array.isArray(entry)) {
					for (const id of entry) {
						if (typeof id === "string") visibleIds.push(id);
					}
				}
				if (key === "evidence" && Array.isArray(entry)) {
					for (const item of entry) {
						if (item && typeof item === "object" && "id" in item && typeof item.id === "string") {
							visibleIds.push(item.id);
						}
					}
				}
				collectEvidenceIds(entry);
			}
		};
		collectEvidenceIds(parsed);
		expect(visibleIds.length).toBeGreaterThan(0);
		for (const id of visibleIds) {
			expect(prompt.referenceIds.has(id)).toBe(true);
		}

		const badScenario: ThreatScenario = {
			...receiptScenario(host, "draft:child-bad-ref"),
			scopeId: childScopeId,
			evidenceIds: [outOfScopeEvidence.id],
		};
		const goodScenario: ThreatScenario = {
			...receiptScenario(host, "draft:child-valid-ref"),
			scopeId: childScopeId,
			evidenceIds: [inScopeEvidence.id],
		};
		script(
			host,
			tools(
				fauxToolCall("tm_commit_stage", {
					status: "draft",
					s3: { records: { scenarios: [badScenario] } },
					s4: { records: {} },
				}),
			),
			tools(
				fauxToolCall("tm_commit_stage", {
					status: "draft",
					s3: { records: { scenarios: [goodScenario] } },
					s4: { records: { controlObservations: [unknownControl(goodScenario.id)] } },
				}),
			),
			// The cited in-scope source is verified, so the unknown control gets one control-evidence request.
			tools(commit({ controlObservations: [unknownControl(goodScenario.id)] })),
		);
		const { first } = await host.runPass("A1", {
			scopeId: childScopeId,
			inventory: new Map([
				[file, "intake"],
				[otherFile, "other"],
			]),
		});
		expect(toolReply(host.requests[1].messages)).toEqual({
			isError: true,
			text: expect.stringMatching(/^TM_STAGE_REF_INVALID:/),
		});
		expect(first.records.scenarios).toContainEqual(goodScenario);
		expect(host.requests).toHaveLength(3);
		expect(host.requests[2].systemPrompt).toContain("S4 control evidence");
		expect(getMessageText(host.requests[2].messages[0])).toContain(source.trim());
		expect(getMessageText(host.requests[2].messages[0])).not.toContain(otherSource.trim());
	});
});

describe("A1 control evidence", () => {
	/** A scope whose scenarios each cite one source range and have one unknown control. */
	async function controlFixture(rows: number, contents = source) {
		const host = await fixture();
		await writeFile(join(host.root, file), contents);
		const evidence = {
			id: "evidence:source:intake",
			summary: "Intake receipt handler.",
			provenance: {
				kind: "source" as const,
				file,
				line: 1,
				endLine: 1,
				sha256: createHash("sha256").update(contents).digest("hex"),
			},
		};
		host.workspace.records.evidence.push(evidence);
		host.workspace.records.scenarios = Array.from({ length: rows }, (_, index) => ({
			...receiptScenario(host, `saved:receipt-${String(index).padStart(2, "0")}`),
			evidenceIds: [evidence.id],
		}));
		host.workspace.records.controlObservations = host.workspace.records.scenarios.map(({ id }) => unknownControl(id));
		return { host, evidence };
	}

	const emptyArchitecture = () =>
		tools(fauxToolCall("tm_commit_stage", { status: "draft", s3: { records: {} }, s4: { records: {} } }));
	const classify = (evidenceId: string) => (ids: string[]) =>
		tools(
			commit({
				controlObservations: ids.map((id) => ({
					...unknownControl(id),
					state: "present",
					rationale: "The intake handler checks the receipt kind.",
					evidenceIds: [evidenceId],
				})),
			}),
		);

	it("classifies unknown controls from verified snippets in at most four bounded requests", async () => {
		const { host, evidence } = await controlFixture(30);
		const before = structuredClone(host.workspace);
		respondInOrder(host, emptyArchitecture, ...Array.from({ length: 4 }, () => classify(evidence.id)));
		const { first, second } = await host.runPass("A1");
		expect(host.stream).toHaveBeenCalledTimes(5);
		const batches = host.requests.slice(1).map(({ messages, systemPrompt }) => {
			expect(systemPrompt).toContain("Defensive architecture workbench — S4 control evidence");
			expect(getMessageText(messages[0])).toContain(source.trim());
			return untrustedFrame(getMessageText(messages[0]));
		});
		expect(batches.map((ids) => ids.length)).toEqual([6, 6, 6, 6]);
		const states = Map.groupBy(second.records.controlObservations, ({ state }) => state);
		expect(states.get("present")).toHaveLength(24);
		// The request bound leaves six controls unknown; they are reported, not counted as classified.
		expect(states.get("unknown")).toHaveLength(6);
		expect(first.records.controlObservations).toEqual(before.records.controlObservations);
		expect(host.progress.at(-1)).toMatchObject({
			kind: "stage-complete",
			stage: "S3",
			pairedCounts: { stage: "S4", controls: 24, unknowns: 0 },
			uncovered: 6,
		});
		expect(host.workspace).toEqual(before);
	});

	it("sends no control-evidence request for a citation the source no longer matches", async () => {
		const { host } = await controlFixture(2);
		await writeFile(join(host.root, file), "export const receipt = { kind: 'changed' };\n");
		respondInOrder(host, emptyArchitecture);
		await host.runPass("A1");
		expect(host.stream).toHaveBeenCalledOnce();
	});

	it("withholds a snippet that redaction would alter, so the control cannot be classified from it", async () => {
		const contents = `export const receiptKey = "${fixtureCredential}";\n`;
		const { host, evidence } = await controlFixture(1, contents);
		// The altered snippet and its evidence ID are left out, so the model has nothing to cite.
		respondInOrder(host, emptyArchitecture, (ids) =>
			tools(
				commit({
					controlObservations: ids.map((id) => ({
						...unknownControl(id),
						state: "present",
						rationale: "The intake handler appears to check the receipt key.",
					})),
				}),
			),
		);
		const { second } = await host.runPass("A1");
		expect(host.stream).toHaveBeenCalledTimes(2);
		const prompt = getMessageText(host.requests[1].messages[0]);
		expect(untrustedFrame(prompt)).toEqual(["saved:receipt-00"]);
		expect(prompt).not.toContain(evidence.id);
		expect(prompt).not.toContain("receiptKey");
		expect(prompt).not.toContain(JSON.stringify(fixtureCredential).slice(1, -1));
		// No unredacted snippet was delivered, so the claimed state stays unknown.
		expect(second.records.controlObservations).toMatchObject([
			{
				state: "unknown",
				rationale: expect.stringContaining("(Unverified: no source excerpt was read in this pass.)"),
			},
		]);
	});
});

describe("stage prompt redaction", () => {
	it("redacts record text with Pi's shared secret redactor, including credential formats beyond provider tokens", async () => {
		const host = await fixture();
		const awsKeyId = "AKIAIOSFODNN7EXAMPLE";
		const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyZWNlaXB0cyJ9.c2lnbmF0dXJlLXZhbHVl";
		host.workspace.records.scenarios = [
			{ ...receiptScenario(host, "saved:receipt-keys"), concern: `Rotate ${awsKeyId} and the session ${jwt}.` },
		];
		const prompt = stageUserPrompt(host.workspace, host.workspace.rootScopeId, "S5", [], [], new Set([file]));
		expect(prompt.text).toContain("Rotate [redacted] and the session [redacted].");
		expect(prompt.text).not.toContain(awsKeyId);
		expect(prompt.text).not.toContain(jwt);
	});
});

describe("A1 coverage from returned records", () => {
	it("re-requests the scenarios a single A1 request dropped instead of marking them covered", async () => {
		const host = await architectureFixture(12);
		respondInOrder(
			host,
			(ids) => architectureDraft(host, "intake", ids.slice(0, 5)),
			(ids) => architectureDraft(host, "review", ids.slice(0, 3)),
		);
		const { second } = await host.runPass("A1");
		const shown = host.requests.map(({ messages }) => untrustedFrame(getMessageText(messages[0])));
		expect(shown.map((ids) => ids.length)).toEqual([12, 7]);
		expect(shown[1].every((id) => !shown[0].slice(0, 5).includes(id))).toBe(true);
		const controlled = new Set(second.records.controlObservations.map(({ scenarioId }) => scenarioId));
		expect(second.records.scenarios.filter(({ id }) => !controlled.has(id))).toHaveLength(4);
		expect(host.progress.at(-1)).toMatchObject({ kind: "stage-complete", uncovered: 4 });
	});
});
