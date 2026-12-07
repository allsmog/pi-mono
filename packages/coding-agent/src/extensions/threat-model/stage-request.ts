import { randomBytes } from "node:crypto";
import type { Api, AssistantMessage, Message, Model, Tool, ToolCall } from "@earendil-works/pi-ai";
import type { ExtensionContext } from "../../core/extensions/types.ts";
import { isVirtualModel } from "../../core/virtual-models.ts";
import type { Evidence } from "../../threat-model/architecture.ts";
import type { ManifestScan } from "../../threat-model/scope/manifest-scanner.ts";
import { buildRepoMap } from "../../threat-model/scope/repo-map.ts";
import { isModelingToolAllowed } from "../../threat-model/security/tool-guard.ts";
import type { ServedModel, ThreatModelWorkspace } from "../../threat-model/workspace.ts";
import { readSnippets } from "./control-evidence.ts";
import {
	commitDraft,
	DraftRejection,
	passDraftValues,
	passParameters,
	refsAfterDraft,
	stageParameters,
	unsafeLiteral,
	unsafeText,
	visibleFlowIds,
} from "./draft-validation.ts";
import { createProgressText } from "./progress-text.ts";
import {
	controlEvidenceSystemPrompt,
	type DraftPass,
	type PromptBatch,
	type PromptCoverage,
	pairedStages,
	passSystemPrompt,
	repoMapTier,
	stageSystemPrompt,
	stageUserPrompt,
} from "./prompts.ts";
import { abortable, readProviderStream, stageReplay } from "./provider-stream.ts";
import {
	type DiscoveryContext,
	discoverDossier,
	discoverStage,
	dossierDiscovery,
	dossierToolNames,
	rejectedTool,
	safeDossierLiteral,
	scopeFiles,
	stageDiscovery,
	type ToolReply,
} from "./source-discovery.ts";
import { reportedFailure, StageFailure, type StageFailureCode } from "./stage-failure.ts";
import type { DraftStageOptions, StageMetrics, StageProgressEvent, StageTool, ToolSummary } from "./stage-tools.ts";

const maxRounds = 10;
const maxCalls = 32;
export const stageWallMs = 300_000;

/** Forward progress up to the first terminal event. Display code cannot affect drafting or expose its thrown values. */
export function terminalProgress(onProgress: ((event: StageProgressEvent) => void) | undefined) {
	let terminal = false;
	return (event: StageProgressEvent) => {
		if (terminal) return;
		if (event.kind === "stage-error" || event.kind === "stage-complete") terminal = true;
		try {
			onProgress?.(event);
		} catch {
			// Progress is best-effort and never part of the workspace transaction.
		}
	};
}

const commitOnlyPrompt =
	"Discovery is complete or at its limit. Call tm_commit_stage alone now, using only evidence and IDs already available. Submit fewer records or an empty records object if necessary.";

export const stageCacheApis = new Set([
	"anthropic-messages",
	"azure-openai-responses",
	"bedrock-converse-stream",
	"google-generative-ai",
	"google-vertex",
	"mistral-conversations",
	"openai-codex-responses",
	"openai-completions",
	"openai-responses",
	"pi-messages",
]);

const trivialSecretLiterals = new Set(["true", "false", "0", "1", "null", "none", "undefined", "yes", "no"]);

function isHeuristicSecret(value: string | undefined): value is string {
	if (!value) return false;
	const trimmed = value.trim();
	return trimmed.length >= 8 && !trivialSecretLiterals.has(trimmed.toLowerCase());
}

export type DraftContext = Pick<ExtensionContext, "model" | "modelRegistry">;

export type DraftOutcome = {
	first: ThreatModelWorkspace;
	second?: ThreatModelWorkspace;
	shown: PromptCoverage;
	/** Scenarios that the accepted commit's last stage submitted records for, changed or not. */
	returned: ReadonlySet<string>;
	filesRead: number;
};

/** Look up the model's credentials once; a lookup failure is an authentication failure. */
export async function resolveStageAuth(ctx: DraftContext, model: Model<Api>, signal: AbortSignal) {
	return abortable(signal, async () => {
		try {
			return await ctx.modelRegistry.getApiKeyAndHeaders(model);
		} catch {
			throw new StageFailure("TM_PROVIDER_AUTH");
		}
	});
}

type DraftRequest = {
	pass?: DraftPass;
	manifests?: ManifestScan;
	/** Restrict the request to these scoped flows or scenarios. */
	batch?: PromptBatch;
	/** Verified evidence IDs per scenario; their presence makes this a control-evidence request. */
	snippetIds?: ReadonlyMap<string, readonly string[]>;
	auth: (model: Model<Api>) => ReturnType<typeof resolveStageAuth>;
	/** The step's activity totals; every request of the step adds to them. */
	metrics: StageMetrics;
	/** Collects each distinct provider and model that answered, as the response reported them. */
	served: Map<string, ServedModel>;
};

const batchInstruction =
	"This is one bounded batch of the selected scope, not a complete inventory. Stay within this batch’s supplied flows and scenarios. Give new records descriptive canonical IDs based on their anchors, not batch numbers or generic numbered IDs.";

/** One provider conversation for one request of a step: discovery rounds, validation, and repair, then one commit. */
export async function runDraft(
	options: DraftStageOptions,
	ctx: DraftContext,
	request: DraftRequest,
): Promise<DraftOutcome> {
	const { model } = ctx;
	const { stage, scopeId, workspace, signal } = options;
	const { pass, batch, snippetIds } = request;
	const wall = new AbortController();
	const wallTimer = setTimeout(() => wall.abort(new StageFailure("TM_STAGE_WALL_TIMEOUT")), stageWallMs);
	const runSignal = AbortSignal.any([signal, wall.signal]);
	let secrets: string[] = [];
	const controls = Boolean(snippetIds);
	const singleShot = controls || (pass ? pass !== "D1" : stage === "S5" || stage === "S6");
	const canRepair = controls || pass === "A1" || pass === "A2";
	const roundLimit = canRepair ? 2 : singleShot ? 1 : pass === "D1" ? 4 : maxRounds;
	const callLimit = pass === "D1" ? 12 : maxCalls;
	const commitName = pass === "D1" ? "tm_commit_dossier" : "tm_commit_stage";
	const nonce = randomBytes(16).toString("hex");
	const faux = model?.api === "faux" && model.provider === "faux";
	const { metrics } = request;
	// The call limits apply to this request alone.
	let toolCalls = 0;
	let retryNext = false;
	const forward = terminalProgress(options.onProgress);
	const emit = (event: StageProgressEvent, flushing = false) => {
		if (!runSignal.aborted || event.kind === "stage-error" || flushing) forward(event);
	};
	const visibleScope = () => (unsafeText(scopeId, secrets) ? "" : scopeId);
	try {
		runSignal.throwIfAborted();
		if (!model) throw new StageFailure("TM_STAGE_MODEL_REQUIRED");
		// A virtual router may inspect the raw stage transcript or select a different destination.
		if (isVirtualModel(model)) throw new StageFailure("TM_STAGE_DIRECT_MODEL_REQUIRED");
		// Batches share one auth lookup; each still stops waiting for it at its own wall or cancellation.
		const auth = await abortable(runSignal, () => request.auth(model));
		runSignal.throwIfAborted();
		if (!auth.ok) throw new StageFailure("TM_PROVIDER_AUTH");
		const headerSecrets = Object.entries({ ...model.headers, ...auth.headers })
			.filter(([name]) => /auth|key|secret|token|cookie/i.test(name))
			.map(([, value]) => {
				if (!value) return undefined;
				const match = /^(?:bearer|basic)\s+(.+)/i.exec(value.trim());
				return match?.[1]?.trim() ?? value;
			})
			.filter(isHeuristicSecret);
		const envSecrets = Object.entries(auth.env ?? {})
			.filter(([name]) => /auth|key|secret|token|password|credential|cookie/i.test(name))
			.map(([, value]) => value)
			.filter(isHeuristicSecret);
		secrets = [...new Set([...(auth.apiKey ? [auth.apiKey] : []), ...headerSecrets, ...envSecrets])];
		// Keep tools lexically ordered. A one-shot stage never advertises discovery tools.
		const commitTools: Tool[] = [
			{
				name: commitName,
				description: "Submit one draft by itself for the current scope/stage. Does not authorize any action.",
				parameters: pass ? passParameters[pass] : stageParameters[stage],
			},
		];
		// Keep the advertised tools byte-identical across all rounds of a stage to preserve provider prompt caches.
		const advertisedTools = singleShot
			? commitTools
			: [...commitTools, ...(pass === "D1" ? dossierDiscovery : stageDiscovery)];
		// Strict one-shot requests list no unsafe path literal, so none can become a citation.
		const ordered = scopeFiles(options).ordered.filter(
			(file) => !(pass || controls) || safeDossierLiteral(file, { secrets, nonce }),
		);
		const files = { ordered, allowed: new Set(ordered) };
		const surveyed = options.surveyGraph ? { ...workspace, flowGraph: options.surveyGraph } : workspace;
		const repoMap =
			pass === "D1" && request.manifests
				? buildRepoMap(surveyed.flowGraph, request.manifests, {
						scopeId,
						allowedFiles: files.allowed,
						tier: repoMapTier(files.allowed.size),
					})
				: undefined;
		const snippets =
			snippetIds && (await readSnippets(runSignal, options.root, workspace, snippetIds, batch, files.allowed));
		const prompt = stageUserPrompt(
			surveyed,
			scopeId,
			pass === "D1" ? "S2" : pass === "A1" ? "S4" : stage,
			options.targetIds ?? [],
			secrets,
			files.allowed,
			{ nonce, pass, repoMap, batch, snippets },
		);
		const { ioEdgeIds, referenceIds, shown } = prompt;
		// Some adapters coalesce adjacent user turns. Keep one valid inventory frame on the wire.
		const messages: Message[] = [{ role: "user", content: prompt.text, timestamp: Date.now() }];
		const addInstruction = (content: string) => messages.push({ role: "user", content, timestamp: Date.now() });
		const evidence = new Map<string, Evidence>();
		// Snippets the prompt delivered unredacted are exact source proof for this request, like a completed read.
		const deliveredSource = new Set<string>(shown.snippetIds);
		const deliveredLines = new Set<string>(
			[...(snippets?.values() ?? [])]
				.flatMap((texts) => [...texts].flatMap(([id, text]) => (shown.snippetIds.has(id) ? text.split("\n") : [])))
				.map((line) => line.trim())
				.filter((line) => line.length >= 20 && line.length <= 1_500),
		);
		const filesRead = new Set<string>();
		const seenCallIds = new Set<string>();
		// Provider call IDs stay in this provider context; progress gets a stable host-assigned ID per call.
		const progressCallIds = new Map<string, string>();
		const progressCallId = (id: string) => {
			if (!progressCallIds.has(id)) progressCallIds.set(id, `tm-call-${progressCallIds.size + 1}`);
			return progressCallIds.get(id)!;
		};
		let flushing = false;
		const output = createProgressText(secrets, (delta) => emit({ kind: "text-delta", stage, delta }, flushing));
		const instructions = controls
			? controlEvidenceSystemPrompt()
			: pass
				? passSystemPrompt(pass)
				: stageSystemPrompt(stage);
		const systemPrompt = batch ? `${instructions}\n${batchInstruction}` : instructions;
		let remainingDiscoveryRanges = 24;
		const discovery: DiscoveryContext = {
			signal: runSignal,
			root: options.root,
			files,
			sanitization: { secrets, nonce },
			evidence,
			deliveredSource,
			deliveredLines,
			filesRead,
			charge(count) {
				if (count > remainingDiscoveryRanges) return false;
				remainingDiscoveryRanges -= count;
				return true;
			},
		};
		const requestModel = auth.baseUrl ? { ...model, baseUrl: auth.baseUrl } : model;
		// This is an adapter request, not a promise of a cache hit or an endpoint's retention policy.
		const cacheRetention = !singleShot && (faux || stageCacheApis.has(model.api)) ? "short" : "none";
		const cacheSessionId = cacheRetention === "short" ? `tm-${stage}-${nonce}` : undefined;
		// These stateless adapters request encrypted reasoning only with an active reasoning effort.
		// Codex requests it unconditionally; leave other providers' defaults alone.
		const requestEncryptedReasoning =
			model.reasoning &&
			((model.api === "openai-responses" && model.provider === "openai") ||
				(model.api === "azure-openai-responses" && model.provider === "azure"));
		let nudged = false;
		let failureCode: StageFailureCode = "TM_STAGE_BUDGET_EXHAUSTED";
		// Once set, every later round is commit-only and the model has been told so.
		let forceCommit = false;
		// Ask for a repair in the next round; a one-shot request has no next round.
		const repair = (code: StageFailureCode, instruction: string, commitAlone: boolean) => {
			failureCode = code;
			if (singleShot) return false;
			retryNext = true;
			forceCommit ||= commitAlone;
			addInstruction(`${code}: ${instruction}`);
			return true;
		};
		for (let round = 1; round <= roundLimit; round++) {
			runSignal.throwIfAborted();
			if (toolCalls >= callLimit) break;
			const commitOnly = singleShot || forceCommit || round === roundLimit || toolCalls >= callLimit - 1;
			if (commitOnly && !singleShot && !forceCommit) {
				addInstruction(commitOnlyPrompt.replace("tm_commit_stage", commitName));
				forceCommit = true;
			}
			emit({ kind: "stage-start", stage, scopeId: visibleScope(), round, maxRounds: roundLimit });
			metrics.turns++;
			if (retryNext) metrics.retries++;
			retryNext = false;
			if (cacheRetention === "short") metrics.cacheRequested = "short";
			let result: AssistantMessage | undefined;
			try {
				result = await readProviderStream(
					runSignal,
					(turnSignal) =>
						ctx.modelRegistry.streamSimple(
							requestModel,
							{ systemPrompt, messages, tools: advertisedTools },
							{
								maxTokens: Math.min(model.maxTokens || 16_384, 16_384),
								...(requestEncryptedReasoning && { reasoning: "minimal" }),
								signal: turnSignal,
								cacheRetention,
								...(cacheSessionId && { sessionId: cacheSessionId, disableContinuation: true }),
								apiKey: auth.apiKey,
								headers: auth.headers,
								env: auth.env,
							},
						),
					options.onProgress ? output.push : undefined,
				);
			} finally {
				flushing = true;
				output.finishRound(!result || result.stopReason === "length" || runSignal.aborted);
				flushing = false;
			}
			recordStageUsage(metrics, requestModel, result, faux ? "faux" : "provider");
			const answered = { provider: result.provider, id: result.responseModel || result.model };
			request.served.set(`${answered.provider}\0${answered.id}`, answered);
			runSignal.throwIfAborted();
			if (result.stopReason === "length") {
				const instruction = `The response was incomplete. Retry with fewer, shorter records; submit ${commitName} alone.`;
				if (!repair("TM_STAGE_TRUNCATED", instruction, true)) break;
				continue;
			}
			const calls = result.content.filter((part) => part.type === "toolCall");
			if (!calls.length) {
				failureCode = "TM_STAGE_NO_TOOL_CALL";
				const instruction = `Plain text cannot submit a draft. Use the provided tools; call ${commitName} alone to submit.`;
				if (nudged || !repair(failureCode, instruction, true)) break;
				nudged = true;
				continue;
			}
			// Check denied/unknown tools before batch-limit truncation so security rejections are never masked.
			if (
				calls.some(
					({ name }) =>
						name !== commitName &&
						(commitOnly || (pass === "D1" ? !dossierToolNames.has(name) : !isModelingToolAllowed(name, "stage"))),
				)
			) {
				if (!repair("TM_STAGE_TOOL_DENIED", "Use only the modeling tools provided for this round.", false)) break;
				continue;
			}
			if (singleShot && calls.length !== 1) {
				failureCode = "TM_STAGE_SCHEMA_INVALID";
				break;
			}
			const maxBatch = commitOnly ? 1 : callLimit - toolCalls - 1;
			// Unreachable for one-shot requests: they allow one call and stopped above for any other count.
			if (calls.length > maxBatch) {
				const instruction = `Too many tool calls in one response (limit ${maxBatch}). Call ${commitName} alone now, using only evidence and IDs already available.`;
				repair("TM_STAGE_BUDGET_EXHAUSTED", instruction, true);
				continue;
			}
			toolCalls += calls.length;
			metrics.toolCalls += calls.length;
			if (
				new Set(calls.map(({ id }) => id)).size !== calls.length ||
				calls.some(
					({ id }) =>
						!/^[a-z\d_:-]+(?:\|[a-z\d_:-]+)?$/i.test(id) ||
						id.length > 256 ||
						seenCallIds.has(id) ||
						unsafeLiteral(id, secrets),
				)
			) {
				const instruction = `Tool-call identifiers must be distinct and valid. Submit ${commitName} in a fresh response.`;
				if (!repair("TM_STAGE_SCHEMA_INVALID", instruction, false)) break;
				continue;
			}
			const mixedCommit = calls.length > 1 && calls.some(({ name }) => name === commitName);
			let commitFailure: DraftRejection | undefined;
			const [commit] = calls;
			if (calls.length === 1 && commit.name === commitName) {
				emit({ kind: "tool-call", stage, name: "tm_commit_stage", toolCallId: progressCallId(commit.id) });
				runSignal.throwIfAborted();
				try {
					if (commit.argumentsError !== undefined)
						throw new DraftRejection(
							"TM_STAGE_SCHEMA_INVALID",
							"Provide a complete JSON argument object matching the tool schema.",
						);
					const values = pass ? passDraftValues(pass, commit.arguments) : [commit.arguments];
					const validation = {
						observations: evidence,
						deliveredSource,
						ioEdgeIds,
						secrets,
						deliveredLines,
						referenceIds: pass || controls ? referenceIds : undefined,
						batch: batch?.scenarioIds && {
							flowIds: batch.flowIds,
							scenarioIds: batch.scenarioIds,
							visibleFlowIds: visibleFlowIds(surveyed, shown, batch.flowIds),
						},
					};
					const first = commitDraft(options, values[0], validation);
					const second = pass
						? commitDraft({ ...options, stage: pairedStages[pass][1], workspace: first.next }, values[1], {
								...validation,
								referenceIds: refsAfterDraft(workspace, first.next, referenceIds),
								batch: validation.batch && {
									...validation.batch,
									// The regeneration merge retains previous records and appends new IDs.
									newScenarioIds: new Set(
										first.next.records.scenarios
											.slice(workspace.records.scenarios.length)
											.map(({ id }) => id),
									),
								},
							})
						: undefined;
					runSignal.throwIfAborted();
					emit({
						kind: "tool-result",
						stage,
						name: "tm_commit_stage",
						toolCallId: progressCallId(commit.id),
						ok: true,
						summary: {
							kind: "draft-validated",
							counts: first.counts,
							...(second && { pairedCounts: second.counts }),
						},
					});
					runSignal.throwIfAborted();
					return {
						first: first.next,
						second: second?.next,
						shown,
						returned: (second ?? first).scenarioIds,
						filesRead: filesRead.size,
					};
				} catch (error) {
					runSignal.throwIfAborted();
					if (!(error instanceof DraftRejection)) {
						if (error instanceof StageFailure && error.code === "TM_STAGE_REFUSED") {
							emit({
								kind: "tool-result",
								stage,
								name: "tm_commit_stage",
								toolCallId: progressCallId(commit.id),
								ok: false,
								summary: { kind: "draft-rejected" },
							});
						}
						throw error;
					}
					commitFailure = error;
				}
			}
			// Reuse protocol correlation only in this provider context, never in progress or persistence.
			// Valid discovery calls may be processed in a mixed response, but no commit in that response is accepted.
			const replayArgs = new Map<string, ToolCall["arguments"]>();
			const replies: Message[] = [];
			const discoveryFailures = new Set<StageFailureCode>();
			for (const call of calls) {
				runSignal.throwIfAborted();
				const { id, name, arguments: args } = call;
				// The denial check above admitted only the commit and this request's discovery tools.
				const displayName = (
					name === commitName ? "tm_commit_stage" : pass === "D1" ? "tm_read_slice" : name
				) as StageTool;
				seenCallIds.add(id);
				if (name !== commitName || calls.length !== 1)
					emit({ kind: "tool-call", stage, name: displayName, toolCallId: progressCallId(id) });
				let safeArguments: ToolCall["arguments"] = {};
				let reply: ToolReply = rejectedTool("TM_STAGE_SCHEMA_INVALID", "Use the supplied tool schema.");
				let summary: ToolSummary = { kind: "invalid-request" };
				if (name === commitName) {
					summary = { kind: "draft-rejected" };
					if (commitFailure) reply = { ok: false, text: commitFailure.message, code: commitFailure.code };
					else
						reply = rejectedTool(
							"TM_STAGE_SCHEMA_INVALID",
							"Submit one commit by itself after discovery results are available; do not guess new evidence IDs.",
						);
				} else if (call.argumentsError === undefined) {
					const result = await (pass === "D1" ? discoverDossier : discoverStage)(name, args, discovery);
					({ reply, summary } = result);
					if (reply.ok) safeArguments = result.replay;
				}
				if (!reply.ok) {
					retryNext = true;
					if (name !== commitName) discoveryFailures.add(reply.code);
				}
				emit({
					kind: "tool-result",
					stage,
					name: displayName,
					toolCallId: progressCallId(id),
					ok: reply.ok,
					summary,
				});
				replayArgs.set(id, safeArguments);
				replies.push({
					role: "toolResult",
					toolCallId: id,
					toolName: name,
					content: [{ type: "text", text: reply.text }],
					isError: !reply.ok,
					timestamp: Date.now(),
				});
			}
			const repairablePairedFailure =
				canRepair &&
				round < roundLimit &&
				(commitFailure?.code === "TM_STAGE_SCHEMA_INVALID" || commitFailure?.code === "TM_STAGE_REF_INVALID");
			if (singleShot && !repairablePairedFailure) {
				throw new StageFailure(commitFailure?.code ?? "TM_STAGE_SCHEMA_INVALID");
			}
			// A mixed submission is always a schema failure; otherwise report its lone draft rejection,
			// or the most actionable discovery failure (budget, schema, reference), regardless of call order.
			if (mixedCommit) failureCode = "TM_STAGE_SCHEMA_INVALID";
			else if (commitFailure) failureCode = commitFailure.code;
			else {
				const discoveryFailure = (
					["TM_STAGE_BUDGET_EXHAUSTED", "TM_STAGE_SCHEMA_INVALID", "TM_STAGE_REF_INVALID"] as const
				).find((code) => discoveryFailures.has(code));
				if (discoveryFailure) failureCode = discoveryFailure;
			}
			messages.push(
				{
					role: "assistant",
					api: result.api,
					provider: result.provider,
					model: result.model,
					usage: result.usage,
					stopReason: "toolUse",
					timestamp: Date.now(),
					content: stageReplay(requestModel, result, replayArgs),
				},
				...replies,
			);
		}
		throw new StageFailure(failureCode);
	} catch (error) {
		const failure = reportedFailure(signal, wall.signal, error);
		emit({ kind: "stage-error", stage, scopeId: visibleScope(), reason: failure.code });
		throw failure;
	} finally {
		clearTimeout(wallTimer);
	}
}

function recordStageUsage(
	metrics: StageMetrics,
	model: Model<Api>,
	result: AssistantMessage,
	source: "faux" | "provider",
): void {
	if (result.api !== model.api || result.provider !== model.provider || result.model !== model.id) return;
	const { totalTokens, cacheRead, cacheWrite } = result.usage;
	// Adapters normalize unreported counters to zero. Only faux guarantees these counters have values.
	if (!Number.isSafeInteger(totalTokens) || totalTokens < 0 || (source === "provider" && totalTokens === 0)) return;
	metrics.usage ??= { source, turns: 0, totalTokens: 0 };
	const usage = metrics.usage;
	if (!Number.isSafeInteger(usage.totalTokens + totalTokens)) return;
	usage.turns++;
	usage.totalTokens += totalTokens;
	const trackable = (value: number) =>
		Number.isSafeInteger(value) && value <= totalTokens && (source === "faux" ? value >= 0 : value > 0);
	if (trackable(cacheRead)) usage.cacheRead = (usage.cacheRead ?? 0) + cacheRead;
	if (trackable(cacheWrite)) usage.cacheWrite = (usage.cacheWrite ?? 0) + cacheWrite;
}
