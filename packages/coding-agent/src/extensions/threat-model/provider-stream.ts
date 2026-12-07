import { addAbortListener } from "node:events";
import type { Api, AssistantMessage, AssistantMessageEventStream, Model, ToolCall } from "@earendil-works/pi-ai";
import { Type } from "typebox";
import { Check } from "typebox/value";
import { StageFailure } from "./stage-failure.ts";

const turnIdleMs = 90_000;
const responsesReasoningItem = Type.Object({
	type: Type.Literal("reasoning"),
	id: Type.String({ pattern: "^rs_[a-zA-Z0-9_-]+$", maxLength: 64 }),
	encrypted_content: Type.Optional(Type.Union([Type.String(), Type.Null()])),
});

// These are adapter contracts, not general permission to replay an assistant message.
// Both adapters require the original order. Only the exact transport, provider and model can reuse signatures.
export function stageReplay(
	model: Model<Api>,
	result: AssistantMessage,
	argsById: ReadonlyMap<string, ToolCall["arguments"]>,
): AssistantMessage["content"] {
	const sameModel = result.api === model.api && result.provider === model.provider && result.model === model.id;
	const gemini = sameModel && (model.api === "google-generative-ai" || model.api === "google-vertex");
	const responses =
		sameModel &&
		(model.api === "openai-responses" ||
			model.api === "azure-openai-responses" ||
			model.api === "openai-codex-responses");
	const content: AssistantMessage["content"] = [];
	for (const part of result.content) {
		if (part.type === "toolCall") {
			const args = argsById.get(part.id);
			if (!args) continue;
			content.push({
				type: "toolCall",
				id: part.id,
				name: part.name,
				arguments: args,
				...(gemini && part.thoughtSignature && { thoughtSignature: part.thoughtSignature }),
			});
		} else if (part.type === "thinking" && part.thinkingSignature) {
			if (gemini) {
				content.push({ type: "thinking", thinking: "", thinkingSignature: part.thinkingSignature });
			} else if (responses) {
				let item: unknown;
				try {
					item = JSON.parse(part.thinkingSignature);
				} catch {
					continue;
				}
				if (!Check(responsesReasoningItem, item)) continue;
				// The shared Responses adapter parses this JSON into a reasoning item. Its original
				// summary/content may carry readable reasoning; allowlist only the replay fields.
				const { type, id, encrypted_content } = item;
				content.push({
					type: "thinking",
					thinking: "",
					thinkingSignature: JSON.stringify({
						type,
						id,
						summary: [],
						...(encrypted_content && { encrypted_content }),
					}),
				});
			}
		} else if (gemini && part.type === "text" && part.textSignature) {
			// The Google adapter preserves empty parts carrying a provider signature.
			content.push({ type: "text", text: "", textSignature: part.textSignature });
		}
	}
	return content;
}

/** Await work, but settle with the abort reason as soon as the signal aborts. */
export async function abortable<T>(signal: AbortSignal, work: () => PromiseLike<T>): Promise<T> {
	signal.throwIfAborted();
	const aborted = Promise.withResolvers<never>();
	const listener = addAbortListener(signal, () => aborted.reject(signal.reason));
	try {
		const result = await Promise.race([
			aborted.promise,
			Promise.resolve().then(() => {
				signal.throwIfAborted();
				return work();
			}),
		]);
		signal.throwIfAborted();
		return result;
	} finally {
		listener[Symbol.dispose]();
	}
}

/** Read one provider turn with an idle limit, forwarding public text; a still-open tool call counts as truncated. */
export async function readProviderStream(
	runSignal: AbortSignal,
	open: (signal: AbortSignal) => AssistantMessageEventStream,
	onText?: (delta: string) => void,
): Promise<AssistantMessage> {
	const idle = new AbortController();
	let idleTimer: ReturnType<typeof setTimeout> | undefined;
	const signal = AbortSignal.any([runSignal, idle.signal]);
	const resetIdle = () => {
		clearTimeout(idleTimer);
		idleTimer = setTimeout(() => idle.abort(new StageFailure("TM_STAGE_IDLE_TIMEOUT")), turnIdleMs);
	};
	let iterator: ReturnType<AssistantMessageEventStream[typeof Symbol.asyncIterator]> | undefined;
	let result: AssistantMessage;
	const textBlocks = new Set<number>();
	const openCalls = new Set<number>();
	try {
		signal.throwIfAborted();
		resetIdle();
		const stream = open(signal);
		const events = stream[Symbol.asyncIterator]();
		iterator = events;
		while (true) {
			const event = await abortable(signal, () => events.next());
			if (event.done) break;
			resetIdle();
			if (event.value.type === "text_delta" && event.value.delta) {
				textBlocks.add(event.value.contentIndex);
				onText?.(event.value.delta);
			} else if (event.value.type === "text_end" && !textBlocks.has(event.value.contentIndex)) {
				textBlocks.add(event.value.contentIndex);
				onText?.(event.value.content);
			} else if (event.value.type === "toolcall_start" || event.value.type === "toolcall_delta") {
				openCalls.add(event.value.contentIndex);
			} else if (event.value.type === "toolcall_end") {
				openCalls.delete(event.value.contentIndex);
			}
		}
		iterator = undefined;
		result = await abortable(signal, () => stream.result());
	} catch (error) {
		signal.throwIfAborted();
		const detail = error instanceof Error ? error.message : typeof error === "string" ? error : "";
		const status = error instanceof Error && "status" in error ? error.status : undefined;
		throw new StageFailure(
			status === 401 || status === 403 || isAuthDiagnostic(detail) ? "TM_PROVIDER_AUTH" : "TM_PROVIDER_ERROR",
		);
	} finally {
		clearTimeout(idleTimer);
		// Some iterators queue return() behind the stalled next(); cleanup cannot block the host.
		if (iterator)
			void Promise.resolve()
				.then(() => iterator?.return?.())
				.catch(() => {});
	}
	if (result.stopReason === "error") {
		const auth =
			isAuthDiagnostic(result.errorMessage ?? "") ||
			result.diagnostics?.some(({ error }) =>
				isAuthDiagnostic(`${error?.code ?? ""} ${error?.name ?? ""} ${error?.message ?? ""}`),
			);
		throw new StageFailure(auth ? "TM_PROVIDER_AUTH" : "TM_PROVIDER_ERROR");
	}
	if (result.stopReason !== "toolUse" && result.stopReason !== "stop" && result.stopReason !== "length") {
		throw new StageFailure("TM_PROVIDER_ERROR");
	}
	for (const [index, part] of result.content.entries()) {
		runSignal.throwIfAborted();
		if (part.type === "text" && !textBlocks.has(index)) onText?.(part.text);
	}
	return openCalls.size ? { ...result, stopReason: "length" } : result;
}

function isAuthDiagnostic(detail: string): boolean {
	return /\b(?:401|403|unauthenticated|unauthorized|forbidden|authentication[_ -]?(?:error|failed|required)|invalid[_ -](?:api[_ -]?key|token|credentials|grant)|expired[_ -](?:token|credentials)|no (?:api key|credentials)|permission[_ -]denied|access[_ -]denied|login required)\b/i.test(
		detail.slice(0, 4_096),
	);
}
