import { stripVTControlCharacters } from "node:util";
import { Box, Text } from "@earendil-works/pi-tui";
import type { ExtensionAPI, ExtensionDisplayTool, ExtensionUIContext } from "../../core/extensions/types.ts";
import { terminalUnsafeChars } from "./dfd-views.ts";
import type { GeneratedStage } from "./prompts.ts";
import type { StageFailureCode } from "./stage-failure.ts";
import type { DraftSummary, ReadRejection, StageProgressEvent, StageTool } from "./stage-tools.ts";

/** Custom session entry type for stage receipts. Custom entries never enter model context. */
export const THREAT_MODEL_STAGE_ENTRY_TYPE = "threat-model-stage";

export interface StageCardData {
	content: string;
}

const stageTitles: Record<GeneratedStage, string> = {
	S1: "Scope and objectives",
	S2: "Trust zones and data flows",
	S3: "Design concerns",
	S4: "Protective controls",
	S5: "Business impacts",
	S6: "Mitigation priorities",
};

const toolActivity: Record<StageTool, { label: string; success: string; failure: string }> = {
	tm_list_files: { label: "list files", success: "file page listed", failure: "invalid request" },
	tm_read_slice: { label: "read", success: "source lines read", failure: "invalid request" },
	tm_commit_stage: { label: "commit", success: "draft validated", failure: "draft not accepted" },
};

/** Tool events pair by provider tool-call ID when the stage engine reports one, otherwise by name in call order. */
type StageActivity =
	| Extract<StageProgressEvent, { kind: "text-delta" | "stage-metrics" }>
	| (Extract<StageProgressEvent, { kind: "tool-call" | "tool-result" }> & { toolCallId?: string });
type StageToolResult = Extract<StageActivity, { kind: "tool-result" }>;

const readRejectionText: Record<ReadRejection, string> = {
	"outside-scope": "outside scope",
	"invalid-range": "invalid range",
	"read-limit": "read limit reached",
	"unreadable-file": "unreadable file",
};

type ReceiptFailureCode = StageFailureCode | "TM_STAGE_SAVE_CONFLICT" | "TM_STAGE_SAVE_FAILED";
export type StageReceipt =
	| Pick<
			Extract<StageProgressEvent, { kind: "stage-complete" }>,
			"kind" | "stage" | "filesRead" | "counts" | "pairedCounts"
	  >
	| { kind: "stage-error"; stage: GeneratedStage; reason: ReceiptFailureCode };

const failureActions: Record<ReceiptFailureCode, string> = {
	TM_STAGE_TRUNCATED: "The provider response was incomplete. Retry with a smaller scope or another direct model.",
	TM_STAGE_SCHEMA_INVALID:
		"The draft did not match the stage schema. Retry with a smaller scope or another direct model.",
	TM_STAGE_REF_INVALID: "The draft referenced evidence or records outside its scope. Review the scope and retry.",
	TM_STAGE_BUDGET_EXHAUSTED:
		"The stage reached its modeling limits. Retry with a smaller scope or another direct model.",
	TM_STAGE_ROUND_LIMIT:
		"The stage reached its request limit for one run; its drafts so far were saved. Run /threat-model and choose Resume generation for the next bounded round, or /threat-model drill <scope-id> for a smaller scope.",
	TM_STAGE_IDLE_TIMEOUT: "The provider stopped responding. Retry or choose another direct model.",
	TM_STAGE_WALL_TIMEOUT: "The stage reached its time limit. Retry with a smaller scope.",
	TM_STAGE_CANCELLED: "Generation cancelled. Reopen /threat-model to inspect or resume.",
	TM_STAGE_REFUSED: "The model declined this request. No checkpoint from the pass was saved.",
	TM_STAGE_NO_TOOL_CALL: "The model did not submit a draft through the stage tools. Retry with another direct model.",
	TM_STAGE_TOOL_DENIED: "The model did not use the permitted stage tools. Retry with another direct model.",
	TM_STAGE_UNSAFE_CONTENT:
		"The draft contained unsafe content. Review the scope and retry without sensitive material.",
	TM_STAGE_MODEL_REQUIRED: "Select a Pi chat model before generation.",
	TM_STAGE_DIRECT_MODEL_REQUIRED: "Select a direct Pi chat model for threat modeling.",
	TM_STAGE_FAILED: "Could not generate a draft. Reopen /threat-model to inspect or retry.",
	TM_PROVIDER_AUTH: "The selected provider could not authenticate. Use /login or check its credentials, then retry.",
	TM_PROVIDER_ERROR:
		"The selected provider could not complete the request. Check its configuration or try another direct model.",
	TM_STAGE_SAVE_CONFLICT: "The workspace changed or is locked. Reopen /threat-model and retry.",
	TM_STAGE_SAVE_FAILED: "Could not save this stage checkpoint. Check workspace storage and retry.",
};

/** Stream public commentary and show only locally matched, host-labeled tool activity. */
export function createThreatModelStageDisplay(ui: ExtensionUIContext, stage: GeneratedStage) {
	// Pi owns removal on session changes. The caller finalizes even on cancellation so closed stages stay readable.
	// UI contexts without a live display (RPC, print, custom SDK hosts) omit it; stages then run without live activity.
	const stream = ui.openDisplayStream?.({ label: `Threat model · ${stage} ${stageTitles[stage]}` });
	if (!stream) return undefined;
	const pending: { name: StageTool; toolCallId?: string; row: ExtensionDisplayTool }[] = [];
	let finished = false;
	return {
		onProgress(event: StageActivity): void {
			if (finished || event.stage !== stage) return;
			if (event.kind === "text-delta") {
				// The stage engine redacts across chunks; the native display handles rendering and terminal cleanup.
				stream.appendText(event.delta);
				return;
			}
			if (event.kind === "stage-metrics") {
				const { turns, toolCalls, retries, cacheRequested, usage } = event.metrics;
				const tokens = (value: number | undefined) => value?.toLocaleString("en-US") ?? "unseen";
				const counts = `${turns} turns · ${toolCalls} calls · ${retries} retries`;
				const cache = `cache request ${cacheRequested}`;
				const usageText = usage
					? `${usage.source === "faux" ? "simulated" : "adapter"} ${tokens(usage.totalTokens)} tokens (${usage.turns}/${turns} turns) · cache read ${tokens(usage.cacheRead)}, write ${tokens(usage.cacheWrite)}`
					: "usage unseen";
				stream.startTool("stage activity").finish({ ok: true, summary: `${counts} · ${cache} · ${usageText}` });
				return;
			}
			const activity = toolActivity[event.name];
			if (event.kind === "tool-call") {
				const label = event.name === "tm_commit_stage" ? `${activity.label} ${stage}` : activity.label;
				pending.push({ name: event.name, toolCallId: event.toolCallId, row: stream.startTool(label) });
				return;
			}
			const index = pending.findIndex(({ name, toolCallId }) =>
				event.toolCallId === undefined ? name === event.name : toolCallId === event.toolCallId,
			);
			if (index < 0) return;
			const [{ row }] = pending.splice(index, 1);
			const summary = describeToolResult(event);
			const fallback = event.ok ? activity.success : activity.failure;
			row.finish({
				ok: event.ok,
				summary: summary && event.name === "tm_commit_stage" ? `${fallback} · ${summary}` : (summary ?? fallback),
			});
		},
		finish(): void {
			if (finished) return;
			finished = true;
			for (const { row } of pending) row.finish({ ok: false, summary: "Tool did not return a result" });
			pending.length = 0;
			stream.finish();
		},
	};
}

function formatCount(value: number, noun: string): string {
	return `${value} ${noun}${value === 1 ? "" : "s"}`;
}

function formatDraftCounts(facts: DraftSummary): string {
	switch (facts.stage) {
		case "S1":
			return `${formatCount(facts.scopes, "scope")}, ${formatCount(facts.objectives, "objective")}`;
		case "S2":
			return `${formatCount(facts.zones, "zone")}, ${formatCount(facts.flows, "flow")}, ${facts.boundaries} crossing ${facts.boundaries === 1 ? "a boundary" : "boundaries"}`;
		case "S3":
			return formatCount(facts.scenarios, "scenario");
		case "S4":
			return `${formatCount(facts.controls, "control")} (${facts.unknowns} unknown)`;
		case "S5":
			return formatCount(facts.impacts, "impact");
		case "S6":
			return `${facts.now} now, ${facts.next} next, ${facts.later} later, ${facts.unranked} unranked`;
	}
}

function formatPairedCounts(counts: DraftSummary, pairedCounts?: DraftSummary): string {
	const primary = formatDraftCounts(counts);
	return pairedCounts
		? `${counts.stage}: ${primary} · ${pairedCounts.stage}: ${formatDraftCounts(pairedCounts)}`
		: primary;
}

// Build display text from host facts and fixed labels. Tool replies never reach this surface.
function describeToolResult({ name, stage, ok, summary }: StageToolResult): string | undefined {
	if (name === "tm_list_files" && ok && summary.kind === "file-page") {
		const { count: files, offset, truncated } = summary;
		return `${formatCount(files, "file")} in page (offset ${offset}${truncated ? "; output shortened" : ""})`;
	}
	if (name === "tm_read_slice") {
		if (!ok && summary.kind === "read-rejected") return readRejectionText[summary.reason];
		if (ok && summary.kind === "read-batch") return "scoped source batch read";
		if (ok && summary.kind === "source-range") {
			const { file, line, endLine, clamped } = summary;
			const lines = `${formatCount(endLine - line + 1, "line")}${clamped ? " · EOF" : ""}`;
			if (!file) return lines;
			return `${file}:${line}${endLine === line ? "" : `–${endLine}`} · ${lines}`;
		}
	}
	if (name === "tm_commit_stage" && ok && summary.kind === "draft-validated" && summary.counts.stage === stage) {
		return formatPairedCounts(summary.counts, summary.pairedCounts);
	}
	return undefined;
}

/** Format actionable guidance from fixed host strings, never an exception message. */
export function describeStageFailure(reason: ReceiptFailureCode): string {
	return `${reason}: ${failureActions[reason]}`;
}

/** Build a session receipt from allowlisted host fields only, never provider text or record IDs. */
export function buildStageCardMessage(event: StageReceipt): { customType: string; content: string } {
	const stage = `${event.stage} ${stageTitles[event.stage]}`;
	if (event.kind === "stage-error") {
		return {
			customType: THREAT_MODEL_STAGE_ENTRY_TYPE,
			content: `${stage}: failed · ${describeStageFailure(event.reason)}`,
		};
	}
	const parts = [`${stage}: complete`, `${formatCount(event.filesRead, "file")} read`];
	if (event.counts) parts.push(formatPairedCounts(event.counts, event.pairedCounts));
	return { customType: THREAT_MODEL_STAGE_ENTRY_TYPE, content: parts.join(" · ") };
}

/** Render saved receipts as display-only transcript cards. */
export function registerThreatModelStageRenderer(pi: ExtensionAPI): void {
	pi.registerEntryRenderer<StageCardData>(THREAT_MODEL_STAGE_ENTRY_TYPE, (entry, _options, theme) => {
		const raw = entry.data?.content;
		const content =
			typeof raw === "string"
				? stripVTControlCharacters(raw).replace(terminalUnsafeChars, " ")
				: "Stage receipt unavailable";
		const box = new Box(1, 1, (text) => theme.bg("customMessageBg", text));
		box.addChild(new Text(`${theme.fg("accent", "Threat model")} · ${content}`, 0, 0));
		return box;
	});
}
