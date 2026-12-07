import type { ThreatModelWorkspace } from "../../threat-model/workspace.ts";

const stageFailureMessages = {
	TM_STAGE_TRUNCATED: "The provider response was incomplete. Try a smaller draft or a different direct model.",
	TM_STAGE_SCHEMA_INVALID:
		"The draft did not match the stage tool schema. Try a smaller draft or a different direct model.",
	TM_STAGE_REF_INVALID: "The draft did not preserve scope or valid evidence and record references.",
	TM_STAGE_BUDGET_EXHAUSTED:
		"Could not get a valid draft within the stage limits. Try a smaller scope or a different direct model.",
	TM_STAGE_ROUND_LIMIT:
		"The stage reached its request limit for one run; the drafts so far were saved. Run /threat-model and choose Resume generation to draft the next bounded round, or run /threat-model drill <scope-id> to review a smaller scope.",
	TM_STAGE_IDLE_TIMEOUT: "The provider stopped responding during a stage turn. Retry or select another direct model.",
	TM_STAGE_WALL_TIMEOUT: "The stage reached its time limit. Try a smaller scope.",
	TM_STAGE_CANCELLED: "Threat model generation was cancelled.",
	TM_STAGE_REFUSED: "The model declined the modeling request. No draft from this pass was saved.",
	TM_STAGE_NO_TOOL_CALL: "The provider did not submit a tool call after being prompted to do so.",
	TM_STAGE_TOOL_DENIED: "The provider did not use only the permitted stage tools.",
	TM_STAGE_UNSAFE_CONTENT: "The draft included a credential or other unsafe content.",
	TM_STAGE_MODEL_REQUIRED: "Select a Pi chat model before generation.",
	TM_STAGE_DIRECT_MODEL_REQUIRED: "Select a direct Pi chat model for threat modeling.",
	TM_STAGE_FAILED: "Threat model generation failed. Saved checkpoints were retained.",
	TM_PROVIDER_AUTH:
		"The selected Pi provider could not authenticate. Sign in with /login or check the provider credentials, then retry.",
	TM_PROVIDER_ERROR:
		"The selected Pi provider could not complete the request. Check its configuration or select another direct Pi chat model and retry.",
} as const;

export type StageFailureCode = keyof typeof stageFailureMessages;

export class StageFailure extends Error {
	readonly code: StageFailureCode;
	/** Drafts a bounded round validated before its request limit; saving them lets the next resume continue. */
	readonly partial?: ThreatModelWorkspace;

	constructor(code: StageFailureCode, partial?: ThreatModelWorkspace) {
		super(`${code}: ${stageFailureMessages[code]}`);
		this.name = "StageFailure";
		this.code = code;
		this.partial = partial;
	}
}

/** The failure to report: cancellation, then the wall limit, then the first stage failure among the errors. */
export function reportedFailure(
	signal: AbortSignal,
	wall: AbortSignal | undefined,
	...errors: unknown[]
): StageFailure {
	if (signal.aborted) return new StageFailure("TM_STAGE_CANCELLED");
	if (wall?.aborted) return new StageFailure("TM_STAGE_WALL_TIMEOUT");
	return errors.find((error) => error instanceof StageFailure) ?? new StageFailure("TM_STAGE_FAILED");
}
