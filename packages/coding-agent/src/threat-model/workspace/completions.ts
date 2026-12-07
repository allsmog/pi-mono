import type { StageCompletion, StageId, ThreatModelWorkspace } from "../workspace.ts";

export type SurveyStage = "S1" | "S2";

/**
 * Append a stage completion receipt. S1 and S2 receipts carry the survey fingerprint they were drafted against;
 * drafted stages name the models that served them.
 */
export function recordStageCompletion(
	workspace: ThreatModelWorkspace,
	receipt: Omit<StageCompletion, "completedAt">,
	completedAt = new Date().toISOString(),
): ThreatModelWorkspace {
	return { ...workspace, completions: [...workspace.completions, { ...receipt, completedAt }] };
}

/** Return the stages a scope has completed at least once. */
export function completedStagesForScope(workspace: ThreatModelWorkspace, scopeId: string): ReadonlySet<StageId> {
	const completed = new Set<StageId>();
	for (const completion of workspace.completions) if (completion.scopeId === scopeId) completed.add(completion.stage);
	return completed;
}

/** Return each scope's latest recorded S1/S2 survey fingerprints. */
export function recordedSurveyFingerprints(
	workspace: ThreatModelWorkspace,
): Map<string, Partial<Record<SurveyStage, string>>> {
	const fingerprints = new Map<string, Partial<Record<SurveyStage, string>>>();
	for (const { scopeId, stage, inputsHash } of workspace.completions) {
		if ((stage !== "S1" && stage !== "S2") || inputsHash === undefined) continue;
		fingerprints.set(scopeId, { ...fingerprints.get(scopeId), [stage]: inputsHash });
	}
	return fingerprints;
}
