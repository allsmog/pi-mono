import { readBoundedWorkspaceSource } from "../../threat-model/security/tool-guard.ts";
import { verifyEvidence } from "../../threat-model/verify/evidence-verifier.ts";
import type { ThreatModelWorkspace } from "../../threat-model/workspace.ts";
import { maxSnippetBytes, type PromptBatch, type ScenarioSnippets } from "./prompts.ts";
import { abortable } from "./provider-stream.ts";
import { scopeFiles } from "./source-discovery.ts";
import type { DraftStageOptions } from "./stage-tools.ts";

/**
 * Scenarios with an unknown control and cited source evidence that the evidence verifier confirms, each with at
 * most three evidence IDs. Candidates come from the scenario, its controls, and its linked flows and objectives.
 */
export async function controlEvidence(
	options: DraftStageOptions,
	workspace: ThreatModelWorkspace,
	signal: AbortSignal,
): Promise<Map<string, string[]>> {
	const { records } = workspace;
	const { allowed } = scopeFiles({ ...options, workspace });
	const sources = new Map(
		records.evidence.flatMap((item) =>
			item.provenance.kind === "source" && allowed.has(item.provenance.file) ? [[item.id, item]] : [],
		),
	);
	const flows = new Map(records.dataFlows.map((row) => [row.id, row]));
	const objectives = new Map(records.objectives.map((row) => [row.id, row]));
	const controls = Map.groupBy(records.controlObservations, ({ scenarioId }) => scenarioId);
	const candidates = new Map<string, string[]>();
	for (const scenario of records.scenarios) {
		const observed = controls.get(scenario.id) ?? [];
		if (scenario.scopeId !== options.scopeId || !observed.some(({ state }) => state === "unknown")) continue;
		const cited = new Set([
			...scenario.evidenceIds,
			...observed.flatMap(({ evidenceIds }) => evidenceIds),
			...scenario.dataFlowIds.flatMap((id) => flows.get(id)?.evidenceIds ?? []),
			...scenario.objectiveIds.flatMap((id) => objectives.get(id)?.evidenceIds ?? []),
		]);
		const ids = [...cited].filter((id) => sources.has(id));
		if (ids.length) candidates.set(scenario.id, ids);
	}
	const unique = [...new Set([...candidates.values()].flat())];
	const verified = await verifyEvidence(
		unique.map((id) => sources.get(id)),
		{ root: options.root, graph: options.surveyGraph ?? workspace.flowGraph, signal },
	);
	const confirmed = new Set(verified.flatMap(({ id, status }) => (id && status === "verified-source" ? [id] : [])));
	const result = new Map<string, string[]>();
	for (const [scenarioId, ids] of candidates) {
		const kept = ids.filter((id) => confirmed.has(id)).slice(0, 3);
		if (kept.length) result.set(scenarioId, kept);
	}
	return result;
}

const maxSnippetLines = 40;

/** Read the verified evidence ranges of a batch's scenarios; a changed, long, or unreadable range yields no snippet. */
export async function readSnippets(
	signal: AbortSignal,
	root: string,
	workspace: ThreatModelWorkspace,
	snippetIds: ReadonlyMap<string, readonly string[]>,
	batch: PromptBatch | undefined,
	allowed: ReadonlySet<string>,
): Promise<ScenarioSnippets> {
	const evidence = new Map(workspace.records.evidence.map((item) => [item.id, item]));
	const sources = new Map<string, Awaited<ReturnType<typeof readBoundedWorkspaceSource>>>();
	const snippets = new Map<string, Map<string, string>>();
	for (const scenarioId of batch?.scenarioIds ?? []) {
		const texts = new Map<string, string>();
		for (const id of snippetIds.get(scenarioId) ?? []) {
			const provenance = evidence.get(id)?.provenance;
			if (provenance?.kind !== "source" || !allowed.has(provenance.file)) continue;
			const { file, line, endLine = line, sha256 } = provenance;
			let source = sources.get(file);
			if (!source) {
				source = await abortable(signal, () => readBoundedWorkspaceSource(root, file));
				sources.set(file, source);
			}
			if (!source.ok || (sha256 !== undefined && sha256 !== source.sha256)) continue;
			if (endLine > source.lines.length || endLine - line + 1 > maxSnippetLines) continue;
			const text = source.lines.slice(line - 1, endLine).join("\n");
			if (Buffer.byteLength(text) <= maxSnippetBytes) texts.set(id, text);
		}
		snippets.set(scenarioId, texts);
	}
	return snippets;
}
