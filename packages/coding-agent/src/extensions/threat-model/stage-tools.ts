import { isDeepStrictEqual } from "node:util";
import type { Api, Model } from "@earendil-works/pi-ai";
import type { ExtensionContext } from "../../core/extensions/types.ts";
import { isVirtualModel } from "../../core/virtual-models.ts";
import type { Evidence } from "../../threat-model/architecture.ts";
import type { ManifestScan } from "../../threat-model/scope/manifest-scanner.ts";
import { getScopeContext } from "../../threat-model/workspace/hierarchy.ts";
import {
	mergeWorkspaceRegeneration,
	type WorkspaceRegenerationPatch,
} from "../../threat-model/workspace/live-editor.ts";
import type { ServedModel, ThreatModelWorkspace } from "../../threat-model/workspace.ts";
import { controlEvidence } from "./control-evidence.ts";
import { recordIds, summarizeDraft } from "./draft-validation.ts";
import { compareIds, type DraftPass, type GeneratedStage, type PromptBatch, pairedStages } from "./prompts.ts";
import { reportedFailure, StageFailure, type StageFailureCode } from "./stage-failure.ts";
import {
	type DraftContext,
	type DraftOutcome,
	resolveStageAuth,
	runDraft,
	stageCacheApis,
	stageWallMs,
	terminalProgress,
} from "./stage-request.ts";

export type DraftSummary =
	| { stage: "S1"; scopes: number; objectives: number }
	| { stage: "S2"; zones: number; flows: number; boundaries: number }
	| { stage: "S3"; scenarios: number }
	| { stage: "S4"; controls: number; unknowns: number }
	| { stage: "S5"; impacts: number }
	| { stage: "S6"; now: number; next: number; later: number; unranked: number };

export type ReadRejection = "outside-scope" | "invalid-range" | "read-limit" | "unreadable-file";

export type ReadSummary =
	| { kind: "source-range"; file: string | undefined; line: number; endLine: number; clamped?: true }
	| { kind: "read-rejected"; reason: ReadRejection };

export type ToolSummary =
	| { kind: "file-page"; count: number; offset: number; truncated: boolean }
	| ReadSummary
	| { kind: "read-batch" }
	| { kind: "draft-validated"; counts: DraftSummary; pairedCounts?: DraftSummary }
	| { kind: "draft-rejected" }
	| { kind: "invalid-request" };

export interface StageMetrics {
	turns: number;
	toolCalls: number;
	retries: number;
	cacheRequested: "none" | "short";
	usage?: {
		source: "faux" | "provider";
		turns: number;
		totalTokens: number;
		cacheRead?: number;
		cacheWrite?: number;
	};
}

export type StageProgressEvent =
	| { kind: "stage-metrics"; stage: GeneratedStage; metrics: StageMetrics }
	| { kind: "stage-start"; stage: GeneratedStage; scopeId: string; round: number; maxRounds: number }
	| { kind: "text-delta"; stage: GeneratedStage; delta: string }
	/** toolCallId is a host-assigned display correlation, never the provider's call ID. */
	| { kind: "tool-call"; stage: GeneratedStage; name: StageTool; toolCallId: string }
	| {
			kind: "tool-result";
			stage: GeneratedStage;
			name: StageTool;
			toolCallId: string;
			ok: boolean;
			summary: ToolSummary;
	  }
	| {
			kind: "stage-complete";
			stage: GeneratedStage;
			scopeId: string;
			filesRead: number;
			summary: string;
			counts?: DraftSummary;
			pairedCounts?: DraftSummary;
			/** Rows still uncovered after their second request; they remain open for review. */
			uncovered?: number;
	  }
	| { kind: "stage-error"; stage: GeneratedStage; scopeId: string; reason: StageFailureCode };

export interface DraftStageOptions {
	workspace: ThreatModelWorkspace;
	/** Only current graph anchors appear in the stage inventory; saved references still resolve against the workspace. */
	surveyGraph?: ThreatModelWorkspace["flowGraph"];
	stage: GeneratedStage;
	scopeId: string;
	root: string;
	/** Host inventory from the current scan, independently of any model record. */
	inventory: ReadonlyMap<string, string>;
	targetIds?: readonly string[];
	signal: AbortSignal;
	/** Transient activity: public text and host summaries, never raw tool args, replies, records or reasoning. */
	onProgress?: (event: StageProgressEvent) => void;
}

export type StageTool = "tm_list_files" | "tm_read_slice" | "tm_commit_stage";

/** Each stage has a fresh provider context. No stage messages enter the Pi agent, session, or hook pipeline. */
export async function draftThreatModelStage(
	options: DraftStageOptions,
	ctx: Pick<ExtensionContext, "model" | "modelRegistry">,
): Promise<Omit<PairedDraft, "second">> {
	const { first, models } = await draftScope(options, ctx, draftSteps[options.stage]);
	return { first, models };
}

export function supportsPairedDrafts(model: Model<Api> | undefined): boolean {
	return (
		!!model &&
		!isVirtualModel(model) &&
		(stageCacheApis.has(model.api) || (model.api === "faux" && model.provider === "faux"))
	);
}

type DraftPassOptions = Omit<DraftStageOptions, "stage" | "targetIds"> & { pass: DraftPass; manifests: ManifestScan };

/** The drafted workspaces and each distinct model whose responses drafted them. */
type PairedDraft = { first: ThreatModelWorkspace; second: ThreatModelWorkspace; models: ServedModel[] };

/** Draft a paired pass. A1 then classifies its unknown controls from verified source snippets in a bounded round. */
export async function draftThreatModelPass(options: DraftPassOptions, ctx: DraftContext): Promise<PairedDraft> {
	const stage = pairedStages[options.pass][0];
	return draftScope({ ...options, stage }, ctx, draftSteps[options.pass], options.manifests);
}

const coverageCollections = {
	S3: "scenarios",
	S4: "controlObservations",
	S5: "impactAssessments",
	S6: "mitigationPriorities",
} as const;

type CoverageStage = keyof typeof coverageCollections;

type CoverageRecord = ThreatModelWorkspace["records"][(typeof coverageCollections)[CoverageStage]][number];

/** Stages whose records each belong to one scenario. */
type ScenarioStage = Exclude<CoverageStage, "S3">;

/**
 * One drafting step as data. A whole step sends one request for the scope. A coverage step deals the rows it must
 * cover into bounded batches until each row is covered or has been requested twice; a row still uncovered then is
 * reported, never counted as covered. Coverage is read from the records, so a later run resumes where one stopped.
 */
type DraftStep =
	| { kind: "whole"; stage: GeneratedStage; pass?: "D1" }
	| {
			kind: "coverage";
			stage: CoverageStage;
			/** A pass also carries its paired stage's records in the same commit. */
			pass?: "A1" | "A2";
			/** Every scoped flow must be shown once (A1 drafts concerns from flows). */
			flows?: true;
			/**
			 * When a scenario is covered: once a request showed it, once the model returned a control for it (the
			 * control-evidence step), or once it has a record in each listed stage.
			 */
			scenarios: { when: "shown" } | { when: "returned" } | { when: "recorded"; stages: readonly ScenarioStage[] };
			rowsPerBatch: number;
			/** Open rows up to this count go in one request: the prompt shows that many, so no second batch is needed. */
			soloRows: number;
			/** Hard request bound for one invocation. */
			maxRequests: number;
			/** At the bound: stop for a resume that drafts the next round, or leave the remaining rows unknown. */
			atLimit: "resume" | "leave-unknown";
	  };

// Match the prompt row limits. Each invocation of a coverage step is bounded; a larger scope resumes in later runs.
const coverageRowsPerBatch = 10;
const coverageBatchesPerWave = 4;
const maxCoverageRequests = 16;
const coverage = {
	rowsPerBatch: coverageRowsPerBatch,
	soloRows: coverageRowsPerBatch,
	maxRequests: maxCoverageRequests,
	atLimit: "resume",
} as const;

// Architecture prompts show 12 rows, so a scope one or two rows past the batch size still takes one request.
const architectureCoverage = { ...coverage, soloRows: 12 } as const;
const draftSteps = {
	S1: { kind: "whole", stage: "S1" },
	S2: { kind: "whole", stage: "S2" },
	D1: { kind: "whole", stage: "S1", pass: "D1" },
	S3: { kind: "coverage", stage: "S3", scenarios: { when: "shown" }, ...architectureCoverage },
	S4: { kind: "coverage", stage: "S4", scenarios: { when: "recorded", stages: ["S4"] }, ...coverage },
	S5: { kind: "coverage", stage: "S5", scenarios: { when: "recorded", stages: ["S5"] }, ...coverage },
	S6: { kind: "coverage", stage: "S6", scenarios: { when: "recorded", stages: ["S6"] }, ...coverage },
	A1: {
		kind: "coverage",
		stage: "S3",
		pass: "A1",
		flows: true,
		scenarios: { when: "recorded", stages: ["S4"] },
		...architectureCoverage,
	},
	A2: {
		kind: "coverage",
		stage: "S5",
		pass: "A2",
		scenarios: { when: "recorded", stages: ["S5", "S6"] },
		...coverage,
	},
} as const satisfies Record<GeneratedStage | DraftPass, DraftStep>;

// Snippets make each request larger, so batches are smaller; at most 4 requests (24 scenarios) per A1 run.
const controlStep: DraftStep = {
	kind: "coverage",
	stage: "S4",
	scenarios: { when: "returned" },
	rowsPerBatch: 6,
	soloRows: 6,
	maxRequests: 4,
	atLimit: "leave-unknown",
};

/**
 * The one drafting pipeline for every stage and pass. Each batch keeps the per-request round, call, token, and wall
 * limits; each wave of at most four parallel batches has its own wall limit; each step stops at its request bound.
 */
async function draftScope(
	options: DraftStageOptions,
	ctx: DraftContext,
	step: DraftStep,
	manifests?: ManifestScan,
): Promise<PairedDraft> {
	const { signal, stage, scopeId } = options;
	const failed = new AbortController();
	const live = AbortSignal.any([signal, failed.signal]);
	const metrics: StageMetrics = { turns: 0, toolCalls: 0, retries: 0, cacheRequested: "none" };
	const draft = { first: options.workspace, second: options.workspace };
	const served = new Map<string, ServedModel>();
	let deadline: AbortSignal | undefined;
	let sharedAuth: ReturnType<typeof resolveStageAuth> | undefined;
	let visibleScope = "";
	let failure: unknown;
	let requests = 0;
	let filesRead = 0;
	let uncovered = 0;
	const emit = terminalProgress(options.onProgress);

	const runBatch = async (
		round: DraftStep,
		batch: PromptBatch | undefined,
		number: number,
		waveSignal: AbortSignal,
		snippetIds?: ReadonlyMap<string, readonly string[]>,
	): Promise<DraftOutcome> => {
		// Only the sole request of a run streams its commentary and tool activity; parallel output would interleave.
		const exclusive = requests === 1;
		try {
			return await runDraft(
				{
					...options,
					// The control-evidence step drafts S4 records within the A1 pass; progress stays on the pass's stage.
					stage: round.stage,
					workspace: draft.second,
					signal: waveSignal,
					onProgress(event) {
						if (event.kind === "stage-start" || event.kind === "stage-error") {
							visibleScope = event.scopeId;
							if (event.kind === "stage-start" && !waveSignal.aborted)
								emit(exclusive ? { ...event, stage } : { ...event, stage, round: number, maxRounds: requests });
						} else if (event.kind !== "stage-complete" && exclusive) emit({ ...event, stage });
					},
				},
				ctx,
				{
					pass: round.pass,
					manifests,
					batch,
					snippetIds,
					metrics,
					served,
					auth(model) {
						sharedAuth ??= resolveStageAuth(ctx, model, waveSignal);
						return sharedAuth;
					},
				},
			);
		} catch (error) {
			failure ??= error;
			failed.abort();
			throw error;
		}
	};

	const draftRound = async (round: DraftStep, snippetIds?: ReadonlyMap<string, readonly string[]>) => {
		const plan = round.kind === "coverage" && !options.targetIds?.length ? round : undefined;
		const units = coverageUnits(options, draft.second, plan, snippetIds);
		let spent = 0;
		for (let wave = 0; ; wave++) {
			const open = units.pending(draft.second);
			const remaining = open.flows.length + open.scenarios.length;
			if (wave > 0 && !remaining) break;
			if (plan && spent === plan.maxRequests) {
				if (plan.atLimit === "resume") throw new StageFailure("TM_STAGE_ROUND_LIMIT", draft.second);
				break;
			}
			const batches = plan && remaining ? planWave(open, plan, plan.maxRequests - spent) : [undefined];
			for (const batch of batches) units.attempt(batch);
			const offset = requests;
			spent += batches.length;
			requests += batches.length;
			const waveDeadline = AbortSignal.timeout(stageWallMs);
			deadline = waveDeadline;
			const waveSignal = AbortSignal.any([live, waveDeadline]);
			const base = draft.second;
			const settled = await Promise.allSettled(
				batches.map((batch, index) =>
					runBatch(round, batch, offset + index + 1, waveSignal, batch?.scenarioIds && snippetIds),
				),
			);
			waveSignal.throwIfAborted();
			const outcomes: DraftOutcome[] = [];
			for (const result of settled) {
				if (result.status === "rejected") throw failure ?? result.reason;
				outcomes.push(result.value);
			}
			mergeWave(draft, round, scopeId, base, outcomes);
			for (const outcome of outcomes) {
				units.record(outcome);
				filesRead += outcome.filesRead;
			}
		}
		uncovered += units.uncovered(draft.second);
	};

	try {
		await draftRound(step);
		if (step.pass === "A1" && !options.targetIds?.length) {
			live.throwIfAborted();
			const snippetIds = await controlEvidence(options, draft.second, live);
			if (snippetIds.size) await draftRound(controlStep, snippetIds);
		}
		emit({ kind: "stage-metrics", stage, metrics });
		live.throwIfAborted();
		const counts = draftCounts(options.workspace, draft.first, step.stage);
		const pairedCounts = step.pass && draftCounts(options.workspace, draft.second, pairedStages[step.pass][1]);
		const missed = uncovered ? `; ${uncovered} rows not covered by the model` : "";
		emit({
			kind: "stage-complete",
			stage,
			scopeId: visibleScope,
			filesRead,
			summary:
				requests === 1
					? `Draft validated; ${filesRead} source files read${missed}.`
					: `Drafts validated in ${requests} batches; ${filesRead} source files read${missed}.`,
			counts,
			...(pairedCounts && { pairedCounts }),
			...(uncovered && { uncovered }),
		});
		return { ...draft, models: [...served.values()] };
	} catch (error) {
		const reason = reportedFailure(signal, deadline, error, failure);
		emit({ kind: "stage-metrics", stage, metrics });
		emit({ kind: "stage-error", stage, scopeId: visibleScope, reason: reason.code });
		throw reason;
	}
}

/**
 * Track which rows a round must cover and how often each was requested. Flows and "shown"/"returned" scenarios are
 * fixed when the round starts; scenarios that need records are re-read after each wave, so new ones join.
 */
function coverageUnits(
	options: DraftStageOptions,
	start: ThreatModelWorkspace,
	plan: Extract<DraftStep, { kind: "coverage" }> | undefined,
	snippetIds: ReadonlyMap<string, readonly string[]> | undefined,
) {
	const { scopeId } = options;
	const flows = plan?.flows ? rankedFlows(options, start) : [];
	const scopedScenarios = (workspace: ThreatModelWorkspace) =>
		workspace.records.scenarios
			.filter((row) => row.scopeId === scopeId)
			.map(({ id }) => id)
			.sort();
	const when = plan?.scenarios.when;
	const fixed =
		when === "shown" ? scopedScenarios(start) : when === "returned" ? [...(snippetIds?.keys() ?? [])] : undefined;
	const attempts = new Map<string, number>();
	const covered = new Set<string>();
	// Redaction alters these IDs in every prompt; another request cannot show them.
	const withheld = new Set<string>();
	const required = plan?.scenarios.when === "recorded" ? plan.scenarios.stages : [];
	const isCovered = (workspace: ThreatModelWorkspace, kind: "flow" | "scenario", id: string) =>
		covered.has(`${kind} ${id}`) ||
		(kind === "scenario" &&
			required.length > 0 &&
			required.every((stage) => {
				const rows: readonly { scenarioId: string }[] = workspace.records[coverageCollections[stage]];
				return rows.some(({ scenarioId }) => scenarioId === id);
			}));
	const scenarios = (workspace: ThreatModelWorkspace) => (plan ? (fixed ?? scopedScenarios(workspace)) : []);
	const open = (workspace: ThreatModelWorkspace, kind: "flow" | "scenario", ids: readonly string[]) =>
		ids.filter((id) => !isCovered(workspace, kind, id) && !(kind === "scenario" && withheld.has(id)));
	return {
		pending: (workspace: ThreatModelWorkspace) => ({
			flows: open(workspace, "flow", flows).filter((id) => (attempts.get(`flow ${id}`) ?? 0) < 2),
			scenarios: open(workspace, "scenario", scenarios(workspace)).filter(
				(id) => (attempts.get(`scenario ${id}`) ?? 0) < 2,
			),
		}),
		attempt(batch: PromptBatch | undefined) {
			for (const id of batch?.flowIds ?? []) attempts.set(`flow ${id}`, (attempts.get(`flow ${id}`) ?? 0) + 1);
			for (const id of batch?.scenarioIds ?? [])
				attempts.set(`scenario ${id}`, (attempts.get(`scenario ${id}`) ?? 0) + 1);
		},
		record({ shown, returned }: DraftOutcome) {
			for (const id of shown.flowIds) covered.add(`flow ${id}`);
			if (when === "shown") for (const id of shown.scenarioIds) covered.add(`scenario ${id}`);
			if (when === "returned") for (const id of returned) covered.add(`scenario ${id}`);
			for (const id of shown.withheldScenarioIds) withheld.add(id);
		},
		uncovered: (workspace: ThreatModelWorkspace) =>
			open(workspace, "flow", flows).length +
			scenarios(workspace).filter((id) => !isCovered(workspace, "scenario", id)).length,
	};
}

/** Scoped flows, critical first: trust-boundary crossings, unknown or unverified posture, then no source evidence. */
function rankedFlows({ surveyGraph, scopeId }: DraftStageOptions, workspace: ThreatModelWorkspace): string[] {
	const { scenarios, controlObservations, evidence } = workspace.records;
	const scopedScenarios = scenarios.filter((row) => row.scopeId === scopeId);
	const { dataFlows: scopedFlows } = getScopeContext(
		surveyGraph ? { ...workspace, flowGraph: surveyGraph } : workspace,
		scopeId,
	);
	const controlsByScenario = Map.groupBy(controlObservations, ({ scenarioId }) => scenarioId);
	const scenariosByFlow = Map.groupBy(
		scopedScenarios.flatMap((scenario) => scenario.dataFlowIds.map((flowId) => ({ flowId, scenario }))),
		({ flowId }) => flowId,
	);
	const sourceEvidenceIds = new Set(
		evidence.filter(({ provenance }) => provenance.kind === "source").map(({ id }) => id),
	);
	const isUnverifiedFlow = (flowId: string): boolean => {
		const linked = scenariosByFlow.get(flowId);
		if (!linked?.length) return true;
		return linked.some(({ scenario }) => {
			const observations = controlsByScenario.get(scenario.id);
			return !observations?.length || observations.some(({ state }) => state === "unknown");
		});
	};
	return [...scopedFlows]
		.sort((a, b) => {
			const boundaryDelta = Number(b.sourceZoneId !== b.targetZoneId) - Number(a.sourceZoneId !== a.targetZoneId);
			if (boundaryDelta !== 0) return boundaryDelta;
			const postureDelta = Number(isUnverifiedFlow(b.id)) - Number(isUnverifiedFlow(a.id));
			if (postureDelta !== 0) return postureDelta;
			const sourceDelta =
				Number(!b.evidenceIds.some((id) => sourceEvidenceIds.has(id))) -
				Number(!a.evidenceIds.some((id) => sourceEvidenceIds.has(id)));
			if (sourceDelta !== 0) return sourceDelta;
			return compareIds(a.id, b.id);
		})
		.map(({ id }) => id);
}

/** Deal the open rows round-robin into at most four batches, independent of stored order and completion timing. */
function planWave(
	open: { flows: readonly string[]; scenarios: readonly string[] },
	{ flows, rowsPerBatch, soloRows }: Extract<DraftStep, { kind: "coverage" }>,
	slots: number,
): PromptBatch[] {
	const rows = Math.max(open.flows.length, open.scenarios.length);
	const perBatch = rows <= soloRows ? soloRows : rowsPerBatch;
	const count = Math.min(coverageBatchesPerWave, slots, Math.ceil(rows / perBatch));
	const batches = Array.from({ length: count }, () => ({
		...(flows && { flowIds: new Set<string>() }),
		scenarioIds: new Set<string>(),
	}));
	const limit = count * perBatch;
	for (const [index, id] of open.flows.slice(0, limit).entries()) batches[index % count].flowIds?.add(id);
	for (const [index, id] of open.scenarios.slice(0, limit).entries()) batches[index % count].scenarioIds.add(id);
	return batches;
}

/**
 * Fold one wave into the drafts. A lone request against the current drafts is adopted as is. Parallel requests
 * merge their changes in plan order; the first stage's checkpoint never receives the second stage's records.
 */
function mergeWave(
	draft: { first: ThreatModelWorkspace; second: ThreatModelWorkspace },
	round: DraftStep,
	scopeId: string,
	base: ThreatModelWorkspace,
	outcomes: readonly DraftOutcome[],
): void {
	const paired = round.pass && pairedStages[round.pass][1];
	const [outcome] = outcomes;
	if (outcomes.length === 1 && (!paired || draft.first === draft.second)) {
		if (paired || draft.first === draft.second) draft.first = outcome.first;
		draft.second = outcome.second ?? outcome.first;
		return;
	}
	// Only coverage steps plan several batches, so their stages always have coverage collections.
	const stages = [round.stage, ...(paired ? [paired] : [])] as CoverageStage[];
	const contribution = coverageContributions(base, stages, outcomes);
	const [firstPatch, secondPatch] = stages.map((stage, index) =>
		coveragePatch(stage, scopeId, contribution.rows[index], index === 0 ? contribution.evidence : []),
	);
	try {
		if (secondPatch) {
			draft.first = mergeWorkspaceRegeneration(draft.first, firstPatch);
			draft.second = mergeWorkspaceRegeneration(mergeWorkspaceRegeneration(draft.second, firstPatch), secondPatch);
		} else {
			const next = mergeWorkspaceRegeneration(draft.second, firstPatch);
			if (draft.first === draft.second) draft.first = next;
			draft.second = next;
		}
	} catch {
		throw new StageFailure("TM_STAGE_REF_INVALID");
	}
}

function stageRecords(workspace: ThreatModelWorkspace, stage: CoverageStage): readonly CoverageRecord[] {
	return workspace.records[coverageCollections[stage]];
}

function coveragePatch(
	stage: CoverageStage,
	scopeId: string,
	rows: CoverageRecord[],
	evidence: Evidence[] = [],
): WorkspaceRegenerationPatch {
	// The rows were read from this stage's collection, which TypeScript cannot correlate through the stage union.
	return { stage, scopeId, records: { [coverageCollections[stage]]: rows, evidence } } as WorkspaceRegenerationPatch;
}

/** Count the records of a stage that a run added or changed, however many requests it took. */
function draftCounts(before: ThreatModelWorkspace, after: ThreatModelWorkspace, stage: GeneratedStage): DraftSummary {
	const changed = <T extends { id: string }>(prior: readonly T[], next: readonly T[]) => {
		const old = new Map(prior.map((row) => [row.id, row]));
		return next.filter((row) => !isDeepStrictEqual(row, old.get(row.id)));
	};
	const [a, b] = [before.records, after.records];
	return summarizeDraft(stage, {
		objectives: changed(a.objectives, b.objectives),
		scopes: changed(a.scopes, b.scopes),
		trustZones: changed(a.trustZones, b.trustZones),
		dataFlows: changed(a.dataFlows, b.dataFlows),
		scenarios: changed(a.scenarios, b.scenarios),
		controlObservations: changed(a.controlObservations, b.controlObservations),
		impactAssessments: changed(a.impactAssessments, b.impactAssessments),
		mitigationPriorities: changed(a.mitigationPriorities, b.mitigationPriorities),
	});
}

/** Rewrite a record's own ID and reference fields through a per-batch rename map. */
function renameReferences(row: CoverageRecord, renames: ReadonlyMap<string, string>): CoverageRecord {
	const renamed = structuredClone(row);
	for (const [field, value] of Object.entries(renamed)) {
		if (field !== "id" && !/Ids?$/.test(field)) continue;
		if (typeof value === "string") Reflect.set(renamed, field, renames.get(value) ?? value);
		else if (Array.isArray(value))
			Reflect.set(
				renamed,
				field,
				value.map((id: string) => renames.get(id) ?? id),
			);
	}
	return renamed;
}

function uniqueRecordId(id: string, reserved: ReadonlySet<string>): string {
	// reserved is finite, so one of the first reserved.size + 1 candidates is free.
	for (let index = 2; index <= reserved.size + 2; index++) {
		const suffix = `-${index}`;
		const candidate = `${id.slice(0, 220 - suffix.length)}${suffix}`;
		if (!reserved.has(candidate)) return candidate;
	}
	throw new StageFailure("TM_STAGE_REF_INVALID");
}

/**
 * Collect each batch's changes against the shared wave base, in plan order. Parallel batches cannot see each other's
 * new records, so two batches may mint one ID for different records. The later batch's record gets the next free
 * deterministic suffix, and that batch's own references follow it. Revisions of one saved record never merge silently.
 */
function coverageContributions(
	base: ThreatModelWorkspace,
	stages: readonly CoverageStage[],
	outcomes: readonly DraftOutcome[],
): { rows: CoverageRecord[][]; evidence: Evidence[] } {
	const reserved = new Set([
		...recordIds(base),
		...outcomes.flatMap(({ first, second }) => recordIds(second ?? first)),
	]);
	const added = stages.map(() => new Map<string, CoverageRecord>());
	const evidence = new Map<string, Evidence>();
	const priorEvidence = new Map(base.records.evidence.map((item) => [item.id, item]));
	for (const outcome of outcomes) {
		const renames = new Map<string, string>();
		for (const [index, stage] of stages.entries()) {
			const draft = index === 0 ? outcome.first : (outcome.second ?? outcome.first);
			const prior = new Map(stageRecords(base, stage).map((row) => [row.id, row]));
			for (const proposed of stageRecords(draft, stage)) {
				if (isDeepStrictEqual(proposed, prior.get(proposed.id))) continue;
				let row = renameReferences(proposed, renames);
				const other = added[index].get(row.id);
				if (other && !isDeepStrictEqual(other, row)) {
					if (prior.has(row.id)) throw new StageFailure("TM_STAGE_REF_INVALID");
					const id = uniqueRecordId(row.id, reserved);
					reserved.add(id);
					renames.set(row.id, id);
					row = renameReferences(row, renames);
				}
				if (!added[index].has(row.id)) added[index].set(row.id, row);
			}
		}
		for (const item of (outcome.second ?? outcome.first).records.evidence) {
			if (isDeepStrictEqual(item, priorEvidence.get(item.id))) continue;
			const other = evidence.get(item.id);
			if (other && !isDeepStrictEqual(other, item)) throw new StageFailure("TM_STAGE_REF_INVALID");
			evidence.set(item.id, item);
		}
	}
	return { rows: added.map((rows) => [...rows.values()]), evidence: [...evidence.values()] };
}
