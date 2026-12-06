import { randomBytes } from "node:crypto";
import { addAbortListener } from "node:events";
import { isDeepStrictEqual } from "node:util";
import type {
	Api,
	AssistantMessage,
	AssistantMessageEventStream,
	Message,
	Model,
	Tool,
	ToolCall,
} from "@earendil-works/pi-ai";
import {
	BusinessObjectiveSchema,
	buildRepoMap,
	type ControlObservation,
	ControlObservationSchema,
	createSourceEvidence,
	DataFlowSchema,
	type Evidence,
	getScopeContext,
	type ImpactAssessment,
	ImpactAssessmentSchema,
	isModelingToolAllowed,
	isWorkspaceSourcePath,
	type ManifestScan,
	type MitigationPriority,
	MitigationPrioritySchema,
	mergeWorkspaceRegeneration,
	prioritizeMitigation,
	type RepoMapTier,
	readBoundedWorkspaceSource,
	ScopeSchema,
	sanitizeToolResult,
	type ThreatModelWorkspace,
	type ThreatScenario,
	ThreatScenarioSchema,
	TrustZoneSchema,
	type WorkspaceRegenerationPatch,
} from "@earendil-works/pi-threat-model";
import { type Static, Type } from "typebox";
import { Check, Errors } from "typebox/value";
import type { ExtensionContext } from "../../core/extensions/types.ts";
import { isVirtualModel } from "../../core/virtual-models.ts";
import {
	architectureShardPrompts,
	type DraftPass,
	type GeneratedStage,
	type PromptCoverage,
	pairedStages,
	passSystemPrompt,
	stageSystemPrompt,
	stageUserPrompt,
} from "./prompts.ts";

const closed = { additionalProperties: false } as const;
const maxRecords = { maxItems: 32 } as const;
const maxTotalRecords = 32;
const stageParameters = {
	S1: Type.Object(
		{
			records: Type.Object(
				{
					objectives: Type.Optional(Type.Array(BusinessObjectiveSchema, maxRecords)),
					scopes: Type.Optional(Type.Array(ScopeSchema, maxRecords)),
				},
				closed,
			),
		},
		closed,
	),
	S2: Type.Object(
		{
			records: Type.Object(
				{
					trustZones: Type.Optional(Type.Array(TrustZoneSchema, maxRecords)),
					dataFlows: Type.Optional(Type.Array(DataFlowSchema, maxRecords)),
				},
				closed,
			),
		},
		closed,
	),
	S3: Type.Object(
		{ records: Type.Object({ scenarios: Type.Optional(Type.Array(ThreatScenarioSchema, maxRecords)) }, closed) },
		closed,
	),
	S4: Type.Object(
		{
			records: Type.Object(
				{ controlObservations: Type.Optional(Type.Array(ControlObservationSchema, maxRecords)) },
				closed,
			),
		},
		closed,
	),
	S5: Type.Object(
		{
			records: Type.Object(
				{ impactAssessments: Type.Optional(Type.Array(ImpactAssessmentSchema, maxRecords)) },
				closed,
			),
		},
		closed,
	),
	S6: Type.Object(
		{
			records: Type.Object(
				{ mitigationPriorities: Type.Optional(Type.Array(MitigationPrioritySchema, maxRecords)) },
				closed,
			),
		},
		closed,
	),
};
const statusParameter = Type.Union([Type.Literal("draft"), Type.Literal("refused")]);
const passParameters = {
	D1: Type.Object(
		{ status: statusParameter, s1: Type.Optional(stageParameters.S1), s2: Type.Optional(stageParameters.S2) },
		closed,
	),
	A1: Type.Object(
		{ status: statusParameter, s3: Type.Optional(stageParameters.S3), s4: Type.Optional(stageParameters.S4) },
		closed,
	),
	A2: Type.Object(
		{ status: statusParameter, s5: Type.Optional(stageParameters.S5), s6: Type.Optional(stageParameters.S6) },
		closed,
	),
};
const listParameters = Type.Object({ offset: Type.Optional(Type.Integer({ minimum: 0, maximum: 5000 })) }, closed);
const readParameters = Type.Object(
	{
		file: Type.String({ minLength: 1, maxLength: 1024 }),
		line: Type.Integer({ minimum: 1, maximum: 1_000_000 }),
		endLine: Type.Optional(Type.Integer({ minimum: 1, maximum: 1_000_000 })),
	},
	closed,
);

const fileParameter = Type.String({ minLength: 1, maxLength: 1024 });
const queryParameter = Type.String({ minLength: 2, maxLength: 80, pattern: "^[a-zA-Z0-9_.$ /-]+$" });
const searchParameters = Type.Object(
	{ query: queryParameter, files: Type.Array(fileParameter, { minItems: 1, maxItems: 8, uniqueItems: true }) },
	closed,
);
const outlineParameters = Type.Object({ file: fileParameter }, closed);
const batchParameters = Type.Object({ ranges: Type.Array(readParameters, { minItems: 1, maxItems: 8 }) }, closed);
const dossierDiscovery: Tool[] = [
	{
		name: "tm_grep_scope",
		description: "Find literal architecture text in up to eight listed files; returns line pointers only.",
		parameters: searchParameters,
	},
	{
		name: "tm_outline",
		description: "List bounded declaration pointers in one listed file, not source bodies.",
		parameters: outlineParameters,
	},
	{
		name: "tm_read_batch",
		description:
			"Read up to eight bounded ranges from listed source files; references are issued only for delivered ranges.",
		parameters: batchParameters,
	},
	{
		name: "tm_search_symbols",
		description:
			"Find declaration names by literal substring in up to eight listed files; not a parser or a proof of absence.",
		parameters: searchParameters,
	},
];
const dossierToolNames = new Set(dossierDiscovery.map(({ name }) => name));

const filePage = 24;
const maxRounds = 10;
const maxCalls = 32;
const stageWallMs = 300_000;
const turnIdleMs = 90_000;
const maxReadBytes = 4_000;
// Keep the shared source-slice bounds; soft-clamp only the end, never the start.
const maxReadLines = 100;
const maxRawReadBytes = 16 * 1024;
const maxSuggestedPathBytes = 128;
const maxPathSuggestions = 3;
const maxDraftBytes = 64_000;
const maxReferenceRepairBytes = 220;
const maxProgressBytes = 256 * 1024;

export type DraftSummary =
	| { stage: "S1"; scopes: number; objectives: number }
	| { stage: "S2"; zones: number; flows: number; boundaries: number }
	| { stage: "S3"; scenarios: number }
	| { stage: "S4"; controls: number; unknowns: number }
	| { stage: "S5"; impacts: number }
	| { stage: "S6"; now: number; next: number; later: number; unranked: number };

export type ReadRejection = "outside-scope" | "invalid-range" | "read-limit" | "unreadable-file";
type ReadSummary =
	| { kind: "source-range"; file: string | undefined; line: number; endLine: number; clamped?: true }
	| { kind: "read-rejected"; reason: ReadRejection };

type ToolSummary =
	| { kind: "file-page"; count: number; offset: number; truncated: boolean }
	| ReadSummary
	| { kind: "read-batch" }
	| { kind: "draft-validated"; counts: DraftSummary; pairedCounts?: DraftSummary }
	| { kind: "draft-rejected" }
	| { kind: "invalid-request" };

interface StageMetrics {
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

const stageFailureMessages = {
	TM_STAGE_TRUNCATED: "The provider response was incomplete. Try a smaller draft or a different direct model.",
	TM_STAGE_SCHEMA_INVALID:
		"The draft did not match the stage tool schema. Try a smaller draft or a different direct model.",
	TM_STAGE_REF_INVALID: "The draft did not preserve scope or valid evidence and record references.",
	TM_STAGE_BUDGET_EXHAUSTED:
		"Could not get a valid draft within the stage limits. Try a smaller scope or a different direct model.",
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

	constructor(code: StageFailureCode) {
		super(`${code}: ${stageFailureMessages[code]}`);
		this.name = "StageFailure";
		this.code = code;
	}
}

class DraftRejection extends Error {
	readonly code: StageFailureCode;

	constructor(code: StageFailureCode, repair: string) {
		super(`${code}: ${repair}`);
		this.code = code;
	}
}

const commitOnlyPrompt =
	"Discovery is complete or at its limit. Call tm_commit_stage alone now, using only evidence and IDs already available. Submit fewer records or an empty records object if necessary.";
export type StageTool = "tm_list_files" | "tm_read_slice" | "tm_commit_stage";
type ToolReply = { ok: true; text: string } | { ok: false; text: string; code: StageFailureCode };

const stageCacheApis = new Set([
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

function repoMapTier(fileCount: number): RepoMapTier {
	if (fileCount > 1_000) return "large";
	if (fileCount > 150) return "medium";
	return "small";
}

function stageTool(name: string): name is StageTool {
	return name === "tm_list_files" || name === "tm_read_slice" || name === "tm_commit_stage";
}

/** Each stage has a fresh provider context. No stage messages enter the Pi agent, session, or hook pipeline. */
export async function draftThreatModelStage(
	options: DraftStageOptions,
	ctx: Pick<ExtensionContext, "model" | "modelRegistry">,
): Promise<ThreatModelWorkspace> {
	const target = coverageTarget(options.stage);
	// Targeted regeneration stays one request: a target it cannot show stays stale and is offered again.
	if (!target || options.targetIds?.length) return (await runDraft(options, ctx)).first;
	return (await draftWithCoverage(options, ctx, target)).first;
}

export function supportsPairedDrafts(model: Model<Api> | undefined): boolean {
	return (
		!!model &&
		!isVirtualModel(model) &&
		(stageCacheApis.has(model.api) || (model.api === "faux" && model.provider === "faux"))
	);
}

type DraftPassOptions = Omit<DraftStageOptions, "stage" | "targetIds"> & { pass: DraftPass; manifests: ManifestScan };
type DraftContext = Pick<ExtensionContext, "model" | "modelRegistry">;
type PairedDraft = { first: ThreatModelWorkspace; second: ThreatModelWorkspace };
type DraftOutcome = {
	first: ThreatModelWorkspace;
	second?: ThreatModelWorkspace;
	shown: PromptCoverage;
	filesRead: number;
};

export async function draftThreatModelPass(options: DraftPassOptions, ctx: DraftContext): Promise<PairedDraft> {
	const stage = pairedStages[options.pass][0];
	const target = coverageTarget(stage, options.pass);
	const result = target
		? await draftWithCoverage({ ...options, stage }, ctx, target, options)
		: await runDraft({ ...options, stage }, ctx, options);
	if (!result.second) throw new StageFailure("TM_STAGE_FAILED");
	return { first: result.first, second: result.second };
}

type ArchitectureShard = { flowIds: Set<string>; scenarioIds: Set<string> };
type ArchitectureReferences = ArchitectureShard & {
	controlIds: Set<string>;
	/** Flow IDs the request showed; a hidden association is retained rather than treated as removed. */
	visibleFlowIds: ReadonlySet<string>;
	newScenarioIds?: Set<string>;
};
type RiskBatch = { scenarioIds: Set<string> };
type RiskReferences = RiskBatch & { controlIds: Set<string>; impactIds: Set<string>; mitigationIds: Set<string> };

const coverageCollections = {
	S3: "scenarios",
	S4: "controlObservations",
	S5: "impactAssessments",
	S6: "mitigationPriorities",
} as const;
type CoverageStage = keyof typeof coverageCollections;
type CoverageRecord = ThreatModelWorkspace["records"][(typeof coverageCollections)[CoverageStage]][number];
/**
 * Every scoped scenario must appear in a request before the stage completes, since later records hang off it; a
 * scenario that a request's byte budget omits is planned again. Architecture drafts also deal scoped flows across
 * their batches; A1 assigns every flow to a request, while a standalone S3 batches only when its scenarios need it.
 */
type CoverageTarget = { kind: "architecture" | "risk"; first: CoverageStage; second?: CoverageStage };

function coverageTarget(stage: GeneratedStage, pass?: DraftPass): CoverageTarget | undefined {
	if (pass === "A1") return { kind: "architecture", first: "S3", second: "S4" };
	if (pass === "A2") return { kind: "risk", first: "S5", second: "S6" };
	if (pass) return undefined;
	if (stage === "S3") return { kind: "architecture", first: stage };
	if (stage === "S4" || stage === "S5" || stage === "S6") return { kind: "risk", first: stage };
	return undefined;
}

function compareArchitectureIds(a: { id: string }, b: { id: string }): number {
	return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

// Match the prompt row limits; one architecture request shows up to two more rows before batching.
const coverageRowsPerBatch = 10;
const architectureRequestRows = coverageRowsPerBatch + 2;
const coverageBatchesPerWave = 4;
// A hard ceiling on requests for one stage or pass. A larger scope fails visibly instead of saving partial coverage.
const maxCoverageBatches = 16;

/** Every scoped row the stage must show to the provider before it may complete, in planning order. */
function coverageInventory(
	{ workspace, surveyGraph, scopeId }: DraftStageOptions,
	kind: CoverageTarget["kind"],
): { flows: string[]; scenarios: string[] } {
	const { scenarios, controlObservations, evidence } = workspace.records;
	const scopedScenarios = scenarios.filter((row) => row.scopeId === scopeId);
	const scenarioIds = [...scopedScenarios].sort(compareArchitectureIds).map(({ id }) => id);
	if (kind === "risk") return { flows: [], scenarios: scenarioIds };
	const { dataFlows: scopedFlows } = getScopeContext(
		surveyGraph ? { ...workspace, flowGraph: surveyGraph } : workspace,
		scopeId,
	);
	const controlsByScenario = new Map<string, (typeof controlObservations)[number][]>();
	for (const obs of controlObservations) {
		const list = controlsByScenario.get(obs.scenarioId) ?? [];
		list.push(obs);
		controlsByScenario.set(obs.scenarioId, list);
	}
	const scenariosByFlow = new Map<string, (typeof scopedScenarios)[number][]>();
	for (const scenario of scopedScenarios) {
		for (const flowId of scenario.dataFlowIds) {
			const list = scenariosByFlow.get(flowId) ?? [];
			list.push(scenario);
			scenariosByFlow.set(flowId, list);
		}
	}
	const sourceEvidenceIds = new Set(
		evidence.filter(({ provenance }) => provenance.kind === "source").map(({ id }) => id),
	);
	const isUnverifiedFlow = (flowId: string): boolean => {
		const linked = scenariosByFlow.get(flowId);
		if (!linked?.length) return true;
		return linked.some((scenario) => {
			const observations = controlsByScenario.get(scenario.id);
			return !observations?.length || observations.some(({ state }) => state === "unknown");
		});
	};
	// Rank critical flows (trust-boundary crossings, unknown/unverified posture, unverified source) into the first batches.
	const rankedFlows = [...scopedFlows].sort((a, b) => {
		const boundaryDelta = Number(b.sourceZoneId !== b.targetZoneId) - Number(a.sourceZoneId !== a.targetZoneId);
		if (boundaryDelta !== 0) return boundaryDelta;
		const postureDelta = Number(isUnverifiedFlow(b.id)) - Number(isUnverifiedFlow(a.id));
		if (postureDelta !== 0) return postureDelta;
		const sourceDelta =
			Number(!b.evidenceIds.some((id) => sourceEvidenceIds.has(id))) -
			Number(!a.evidenceIds.some((id) => sourceEvidenceIds.has(id)));
		if (sourceDelta !== 0) return sourceDelta;
		return compareArchitectureIds(a, b);
	});
	return { flows: rankedFlows.map(({ id }) => id), scenarios: scenarioIds };
}

/** Deal the next rows round-robin into at most four batches, independent of stored order and completion timing. */
function planCoverageWave(
	remaining: { flows: readonly string[]; scenarios: readonly string[] },
	slots: number,
	flowsRequired: boolean,
): ArchitectureShard[] {
	const rows = Math.max(flowsRequired ? remaining.flows.length : 0, remaining.scenarios.length);
	const count = Math.min(coverageBatchesPerWave, slots, Math.ceil(rows / coverageRowsPerBatch));
	const batches = Array.from(
		{ length: count },
		(): ArchitectureShard => ({ flowIds: new Set(), scenarioIds: new Set() }),
	);
	const limit = count * coverageRowsPerBatch;
	for (const [index, id] of remaining.flows.slice(0, limit).entries()) batches[index % count].flowIds.add(id);
	for (const [index, id] of remaining.scenarios.slice(0, limit).entries()) batches[index % count].scenarioIds.add(id);
	return batches;
}

/**
 * Draft a stage or pass until every scoped row has been shown to the provider at least once.
 * A scope that one request cannot show is processed in further waves of bounded parallel batches;
 * each batch keeps the per-request round, call, token, and wall limits, each wave has its own wall limit,
 * and the total is capped at maxCoverageBatches. A result that leaves a row unshown is never returned.
 */
async function draftWithCoverage(
	options: DraftStageOptions,
	ctx: DraftContext,
	target: CoverageTarget,
	paired?: Pick<DraftPassOptions, "pass" | "manifests">,
): Promise<{ first: ThreatModelWorkspace; second?: ThreatModelWorkspace }> {
	const { signal, stage, workspace, scopeId } = options;
	const pass = paired?.pass;
	const failed = new AbortController();
	const live = AbortSignal.any([signal, failed.signal]);
	let deadline: AbortSignal | undefined;
	const cacheSessionId = pass === "A1" ? `tm-A1-${randomBytes(16).toString("hex")}` : undefined;
	let sharedAuth: ReturnType<typeof resolveStageAuth> | undefined;
	let visibleScope = "";
	let failure: unknown;
	let terminal = false;
	const metrics: StageMetrics = { turns: 0, toolCalls: 0, retries: 0, cacheRequested: "none" };
	const emit = (event: StageProgressEvent) => {
		if (terminal) return;
		if (event.kind === "stage-error" || event.kind === "stage-complete") terminal = true;
		try {
			options.onProgress?.(event);
		} catch {
			// Display cannot affect the pass or its transaction.
		}
	};
	try {
		const inventory = coverageInventory(options, target.kind);
		const flowsRequired = pass === "A1";
		const required = new Set([...(flowsRequired ? inventory.flows : []), ...inventory.scenarios]);
		const covered = new Set<string>();
		const assigned = new Set<string>();
		const remaining = () => ({
			flows: inventory.flows.filter((id) => !assigned.has(id)),
			scenarios: inventory.scenarios.filter((id) => !covered.has(id)),
		});
		const cover = ({ shown }: DraftOutcome, flowIds: Iterable<string>) => {
			for (const id of flowIds) {
				assigned.add(id);
				if (required.has(id)) covered.add(id);
			}
			// A withheld ID is excluded by redaction policy, not by size; retrying cannot show it.
			for (const id of [...shown.scenarioIds, ...shown.withheldScenarioIds]) if (required.has(id)) covered.add(id);
		};
		let firstWs = workspace;
		let secondWs = workspace;
		const firstRows = new Map<string, CoverageRecord>();
		const secondRows = new Map<string, CoverageRecord>();
		const apply = (base: ThreatModelWorkspace, outcomes: readonly DraftOutcome[]) => {
			const contribution = coverageContributions(base, target, outcomes);
			const firstPatch = coveragePatch(target.first, scopeId, contribution.first, contribution.evidence);
			try {
				const nextFirst = mergeWorkspaceRegeneration(firstWs, firstPatch);
				if (target.second) {
					const secondPatch = coveragePatch(target.second, scopeId, contribution.second);
					secondWs = mergeWorkspaceRegeneration(mergeWorkspaceRegeneration(secondWs, firstPatch), secondPatch);
				}
				firstWs = nextFirst;
			} catch {
				throw new StageFailure("TM_STAGE_REF_INVALID");
			}
			for (const row of contribution.first) firstRows.set(row.id, row);
			for (const row of contribution.second) secondRows.set(row.id, row);
		};
		let batches = 0;
		let filesRead = 0;
		const rows = Math.max(flowsRequired ? inventory.flows.length : 0, inventory.scenarios.length);
		if (rows <= (target.kind === "architecture" ? architectureRequestRows : coverageRowsPerBatch)) {
			// The common case keeps one request and its exact progress; completion waits for the coverage check.
			const held: StageProgressEvent[] = [];
			const outcome = await runDraft(
				{
					...options,
					onProgress(event) {
						if (event.kind === "stage-metrics" || event.kind === "stage-complete") held.push(event);
						else {
							if (event.kind === "stage-start") visibleScope = event.scopeId;
							if (event.kind === "stage-error") for (const prior of held.splice(0)) emit(prior);
							emit(event);
						}
					},
				},
				ctx,
				paired,
			);
			batches = 1;
			cover(outcome, flowsRequired ? inventory.flows : outcome.shown.flowIds);
			if (covered.size === required.size) {
				for (const event of held) emit(event);
				return { first: outcome.first, second: outcome.second };
			}
			for (const event of held) {
				if (event.kind === "stage-metrics") addBatchMetrics(metrics, event.metrics);
			}
			filesRead += outcome.filesRead;
			apply(workspace, [outcome]);
		} else if (Math.ceil(rows / coverageRowsPerBatch) > maxCoverageBatches) {
			throw new StageFailure("TM_STAGE_BUDGET_EXHAUSTED");
		}
		// Let the first sharded A1 request warm the shared short-lived prefix before its siblings start.
		let warm = pass === "A1";
		while (covered.size < required.size) {
			if (batches >= maxCoverageBatches) throw new StageFailure("TM_STAGE_BUDGET_EXHAUSTED");
			const plan = planCoverageWave(remaining(), maxCoverageBatches - batches, flowsRequired);
			const offset = batches;
			const total = offset + plan.length;
			batches = total;
			const waveDeadline = AbortSignal.timeout(stageWallMs);
			deadline = waveDeadline;
			const waveSignal = AbortSignal.any([live, waveDeadline]);
			const base = target.second ? secondWs : firstWs;
			const run = async (batch: ArchitectureShard, index: number): Promise<DraftOutcome> => {
				try {
					return await runDraft(
						{
							...options,
							workspace: base,
							signal: waveSignal,
							onProgress(event) {
								if (event.kind === "stage-start" && !waveSignal.aborted) {
									visibleScope = event.scopeId;
									emit({ ...event, round: offset + index + 1, maxRounds: total });
								} else if (event.kind === "stage-metrics") {
									addBatchMetrics(metrics, event.metrics);
								}
							},
						},
						ctx,
						{
							...paired,
							...(target.kind === "architecture"
								? { shard: batch }
								: { riskBatch: { scenarioIds: batch.scenarioIds } }),
							cacheSessionId,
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
			const outcomes: DraftOutcome[] = [];
			if (warm) {
				outcomes.push(await run(plan[0], 0));
				waveSignal.throwIfAborted();
				warm = false;
			}
			const settled = await Promise.allSettled(
				plan.slice(outcomes.length).map((batch, index) => run(batch, index + outcomes.length)),
			);
			waveSignal.throwIfAborted();
			for (const result of settled) {
				if (result.status === "rejected") throw failure ?? result.reason;
				outcomes.push(result.value);
			}
			const before = covered.size;
			for (const [index, outcome] of outcomes.entries()) {
				cover(outcome, plan[index].flowIds);
				filesRead += outcome.filesRead;
			}
			// A wave that shows no remaining row cannot make progress within the same limits.
			if (covered.size === before) throw new StageFailure("TM_STAGE_BUDGET_EXHAUSTED");
			apply(base, outcomes);
		}
		emit({ kind: "stage-metrics", stage, metrics });
		live.throwIfAborted();
		const counts = summarizeDraft(coveragePatch(target.first, scopeId, [...firstRows.values()]));
		const pairedCounts = target.second
			? summarizeDraft(coveragePatch(target.second, scopeId, [...secondRows.values()]))
			: undefined;
		emit({
			kind: "stage-complete",
			stage,
			scopeId: visibleScope,
			filesRead,
			summary:
				pass === "A1"
					? "Architecture drafts validated."
					: pass === "A2"
						? "Risk drafts validated."
						: `Drafts validated in ${batches} batches; ${filesRead} source files read.`,
			counts,
			...(pairedCounts && { pairedCounts }),
		});
		return { first: firstWs, second: target.second ? secondWs : undefined };
	} catch (error) {
		const reason = signal.aborted
			? new StageFailure("TM_STAGE_CANCELLED")
			: deadline?.aborted
				? new StageFailure("TM_STAGE_WALL_TIMEOUT")
				: error instanceof StageFailure
					? error
					: failure instanceof StageFailure
						? failure
						: new StageFailure("TM_STAGE_FAILED");
		emit({ kind: "stage-metrics", stage, metrics });
		emit({ kind: "stage-error", stage, scopeId: visibleScope, reason: reason.code });
		throw reason;
	}
}

function addBatchMetrics(total: StageMetrics, shard: StageMetrics): void {
	total.turns += shard.turns;
	total.toolCalls += shard.toolCalls;
	total.retries += shard.retries;
	if (shard.cacheRequested === "short") total.cacheRequested = "short";
	if (!shard.usage) return;
	const { source, turns, totalTokens, cacheRead, cacheWrite } = shard.usage;
	total.usage ??= { source, turns: 0, totalTokens: 0 };
	const usage = total.usage;
	if (!Number.isSafeInteger(usage.totalTokens + totalTokens)) return;
	usage.turns += turns;
	usage.totalTokens += totalTokens;
	if (cacheRead !== undefined) usage.cacheRead = (usage.cacheRead ?? 0) + cacheRead;
	if (cacheWrite !== undefined) usage.cacheWrite = (usage.cacheWrite ?? 0) + cacheWrite;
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
	switch (stage) {
		case "S3":
			return { stage, scopeId, records: { scenarios: rows as ThreatScenario[], evidence } };
		case "S4":
			return { stage, scopeId, records: { controlObservations: rows as ControlObservation[], evidence } };
		case "S5":
			return { stage, scopeId, records: { impactAssessments: rows as ImpactAssessment[], evidence } };
		case "S6":
			return { stage, scopeId, records: { mitigationPriorities: rows as MitigationPriority[], evidence } };
	}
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
	target: CoverageTarget,
	outcomes: readonly DraftOutcome[],
): { first: CoverageRecord[]; second: CoverageRecord[]; evidence: Evidence[] } {
	const recordIds = (workspace: ThreatModelWorkspace) =>
		Object.values(workspace.records).flatMap((rows) => rows.map(({ id }) => id));
	const reserved = new Set([
		...recordIds(base),
		...outcomes.flatMap(({ first, second }) => recordIds(second ?? first)),
	]);
	const stages = target.second ? [target.first, target.second] : [target.first];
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
	return {
		first: [...added[0].values()],
		second: [...(added[1]?.values() ?? [])],
		evidence: [...evidence.values()],
	};
}

async function resolveStageAuth(ctx: DraftContext, model: Model<Api>, signal: AbortSignal) {
	return abortable(signal, async () => {
		try {
			return await ctx.modelRegistry.getApiKeyAndHeaders(model);
		} catch {
			throw new StageFailure("TM_PROVIDER_AUTH");
		}
	});
}

async function runDraft(
	options: DraftStageOptions,
	ctx: DraftContext,
	paired?: Partial<Pick<DraftPassOptions, "pass" | "manifests">> & {
		/** Restrict the request to these scoped flows and scenarios (A1, or a standalone S3 batch). */
		shard?: ArchitectureShard;
		/** Restrict the request to these scoped scenarios (A2, or a standalone S4–S6 batch). */
		riskBatch?: RiskBatch;
		cacheSessionId?: string;
		auth?: (model: Model<Api>) => ReturnType<typeof resolveStageAuth>;
	},
): Promise<DraftOutcome> {
	const { model } = ctx;
	const { stage, scopeId, workspace, signal } = options;
	const wall = new AbortController();
	const wallTimer = setTimeout(() => wall.abort(new StageFailure("TM_STAGE_WALL_TIMEOUT")), stageWallMs);
	const runSignal = AbortSignal.any([signal, wall.signal]);
	let secrets: string[] = [];
	let terminal = false;
	const pass = paired?.pass;
	const singleShot = pass ? pass !== "D1" : stage === "S5" || stage === "S6";
	const canRepairPaired = pass === "A1" || pass === "A2";
	const roundLimit = canRepairPaired ? 2 : singleShot ? 1 : pass === "D1" ? 4 : maxRounds;
	const callLimit = pass === "D1" ? 12 : maxCalls;
	const commitName = pass === "D1" ? "tm_commit_dossier" : "tm_commit_stage";
	const nonce = paired?.cacheSessionId?.slice("tm-A1-".length) ?? randomBytes(16).toString("hex");
	const faux = model?.api === "faux" && model.provider === "faux";
	const metrics: StageMetrics = { turns: 0, toolCalls: 0, retries: 0, cacheRequested: "none" };
	let retryNext = false;
	// Display code must not affect validation (or expose its own thrown values).
	const emit = (event: StageProgressEvent, flushing = false) => {
		if (terminal || (runSignal.aborted && event.kind !== "stage-error" && !flushing)) return;
		if (event.kind === "stage-error" || event.kind === "stage-complete") terminal = true;
		try {
			options.onProgress?.(event);
		} catch {
			// Progress is best-effort and never part of the workspace transaction.
		}
	};
	const visibleScope = () => (unsafeLiteral(scopeId, secrets) || sensitiveDraftLiteral.test(scopeId) ? "" : scopeId);
	let metricsEmitted = false;
	const emitMetrics = () => {
		if (metricsEmitted) return;
		metricsEmitted = true;
		emit({ kind: "stage-metrics", stage, metrics }, true);
	};
	try {
		runSignal.throwIfAborted();
		if (!model) throw new StageFailure("TM_STAGE_MODEL_REQUIRED");
		// A virtual router may inspect the raw stage transcript or select a different destination.
		if (isVirtualModel(model)) throw new StageFailure("TM_STAGE_DIRECT_MODEL_REQUIRED");
		const auth = await (paired?.auth?.(model) ?? resolveStageAuth(ctx, model, runSignal));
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
		const tools: Tool[] =
			pass === "D1"
				? [...commitTools, ...dossierDiscovery]
				: [
						...commitTools,
						{
							name: "tm_list_files",
							description: "List a page of the allowlisted static workspace source inventory.",
							parameters: listParameters,
						},
						{
							name: "tm_read_slice",
							description:
								"Read a bounded, sanitized, one-based line range from a listed source file. The end may clamp at EOF.",
							parameters: readParameters,
						},
					];
		// Keep the advertised tools byte-identical across all rounds of a stage to preserve provider prompt caches.
		const advertisedTools = singleShot ? commitTools : tools;
		const scopedFiles = !singleShot || pass ? scopeFiles(options) : { ordered: [], allowed: new Set<string>() };
		const files = pass
			? (() => {
					const ordered = scopedFiles.ordered.filter((file) => safeDossierLiteral(file, { secrets, nonce }));
					return { ordered, allowed: new Set(ordered) };
				})()
			: singleShot
				? { ordered: [], allowed: new Set<string>() }
				: scopedFiles;
		const surveyed = options.surveyGraph ? { ...workspace, flowGraph: options.surveyGraph } : workspace;
		const repoMap =
			paired?.pass === "D1" && paired.manifests
				? buildRepoMap(surveyed.flowGraph, paired.manifests, {
						scopeId,
						allowedFiles: files.allowed,
						tier: repoMapTier(files.allowed.size),
					})
				: undefined;
		const { shard, riskBatch } = paired ?? {};
		const projection = shard
			? {
					...surveyed,
					records: {
						...surveyed.records,
						dataFlows: surveyed.records.dataFlows
							.filter(({ id }) => shard.flowIds.has(id))
							.sort(compareArchitectureIds),
						scenarios: surveyed.records.scenarios
							.filter(({ id }) => shard.scenarioIds.has(id))
							.sort(compareArchitectureIds)
							.map((scenario) => ({
								...scenario,
								dataFlowIds: scenario.dataFlowIds.filter((id) => shard.flowIds.has(id)),
							})),
						controlObservations: surveyed.records.controlObservations
							.filter(({ scenarioId }) => shard.scenarioIds.has(scenarioId))
							.sort(compareArchitectureIds),
					},
				}
			: riskBatch
				? {
						...surveyed,
						records: {
							...surveyed.records,
							scenarios: surveyed.records.scenarios
								.filter(({ id }) => riskBatch.scenarioIds.has(id))
								.sort(compareArchitectureIds),
							controlObservations: surveyed.records.controlObservations
								.filter(({ scenarioId }) => riskBatch.scenarioIds.has(scenarioId))
								.sort(compareArchitectureIds),
							impactAssessments: surveyed.records.impactAssessments
								.filter(({ scenarioId }) => riskBatch.scenarioIds.has(scenarioId))
								.sort(compareArchitectureIds),
							mitigationPriorities: surveyed.records.mitigationPriorities
								.filter(({ scenarioId }) => riskBatch.scenarioIds.has(scenarioId))
								.sort(compareArchitectureIds),
						},
					}
				: surveyed;
		let ioEdgeIds: ReadonlySet<string>;
		let referenceIds: ReadonlySet<string>;
		let shown: PromptCoverage;
		let messages: Message[];
		if (pass === "A1" && shard) {
			const sharded = architectureShardPrompts(surveyed, scopeId, shard, secrets, files.allowed, { nonce });
			ioEdgeIds = new Set();
			referenceIds = sharded.referenceIds;
			shown = sharded.shown;
			// Split shared scope context (message 0, cached prefix) from shard-specific flows/scenarios (message 1).
			messages = [
				{ role: "user", content: sharded.sharedText, timestamp: Date.now() },
				{ role: "user", content: sharded.shardText, timestamp: Date.now() },
			];
		} else {
			// A standalone S3 batch keeps the full scope context so links from other scenarios still place its flows.
			const prompt = stageUserPrompt(
				shard ? surveyed : projection,
				scopeId,
				pass === "D1" ? "S2" : pass === "A1" ? "S4" : stage,
				options.targetIds ?? [],
				secrets,
				files.allowed,
				{ nonce, pass, repoMap, ...(shard && { batch: shard }) },
			);
			ioEdgeIds = prompt.ioEdgeIds;
			referenceIds = prompt.referenceIds;
			shown = prompt.shown;
			// Some adapters coalesce adjacent user turns. Keep one valid inventory frame on the wire.
			messages = [{ role: "user", content: prompt.base + prompt.suffix, timestamp: Date.now() }];
		}
		const addInstruction = (content: string) => messages.push({ role: "user", content, timestamp: Date.now() });
		const evidence = new Map<string, Evidence>();
		const deliveredSource = new Set<string>();
		const deliveredLines = new Set<string>();
		const filesRead = new Set<string>();
		const seenCallIds = new Set<string>();
		// Provider call IDs stay in this provider context; progress gets a stable host-assigned ID per call.
		const progressCallIds = new Map<string, string>();
		const progressCallId = (id: string) => {
			let assigned = progressCallIds.get(id);
			if (!assigned) {
				assigned = `tm-call-${progressCallIds.size + 1}`;
				progressCallIds.set(id, assigned);
			}
			return assigned;
		};
		let flushing = false;
		const output = createProgressText(secrets, (delta) => emit({ kind: "text-delta", stage, delta }, flushing));
		const instructions = pass ? passSystemPrompt(pass) : stageSystemPrompt(stage);
		const systemPrompt = shard
			? `${instructions}\nThis is one bounded shard of the selected scope, not a complete inventory. Stay within this shard’s supplied flows and scenarios. Give new records descriptive canonical IDs based on their anchors, not shard numbers or generic numbered IDs.`
			: riskBatch
				? `${instructions}\nThis is one bounded batch of the selected scope, not a complete inventory. Stay within this batch’s supplied scenarios. Give new records descriptive canonical IDs based on their anchors, not batch numbers or generic numbered IDs.`
				: instructions;
		let remainingDiscoveryRanges = 24;
		const requestModel = auth.baseUrl ? { ...model, baseUrl: auth.baseUrl } : model;
		// This is an adapter request, not a promise of a cache hit or an endpoint's retention policy.
		const cacheRetention =
			(!singleShot || (pass === "A1" && Boolean(shard))) && (faux || stageCacheApis.has(model.api))
				? "short"
				: "none";
		const cacheSessionId =
			cacheRetention === "short" ? (paired?.cacheSessionId ?? `tm-${stage}-${nonce}`) : undefined;
		// These stateless adapters request encrypted reasoning only with an active reasoning effort.
		// Codex requests it unconditionally; leave other providers' defaults alone.
		const requestEncryptedReasoning =
			model.reasoning &&
			((model.api === "openai-responses" && model.provider === "openai") ||
				(model.api === "azure-openai-responses" && model.provider === "azure"));
		let nudged = false;
		let failureCode: StageFailureCode = "TM_STAGE_BUDGET_EXHAUSTED";
		let forceCommit = false;
		let commitInstructionGiven = false;
		for (let round = 1; round <= roundLimit; round++) {
			runSignal.throwIfAborted();
			if (metrics.toolCalls >= callLimit) break;
			const commitOnly = singleShot || forceCommit || round === roundLimit || metrics.toolCalls >= callLimit - 1;
			if (commitOnly && !singleShot && !commitInstructionGiven) {
				addInstruction(commitOnlyPrompt.replace("tm_commit_stage", commitName));
				commitInstructionGiven = true;
			}
			emit({ kind: "stage-start", stage, scopeId: visibleScope(), round, maxRounds: roundLimit });
			metrics.turns++;
			if (retryNext) metrics.retries++;
			retryNext = false;
			metrics.cacheRequested = cacheRetention;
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
			runSignal.throwIfAborted();
			if (result.stopReason === "length") {
				failureCode = "TM_STAGE_TRUNCATED";
				if (singleShot) break;
				retryNext = true;
				forceCommit = true;
				commitInstructionGiven = true;
				addInstruction(
					`${failureCode}: The response was incomplete. Retry with fewer, shorter records; submit ${commitName} alone.`,
				);
				continue;
			}
			const calls = result.content.filter((part) => part.type === "toolCall");
			if (!calls.length) {
				failureCode = "TM_STAGE_NO_TOOL_CALL";
				if (nudged || singleShot) break;
				retryNext = true;
				nudged = true;
				forceCommit = true;
				commitInstructionGiven = true;
				addInstruction(
					`${failureCode}: Plain text cannot submit a draft. Use the provided tools; call ${commitName} alone to submit.`,
				);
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
				failureCode = "TM_STAGE_TOOL_DENIED";
				if (singleShot) break;
				retryNext = true;
				addInstruction(`${failureCode}: Use only the modeling tools provided for this round.`);
				continue;
			}
			if (singleShot && calls.length !== 1) {
				failureCode = "TM_STAGE_SCHEMA_INVALID";
				break;
			}
			const maxBatch = commitOnly ? 1 : callLimit - metrics.toolCalls - 1;
			if (calls.length > maxBatch) {
				failureCode = "TM_STAGE_BUDGET_EXHAUSTED";
				retryNext = true;
				forceCommit = true;
				commitInstructionGiven = true;
				addInstruction(
					`${failureCode}: Too many tool calls in one response (limit ${maxBatch}). Call ${commitName} alone now, using only evidence and IDs already available.`,
				);
				continue;
			}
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
				failureCode = "TM_STAGE_SCHEMA_INVALID";
				if (singleShot) break;
				retryNext = true;
				addInstruction(
					`${failureCode}: Tool-call identifiers must be distinct and valid. Submit ${commitName} in a fresh response.`,
				);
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
						referenceIds: pass ? referenceIds : undefined,
						architecture: shard && {
							...shard,
							controlIds: new Set(projection.records.controlObservations.map(({ id }) => id)),
							visibleFlowIds: pass
								? referenceIds
								: new Set([
										...shown.flowIds,
										...projection.records.scenarios
											.filter(({ id }) => shown.scenarioIds.has(id))
											.flatMap(({ dataFlowIds }) => dataFlowIds),
									]),
						},
						riskBatch: riskBatch && {
							...riskBatch,
							controlIds: new Set(projection.records.controlObservations.map(({ id }) => id)),
							impactIds: new Set(projection.records.impactAssessments.map(({ id }) => id)),
							mitigationIds: new Set(projection.records.mitigationPriorities.map(({ id }) => id)),
						},
					};
					const first = commitDraft(options, values[0], validation);
					const second = pass
						? commitDraft({ ...options, stage: pairedStages[pass][1], workspace: first.next }, values[1], {
								...validation,
								referenceIds: refsAfterDraft(workspace, first.next, referenceIds),
								architecture: validation.architecture && {
									...validation.architecture,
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
					emitMetrics();
					runSignal.throwIfAborted();
					emit({
						kind: "stage-complete",
						stage,
						scopeId: visibleScope(),
						filesRead: filesRead.size,
						summary: `Draft validated; ${filesRead.size} source files read.`,
						counts: first.counts,
						...(second && { pairedCounts: second.counts }),
					});
					return { first: first.next, second: second?.next, shown, filesRead: filesRead.size };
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
				const displayName = name === commitName ? "tm_commit_stage" : pass === "D1" ? "tm_read_slice" : name;
				if (!stageTool(displayName)) continue;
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
				} else if (call.argumentsError === undefined && pass === "D1") {
					const discovery = await discoverDossier(name, args, {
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
					});
					({ reply, summary } = discovery);
					if (reply.ok) safeArguments = discovery.replay;
				} else if (call.argumentsError === undefined && name === "tm_list_files" && Check(listParameters, args)) {
					safeArguments = args;
					const { offset = 0 } = args;
					const page = files.ordered.slice(offset, offset + filePage);
					const inventory = sanitizeToolResult(page.join("\n"), {
						secrets,
						maxBytes: maxReadBytes,
						nonce,
					});
					reply = {
						text: `Inventory page at ${offset}; ${files.ordered.length} listed in this scope.\n${inventory.text}`,
						ok: true,
					};
					summary = { kind: "file-page", count: page.length, offset, truncated: inventory.truncated };
				} else if (call.argumentsError === undefined && name === "tm_read_slice" && Check(readParameters, args)) {
					const safePath =
						isWorkspaceSourcePath(args.file) &&
						!unsafeLiteral(args.file, secrets) &&
						!sensitiveDraftLiteral.test(args.file);
					if (safePath && files.allowed.has(args.file)) {
						({ reply, summary } = await readStageExcerpt(
							runSignal,
							options.root,
							args,
							{ secrets, nonce },
							evidence,
							deliveredSource,
							filesRead,
						));
						runSignal.throwIfAborted();
						if (reply.ok) safeArguments = args;
					} else {
						const suggestions = safePath ? suggestScopedPaths(args.file, files.ordered, { secrets, nonce }) : "";
						reply = rejectedTool(
							"TM_STAGE_REF_INVALID",
							`Read a listed file in the current scope.${suggestions}`,
						);
						summary = { kind: "read-rejected", reason: "outside-scope" };
					}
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
				canRepairPaired &&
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
		const failure = signal.aborted
			? new StageFailure("TM_STAGE_CANCELLED")
			: wall.signal.aborted
				? new StageFailure("TM_STAGE_WALL_TIMEOUT")
				: error instanceof StageFailure
					? error
					: new StageFailure("TM_STAGE_FAILED");
		emitMetrics();
		emit({ kind: "stage-error", stage, scopeId: visibleScope(), reason: failure.code });
		throw failure;
	} finally {
		clearTimeout(wallTimer);
	}
}

type DossierDiscoveryContext = {
	signal: AbortSignal;
	root: string;
	files: { ordered: string[]; allowed: ReadonlySet<string> };
	sanitization: StageSanitization;
	evidence: Map<string, Evidence>;
	deliveredSource: Set<string>;
	deliveredLines: Set<string>;
	filesRead: Set<string>;
	charge(count: number): boolean;
};

function safeDossierLiteral(text: string, sanitization: StageSanitization): boolean {
	if (!text || unsafeLiteral(text, sanitization.secrets) || sensitiveDraftLiteral.test(text)) return false;
	const framed = sanitizeToolResult(text, { ...sanitization, maxBytes: 1_200 });
	return !framed.truncated && contentsUnredacted(framed.text, framed.nonce, text);
}

function safeGrepLine(line: string, secrets: readonly string[]): boolean {
	const tabStripped = line.replaceAll("\t", "");
	if (disallowedControlChars.test(tabStripped)) return false;
	if (secrets.some((secret) => line.includes(secret) || tabStripped.includes(secret))) return false;
	return !sensitiveDraftLiteral.test(line) && !sensitiveDraftLiteral.test(tabStripped);
}

async function discoverDossier(
	name: string,
	args: ToolCall["arguments"],
	context: DossierDiscoveryContext,
): Promise<{ reply: ToolReply; summary: ToolSummary; replay: ToolCall["arguments"] }> {
	const { signal, root, files, sanitization, evidence, deliveredSource, deliveredLines, filesRead, charge } = context;
	const denied = (file: string) => ({
		reply: rejectedTool(
			"TM_STAGE_REF_INVALID",
			`Use a file listed in this scope.${suggestScopedPaths(file, files.ordered, sanitization)}`,
		),
		summary: { kind: "read-rejected", reason: "outside-scope" } as const,
		replay: {},
	});
	const exhausted = () => ({
		reply: rejectedTool(
			"TM_STAGE_BUDGET_EXHAUSTED",
			"Discovery reached its scope limit. Use the available pointers or record uncertainty.",
		),
		summary: { kind: "read-rejected", reason: "read-limit" } as const,
		replay: {},
	});
	const invalid = {
		reply: rejectedTool("TM_STAGE_SCHEMA_INVALID", "Use the supplied discovery schema and a short literal query."),
		summary: { kind: "invalid-request" } as const,
		replay: {},
	};
	const outputLimit = 8 * 1024;
	if (name === "tm_read_batch") {
		if (!Check(batchParameters, args)) return invalid;
		const outside = args.ranges.find(({ file }) => !files.allowed.has(file));
		if (outside) return denied(outside.file);
		if (!charge(args.ranges.length)) return exhausted();
		const replies: string[] = [];
		let bytes = 0;
		let first: ReadSummary | undefined;
		let successful = 0;
		for (const [index, range] of args.ranges.entries()) {
			const observed = new Map<string, Evidence>();
			const delivered = new Set<string>();
			const lines = new Set<string>();
			const read = new Set<string>();
			const part = await readStageExcerpt(signal, root, range, sanitization, observed, delivered, read, lines);
			first ??= part.summary;
			const entry = `Range ${index + 1}: ${part.reply.ok ? part.reply.text : part.reply.code}`;
			const size = Buffer.byteLength(entry) + 1;
			if (bytes + size > outputLimit - 180) {
				replies.push("Batch shortened; no evidence from the omitted ranges was issued. Try smaller ranges.");
				break;
			}
			bytes += size;
			replies.push(entry);
			if (part.reply.ok) {
				successful++;
				for (const [id, proof] of observed) evidence.set(id, proof);
				for (const id of delivered) deliveredSource.add(id);
				for (const line of lines) deliveredLines.add(line);
				for (const file of read) filesRead.add(file);
			}
		}
		return successful
			? {
					reply: { ok: true, text: replies.join("\n") },
					summary: args.ranges.length === 1 && first ? first : { kind: "read-batch" },
					replay: args,
				}
			: {
					replay: {},
					reply: rejectedTool(
						"TM_STAGE_REF_INVALID",
						"No range was delivered. Use a shorter valid range within a listed file.",
					),
					summary: first ?? { kind: "read-rejected", reason: "invalid-range" },
				};
	}
	let requested: string[];
	let query: string | undefined;
	if (name === "tm_outline" && Check(outlineParameters, args)) requested = [args.file];
	else if ((name === "tm_grep_scope" || name === "tm_search_symbols") && Check(searchParameters, args)) {
		requested = args.files;
		query = args.query.trim().toLowerCase();
		if (query.length < 2 || !safeDossierLiteral(args.query, sanitization)) return invalid;
	} else return invalid;
	const outside = requested.find((file) => !files.allowed.has(file));
	if (outside) return denied(outside);
	if (!charge(requested.length)) return exhausted();
	// A fixed declaration heuristic, not a parser. Search outputs positions, never matched source text.
	const declaration =
		/^\s*(?:(?:export|default|public|private|protected|pub|static|async|abstract|declare)\s+)*(?:function|class|interface|type|fn|def|func|struct|trait|const|let|var)\s+([A-Za-z_$][\w$]{0,63})\b/;
	const rows: { file: string; line: number; symbol?: string }[] = [];
	let inspected = 0;
	for (const file of requested) {
		if (rows.length >= 48) break;
		const source = await abortable(signal, () => readBoundedWorkspaceSource(root, file));
		if (!source.ok) continue;
		inspected++;
		filesRead.add(file);
		for (const [index, line] of source.lines.entries()) {
			if (rows.length >= 48) break;
			if (name === "tm_grep_scope") {
				if (query && line.toLowerCase().includes(query) && safeGrepLine(line, sanitization.secrets)) {
					rows.push({ file, line: index + 1 });
				}
			} else {
				const symbol = declaration.exec(line)?.[1];
				if (
					symbol &&
					(!query || symbol.toLowerCase().includes(query)) &&
					safeDossierLiteral(symbol, sanitization)
				) {
					rows.push({ file, line: index + 1, symbol });
				}
			}
		}
	}
	const notice = `Bounded pointers from ${inspected}/${requested.length} files readable and inspected; not evidence of absence. Read exact ranges for citable source.`;
	const frame = sanitizeToolResult(rows.map((row) => JSON.stringify(row)).join("\n"), {
		...sanitization,
		maxBytes: outputLimit - 256,
	});
	return {
		reply: {
			ok: true,
			text: `${notice}${rows.length === 48 || frame.truncated ? " Results shortened." : ""}\n${frame.text}`,
		},
		summary: { kind: "read-batch" },
		replay: args,
	};
}

function passDraftValues(pass: DraftPass, value: unknown): unknown[] {
	// Provider tool args are the trust boundary; both named stage objects must be present for a draft.
	const json = JSON.stringify(value);
	if (!json || Buffer.byteLength(json) > maxDraftBytes) {
		throw new DraftRejection("TM_STAGE_BUDGET_EXHAUSTED", "Submit fewer or shorter records across both stages.");
	}
	const [first, second] = pairedStages[pass].map((stage) => stage.toLowerCase());
	const schema = passParameters[pass];
	if (!Check(schema, value))
		throw new DraftRejection(
			"TM_STAGE_SCHEMA_INVALID",
			`Use status and ${first}/${second} objects with the supplied record schemas.`,
		);
	const prior = first in value ? value[first as keyof typeof value] : undefined;
	const later = second in value ? value[second as keyof typeof value] : undefined;
	if (value.status === "refused" && prior === undefined && later === undefined)
		throw new StageFailure("TM_STAGE_REFUSED");
	if (value.status !== "draft" || prior === undefined || later === undefined) {
		throw new DraftRejection(
			"TM_STAGE_SCHEMA_INVALID",
			`For a draft include both ${first} and ${second}. A refusal must omit both.`,
		);
	}
	return [prior, later];
}

function refsAfterDraft(before: ThreatModelWorkspace, after: ThreatModelWorkspace, visible: ReadonlySet<string>) {
	const prior = new Set(Object.values(before.records).flatMap((rows) => rows.map(({ id }) => id)));
	return new Set([
		...visible,
		...Object.values(after.records).flatMap((rows) => rows.flatMap(({ id }) => (prior.has(id) ? [] : [id]))),
	]);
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

function rejectedTool(code: StageFailureCode, repair: string): ToolReply {
	return { ok: false, code, text: `${code}: ${repair}` };
}

type StageSanitization = { secrets: readonly string[]; nonce: string };

function suggestScopedPaths(requested: string, ordered: readonly string[], sanitization: StageSanitization): string {
	const simplePath = /^[a-z\d_./-]+$/i;
	if (requested.length > maxSuggestedPathBytes || !simplePath.test(requested)) return "";
	const requestedLower = requested.toLowerCase();
	const parts = (path: string) => /^(.*\/)?([^/]+)$/.exec(path);
	const wanted = parts(requestedLower);
	if (!wanted) return "";
	const [, directory, basename] = wanted;
	const exactOrSuffix: string[] = [];
	const fallback: string[] = [];
	for (const candidate of ordered) {
		if (
			candidate === requested ||
			candidate.length > maxSuggestedPathBytes ||
			!simplePath.test(candidate) ||
			!isWorkspaceSourcePath(candidate) ||
			unsafeLiteral(candidate, sanitization.secrets) ||
			sensitiveDraftLiteral.test(candidate)
		)
			continue;
		const candidateLower = candidate.toLowerCase();
		const parsed = parts(candidateLower);
		if (!parsed) continue;
		const [, otherDirectory, otherBasename] = parsed;
		if (candidateLower === requestedLower || candidateLower.endsWith(`/${requestedLower}`)) {
			if (exactOrSuffix.length < maxPathSuggestions) exactOrSuffix.push(candidate);
			if (exactOrSuffix.length === maxPathSuggestions) break;
			continue;
		}
		if (
			fallback.length < maxPathSuggestions &&
			(basename === otherBasename || (directory === otherDirectory && onePathEditApart(basename, otherBasename)))
		) {
			fallback.push(candidate);
		}
	}
	const suggestions = [...exactOrSuffix, ...fallback].slice(0, maxPathSuggestions);
	if (!suggestions.length) return "";
	const original = suggestions.join("\n");
	const sanitized = sanitizeToolResult(original, { ...sanitization, maxBytes: 512 });
	return !sanitized.truncated && contentsUnredacted(sanitized.text, sanitized.nonce, original)
		? `\nSimilar allowlisted paths (untrusted names):\n${sanitized.text}`
		: "";
}

function onePathEditApart(a: string, b: string): boolean {
	if (a.length > b.length) [a, b] = [b, a];
	if (b.length - a.length > 1) return false;
	let index = 0;
	while (index < a.length && a[index] === b[index]) index++;
	const rest = b.slice(index + 1);
	if (a.length !== b.length) return a.slice(index) === rest;
	return (
		a.slice(index + 1) === rest ||
		(a[index] === b[index + 1] && a[index + 1] === b[index] && a.slice(index + 2) === b.slice(index + 2))
	);
}

async function readStageExcerpt(
	signal: AbortSignal,
	root: string,
	{ file, line, endLine: requestedEnd = line }: Static<typeof readParameters>,
	sanitization: StageSanitization,
	evidence: Map<string, Evidence>,
	deliveredSource: Set<string>,
	filesRead: Set<string>,
	deliveredLines?: Set<string>,
): Promise<{ reply: ToolReply; summary: ReadSummary }> {
	const invalidRange = (): { reply: ToolReply; summary: ReadSummary } => ({
		reply: rejectedTool(
			"TM_STAGE_REF_INVALID",
			"Start within the listed file and place the end at or after the start.",
		),
		summary: { kind: "read-rejected", reason: "invalid-range" },
	});
	if (requestedEnd < line) return invalidRange();
	// Use the shared guarded reader once; the returned lines and hash describe the same snapshot.
	const source = await abortable(signal, () => readBoundedWorkspaceSource(root, file));
	if (!source.ok) {
		if (source.reason === "file-too-large") {
			return {
				reply: rejectedTool(
					"TM_STAGE_BUDGET_EXHAUSTED",
					"The file exceeded the read limit. Use a smaller listed file.",
				),
				summary: { kind: "read-rejected", reason: "read-limit" },
			};
		}
		return {
			reply: rejectedTool(
				"TM_STAGE_REF_INVALID",
				"Could not read the requested excerpt. Use a valid range from a listed file.",
			),
			summary: {
				kind: "read-rejected",
				reason: source.reason === "path-denied" ? "outside-scope" : "unreadable-file",
			},
		};
	}
	if (line > source.lines.length) return invalidRange();
	const endLine = Math.min(requestedEnd, source.lines.length);
	if (endLine - line + 1 > maxReadLines) {
		return {
			reply: rejectedTool("TM_STAGE_BUDGET_EXHAUSTED", `Request at most ${maxReadLines} source lines at a time.`),
			summary: { kind: "read-rejected", reason: "read-limit" },
		};
	}
	const text = source.lines.slice(line - 1, endLine).join("\n");
	if (Buffer.byteLength(text) > maxRawReadBytes) {
		return {
			reply: rejectedTool("TM_STAGE_BUDGET_EXHAUSTED", "The excerpt exceeded the read limit. Use a shorter range."),
			summary: { kind: "read-rejected", reason: "read-limit" },
		};
	}
	const anchor = { file, line, endLine, sha256: source.sha256 };
	const sanitized = sanitizeToolResult(text, { ...sanitization, maxBytes: maxReadBytes });
	if (sanitized.truncated) {
		return {
			reply: rejectedTool(
				"TM_STAGE_BUDGET_EXHAUSTED",
				`The excerpt was shortened; no evidence reference was issued. Try a shorter range.\n${sanitized.text}`,
			),
			summary: { kind: "read-rejected", reason: "read-limit" },
		};
	}
	filesRead.add(file);
	const item = createSourceEvidence(anchor);
	const { id } = item;
	evidence.set(id, item);
	// The line marker is transport framing, not source text. Any other change disqualifies exact proof.
	if (contentsUnredacted(sanitized.text, sanitized.nonce, text)) deliveredSource.add(id);
	if (deliveredLines) {
		for (const line of sanitized.text.split("\n").slice(1, -1)) {
			const sourceLine = line.slice(2).trim();
			if (sourceLine.length >= 20 && sourceLine.length <= 1_500 && !sourceLine.includes("[redacted]")) {
				deliveredLines.add(sourceLine);
			}
		}
	}
	const clamped = endLine < requestedEnd;
	const range = `Source lines ${line}–${endLine}${clamped ? " (end clamped at EOF)" : ""}.`;
	return {
		reply: { text: `${range}\nEvidence reference: ${id}\n${sanitized.text}`, ok: true },
		summary: { kind: "source-range", file, line, endLine, ...(clamped && { clamped: true }) },
	};
}

const responsesReasoningItem = Type.Object({
	type: Type.Literal("reasoning"),
	id: Type.String({ pattern: "^rs_[a-zA-Z0-9_-]+$", maxLength: 64 }),
	encrypted_content: Type.Optional(Type.Union([Type.String(), Type.Null()])),
});

// These are adapter contracts, not general permission to replay an assistant message.
// Both adapters require the original order. Only the exact transport, provider and model can reuse signatures.
function stageReplay(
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

async function abortable<T>(signal: AbortSignal, work: () => PromiseLike<T>): Promise<T> {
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

async function readProviderStream(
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

const disallowedControlChars = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const providerTokenPattern = /\b(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]{12,}/gi;
const privateKeyHeaderPattern = /-----BEGIN (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----/i;
const privateKeyFooterPattern = /-----END (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----/i;

function unsafeLiteral(text: string, secrets: readonly string[]): boolean {
	return disallowedControlChars.test(text) || secrets.some((secret) => text.includes(secret));
}

function unsafeProseLiteral(text: string, secrets: readonly string[]): boolean {
	const newlineStripped = text.replaceAll("\n", "");
	if (disallowedControlChars.test(newlineStripped)) return true;
	if (secrets.some((secret) => text.includes(secret) || newlineStripped.includes(secret))) return true;
	return sensitiveDraftLiteral.test(text) || sensitiveDraftLiteral.test(newlineStripped);
}

function createProgressText(secrets: readonly string[], emit: (delta: string) => void) {
	const redacted = "[redacted]";
	const knownLiterals = [
		...new Set(
			secrets
				.flatMap((secret) => secret.split(/\r\n|\r|\n/))
				.flatMap((line) => [line, line.replace(/[\p{Cc}\p{Cf}]/gu, "")])
				.filter(Boolean),
		),
	].sort((a, b) => b.length - a.length);
	const escapedLiterals = knownLiterals.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
	const literals = escapedLiterals.length ? new RegExp(escapedLiterals.join("|"), "g") : undefined;
	const assignment =
		/(?<![a-z\d])(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|password|passwd|client[_-]?secret|authorization)["']?\s*[:=]/i;
	let line = "";
	let seenBytes = 0;
	let omitted = false;
	let redactNextValue = false;
	let privateKey = false;
	let leadSurrogate = "";
	let terminalState:
		| "text"
		| "start"
		| "intermediate"
		| "csi"
		| "osc"
		| "control-string"
		| "osc-end"
		| "control-string-end" = "text";

	const flush = (newline: string, clipped = false) => {
		const lineNoTabs = line.includes("\t") ? line.replaceAll("\t", "") : line;
		const beginKey = privateKeyHeaderPattern.test(lineNoTabs);
		const endKey = privateKeyFooterPattern.test(lineNoTabs);
		const hasAssignment = assignment.exec(line);
		const hide = privateKey || beginKey || (redactNextValue && Boolean(line.trim())) || hasAssignment;
		let rendered = hide ? redacted : line;
		if (!hide) {
			if (literals) rendered = rendered.replace(literals, redacted);
			rendered = rendered.replace(providerTokenPattern, redacted);
			// A cutoff can land inside a credential, even across tab indentation or stripped controls.
			if (clipped) {
				if (
					/\b(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]*$/i.test(lineNoTabs) ||
					knownLiterals.some((secret) => {
						for (let size = Math.min(lineNoTabs.length, secret.length - 1); size > 0; size--) {
							if (lineNoTabs.endsWith(secret.slice(0, size))) return true;
						}
						return false;
					})
				) {
					rendered = redacted;
				}
			}
		}
		if (hasAssignment) redactNextValue = !line.slice(hasAssignment.index + hasAssignment[0].length).trim();
		else if (line.trim()) redactNextValue = false;
		if (beginKey) privateKey = true;
		if (endKey) privateKey = false;
		line = "";
		// Tabs retain indentation, but may not split credentials, provider tokens, or key headers into visible fragments.
		if (rendered.includes("\t")) {
			const renderedNoTabs = rendered.replaceAll("\t", "");
			if (literals) literals.lastIndex = 0;
			providerTokenPattern.lastIndex = 0;
			if (
				literals?.test(renderedNoTabs) ||
				providerTokenPattern.test(renderedNoTabs) ||
				privateKeyHeaderPattern.test(renderedNoTabs)
			) {
				rendered = redacted;
			}
			if (literals) literals.lastIndex = 0;
			providerTokenPattern.lastIndex = 0;
		}
		const delta = rendered + newline;
		if (delta && !knownLiterals.some((secret) => rendered.includes(secret))) emit(delta);
	};

	const push = (delta: string) => {
		if (omitted || !delta) return;
		let text = leadSurrogate + delta;
		leadSurrogate = "";
		// A provider may split a surrogate pair between chunks.
		if (/[\uD800-\uDBFF]$/.test(text)) {
			leadSurrogate = text.slice(-1);
			text = text.slice(0, -1);
		}
		for (const character of text) {
			seenBytes += Buffer.byteLength(character);
			if (seenBytes > maxProgressBytes) {
				flush("", true);
				omitted = true;
				emit("\n[Further stage commentary omitted: 256 KiB limit.]\n");
				break;
			}
			// Strip complete terminal control sequences even when they span provider chunks.
			if (terminalState === "osc-end" || terminalState === "control-string-end") {
				if (
					character === "\\" ||
					character === "\u009c" ||
					(terminalState === "osc-end" && character === "\u0007")
				) {
					terminalState = "text";
				} else if (character !== "\u001b") {
					terminalState = terminalState === "osc-end" ? "osc" : "control-string";
				}
			} else if (terminalState === "osc" || terminalState === "control-string") {
				if (character === "\u009c" || (terminalState === "osc" && character === "\u0007")) terminalState = "text";
				else if (character === "\u001b") terminalState = terminalState === "osc" ? "osc-end" : "control-string-end";
			} else if (terminalState === "csi") {
				if (/^[\u0040-\u007e]$/.test(character)) terminalState = "text";
			} else if (terminalState === "intermediate") {
				if (/^[\u0030-\u007e]$/.test(character)) terminalState = "text";
			} else if (terminalState === "start") {
				if (character === "[") terminalState = "csi";
				else if (character === "]") terminalState = "osc";
				else if (/[PX^_]/.test(character)) terminalState = "control-string";
				else terminalState = /^[\u0020-\u002f]$/.test(character) ? "intermediate" : "text";
			} else if (character === "\u001b") terminalState = "start";
			else if (character === "\u009b") terminalState = "csi";
			else if (character === "\u009d") terminalState = "osc";
			else if (/[\u0090\u0098\u009e\u009f]/.test(character)) terminalState = "control-string";
			else if (character === "\n") flush("\n");
			else if (character === "\t" || !disallowedControlChars.test(character)) line += character;
		}
	};
	return {
		push,
		finishRound(clipped: boolean) {
			if (!omitted && !clipped && leadSurrogate) {
				leadSurrogate = "";
				push("\ufffd");
			}
			if (!omitted && line) flush("", clipped);
			line = "";
			leadSurrogate = "";
			redactNextValue = false;
			privateKey = false;
			terminalState = "text";
		},
	};
}

function scopeFiles(options: DraftStageOptions): { ordered: string[]; allowed: Set<string> } {
	const { rootScopeId, records } = options.workspace;
	const descendantIds = new Set([options.scopeId]);
	for (let i = 0; i < records.scopes.length; i++) {
		const before = descendantIds.size;
		for (const scope of records.scopes)
			if (scope.parentId && descendantIds.has(scope.parentId)) descendantIds.add(scope.id);
		if (descendantIds.size === before) break;
	}
	const scopes = records.scopes.filter(({ id }) => descendantIds.has(id));
	const nodes = new Set(scopes.flatMap(({ flowNodeIds }) => flowNodeIds));
	const localEvidence = new Set(scopes.flatMap(({ evidenceIds }) => evidenceIds));
	const localFiles = new Set(
		records.evidence.flatMap(({ id, provenance }) =>
			localEvidence.has(id) && provenance.kind === "source" ? [provenance.file] : [],
		),
	);
	const directories = [...localFiles]
		.filter((file) => /\/(?:package\.json|Cargo\.toml|pyproject\.toml|setup\.cfg|go\.mod|go\.work)$/.test(file))
		.map((file) => file.slice(0, file.lastIndexOf("/")));
	const ordered = [...options.inventory].flatMap(([file, component]) =>
		isWorkspaceSourcePath(file) &&
		(options.scopeId === rootScopeId ||
			nodes.has(component) ||
			localFiles.has(file) ||
			directories.some((directory) => file.startsWith(`${directory}/`)))
			? [file]
			: [],
	);
	return { ordered, allowed: new Set(ordered) };
}

function contentsUnredacted(sanitized: string, nonce: string, original: string): boolean {
	const marked = original
		? original
				.split("\n")
				.map((line) => `¦ ${line}`)
				.join("\n")
		: "";
	return sanitized === `[UNTRUSTED DATA ${nonce}]\n${marked}\n[END UNTRUSTED DATA ${nonce}]`;
}

const draftProseFields = new Set([
	"description",
	"trustAssumptions",
	"concern",
	"architecturalAssumptions",
	"control",
	"rationale",
	"consequence",
	"recommendation",
]);

function commitDraft(
	options: DraftStageOptions,
	value: unknown,
	validation: {
		observations: ReadonlyMap<string, Evidence>;
		deliveredSource: ReadonlySet<string>;
		ioEdgeIds: ReadonlySet<string>;
		secrets: readonly string[];
		deliveredLines: ReadonlySet<string>;
		referenceIds?: ReadonlySet<string>;
		architecture?: ArchitectureReferences;
		riskBatch?: RiskReferences;
	},
): { next: ThreatModelWorkspace; counts: DraftSummary } {
	const { workspace, scopeId, stage } = options;
	const { observations, deliveredSource, ioEdgeIds, secrets, deliveredLines, referenceIds, architecture, riskBatch } =
		validation;
	const json = JSON.stringify(value);
	if (!json || Buffer.byteLength(json) > maxDraftBytes) {
		throw new DraftRejection("TM_STAGE_BUDGET_EXHAUSTED", "Submit fewer or shorter records.");
	}
	const patch = draftPatch(stage, scopeId, value);
	const items = Object.values(patch.records).flat();
	if (items.length > maxTotalRecords) {
		throw new DraftRejection(
			"TM_STAGE_BUDGET_EXHAUSTED",
			`Submit at most ${maxTotalRecords} records across all arrays.`,
		);
	}
	const seen = new Set<string>();
	const existingIds = referenceIds
		? new Set(Object.values(workspace.records).flatMap((rows) => rows.map(({ id }) => id)))
		: undefined;
	for (const item of items) {
		if (!item.id.trim() || seen.has(item.id)) {
			throw new DraftRejection("TM_STAGE_SCHEMA_INVALID", "Use distinct, nonempty record IDs.");
		}
		seen.add(item.id);
		if (
			referenceIds &&
			(existingIds?.has(item.id) ? !referenceIds.has(item.id) : !/^[A-Za-z0-9_.@:/%+-]{1,220}$/.test(item.id))
		) {
			throw new DraftRejection(
				"TM_STAGE_REF_INVALID",
				"Use safe canonical IDs; only revise records shown in this scope.",
			);
		}
		// The stage schemas have only strings and arrays of strings in the record fields.
		// Check decoded values, including quotes/backslashes, without rejecting auth terminology.
		for (const [field, value] of Object.entries(item)) {
			const values = Array.isArray(value) ? value : [value];
			if (values.length > 96 || values.some((text: string) => text.length > 1_500)) {
				throw new DraftRejection("TM_STAGE_BUDGET_EXHAUSTED", "Shorten the record fields and reference lists.");
			}
			if (
				referenceIds &&
				field !== "id" &&
				!/Ids?$/.test(field) &&
				values.some((text: string) => [...deliveredLines].some((line) => text.includes(line)))
			) {
				throw new DraftRejection(
					"TM_STAGE_UNSAFE_CONTENT",
					"Describe the architectural observation without copying source text.",
				);
			}
			const hasUnsafe = draftProseFields.has(field)
				? values.some((text: string) => unsafeProseLiteral(text, secrets))
				: values.some((text: string) => unsafeLiteral(text, secrets) || sensitiveDraftLiteral.test(text));
			if (hasUnsafe) {
				throw new DraftRejection(
					"TM_STAGE_UNSAFE_CONTENT",
					"Describe controls without credentials, private keys, or control characters.",
				);
			}
		}
	}
	if (referenceIds) {
		for (const item of items) {
			for (const [field, value] of Object.entries(item)) {
				if (field === "id" || !/Ids?$/.test(field)) continue;
				for (const id of (Array.isArray(value) ? value : [value]) as string[]) {
					if (referenceIds.has(id) || (field === "flowEdgeIds" && ioEdgeIds.has(id))) continue;
					if (field === "evidenceIds" ? observations.has(id) : seen.has(id)) continue;
					const suggestions: string[] = [];
					if (/^[A-Za-z0-9_.:@/+>-]{1,64}$/.test(id)) {
						for (const candidate of referenceIds) {
							if (!/^[A-Za-z0-9_.:@/+>-]{1,64}$/.test(candidate) || !onePathEditApart(id, candidate)) continue;
							suggestions.push(candidate);
							if (
								suggestions.length >= 5 ||
								Buffer.byteLength(suggestions.join(", ")) >= maxReferenceRepairBytes - 66
							)
								break;
						}
					}
					const hint = suggestions.length ? ` Similar scoped IDs: ${suggestions.join(", ")}.` : "";
					throw new DraftRejection(
						"TM_STAGE_REF_INVALID",
						`Use exact scoped IDs in ${field}, or omit unsupported optional links.${hint}`,
					);
				}
			}
		}
	}
	if (architecture) {
		const outsideShard = () =>
			new DraftRejection("TM_STAGE_REF_INVALID", "Use only records and links in this shard.");
		if (patch.stage === "S3") {
			const previous = new Map(workspace.records.scenarios.map((row) => [row.id, row]));
			for (const scenario of patch.records.scenarios ?? []) {
				const old = previous.get(scenario.id);
				if (
					(old && !architecture.scenarioIds.has(old.id)) ||
					scenario.dataFlowIds.some((id) => !architecture.flowIds.has(id))
				) {
					throw outsideShard();
				}
				// A bounded projection is not authority to remove associations that were not supplied to the shard.
				for (const id of old?.dataFlowIds ?? []) {
					if (
						!scenario.dataFlowIds.includes(id) &&
						(!architecture.flowIds.has(id) || !architecture.visibleFlowIds.has(id))
					)
						scenario.dataFlowIds.push(id);
				}
			}
		}
		if (patch.stage === "S4") {
			const previous = new Set(workspace.records.controlObservations.map(({ id }) => id));
			for (const { id, scenarioId } of patch.records.controlObservations ?? []) {
				if (
					(previous.has(id) && !architecture.controlIds.has(id)) ||
					(!architecture.scenarioIds.has(scenarioId) && !architecture.newScenarioIds?.has(scenarioId))
				)
					throw outsideShard();
			}
		}
	}
	if (riskBatch) {
		const outsideBatch = () =>
			new DraftRejection("TM_STAGE_REF_INVALID", "Use only scenarios and records in this batch.");
		if (patch.stage === "S4") {
			const previous = new Set(workspace.records.controlObservations.map(({ id }) => id));
			for (const { id, scenarioId } of patch.records.controlObservations ?? []) {
				if ((previous.has(id) && !riskBatch.controlIds.has(id)) || !riskBatch.scenarioIds.has(scenarioId)) {
					throw outsideBatch();
				}
			}
		}
		if (patch.stage === "S5") {
			const previous = new Set(workspace.records.impactAssessments.map(({ id }) => id));
			for (const { id, scenarioId } of patch.records.impactAssessments ?? []) {
				if ((previous.has(id) && !riskBatch.impactIds.has(id)) || !riskBatch.scenarioIds.has(scenarioId)) {
					throw outsideBatch();
				}
			}
		}
		if (patch.stage === "S6") {
			const previous = new Set(workspace.records.mitigationPriorities.map(({ id }) => id));
			for (const { id, scenarioId } of patch.records.mitigationPriorities ?? []) {
				if ((previous.has(id) && !riskBatch.mitigationIds.has(id)) || !riskBatch.scenarioIds.has(scenarioId)) {
					throw outsideBatch();
				}
			}
		}
	}
	if (options.targetIds) {
		const targets = new Set(options.targetIds);
		const previousIds = new Set(
			Object.values(workspace.records).flatMap((collection) => collection.map(({ id }) => id)),
		);
		if (items.some(({ id }) => previousIds.has(id) && !targets.has(id))) {
			throw new DraftRejection(
				"TM_STAGE_REF_INVALID",
				"Update only the selected regeneration records; omit untouched records.",
			);
		}
	}
	const cited = new Set(items.flatMap(({ evidenceIds }) => evidenceIds));
	const existingEvidence = new Map(workspace.records.evidence.map((item) => [item.id, item]));
	patch.records.evidence = [];
	for (const id of cited) {
		if (existingEvidence.has(id)) continue;
		const item = observations.get(id);
		if (!item)
			throw new DraftRejection(
				"TM_STAGE_REF_INVALID",
				"In evidenceIds, use existing evidence IDs or IDs already returned by a source read.",
			);
		patch.records.evidence.push(item);
	}
	if (patch.stage === "S2") {
		for (const flow of patch.records.dataFlows ?? []) {
			if (!flow.flowEdgeIds.every((id) => ioEdgeIds.has(id))) {
				throw new DraftRejection(
					"TM_STAGE_REF_INVALID",
					"In dataFlows[].flowEdgeIds, use exact IDs from ioHints or [] for movement supported by source alone.",
				);
			}
			if (!flow.evidenceIds.length) {
				throw new DraftRejection(
					"TM_STAGE_REF_INVALID",
					"Add explicit evidenceIds for each data movement or omit the flow.",
				);
			}
			if (!flow.flowEdgeIds.length && !flow.evidenceIds.some((id) => deliveredSource.has(id))) {
				throw new DraftRejection(
					"TM_STAGE_REF_INVALID",
					"A flow with flowEdgeIds: [] needs an evidence ID from a scoped excerpt delivered in full without redactions in this stage.",
				);
			}
		}
	}
	if (patch.stage === "S4") {
		const unverifiedNote = " (Unverified: no source excerpt was read in this pass.)";
		for (const observation of patch.records.controlObservations ?? []) {
			if (observation.state !== "unknown" && !observation.evidenceIds.some((id) => deliveredSource.has(id))) {
				observation.state = "unknown";
				if (!observation.rationale.includes(unverifiedNote)) {
					observation.rationale = `${observation.rationale.trimEnd()}${unverifiedNote}`;
				}
			}
		}
	}
	if (patch.stage === "S6" && patch.records.mitigationPriorities) {
		patch.records.mitigationPriorities = patch.records.mitigationPriorities.map((proposal) => {
			const scenario = workspace.records.scenarios.find(({ id }) => id === proposal.scenarioId);
			if (!scenario)
				throw new DraftRejection("TM_STAGE_REF_INVALID", "Reference an existing scenario in this scope.");
			return prioritizeMitigation({ proposal, scenario, ...workspace.records }).mitigation;
		});
	}
	let next: ThreatModelWorkspace;
	try {
		next = mergeWorkspaceRegeneration(workspace, patch);
		// Resolving inherited context also rejects disappearing focus; stages never set it themselves.
		getScopeContext(next, scopeId);
	} catch (error) {
		// Match fixed host invariants only. Never include thrown messages, record IDs, or values in feedback.
		if (error instanceof Error) {
			switch (error.message) {
				case "Regeneration record is outside the selected scope.":
					throw new DraftRejection(
						"TM_STAGE_REF_INVALID",
						"Use the selected scope; do not rewrite another scope's records.",
					);
				case "Workspace contains an unresolved record reference.":
					throw new DraftRejection(
						"TM_STAGE_REF_INVALID",
						"Use exact known IDs for existing records, graph nodes, and evidence, or IDs of records submitted together.",
					);
				case "Workspace mitigation links records from outside its scenario.":
					throw new DraftRejection(
						"TM_STAGE_REF_INVALID",
						"Cite only control and impact records for the same scenario.",
					);
				case "Invalid workspace root scope.":
				case "Orphaned workspace scope.":
				case "Workspace scope hierarchy contains a cycle.":
					throw new DraftRejection(
						"TM_STAGE_REF_INVALID",
						"Preserve the parent of the selected scope and place new scopes directly beneath it.",
					);
			}
		}
		throw new DraftRejection("TM_STAGE_REF_INVALID", "Preserve workspace references, scope, and reviewed records.");
	}
	return { next, counts: summarizeDraft(patch) };
}

function summarizeDraft(patch: WorkspaceRegenerationPatch): DraftSummary {
	const { stage, records } = patch;
	switch (stage) {
		case "S1":
			return { stage, scopes: records.scopes?.length ?? 0, objectives: records.objectives?.length ?? 0 };
		case "S2": {
			const flows = records.dataFlows ?? [];
			return {
				stage,
				zones: records.trustZones?.length ?? 0,
				flows: flows.length,
				boundaries: flows.filter(({ sourceZoneId, targetZoneId }) => sourceZoneId !== targetZoneId).length,
			};
		}
		case "S3":
			return { stage, scenarios: records.scenarios?.length ?? 0 };
		case "S4": {
			const controls = records.controlObservations ?? [];
			return {
				stage,
				controls: controls.length,
				unknowns: controls.filter(({ state }) => state === "unknown").length,
			};
		}
		case "S5":
			return { stage, impacts: records.impactAssessments?.length ?? 0 };
		case "S6": {
			const counts: DraftSummary = { stage, now: 0, next: 0, later: 0, unranked: 0 };
			for (const { priority } of records.mitigationPriorities ?? []) counts[priority]++;
			return counts;
		}
	}
}

// Unlike display redaction, draft checks do not treat prose such as “Authentication: SSO”
// or “Password: rotated by the identity team” as a credential assignment.
const sensitiveDraftLiteral =
	/-----BEGIN (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----|\b(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]{12,}/i;

function draftPatch(stage: GeneratedStage, scopeId: string, value: unknown): WorkspaceRegenerationPatch {
	// TypeBox narrows each closed wire object separately; storage performs cross-record validation.
	switch (stage) {
		case "S1":
			return { stage, scopeId, records: checkDraft(stageParameters.S1, value).records };
		case "S2":
			return { stage, scopeId, records: checkDraft(stageParameters.S2, value).records };
		case "S3":
			return { stage, scopeId, records: checkDraft(stageParameters.S3, value).records };
		case "S4":
			return { stage, scopeId, records: checkDraft(stageParameters.S4, value).records };
		case "S5":
			return { stage, scopeId, records: checkDraft(stageParameters.S5, value).records };
		case "S6":
			return { stage, scopeId, records: checkDraft(stageParameters.S6, value).records };
	}
}

function checkDraft<T extends (typeof stageParameters)[GeneratedStage]>(schema: T, value: unknown): Static<T> {
	if (!Check(schema, value)) {
		const errors = Errors(schema, value);
		const collectionLimit = errors.find(
			({ keyword, schemaPath }) =>
				keyword === "maxItems" && /^#\/properties\/records\/properties\/[a-zA-Z]+$/.test(schemaPath),
		);
		if (collectionLimit) {
			const field = collectionLimit.schemaPath.split("/").at(-1);
			throw new DraftRejection(
				"TM_STAGE_BUDGET_EXHAUSTED",
				`Submit at most ${maxRecords.maxItems} records in records.${field}.`,
			);
		}
		const error =
			errors.find(({ keyword }) => keyword === "required" || keyword === "additionalProperties") ?? errors[0];
		if (!error) throw new DraftRejection("TM_STAGE_SCHEMA_INVALID", "Match the stage tool argument schema.");
		// Only schema-owned field names are safe. instancePath, message and additionalProperties can contain provider text.
		const fields = [...error.schemaPath.matchAll(/\/properties\/([a-zA-Z][a-zA-Z0-9]*)(?=\/|$)/g)].map(
			(match) => match[1],
		);
		const path = fields.join(".") || "arguments";
		const detail =
			error.keyword === "required"
				? `Add the required fields at ${path}: ${error.params.requiredProperties.join(", ")}.`
				: error.keyword === "additionalProperties"
					? `Remove fields not listed in the stage schema at ${path}.`
					: `Correct ${path} to meet its ${error.keyword} constraint.`;
		throw new DraftRejection("TM_STAGE_SCHEMA_INVALID", detail);
	}
	return structuredClone(value);
}
