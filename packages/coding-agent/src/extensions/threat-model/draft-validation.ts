import { type Static, type TProperties, type TSchema, Type } from "typebox";
import { Check, Errors } from "typebox/value";
import {
	BusinessObjectiveSchema,
	DataFlowSchema,
	type Evidence,
	ScopeSchema,
	TrustZoneSchema,
} from "../../threat-model/architecture.ts";
import { prioritizeMitigation } from "../../threat-model/risk/prioritizer.ts";
import {
	ControlObservationSchema,
	ImpactAssessmentSchema,
	MitigationPrioritySchema,
	ThreatScenarioSchema,
} from "../../threat-model/risk.ts";
import { getScopeContext } from "../../threat-model/workspace/hierarchy.ts";
import {
	mergeWorkspaceRegeneration,
	type WorkspaceRegenerationPatch,
} from "../../threat-model/workspace/live-editor.ts";
import type { ThreatModelWorkspace } from "../../threat-model/workspace.ts";
import { type DraftPass, type GeneratedStage, type PromptCoverage, pairedStages } from "./prompts.ts";
import { StageFailure, type StageFailureCode } from "./stage-failure.ts";
import type { DraftStageOptions, DraftSummary } from "./stage-tools.ts";

export const closed = { additionalProperties: false } as const;
const maxRecords = { maxItems: 32 } as const;
const maxTotalRecords = 32;
const recordsArgument = <T extends TProperties>(records: T) =>
	Type.Object({ records: Type.Object(records, closed) }, closed);

const optionalRecords = <T extends TSchema>(schema: T) => Type.Optional(Type.Array(schema, maxRecords));
export const stageParameters = {
	S1: recordsArgument({ objectives: optionalRecords(BusinessObjectiveSchema), scopes: optionalRecords(ScopeSchema) }),
	S2: recordsArgument({ trustZones: optionalRecords(TrustZoneSchema), dataFlows: optionalRecords(DataFlowSchema) }),
	S3: recordsArgument({ scenarios: optionalRecords(ThreatScenarioSchema) }),
	S4: recordsArgument({ controlObservations: optionalRecords(ControlObservationSchema) }),
	S5: recordsArgument({ impactAssessments: optionalRecords(ImpactAssessmentSchema) }),
	S6: recordsArgument({ mitigationPriorities: optionalRecords(MitigationPrioritySchema) }),
};

const statusParameter = Type.Union([Type.Literal("draft"), Type.Literal("refused")]);
export const passParameters = {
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

const maxDraftBytes = 64_000;
const maxReferenceRepairBytes = 220;

export class DraftRejection extends Error {
	readonly code: StageFailureCode;

	constructor(code: StageFailureCode, repair: string) {
		super(`${code}: ${repair}`);
		this.code = code;
	}
}

/** Split a paired commit into its two stage drafts; a refusal throws, a malformed pair is rejected for repair. */
export function passDraftValues(pass: DraftPass, value: unknown): unknown[] {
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

export function refsAfterDraft(
	before: ThreatModelWorkspace,
	after: ThreatModelWorkspace,
	visible: ReadonlySet<string>,
) {
	const prior = new Set(recordIds(before));
	return new Set([...visible, ...recordIds(after).filter((id) => !prior.has(id))]);
}

export function recordIds(workspace: ThreatModelWorkspace): string[] {
	return Object.values(workspace.records).flatMap((rows) => rows.map(({ id }) => id));
}

export function onePathEditApart(a: string, b: string): boolean {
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

export const disallowedControlChars = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

export function unsafeLiteral(text: string, secrets: readonly string[]): boolean {
	return disallowedControlChars.test(text) || secrets.some((secret) => text.includes(secret));
}

/** Control characters, a known secret, or a credential-shaped literal. */
export function unsafeText(text: string, secrets: readonly string[]): boolean {
	return unsafeLiteral(text, secrets) || sensitiveDraftLiteral.test(text);
}

function unsafeProseLiteral(text: string, secrets: readonly string[]): boolean {
	const newlineStripped = text.replaceAll("\n", "");
	if (disallowedControlChars.test(newlineStripped)) return true;
	if (secrets.some((secret) => text.includes(secret) || newlineStripped.includes(secret))) return true;
	return sensitiveDraftLiteral.test(text) || sensitiveDraftLiteral.test(newlineStripped);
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

const scopeRepair = "Preserve the parent of the selected scope and place new scopes directly beneath it.";
// Match fixed host invariants only. Never include thrown messages, record IDs, or values in feedback.
const mergeRepairs = new Map([
	[
		"Regeneration record is outside the selected scope.",
		"Use the selected scope; do not rewrite another scope's records.",
	],
	[
		"Workspace contains an unresolved record reference.",
		"Use exact known IDs for existing records, graph nodes, and evidence, or IDs of records submitted together.",
	],
	[
		"Workspace mitigation links records from outside its scenario.",
		"Cite only control and impact records for the same scenario.",
	],
	["Invalid workspace root scope.", scopeRepair],
	["Orphaned workspace scope.", scopeRepair],
	["Workspace scope hierarchy contains a cycle.", scopeRepair],
]);

/** Validate one stage draft against the request's evidence and references and merge it into the workspace. */
export function commitDraft(
	options: DraftStageOptions,
	value: unknown,
	validation: {
		observations: ReadonlyMap<string, Evidence>;
		deliveredSource: ReadonlySet<string>;
		ioEdgeIds: ReadonlySet<string>;
		secrets: readonly string[];
		deliveredLines: ReadonlySet<string>;
		referenceIds?: ReadonlySet<string>;
		batch?: BatchReferences;
	},
): { next: ThreatModelWorkspace; counts: DraftSummary; scenarioIds: ReadonlySet<string> } {
	const { workspace, scopeId, stage } = options;
	const { observations, deliveredSource, ioEdgeIds, secrets, deliveredLines, referenceIds, batch } = validation;
	const json = JSON.stringify(value);
	if (!json || Buffer.byteLength(json) > maxDraftBytes) {
		throw new DraftRejection("TM_STAGE_BUDGET_EXHAUSTED", "Submit fewer or shorter records.");
	}
	// TypeBox narrows each closed wire object separately; storage performs cross-record validation. Each stage's
	// schema yields exactly that stage's records, which TypeScript cannot correlate through the stage union.
	const patch = {
		stage,
		scopeId,
		records: checkDraft(stageParameters[stage], value).records,
	} as WorkspaceRegenerationPatch;
	const items = Object.values(patch.records).flat();
	if (items.length > maxTotalRecords) {
		throw new DraftRejection(
			"TM_STAGE_BUDGET_EXHAUSTED",
			`Submit at most ${maxTotalRecords} records across all arrays.`,
		);
	}
	const seen = new Set<string>();
	const existingIds = referenceIds ? new Set(recordIds(workspace)) : undefined;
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
				: values.some((text: string) => unsafeText(text, secrets));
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
	if (batch) checkBatch(workspace, patch, batch);
	if (options.targetIds) {
		const targets = new Set(options.targetIds);
		const previousIds = new Set(recordIds(workspace));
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
		const repair = error instanceof Error ? mergeRepairs.get(error.message) : undefined;
		throw new DraftRejection(
			"TM_STAGE_REF_INVALID",
			repair ?? "Preserve workspace references, scope, and reviewed records.",
		);
	}
	return {
		next,
		counts: summarizeDraft(patch.stage, patch.records),
		scenarioIds: new Set(items.flatMap((item) => ("scenarioId" in item ? [item.scenarioId] : []))),
	};
}

/** Rows one bounded request was shown, so a draft may revise or extend only those. */
type BatchReferences = {
	/** Restricted flows; scenario links outside them are rejected. Absent when flows were not restricted. */
	flowIds?: ReadonlySet<string>;
	scenarioIds: ReadonlySet<string>;
	/** Flow IDs the request showed; a hidden association is retained rather than treated as removed. */
	visibleFlowIds: ReadonlySet<string>;
	/** Scenarios that the same paired commit declared. */
	newScenarioIds?: ReadonlySet<string>;
};

/** The flows a request showed directly or through a shown scenario's (batch-filtered) links. */
export function visibleFlowIds(
	workspace: ThreatModelWorkspace,
	shown: PromptCoverage,
	flowIds: ReadonlySet<string> | undefined,
): ReadonlySet<string> {
	return new Set([
		...shown.flowIds,
		...workspace.records.scenarios
			.filter(({ id }) => shown.scenarioIds.has(id))
			.flatMap(({ dataFlowIds }) => dataFlowIds.filter((id) => !flowIds || flowIds.has(id))),
	]);
}

/** Reject records outside the batch's scenarios and flows; restore scenario links the batch did not show. */
function checkBatch(workspace: ThreatModelWorkspace, patch: WorkspaceRegenerationPatch, batch: BatchReferences): void {
	const outside = () =>
		new DraftRejection("TM_STAGE_REF_INVALID", "Use only scenarios, flows, and records in this batch.");
	if (patch.stage === "S3") {
		const previous = new Map(workspace.records.scenarios.map((row) => [row.id, row]));
		for (const scenario of patch.records.scenarios ?? []) {
			const old = previous.get(scenario.id);
			if (
				(old && !batch.scenarioIds.has(old.id)) ||
				(batch.flowIds && scenario.dataFlowIds.some((id) => !batch.flowIds?.has(id)))
			)
				throw outside();
			// A bounded projection is not authority to remove associations that were not supplied to the batch.
			for (const id of old?.dataFlowIds ?? []) {
				if (!scenario.dataFlowIds.includes(id) && !batch.visibleFlowIds.has(id)) scenario.dataFlowIds.push(id);
			}
		}
		return;
	}
	let rows: readonly { id: string; scenarioId: string }[] = [];
	let prior: readonly { id: string; scenarioId: string }[] = [];
	if (patch.stage === "S4")
		[rows, prior] = [patch.records.controlObservations ?? [], workspace.records.controlObservations];
	else if (patch.stage === "S5")
		[rows, prior] = [patch.records.impactAssessments ?? [], workspace.records.impactAssessments];
	else if (patch.stage === "S6")
		[rows, prior] = [patch.records.mitigationPriorities ?? [], workspace.records.mitigationPriorities];
	const owners = new Map(prior.map(({ id, scenarioId }) => [id, scenarioId]));
	for (const { id, scenarioId } of rows) {
		const owner = owners.get(id);
		if (owner !== undefined && !batch.scenarioIds.has(owner)) throw outside();
		if (!batch.scenarioIds.has(scenarioId) && !batch.newScenarioIds?.has(scenarioId)) throw outside();
	}
}

/** Count a stage's drafted records for progress display. */
export function summarizeDraft(stage: GeneratedStage, records: Partial<ThreatModelWorkspace["records"]>): DraftSummary {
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
export const sensitiveDraftLiteral =
	/-----BEGIN (?:[A-Z\d ]+ )?PRIVATE KEY(?: BLOCK)?-----|\b(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z\d_-]{12,}/i;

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
