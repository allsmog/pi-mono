import { type Static, Type } from "typebox";
import { FlowGraphSchema } from "../flow/types.ts";
import {
	BusinessObjectiveSchema,
	ClosedObject,
	DataFlowSchema,
	EvidenceSchema,
	IdSchema,
	ScopeSchema,
	TextSchema,
	TrustZoneSchema,
} from "./architecture.ts";
import { ContestRecordSchema, DecisionRecordSchema, ModelRecordRefSchema } from "./review.ts";
import {
	ControlObservationSchema,
	ImpactAssessmentSchema,
	MitigationPrioritySchema,
	ThreatScenarioSchema,
} from "./risk.ts";

export const StageIdSchema = Type.Union([
	Type.Literal("S1"),
	Type.Literal("S2"),
	Type.Literal("S3"),
	Type.Literal("S4"),
	Type.Literal("S5"),
	Type.Literal("S6"),
	Type.Literal("S7"),
]);
export type StageId = Static<typeof StageIdSchema>;

/** Serializable architectural records for a workspace. */
export const ModelRecordsSchema = Type.Object(
	{
		objectives: Type.Array(BusinessObjectiveSchema),
		scopes: Type.Array(ScopeSchema),
		trustZones: Type.Array(TrustZoneSchema),
		dataFlows: Type.Array(DataFlowSchema),
		scenarios: Type.Array(ThreatScenarioSchema),
		controlObservations: Type.Array(ControlObservationSchema),
		impactAssessments: Type.Array(ImpactAssessmentSchema),
		mitigationPriorities: Type.Array(MitigationPrioritySchema),
		evidence: Type.Array(EvidenceSchema),
		contests: Type.Array(ContestRecordSchema),
		decisions: Type.Array(DecisionRecordSchema),
	},
	ClosedObject,
);
export type ModelRecords = Static<typeof ModelRecordsSchema>;

/** A provider and model as a provider response reported them. */
export const ServedModelSchema = Type.Object({ provider: TextSchema, id: TextSchema }, ClosedObject);
export type ServedModel = Static<typeof ServedModelSchema>;

/** One append-only stage completion receipt. Resume and survey staleness are derived from these receipts. */
export const StageCompletionSchema = Type.Object(
	{
		scopeId: IdSchema,
		stage: StageIdSchema,
		completedAt: TextSchema,
		// S1 and S2 only: the survey fingerprint the stage was drafted against.
		inputsHash: Type.Optional(Type.String({ pattern: "^[a-f0-9]{64}$" })),
		// Drafted stages only: each distinct model that served the stage's requests.
		models: Type.Optional(Type.Array(ServedModelSchema, { minItems: 1 })),
		// The Pi version that recorded the receipt.
		piVersion: Type.Optional(TextSchema),
	},
	ClosedObject,
);
export type StageCompletion = Static<typeof StageCompletionSchema>;

/** Selection state kept separate from the architectural records. */
export const UIFocusSchema = Type.Object(
	{
		scopeId: IdSchema,
		stage: StageIdSchema,
		record: Type.Optional(ModelRecordRefSchema),
	},
	ClosedObject,
);
export type UIFocus = Static<typeof UIFocusSchema>;

/** The versioned workbench wire contract, not a stage runner or target interface. */
export const ThreatModelWorkspaceSchema = Type.Object(
	{
		version: Type.Literal(1),
		flowGraph: FlowGraphSchema,
		rootScopeId: IdSchema,
		records: ModelRecordsSchema,
		completions: Type.Array(StageCompletionSchema),
		focus: Type.Optional(UIFocusSchema),
	},
	ClosedObject,
);
export type ThreatModelWorkspace = Static<typeof ThreatModelWorkspaceSchema>;
