import { type Static, Type } from "typebox";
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
import { FlowGraphSchema } from "./flow-graph.ts";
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

/** Serializable architectural records for a workspace or captured scope. */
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

/** A captured scope and its records, independent of later workbench edits. */
export const ScopeSnapshotSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		stage: StageIdSchema,
		revision: Type.Integer({ minimum: 1 }),
		capturedAt: TextSchema,
		// An explicit seed uses S1 for display, not as a completion receipt.
		kind: Type.Optional(Type.Literal("seed")),
		records: ModelRecordsSchema,
	},
	ClosedObject,
);
export type ScopeSnapshot = Static<typeof ScopeSnapshotSchema>;

/** Selection state kept separate from the architectural records. */
export const UIFocusSchema = Type.Object(
	{
		scopeId: IdSchema,
		stage: StageIdSchema,
		record: Type.Optional(ModelRecordRefSchema),
		snapshotId: Type.Optional(IdSchema),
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
		snapshots: Type.Array(ScopeSnapshotSchema),
		// Compaction can drop the snapshot without discarding proof that a stage finished.
		completedStages: Type.Optional(
			Type.Array(
				Type.Object(
					{ scopeId: IdSchema, stages: Type.Array(StageIdSchema, { minItems: 1, maxItems: 7 }) },
					ClosedObject,
				),
			),
		),
		// An empty array distinguishes a pending stage from a legacy workspace with no baseline.
		surveyFingerprints: Type.Optional(
			Type.Array(
				Type.Object(
					{
						scopeId: IdSchema,
						stage: Type.Union([Type.Literal("S1"), Type.Literal("S2")]),
						fingerprint: Type.String({ minLength: 64, maxLength: 64, pattern: "^[a-f0-9]{64}$" }),
					},
					ClosedObject,
				),
			),
		),
		focus: Type.Optional(UIFocusSchema),
	},
	ClosedObject,
);
export type ThreatModelWorkspace = Static<typeof ThreatModelWorkspaceSchema>;
