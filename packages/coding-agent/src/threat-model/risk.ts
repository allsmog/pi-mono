import { type Static, Type } from "typebox";
import { ClosedObject, IdListSchema, IdSchema, TextSchema } from "./architecture.ts";

/** A defensive design concern, not a confirmed technical finding. */
export const ThreatScenarioSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		title: TextSchema,
		concern: TextSchema,
		architecturalAssumptions: Type.Array(TextSchema),
		objectiveIds: IdListSchema,
		trustZoneIds: IdListSchema,
		dataFlowIds: IdListSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type ThreatScenario = Static<typeof ThreatScenarioSchema>;

export const ControlStateSchema = Type.Union([
	Type.Literal("present"),
	Type.Literal("partial"),
	Type.Literal("absent"),
	Type.Literal("unknown"),
	Type.Literal("not-applicable"),
]);
export type ControlState = Static<typeof ControlStateSchema>;

/** Lack of evidence can be recorded as unknown without claiming the control is absent. */
export const ControlObservationSchema = Type.Object(
	{
		id: IdSchema,
		scenarioId: IdSchema,
		control: TextSchema,
		state: ControlStateSchema,
		rationale: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type ControlObservation = Static<typeof ControlObservationSchema>;

export const ImpactAssessmentSchema = Type.Object(
	{
		id: IdSchema,
		scenarioId: IdSchema,
		objectiveIds: IdListSchema,
		level: Type.Union([Type.Literal("low"), Type.Literal("moderate"), Type.Literal("high"), Type.Literal("unknown")]),
		consequence: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type ImpactAssessment = Static<typeof ImpactAssessmentSchema>;

export const MitigationPrioritySchema = Type.Object(
	{
		id: IdSchema,
		scenarioId: IdSchema,
		controlObservationIds: IdListSchema,
		impactAssessmentIds: IdListSchema,
		recommendation: TextSchema,
		priority: Type.Union([
			Type.Literal("now"),
			Type.Literal("next"),
			Type.Literal("later"),
			Type.Literal("unranked"),
		]),
		rationale: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type MitigationPriority = Static<typeof MitigationPrioritySchema>;
