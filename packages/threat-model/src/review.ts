import { type Static, Type } from "typebox";
import { ClosedObject, IdListSchema, IdSchema, TextSchema } from "./architecture.ts";

/** References a model record for discussion, review, or UI selection. */
export const ModelRecordRefSchema = Type.Object(
	{
		kind: Type.Union([
			Type.Literal("objective"),
			Type.Literal("scope"),
			Type.Literal("trust-zone"),
			Type.Literal("data-flow"),
			Type.Literal("scenario"),
			Type.Literal("control-observation"),
			Type.Literal("impact-assessment"),
			Type.Literal("mitigation-priority"),
			Type.Literal("evidence"),
		]),
		id: IdSchema,
	},
	ClosedObject,
);
export type ModelRecordRef = Static<typeof ModelRecordRefSchema>;

/** A recorded disagreement or request for better evidence about an architectural claim. */
export const ContestRecordSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		target: ModelRecordRefSchema,
		raisedBy: TextSchema,
		raisedAt: TextSchema,
		concern: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type ContestRecord = Static<typeof ContestRecordSchema>;

/** An attributed review outcome; an optional contestId links the decision to a disagreement. */
export const DecisionRecordSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		target: ModelRecordRefSchema,
		contestId: Type.Optional(IdSchema),
		decidedBy: TextSchema,
		decidedAt: TextSchema,
		outcome: Type.Union([
			Type.Literal("accept"),
			Type.Literal("revise"),
			Type.Literal("defer"),
			Type.Literal("reject"),
		]),
		rationale: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type DecisionRecord = Static<typeof DecisionRecordSchema>;
