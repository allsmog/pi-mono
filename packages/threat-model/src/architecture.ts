import { type Static, Type } from "typebox";

// Model identifiers are opaque, not filesystem paths or addresses.
export const IdSchema = Type.String({ minLength: 1, pattern: "\\S" });
export const IdListSchema = Type.Array(IdSchema, { uniqueItems: true });
export const TextSchema = Type.String({ minLength: 1, pattern: "\\S" });
export const ClosedObject = { additionalProperties: false } as const;

export const BusinessObjectiveSchema = Type.Object(
	{
		id: IdSchema,
		title: TextSchema,
		description: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type BusinessObjective = Static<typeof BusinessObjectiveSchema>;

/** A project or nested area of architectural review. Omit parentId for the root. */
export const ScopeSchema = Type.Object(
	{
		id: IdSchema,
		parentId: Type.Optional(IdSchema),
		title: TextSchema,
		description: TextSchema,
		objectiveIds: IdListSchema,
		flowNodeIds: IdListSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type Scope = Static<typeof ScopeSchema>;

export const TrustZoneSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		title: TextSchema,
		trustAssumptions: Type.Array(TextSchema),
		flowNodeIds: IdListSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type TrustZone = Static<typeof TrustZoneSchema>;

/** A communication or data dependency between architectural zones, possibly the same zone. */
export const DataFlowSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		title: TextSchema,
		sourceZoneId: IdSchema,
		targetZoneId: IdSchema,
		dataCategories: Type.Array(TextSchema),
		flowEdgeIds: IdListSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type DataFlow = Static<typeof DataFlowSchema>;

/** Exact source coordinates from a guarded read; contains no source content. */
export interface SourceProofPointer {
	file: string;
	line: number;
	endLine: number;
	sha256: string;
}

/** A source for a claim; an inference is not a directly observed source. */
export const EvidenceSchema = Type.Object(
	{
		id: IdSchema,
		summary: TextSchema,
		provenance: Type.Union([
			Type.Object(
				{
					kind: Type.Literal("source"),
					file: TextSchema,
					line: Type.Integer({ minimum: 1 }),
					endLine: Type.Optional(Type.Integer({ minimum: 1 })),
					revision: Type.Optional(TextSchema),
					sha256: Type.Optional(Type.String({ pattern: "^[a-f0-9]{64}$" })),
				},
				ClosedObject,
			),
			Type.Object({ kind: Type.Literal("flow-graph"), nodeIds: IdListSchema, edgeIds: IdListSchema }, ClosedObject),
			Type.Object({ kind: Type.Literal("documentation"), reference: TextSchema }, ClosedObject),
			Type.Object({ kind: Type.Literal("stakeholder"), attributedTo: TextSchema }, ClosedObject),
			Type.Object(
				{
					kind: Type.Literal("inference"),
					basisEvidenceIds: Type.Array(IdSchema, { minItems: 1, uniqueItems: true }),
				},
				ClosedObject,
			),
		]),
	},
	ClosedObject,
);
export type Evidence = Static<typeof EvidenceSchema>;
