/**
 * Serializable, evidence-backed project overview shared by the scanner, screens, and threat-model workbench.
 * The TypeBox schema is the one definition; the flow modules import only the derived types, so the scanner
 * never loads TypeBox. The schema validates graphs that come back from disk inside a threat-model workspace.
 */
import { type Static, Type } from "typebox";

const Closed = { additionalProperties: false } as const;

const FlowEvidenceSchema = Type.Object(
	{
		file: Type.String(),
		line: Type.Number(),
		text: Type.String(),
		endLine: Type.Optional(Type.Number()),
		kind: Type.Optional(Type.Union([Type.Literal("call"), Type.Literal("definition"), Type.Literal("reference")])),
	},
	Closed,
);

const FlowNodeSchema = Type.Object(
	{
		id: Type.String(),
		label: Type.String(),
		kind: Type.Union([
			Type.Literal("entry"),
			Type.Literal("process"),
			Type.Literal("store"),
			Type.Literal("external"),
		]),
		boundary: Type.Union([Type.Literal("project"), Type.Literal("host"), Type.Literal("network")]),
		description: Type.String(),
		files: Type.Array(Type.String()),
		technologies: Type.Array(Type.String()),
		parentId: Type.Optional(Type.String()),
		references: Type.Optional(Type.Array(FlowEvidenceSchema)),
	},
	Closed,
);

const FlowEdgeSchema = Type.Object(
	{
		id: Type.String(),
		source: Type.String(),
		target: Type.String(),
		label: Type.String(),
		kind: Type.Union([
			Type.Literal("dependency"),
			Type.Literal("read"),
			Type.Literal("write"),
			Type.Literal("network"),
			Type.Literal("execute"),
			Type.Literal("input"),
			Type.Literal("output"),
			Type.Literal("event"),
			Type.Literal("call"),
			Type.Literal("flow"),
		]),
		confidence: Type.Union([Type.Literal("detected"), Type.Literal("inferred")]),
		evidence: Type.Array(FlowEvidenceSchema),
		count: Type.Number(),
		description: Type.Optional(Type.String()),
	},
	Closed,
);

const FlowFileSchema = Type.Object(
	{
		path: Type.String(),
		language: Type.String(),
		lines: Type.Number(),
		componentId: Type.String(),
	},
	Closed,
);

/** Structural contract for a version 1 project flow graph; closed objects reject unknown fields. */
export const FlowGraphSchema = Type.Object(
	{
		version: Type.Literal(1),
		analysis: Type.Optional(
			Type.Object(
				{
					engine: Type.Literal("codeboarding"),
					mode: Type.Literal("architecture"),
					generatedAt: Type.String(),
					summary: Type.String(),
					sourcePath: Type.Optional(Type.String()),
				},
				Closed,
			),
		),
		project: Type.Object(
			{
				name: Type.String(),
				root: Type.String(),
				scannedAt: Type.String(),
				gitBranch: Type.String(),
				gitCommit: Type.Optional(Type.String()),
				fileCount: Type.Number(),
				lineCount: Type.Number(),
				durationMs: Type.Number(),
				languages: Type.Array(Type.String()),
			},
			Closed,
		),
		nodes: Type.Array(FlowNodeSchema),
		edges: Type.Array(FlowEdgeSchema),
		files: Type.Array(FlowFileSchema),
		warnings: Type.Array(Type.String()),
	},
	Closed,
);

export type FlowEvidence = Static<typeof FlowEvidenceSchema>;
export type FlowNode = Static<typeof FlowNodeSchema>;
export type FlowEdge = Static<typeof FlowEdgeSchema>;
export type FlowFile = Static<typeof FlowFileSchema>;
export type FlowGraph = Static<typeof FlowGraphSchema>;
