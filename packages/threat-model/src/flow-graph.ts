import { type Static, Type } from "typebox";
import { ClosedObject } from "./architecture.ts";

const FlowEvidenceSchema = Type.Object(
	{
		file: Type.String(),
		line: Type.Number(),
		text: Type.String(),
		endLine: Type.Optional(Type.Number()),
		kind: Type.Optional(Type.Union([Type.Literal("call"), Type.Literal("definition"), Type.Literal("reference")])),
	},
	ClosedObject,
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
	ClosedObject,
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
	ClosedObject,
);

/** Structural input contract for a version 1 coding-agent project flow graph. */
export const FlowGraphSchema = Type.Object(
	{
		version: Type.Literal(1),
		analysis: Type.Optional(
			Type.Object(
				{
					engine: Type.Literal("codeboarding"),
					mode: Type.Union([Type.Literal("architecture"), Type.Literal("static")]),
					generatedAt: Type.String(),
					summary: Type.String(),
					sourcePath: Type.Optional(Type.String()),
				},
				ClosedObject,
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
			ClosedObject,
		),
		nodes: Type.Array(FlowNodeSchema),
		edges: Type.Array(FlowEdgeSchema),
		files: Type.Array(
			Type.Object(
				{
					path: Type.String(),
					language: Type.String(),
					lines: Type.Number(),
					componentId: Type.String(),
				},
				ClosedObject,
			),
		),
		warnings: Type.Array(Type.String()),
	},
	ClosedObject,
);

export type FlowGraph = Static<typeof FlowGraphSchema>;
