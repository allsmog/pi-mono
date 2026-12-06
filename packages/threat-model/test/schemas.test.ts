import { Check } from "typebox/value";
import { describe, expect, expectTypeOf, it } from "vitest";
import type { FlowGraph as CodingAgentFlowGraph } from "../../coding-agent/src/flow/types.ts";
import {
	BusinessObjectiveSchema,
	ControlObservationSchema,
	EvidenceSchema,
	type FlowGraph,
	FlowGraphSchema,
	type ModelRecords,
	ScopeSchema,
	ScopeSnapshotSchema,
	type ThreatModelWorkspace,
	ThreatModelWorkspaceSchema,
	UIFocusSchema,
} from "../src/index.ts";

const recordedAt = "2026-12-03T00:00:00Z";
const flowGraph = {
	version: 1,
	analysis: { engine: "codeboarding", mode: "architecture", generatedAt: recordedAt, summary: "Notes workspace." },
	project: {
		name: "Notes",
		root: "/projects/notes",
		scannedAt: recordedAt,
		gitBranch: "main",
		fileCount: 1,
		lineCount: 10,
		durationMs: 5,
		languages: ["TypeScript"],
	},
	nodes: [
		{
			id: "editor",
			label: "Editor",
			kind: "entry",
			boundary: "project",
			description: "Edits local notes.",
			files: ["notes.ts"],
			technologies: ["TypeScript"],
		},
		{
			id: "storage",
			label: "Storage",
			kind: "store",
			boundary: "host",
			description: "Stores local notes.",
			files: [],
			technologies: [],
		},
	],
	edges: [
		{
			id: "save",
			source: "editor",
			target: "storage",
			kind: "write",
			label: "Save notes",
			confidence: "detected",
			evidence: [{ file: "notes.ts", line: 5, text: "Save notes.", kind: "call" }],
			count: 1,
		},
	],
	files: [{ path: "notes.ts", language: "TypeScript", lines: 10, componentId: "editor" }],
	warnings: [],
} satisfies CodingAgentFlowGraph;

const records = {
	objectives: [{ id: "privacy", title: "Keep notes private", description: "Restrict access.", evidenceIds: [] }],
	scopes: [
		{
			id: "app",
			title: "App",
			description: "Notes workspace",
			objectiveIds: ["privacy"],
			flowNodeIds: [],
			evidenceIds: [],
		},
		{
			id: "persistence",
			parentId: "app",
			title: "Persistence",
			description: "Local note storage",
			objectiveIds: ["privacy"],
			flowNodeIds: ["editor", "storage"],
			evidenceIds: ["source"],
		},
	],
	trustZones: [
		{
			id: "project",
			scopeId: "persistence",
			title: "Project",
			trustAssumptions: [],
			flowNodeIds: ["editor"],
			evidenceIds: [],
		},
		{
			id: "host",
			scopeId: "persistence",
			title: "Host",
			trustAssumptions: [],
			flowNodeIds: ["storage"],
			evidenceIds: [],
		},
	],
	dataFlows: [
		{
			id: "notes-write",
			scopeId: "persistence",
			title: "Save notes",
			sourceZoneId: "project",
			targetZoneId: "host",
			dataCategories: ["private notes"],
			flowEdgeIds: ["save"],
			evidenceIds: ["source"],
		},
	],
	scenarios: [
		{
			id: "isolation",
			scopeId: "persistence",
			title: "Storage isolation",
			concern: "Host storage may not preserve the required privacy.",
			architecturalAssumptions: ["Notes remain local."],
			objectiveIds: ["privacy"],
			trustZoneIds: ["host"],
			dataFlowIds: ["notes-write"],
			evidenceIds: ["assessment"],
		},
	],
	controlObservations: [
		{
			id: "access-control",
			scenarioId: "isolation",
			control: "Per-user storage access",
			state: "unknown",
			rationale: "Host policy not documented.",
			evidenceIds: [],
		},
	],
	impactAssessments: [
		{
			id: "confidentiality",
			scenarioId: "isolation",
			objectiveIds: ["privacy"],
			level: "high",
			consequence: "Potential loss of user privacy.",
			evidenceIds: ["assessment"],
		},
	],
	mitigationPriorities: [
		{
			id: "document-storage",
			scenarioId: "isolation",
			controlObservationIds: ["access-control"],
			impactAssessmentIds: ["confidentiality"],
			recommendation: "Document the storage access policy.",
			priority: "next",
			rationale: "The current policy is unknown.",
			evidenceIds: [],
		},
	],
	evidence: [
		{
			id: "source",
			summary: "The app stores notes locally.",
			provenance: { kind: "source", file: "notes.ts", line: 5 },
		},
		{
			id: "assessment",
			summary: "Privacy depends on host storage policy.",
			provenance: { kind: "inference", basisEvidenceIds: ["source"] },
		},
	],
	contests: [
		{
			id: "challenge",
			scopeId: "persistence",
			target: { kind: "impact-assessment", id: "confidentiality" },
			raisedBy: "reviewer",
			raisedAt: recordedAt,
			concern: "The current policy is unknown.",
			evidenceIds: [],
		},
	],
	decisions: [
		{
			id: "review",
			scopeId: "persistence",
			target: { kind: "impact-assessment", id: "confidentiality" },
			contestId: "challenge",
			decidedBy: "owner",
			decidedAt: recordedAt,
			outcome: "defer",
			rationale: "Await documentation.",
			evidenceIds: [],
		},
	],
} satisfies ModelRecords;

const workspace = {
	version: 1,
	flowGraph,
	rootScopeId: "app",
	records,
	snapshots: [{ id: "first-review", scopeId: "app", stage: "S7", revision: 1, capturedAt: recordedAt, records }],
	focus: { scopeId: "app", stage: "S7", snapshotId: "first-review" },
} satisfies ThreatModelWorkspace;

describe("architectural model schemas", () => {
	it("accepts the existing FlowGraph contract in both directions", () => {
		expectTypeOf<FlowGraph>().toExtend<CodingAgentFlowGraph>();
		expectTypeOf<CodingAgentFlowGraph>().toExtend<FlowGraph>();
		expect(Check(FlowGraphSchema, flowGraph)).toBe(true);
		expect(Check(FlowGraphSchema, { ...flowGraph, version: 2 })).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, edges: [{ ...flowGraph.edges[0], confidence: "assumed" }] })).toBe(
			false,
		);
	});

	it("validates a serialized workspace with review history and snapshot focus", () => {
		const wireDocument: unknown = JSON.parse(JSON.stringify(workspace));
		expect(Check(ThreatModelWorkspaceSchema, wireDocument)).toBe(true);
		expect(Check(ThreatModelWorkspaceSchema, { ...workspace, version: 2 })).toBe(false);
	});

	it("requires a control state and distinguishes unknown from absent", () => {
		const { state, ...observation } = records.controlObservations[0];
		expect(state).toBe("unknown");
		expect(Check(ControlObservationSchema, { ...observation, state })).toBe(true);
		expect(Check(ControlObservationSchema, { ...observation, state: "absent" })).toBe(true);
		expect(Check(ControlObservationSchema, observation)).toBe(false);
		expect(Check(ControlObservationSchema, { ...observation, state: false })).toBe(false);
	});

	it("requires an evidence basis for an inference and a location for source evidence", () => {
		const inference = records.evidence[1];
		expect(Check(EvidenceSchema, inference)).toBe(true);
		expect(Check(EvidenceSchema, { ...inference, provenance: { kind: "inference", basisEvidenceIds: [] } })).toBe(
			false,
		);
		expect(Check(EvidenceSchema, { ...inference, provenance: { kind: "source", file: "notes.ts" } })).toBe(false);
	});

	it("accepts an optional lowercase SHA-256 digest for source evidence", () => {
		const source = { kind: "source", file: "notes.ts", line: 5, revision: "main" };
		const evidence = { id: "source", summary: "Source evidence." };
		expect(Check(EvidenceSchema, { ...evidence, provenance: source })).toBe(true);
		expect(Check(EvidenceSchema, { ...evidence, provenance: { ...source, sha256: "ab".repeat(32) } })).toBe(true);
		expect(Check(EvidenceSchema, { ...evidence, provenance: { ...source, sha256: "AB".repeat(32) } })).toBe(false);
		expect(Check(EvidenceSchema, { ...evidence, provenance: { ...source, sha256: "ab".repeat(31) } })).toBe(false);
	});

	it("validates scope snapshot revisions and focus separately", () => {
		expect(Check(ScopeSnapshotSchema, { ...workspace.snapshots[0], revision: 0 })).toBe(false);
		expect(Check(UIFocusSchema, { ...workspace.focus, stage: "S8" })).toBe(false);
		expect(Check(UIFocusSchema, { ...workspace.focus, record: { kind: "scenario", id: "isolation" } })).toBe(true);
		expect(Check(UIFocusSchema, { ...workspace.focus, record: { kind: "scenario" } })).toBe(false);
	});

	it("rejects whitespace-only identifiers and text fields", () => {
		expect(Check(BusinessObjectiveSchema, { ...records.objectives[0], id: "   " })).toBe(false);
		expect(Check(BusinessObjectiveSchema, { ...records.objectives[0], title: "\t\n " })).toBe(false);
		expect(Check(ScopeSchema, { ...records.scopes[0], title: "  ", description: "Valid" })).toBe(false);
		expect(Check(EvidenceSchema, { ...records.evidence[0], summary: "\u00a0 " })).toBe(false);
	});

	it("rejects unknown properties on FlowGraph schemas", () => {
		expect(Check(FlowGraphSchema, { ...flowGraph, extra: true })).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, project: { ...flowGraph.project, extra: 1 } })).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, analysis: { ...flowGraph.analysis, extra: "x" } })).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, nodes: [{ ...flowGraph.nodes[0], extra: true }] })).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, edges: [{ ...flowGraph.edges[0], extra: true }] })).toBe(false);
		expect(
			Check(FlowGraphSchema, {
				...flowGraph,
				edges: [{ ...flowGraph.edges[0], evidence: [{ ...flowGraph.edges[0].evidence[0], extra: true }] }],
			}),
		).toBe(false);
		expect(Check(FlowGraphSchema, { ...flowGraph, files: [{ ...flowGraph.files[0], extra: true }] })).toBe(false);
	});
});
