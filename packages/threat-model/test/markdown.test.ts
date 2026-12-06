import { describe, expect, it } from "vitest";
import { compileMermaidDfd } from "../src/dfd/mermaid-compiler.ts";
import { exportThreatModelMarkdown } from "../src/exporters/markdown.ts";
import type { ThreatModelWorkspace } from "../src/workspace.ts";

function model(): ThreatModelWorkspace {
	return {
		version: 1,
		rootScopeId: "root",
		flowGraph: {
			version: 1,
			project: {
				name: "Order review",
				root: "/fixtures",
				scannedAt: "",
				gitBranch: "",
				fileCount: 0,
				lineCount: 0,
				durationMs: 0,
				languages: [],
			},
			nodes: [
				{
					id: "order",
					label: "Order reader",
					kind: "process",
					boundary: "project",
					description: "",
					files: [],
					technologies: [],
				},
			],
			edges: [],
			files: [],
			warnings: [],
		},
		records: {
			scopes: [
				{
					id: "root",
					title: "Order service",
					description: "Project context",
					objectiveIds: ["availability"],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "child",
					parentId: "root",
					title: "Order reader",
					description: "Scoped context",
					objectiveIds: [],
					flowNodeIds: ["order"],
					evidenceIds: [],
				},
				{
					id: "sibling",
					parentId: "root",
					title: "Separate area",
					description: "Other context",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: ["unrelated"],
				},
			],
			objectives: [
				{
					id: "availability",
					title: "Keep orders available",
					description: "Support order review",
					evidenceIds: [],
				},
			],
			trustZones: [
				{
					id: "internal",
					scopeId: "root",
					title: "Order service zone",
					trustAssumptions: ["Reviewed service boundary"],
					flowNodeIds: ["order"],
					evidenceIds: [],
				},
			],
			dataFlows: [],
			scenarios: [
				{
					id: "review",
					scopeId: "child",
					title: "Order review availability",
					concern: "Order review can be delayed",
					architecturalAssumptions: ["Records arrive asynchronously"],
					objectiveIds: ["availability"],
					trustZoneIds: ["internal"],
					dataFlowIds: [],
					evidenceIds: ["observed", "inferred"],
				},
			],
			controlObservations: [
				{
					id: "control",
					scenarioId: "review",
					control: "Operation fallback",
					state: "unknown",
					rationale: "No walkthrough recorded",
					evidenceIds: [],
				},
			],
			impactAssessments: [
				{
					id: "impact",
					scenarioId: "review",
					objectiveIds: ["availability"],
					level: "moderate",
					consequence: "Delayed review",
					evidenceIds: [],
				},
			],
			mitigationPriorities: [
				{
					id: "proposal",
					scenarioId: "review",
					controlObservationIds: ["control"],
					impactAssessmentIds: ["impact"],
					priority: "unranked",
					recommendation: "Review fallback ownership",
					rationale: "Control state is unknown",
					evidenceIds: [],
				},
			],
			evidence: [
				{
					id: "observed",
					summary: "Recorded mechanism",
					provenance: {
						kind: "source",
						file: "src/order.ts",
						line: 3,
						endLine: 7,
						revision: "abcde",
						sha256: "a".repeat(64),
					},
				},
				{
					id: "inferred",
					summary: "Review timing assumption",
					provenance: { kind: "inference", basisEvidenceIds: ["graph", "observed"] },
				},
				{
					id: "graph",
					summary: "Modeled component",
					provenance: { kind: "flow-graph", nodeIds: ["order"], edgeIds: [] },
				},
				{
					id: "reviewer",
					summary: "Reviewer observation",
					provenance: { kind: "stakeholder", attributedTo: "Service owner" },
				},
				{
					id: "unrelated",
					summary: "Unrelated notes",
					provenance: { kind: "documentation", reference: "Other design" },
				},
			],
			contests: [
				{
					id: "concern",
					scopeId: "child",
					target: { kind: "scenario", id: "review" },
					raisedBy: "Reviewer",
					raisedAt: "2026-01-01",
					concern: "Confirm the ownership assumption",
					evidenceIds: ["reviewer"],
				},
			],
			decisions: [
				{
					id: "decision",
					scopeId: "child",
					target: { kind: "scenario", id: "review" },
					contestId: "concern",
					decidedBy: "Service owner",
					decidedAt: "2026-01-02",
					outcome: "accept",
					rationale: "Architectural assumption recorded",
					evidenceIds: [],
				},
			],
		},
		snapshots: [],
	};
}

describe("exportThreatModelMarkdown", () => {
	it("exposes nested scope links, compiler output, qualitative priorities, provenance and review history", () => {
		const workspace = model();
		const output = exportThreatModelMarkdown(workspace);
		expect(output).toContain("- [Order service](#scope-1)\n    - [Order reader](#scope-2)");
		expect(output).toContain('id="scope-2"');
		expect(output).toContain("**Inherited from:** [Order service](#scope-1)");
		const [diagram] = compileMermaidDfd(workspace.flowGraph, workspace.records, "child");
		expect(output).toContain(`\n\`\`\`mermaid\n${diagram.source}\`\`\`\n`);
		expect(output).toContain("**State:** unknown");
		expect(output).toContain("**Priority:** unranked");
		expect(output).toContain("**Location:** src/order.ts&#58;3–7");
		expect(output).toContain("**Revision:** abcde");
		expect(output).toContain("a".repeat(64));
		expect(output).toContain("Inference &#40;not direct observation&#41;");
		expect(output).toContain("**Basis evidence:** [graph](#evidence-1), [observed](#evidence-3)");
		expect(output).toContain("**Status:** Resolved");
		expect(output).toContain("**Decided by:** Service owner");
		expect(output).toContain("**Contest ID:** concern");
	});

	it("exports a capture's scope, ancestors' context and evidence basis without exporting sibling scopes", () => {
		const workspace = model();
		workspace.snapshots.push({
			id: "capture",
			scopeId: "child",
			stage: "S7",
			revision: 2,
			capturedAt: "2026-01-02",
			records: structuredClone(workspace.records),
		});
		workspace.records.scopes[1].description = "Current workspace only";
		const options = { snapshotId: "capture" };
		const output = exportThreatModelMarkdown(workspace, options);
		expect(output).toContain("**Snapshot:** capture, Stage S7, Revision 2");
		expect(output).toContain("not a historical graph");
		expect(output).toContain("Scoped context");
		expect(output).toContain("Order service zone");
		expect(output).toContain("Modeled component");
		expect(output).not.toContain("Separate area");
		expect(output).not.toContain("Unrelated notes");
		expect(output).not.toContain("Current workspace only");
		workspace.flowGraph.nodes.length = 0;
		expect(exportThreatModelMarkdown(workspace, options)).toContain(
			"could not be diagrammed against the current workspace graph",
		);
		expect(() => exportThreatModelMarkdown(workspace, { snapshotId: "missing" })).toThrow(
			"Unknown threat model snapshot",
		);
	});

	it("stays deterministic and renders Markdown punctuation, URL-like text and newlines as data", () => {
		const workspace = model();
		workspace.records.scopes[1].title = "[Name](example) <review>";
		workspace.records.scopes[1].description = "# Heading\n```text\nwww.example.test https://example.test";
		const output = exportThreatModelMarkdown(workspace);
		expect(output).toContain("[&#91;Name&#93;&#40;example&#41; &#60;review&#62;](#scope-2)");
		expect(output).toContain("&#35; Heading &#96;&#96;&#96;text www&#46;example.test https&#58;//example.test");
		workspace.records.scopes.reverse();
		workspace.records.evidence.reverse();
		expect(exportThreatModelMarkdown(workspace)).toBe(output);
	});

	it("escapes ordered-list prefixes, falls back on control-only labels, and retains contest/decision target evidence in snapshots", () => {
		const workspace = model();
		workspace.records.scopes[1].title = "\u200b\u0007\u202e";
		workspace.records.scopes[1].description = "1. Ordered list attempt";
		workspace.records.evidence.push(
			{
				id: "contested-ev",
				summary: "Evidence targeted by contest",
				provenance: { kind: "documentation", reference: "Target doc A" },
			},
			{
				id: "decided-ev",
				summary: "Evidence targeted by decision",
				provenance: { kind: "documentation", reference: "Target doc B" },
			},
		);
		workspace.records.contests.push({
			id: "ev-contest",
			scopeId: "child",
			target: { kind: "evidence", id: "contested-ev" },
			raisedBy: "Reviewer",
			raisedAt: "2026-01-03",
			concern: "Check contested evidence",
			evidenceIds: [],
		});
		workspace.records.decisions.push({
			id: "ev-decision",
			scopeId: "child",
			target: { kind: "evidence", id: "decided-ev" },
			decidedBy: "Owner",
			decidedAt: "2026-01-04",
			outcome: "accept",
			rationale: "Verified target evidence",
			evidenceIds: [],
		});
		workspace.snapshots.push({
			id: "ev-snap",
			scopeId: "child",
			stage: "S7",
			revision: 1,
			capturedAt: "2026-01-05",
			records: structuredClone(workspace.records),
		});

		const output = exportThreatModelMarkdown(workspace, { snapshotId: "ev-snap" });
		expect(output).toContain("- [Unnamed](#scope-1)");
		expect(output).toContain("## Unnamed");
		expect(output).toContain("1&#46; Ordered list attempt");
		expect(output).toContain("Evidence targeted by contest");
		expect(output).toContain("Evidence targeted by decision");
		expect(output).not.toContain("Unrelated notes");
	});
});
