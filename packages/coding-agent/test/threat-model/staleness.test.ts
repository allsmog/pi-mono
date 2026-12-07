import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate } from "node:timers/promises";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FlowGraph } from "../../src/flow/types.ts";
import type { Evidence } from "../../src/threat-model/architecture.ts";
import { checkWorkspaceFreshness, reconcileWorkspaceSurvey } from "../../src/threat-model/workspace/staleness.ts";
import { withoutGraphExcerpts } from "../../src/threat-model/workspace/store.ts";
import type { ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

const content = "Create a note\nSave the note\n";
const sha256 = createHash("sha256").update(content).digest("hex");
let root: string;

beforeEach(async () => {
	root = await mkdtemp(join(tmpdir(), "tm-staleness-"));
	await writeFile(join(root, "notes.txt"), content);
});

afterEach(async () => {
	await rm(root, { recursive: true, force: true });
});

function fixture(evidence: Evidence[] = []): ThreatModelWorkspace {
	return {
		version: 1,
		rootScopeId: "root",
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root: "/not-used-for-source-reads",
				scannedAt: "2026-01-01",
				gitBranch: "main",
				gitCommit: "notes-v1",
				fileCount: 1,
				lineCount: 2,
				durationMs: 0,
				languages: [],
			},
			nodes: [
				{
					id: "notes",
					label: "Notes",
					kind: "process",
					boundary: "project",
					description: "Edits notes",
					files: ["notes.txt"],
					technologies: [],
				},
			],
			edges: [
				{
					id: "save",
					source: "notes",
					target: "notes",
					label: "Save notes",
					kind: "write",
					confidence: "detected",
					evidence: [],
					count: 1,
				},
			],
			files: [],
			warnings: [],
		},
		records: {
			objectives: [],
			scopes: [
				{
					id: "root",
					title: "Notes",
					description: "Notes product",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "editor",
					parentId: "root",
					title: "Editor",
					description: "Create and save notes",
					objectiveIds: [],
					flowNodeIds: ["notes"],
					evidenceIds: [],
				},
			],
			trustZones: [],
			dataFlows: [],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence,
			contests: [],
			decisions: [],
		},
		completions: [],
	};
}

function item(id: string, provenance: Evidence["provenance"]): Evidence {
	return { id, provenance, summary: "Evidence about notes" };
}

const source = { kind: "source", file: "notes.txt", line: 1, endLine: 2 } as const;

function surveyFixture() {
	const workspace = fixture([
		item("note-node", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: [] }),
		item("save-edge", { kind: "flow-graph", nodeIds: [], edgeIds: ["save"] }),
		item("later-node", { kind: "flow-graph", nodeIds: ["page-512"], edgeIds: [] }),
	]);
	const [note] = workspace.flowGraph.nodes;
	for (let i = 1; i <= 512; i++) {
		workspace.flowGraph.nodes.push({ ...note, id: `page-${i}`, label: `Page ${i}`, files: [] });
	}
	const graph = structuredClone(workspace.flowGraph);
	graph.nodes[0].label = "Notebook editor";
	return { workspace, graph, manifests: { modules: [], evidence: [], warnings: [] } };
}

describe("workspace freshness", () => {
	it("preserves reconciliation, fingerprints, and freshness across cooperative yields", async () => {
		const { workspace, graph, manifests } = surveyFixture();
		const before = structuredClone({ workspace, graph });
		const sync = reconcileWorkspaceSurvey(workspace, graph, manifests);
		const { signal } = new AbortController();
		const cooperative = await reconcileWorkspaceSurvey(workspace, graph, manifests, signal);
		expect(cooperative).toEqual(sync);
		expect(cooperative.fingerprints.get(workspace.rootScopeId)).toEqual({
			S1: expect.stringMatching(/^[a-f0-9]{64}$/),
			S2: expect.stringMatching(/^[a-f0-9]{64}$/),
		});
		expect(cooperative.survey.nodes[0].id).not.toBe("notes");
		expect(cooperative.survey.edges[0].source).toBe(cooperative.survey.nodes[0].id);
		expect(cooperative.workspace.flowGraph.nodes[0]).toEqual(workspace.flowGraph.nodes[0]);

		const options = { root, graph };
		const report = await checkWorkspaceFreshness(workspace, { ...options, signal });
		expect(report).toEqual(await checkWorkspaceFreshness(workspace, options));
		expect(report.evidence).toEqual([
			{ evidenceId: "note-node", status: "stale", reason: "graph-reference-changed" },
			{ evidenceId: "save-edge", status: "fresh", reason: "matching-graph-references" },
			{ evidenceId: "later-node", status: "fresh", reason: "matching-graph-references" },
		]);
		expect({ workspace, graph }).toEqual(before);
	});

	it.each(["reconciliation", "freshness"] as const)(
		"cancels cooperative %s without publishing partial results",
		async (operation) => {
			const { workspace, graph, manifests } = surveyFixture();
			const before = structuredClone({ workspace, graph });
			const controller = new AbortController();
			const { signal } = controller;
			let time = 0;
			// Force a slice to expire at a yield point instead of relying on machine speed.
			const clock = vi.spyOn(performance, "now").mockImplementation(() => {
				time += 100;
				return time;
			});
			try {
				const pending =
					operation === "reconciliation"
						? reconcileWorkspaceSurvey(workspace, graph, manifests, signal)
						: checkWorkspaceFreshness(workspace, { root, graph, signal });
				await Promise.all([
					expect(pending).rejects.toMatchObject({ name: "AbortError" }),
					setImmediate().then(() => controller.abort()),
				]);
				expect(clock.mock.calls.length).toBeGreaterThanOrEqual(2);
				expect({ workspace, graph }).toEqual(before);
			} finally {
				clock.mockRestore();
			}
		},
	);

	it("uses the host root and requires a recorded hash for source freshness", async () => {
		const workspace = fixture([
			item("matching", { ...source, sha256, revision: "notes-v1" }),
			item("unhashed", { ...source, revision: "notes-v1" }),
			item("old-revision", { ...source, revision: "notes-v0" }),
			item("missing", { ...source, file: "absent.txt", sha256 }),
			item("invalid-range", { ...source, endLine: 3, sha256 }),
		]);
		const options = { root, graph: structuredClone(workspace.flowGraph) };
		expect((await checkWorkspaceFreshness(workspace, options)).evidence).toEqual([
			{ evidenceId: "matching", status: "fresh", reason: "matching-hash" },
			{ evidenceId: "unhashed", status: "unverified", reason: "missing-source-hash" },
			{ evidenceId: "old-revision", status: "stale", reason: "source-revision-changed" },
			{ evidenceId: "missing", status: "unavailable", reason: "unavailable" },
			{ evidenceId: "invalid-range", status: "unavailable", reason: "invalid-range" },
		]);
		await writeFile(join(root, "notes.txt"), "Save a new note\n");
		expect((await checkWorkspaceFreshness(workspace, options)).evidence[0]).toEqual({
			evidenceId: "matching",
			status: "stale",
			reason: "source-hash-changed",
		});
	});

	it("caps new source reads but reuses the result for a previously read file", async () => {
		const reads = Array.from({ length: 511 }, (_, index) =>
			item(`missing-${index}`, { ...source, file: `note-${index}.txt`, sha256 }),
		);
		await writeFile(join(root, "another.txt"), content);
		const workspace = fixture([
			...reads,
			item("first-read", { ...source, sha256 }),
			item("over-budget", { ...source, file: "another.txt", sha256 }),
			item("cached", { ...source, sha256 }),
		]);
		expect((await checkWorkspaceFreshness(workspace, { root })).evidence.slice(-3)).toEqual([
			{ evidenceId: "first-read", status: "fresh", reason: "matching-hash" },
			{ evidenceId: "over-budget", status: "unverified", reason: "source-budget-exhausted" },
			{ evidenceId: "cached", status: "fresh", reason: "matching-hash" },
		]);
	});

	it("compares referenced graph content, not timestamps, and detects missing or ambiguous records", async () => {
		const workspace = fixture([
			item("node", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: [] }),
			item("edge", { kind: "flow-graph", nodeIds: [], edgeIds: ["save"] }),
			item("unknown", { kind: "flow-graph", nodeIds: ["unknown"], edgeIds: [] }),
		]);
		const next: FlowGraph = structuredClone(workspace.flowGraph);
		next.project.scannedAt = "2026-01-02";
		expect((await checkWorkspaceFreshness(workspace, { root, graph: next })).evidence).toEqual([
			{ evidenceId: "node", status: "fresh", reason: "matching-graph-references" },
			{ evidenceId: "edge", status: "fresh", reason: "matching-graph-references" },
			{ evidenceId: "unknown", status: "unavailable", reason: "missing-graph-reference" },
		]);
		next.nodes[0].description = "Edits and archives notes";
		next.edges = [];
		expect((await checkWorkspaceFreshness(workspace, { root, graph: next })).evidence.slice(0, 2)).toEqual([
			{ evidenceId: "node", status: "stale", reason: "graph-reference-changed" },
			{ evidenceId: "edge", status: "stale", reason: "graph-reference-changed" },
		]);
		next.nodes.push({ ...next.nodes[0] });
		expect((await checkWorkspaceFreshness(workspace, { root, graph: next })).evidence[0]).toEqual({
			evidenceId: "node",
			status: "unavailable",
			reason: "ambiguous-graph-reference",
		});
		expect((await checkWorkspaceFreshness(workspace, { root })).evidence[0]).toEqual({
			evidenceId: "node",
			status: "unverified",
			reason: "missing-current-graph",
		});
	});

	it("propagates stale and unavailable bases without promoting inference or attribution", async () => {
		const workspace = fixture([
			item("dependent", { kind: "inference", basisEvidenceIds: ["infer-unavailable", "infer-stale"] }),
			item("infer-unavailable", { kind: "inference", basisEvidenceIds: ["missing", "infer-unverified"] }),
			item("infer-unverified", { kind: "inference", basisEvidenceIds: ["unhashed", "unchanged"] }),
			item("infer-stale", { kind: "inference", basisEvidenceIds: ["changed"] }),
			item("inferred", { kind: "inference", basisEvidenceIds: ["doc", "unchanged"] }),
			item("unhashed", source),
			item("missing", { ...source, file: "absent.txt", sha256 }),
			item("changed", { ...source, sha256: "0".repeat(64) }),
			item("doc", { kind: "documentation", reference: "Notes handbook" }),
			item("unchanged", { ...source, sha256 }),
			item("cycle-a", { kind: "inference", basisEvidenceIds: ["cycle-b"] }),
			item("cycle-b", { kind: "inference", basisEvidenceIds: ["cycle-a"] }),
		]);
		expect((await checkWorkspaceFreshness(workspace, { root })).evidence).toEqual([
			{ evidenceId: "dependent", status: "stale", reason: "stale-basis" },
			{ evidenceId: "infer-unavailable", status: "unavailable", reason: "unavailable-basis" },
			{ evidenceId: "infer-unverified", status: "unverified", reason: "unverified-basis" },
			{ evidenceId: "infer-stale", status: "stale", reason: "stale-basis" },
			{ evidenceId: "inferred", status: "inference" },
			{ evidenceId: "unhashed", status: "unverified", reason: "missing-source-hash" },
			{ evidenceId: "missing", status: "unavailable", reason: "unavailable" },
			{ evidenceId: "changed", status: "stale", reason: "source-hash-changed" },
			{ evidenceId: "doc", status: "attributed" },
			{ evidenceId: "unchanged", status: "fresh", reason: "matching-hash" },
			{ evidenceId: "cycle-a", status: "unavailable", reason: "unresolved-basis" },
			{ evidenceId: "cycle-b", status: "unavailable", reason: "unresolved-basis" },
		]);
	});

	it("plans only linked scope stages and marks attributed review records for review, not regeneration", async () => {
		const workspace = fixture([item("changed", { ...source, sha256: "0".repeat(64) })]);
		workspace.records.trustZones.push({
			id: "editor-zone",
			scopeId: "editor",
			title: "Editor",
			trustAssumptions: [],
			flowNodeIds: ["notes"],
			evidenceIds: ["changed"],
		});
		const scenario = {
			id: "persistence",
			scopeId: "editor",
			title: "Preserve drafts",
			concern: "Drafts may be lost between sessions",
			architecturalAssumptions: [],
			objectiveIds: [],
			trustZoneIds: ["editor-zone"],
			dataFlowIds: [],
			evidenceIds: [],
		};
		workspace.records.scenarios.push(scenario, { ...scenario, id: "unrelated", scopeId: "root", trustZoneIds: [] });
		workspace.records.controlObservations.push({
			id: "draft-save",
			scenarioId: "persistence",
			control: "Autosave",
			state: "unknown",
			rationale: "Check the updated diagram",
			evidenceIds: [],
		});
		workspace.records.decisions.push({
			id: "review-1",
			scopeId: "editor",
			target: { kind: "scenario", id: "persistence" },
			decidedAt: "2026-01-01",
			decidedBy: "Reviewer",
			outcome: "defer",
			rationale: "Review updated design",
			evidenceIds: [],
		});
		workspace.completions.push({ scopeId: "editor", stage: "S3", completedAt: "2026-01-01" });
		const before = structuredClone(workspace);
		const graph = structuredClone(workspace.flowGraph);
		graph.nodes[0].label = "Notebook editor";
		const { regenerationTargets } = await checkWorkspaceFreshness(workspace, { root, graph });
		expect(regenerationTargets.map(({ scopeId, stage, action }) => [scopeId, stage, action])).toEqual([
			["editor", "S1", "regenerate"],
			["editor", "S2", "regenerate"],
			["editor", "S3", "regenerate"],
			["editor", "S4", "regenerate"],
			["editor", "S7", "review"],
		]);
		expect(regenerationTargets[2]).toMatchObject({
			records: [{ kind: "scenario", id: "persistence" }],
			evidenceIds: ["changed"],
			graphNodeIds: ["notes"],
		});
		expect(workspace).toEqual(before);
	});

	it("normalizes graph excerpts and ignores node.files churn during reconciliation and freshness checks", async () => {
		const workspace = fixture([
			item("note-node", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: [] }),
			item("save-edge", { kind: "flow-graph", nodeIds: [], edgeIds: ["save"] }),
		]);
		workspace.flowGraph.nodes[0].references = [
			{ file: "notes.txt", line: 1, text: "RAW_NODE_EXCERPT", kind: "call" },
		];
		workspace.flowGraph.edges[0].evidence = [{ file: "notes.txt", line: 2, text: "RAW_EDGE_EXCERPT", kind: "call" }];

		const strippedWorkspace = withoutGraphExcerpts(workspace);
		const rawGraph = structuredClone(workspace.flowGraph);
		rawGraph.nodes[0].files = ["notes.txt", "extra.txt"];

		const reconciled = reconcileWorkspaceSurvey(strippedWorkspace, rawGraph, {
			modules: [],
			evidence: [],
			warnings: [],
		});
		expect(reconciled.survey.nodes[0].id).toBe("notes");
		expect(reconciled.survey.edges[0].id).toBe("save");
		expect(reconciled.workspace.flowGraph.nodes[0].files).toEqual(["notes.txt", "extra.txt"]);

		const freshness = await checkWorkspaceFreshness(strippedWorkspace, { root, graph: rawGraph });
		expect(freshness.evidence).toEqual([
			{ evidenceId: "note-node", status: "fresh", reason: "matching-graph-references" },
			{ evidenceId: "save-edge", status: "fresh", reason: "matching-graph-references" },
		]);
	});

	it("updates unreviewed provisional zones and flows in place and prunes unreferenced survey records", () => {
		const base = fixture();
		base.flowGraph.edges[0].evidence = [{ file: "notes.txt", line: 2, text: "save()", kind: "call" }];
		const manifests = { modules: [], evidence: [], warnings: [] };
		const seeded = reconcileWorkspaceSurvey(base, base.flowGraph, manifests).workspace;
		expect(seeded.records.trustZones.map(({ id }) => id)).toEqual(["zone:project"]);
		expect(seeded.records.dataFlows.map(({ id }) => id)).toEqual(["data-flow:save"]);

		const unreferencedNodeId = `survey:${"1".repeat(64)}`;
		const referencedNodeId = `survey:${"2".repeat(64)}`;
		const unreferencedEdgeId = `survey:${"3".repeat(64)}`;
		const [sampleNode] = seeded.flowGraph.nodes;
		const [sampleEdge] = seeded.flowGraph.edges;
		seeded.flowGraph.nodes.push(
			{ ...sampleNode, id: unreferencedNodeId, label: "Dead survey node" },
			{ ...sampleNode, id: referencedNodeId, label: "Cited survey node" },
		);
		seeded.flowGraph.edges.push({
			...sampleEdge,
			id: unreferencedEdgeId,
			source: unreferencedNodeId,
			target: unreferencedNodeId,
		});
		seeded.records.evidence.push(
			item("cited-survey", { kind: "flow-graph", nodeIds: [referencedNodeId], edgeIds: [] }),
		);

		const updatedGraph = structuredClone(base.flowGraph);
		updatedGraph.nodes.push({ ...sampleNode, id: "notes-helper", label: "Notes helper", files: [] });
		updatedGraph.edges[0].label = "Save revised notes";
		const reconciled = reconcileWorkspaceSurvey(seeded, updatedGraph, manifests);
		expect(reconciled.workspace.records.trustZones.map(({ id }) => id)).toEqual(["zone:project"]);
		expect(reconciled.workspace.records.trustZones[0].flowNodeIds).toEqual(["notes", "notes-helper"]);
		expect(reconciled.workspace.records.dataFlows.map(({ id }) => id)).toEqual(["data-flow:save"]);
		expect(reconciled.workspace.records.dataFlows[0].flowEdgeIds).toEqual([reconciled.survey.edges[0].id]);
		const nodeIds = new Set(reconciled.workspace.flowGraph.nodes.map(({ id }) => id));
		const edgeIds = new Set(reconciled.workspace.flowGraph.edges.map(({ id }) => id));
		expect(nodeIds.has(unreferencedNodeId)).toBe(false);
		expect(edgeIds.has(unreferencedEdgeId)).toBe(false);
		expect(nodeIds.has(referencedNodeId)).toBe(true);
	});

	it("suppresses S3-S7 cascade when survey fingerprints are stable and checks sha256 before revision", async () => {
		const workspace = fixture([
			item("evidence:graph:node:notes", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: [] }),
			item("evidence:graph:zone:project", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: [] }),
			item("hashed-old-rev", { ...source, sha256, revision: "notes-v0" }),
			item("bad-hash-same-rev", { ...source, sha256: "0".repeat(64), revision: "notes-v1" }),
		]);
		workspace.records.scopes[1].evidenceIds.push("evidence:graph:node:notes");
		workspace.records.trustZones.push({
			id: "zone:project",
			scopeId: "editor",
			title: "Project",
			trustAssumptions: [],
			flowNodeIds: ["notes"],
			evidenceIds: ["evidence:graph:zone:project"],
		});
		workspace.records.scenarios.push({
			id: "persistence",
			scopeId: "editor",
			title: "Preserve drafts",
			concern: "Drafts may be lost",
			architecturalAssumptions: [],
			objectiveIds: [],
			trustZoneIds: ["zone:project"],
			dataFlowIds: [],
			evidenceIds: [],
		});
		workspace.records.controlObservations.push({
			id: "draft-save",
			scenarioId: "persistence",
			control: "Autosave",
			state: "unknown",
			rationale: "Check diagram",
			evidenceIds: [],
		});
		workspace.records.decisions.push({
			id: "review-1",
			scopeId: "editor",
			target: { kind: "scenario", id: "persistence" },
			decidedAt: "2026-01-01",
			decidedBy: "Reviewer",
			outcome: "defer",
			rationale: "Pending",
			evidenceIds: [],
		});
		const s1Fp = "a".repeat(64);
		const s2Fp = "b".repeat(64);
		workspace.completions.push(
			{ scopeId: "editor", stage: "S1", completedAt: "2026-01-01", inputsHash: "c".repeat(64) },
			{ scopeId: "editor", stage: "S1", completedAt: "2026-01-02", inputsHash: s1Fp },
			{ scopeId: "editor", stage: "S2", completedAt: "2026-01-02", inputsHash: s2Fp },
		);

		const changedGraph = structuredClone(workspace.flowGraph);
		changedGraph.nodes[0].label = "Notebook editor";
		const surveyFingerprints = new Map([["editor", { S1: s1Fp, S2: s2Fp }]]);
		const report = await checkWorkspaceFreshness(workspace, { root, graph: changedGraph, surveyFingerprints });
		expect(report.evidence.slice(2)).toEqual([
			{ evidenceId: "hashed-old-rev", status: "fresh", reason: "matching-hash" },
			{ evidenceId: "bad-hash-same-rev", status: "stale", reason: "source-hash-changed" },
		]);
		expect(report.regenerationTargets).toEqual([]);

		// Non-scaffold evidence on the same zone still triggers regeneration even with stable survey fingerprints.
		workspace.records.trustZones[0].evidenceIds.push("bad-hash-same-rev");
		const withUserEvidence = await checkWorkspaceFreshness(workspace, {
			root,
			graph: changedGraph,
			surveyFingerprints,
		});
		expect(withUserEvidence.regenerationTargets.map(({ stage }) => stage)).toEqual(["S2", "S3", "S4", "S7"]);
	});

	it("leaves evidence over the source read budget unverified without scheduling regeneration", async () => {
		const files = Array.from({ length: 513 }, (_, index) => `note-${String(index).padStart(3, "0")}.txt`);
		await Promise.all(files.map((file) => writeFile(join(root, file), content)));
		const workspace = fixture(files.map((file) => item(file, { ...source, file, sha256 })));
		workspace.records.trustZones.push({
			id: "editor-zone",
			scopeId: "editor",
			title: "Editor",
			trustAssumptions: [],
			flowNodeIds: [],
			evidenceIds: [files[512]],
		});
		const report = await checkWorkspaceFreshness(workspace, { root, graph: structuredClone(workspace.flowGraph) });
		expect(report.evidence.slice(-2)).toEqual([
			{ evidenceId: files[511], status: "fresh", reason: "matching-hash" },
			{ evidenceId: files[512], status: "unverified", reason: "source-budget-exhausted" },
		]);
		expect(report.regenerationTargets).toEqual([]);
	});

	it("hashes graph source anchors when content is available and leaves the rest unverified", async () => {
		const workspace = fixture();
		const graph = structuredClone(workspace.flowGraph);
		graph.edges[0].evidence = [{ file: "notes.txt", line: 2, text: "save()", kind: "call" }];
		graph.nodes[0].references = [{ file: "other.txt", line: 1, text: "notes", kind: "reference" }];
		await writeFile(join(root, "other.txt"), content);
		const manifests = { modules: [], evidence: [], warnings: [] };
		const reconciled = reconcileWorkspaceSurvey(workspace, graph, manifests, undefined, {
			sourceHashes: new Map([["notes.txt", sha256]]),
		}).workspace;
		const anchored = (file: string) =>
			reconciled.records.evidence.find(
				({ id, provenance }) =>
					id.startsWith("evidence:graph-source:") && provenance.kind === "source" && provenance.file === file,
			)!;
		expect(anchored("notes.txt").provenance).toEqual({
			kind: "source",
			file: "notes.txt",
			line: 2,
			revision: "notes-v1",
			sha256,
		});
		expect(anchored("other.txt").provenance).not.toHaveProperty("sha256");

		const freshness = async () =>
			new Map(
				(await checkWorkspaceFreshness(reconciled, { root, graph: reconciled.flowGraph })).evidence.map(
					({ evidenceId, ...status }) => [evidenceId, status],
				),
			);
		const before = await freshness();
		expect(before.get(anchored("notes.txt").id)).toEqual({ status: "fresh", reason: "matching-hash" });
		expect(before.get(anchored("other.txt").id)).toEqual({ status: "unverified", reason: "missing-source-hash" });
		const report = await checkWorkspaceFreshness(reconciled, { root, graph: reconciled.flowGraph });
		expect(report.regenerationTargets).toEqual([]);

		await writeFile(join(root, "notes.txt"), "Save a new note\n");
		expect((await freshness()).get(anchored("notes.txt").id)).toEqual({
			status: "stale",
			reason: "source-hash-changed",
		});
	});

	it("prunes analyzer graph IDs that left the survey unless a record cites them", () => {
		const base = fixture();
		const [note] = base.flowGraph.nodes;
		const [save] = base.flowGraph.edges;
		base.flowGraph.nodes.push(
			{ ...note, id: "removed", label: "Removed component" },
			{ ...note, id: "removed-child", parentId: "removed", label: "Removed child" },
			{ ...note, id: "cited-parent", label: "Cited parent" },
			{ ...note, id: "cited", parentId: "cited-parent", label: "Cited component" },
		);
		base.flowGraph.edges.push(
			{ ...save, id: "removed-edge", source: "removed", target: "removed-child" },
			{ ...save, id: "cited-edge", source: "notes", target: "cited" },
		);
		base.records.evidence.push(item("cited-flow", { kind: "flow-graph", nodeIds: [], edgeIds: ["cited-edge"] }));
		const survey = fixture().flowGraph;
		const { workspace } = reconcileWorkspaceSurvey(base, survey, { modules: [], evidence: [], warnings: [] });
		// A cited node keeps its ancestors so the hierarchy stays valid.
		expect(workspace.flowGraph.nodes.map(({ id }) => id).sort()).toEqual(["cited", "cited-parent", "notes"]);
		expect(workspace.flowGraph.edges.map(({ id }) => id).sort()).toEqual(["cited-edge", "save"]);
	});
});
