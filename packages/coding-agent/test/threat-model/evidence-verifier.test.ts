import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { FlowGraph } from "../../src/flow/types.ts";
import type { Evidence } from "../../src/threat-model/architecture.ts";
import { verifyEvidence } from "../../src/threat-model/verify/evidence-verifier.ts";

let root: string;
const content = "load notes\nwrite notes\n";
const graph: FlowGraph = {
	version: 1,
	project: {
		name: "Notes",
		root: "/untrusted",
		scannedAt: "",
		gitBranch: "",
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
			files: [],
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
	warnings: [],
	files: [],
};

beforeEach(async () => {
	root = await mkdtemp(join(tmpdir(), "tm-evidence-"));
	await writeFile(join(root, "notes.txt"), content);
});

afterEach(async () => {
	await rm(root, { recursive: true, force: true });
});

function evidence(id: string, provenance: Evidence["provenance"]): Evidence {
	return { id, provenance, summary: "Evidence about notes" };
}

describe("evidence verification", () => {
	it("distinguishes a verified range from matching supplied bytes", async () => {
		const sha256 = createHash("sha256").update(content).digest("hex");
		const source = { kind: "source", file: "notes.txt", line: 1, endLine: 2, revision: "notes-v1" } as const;
		const records = [
			evidence("range", source),
			evidence("exact", { ...source, sha256 }),
			evidence("stale", { ...source, sha256: "0".repeat(64) }),
			evidence("reversed", { ...source, line: 2, endLine: 1 }),
			evidence("out-of-range", { ...source, endLine: 3 }),
			evidence("outside", { ...source, file: "../notes.txt" }),
			evidence("malformed", { ...source, sha256: "not-a-digest" }),
		];
		expect(await verifyEvidence(records, { root, graph })).toEqual([
			{ id: "range", status: "verified-source", sha256, hash: "observed" },
			{ id: "exact", status: "verified-source", sha256, hash: "matched" },
			{ id: "stale", status: "invalid", issue: "hash-mismatch" },
			{ id: "reversed", status: "invalid", issue: "invalid-range" },
			{ id: "out-of-range", status: "invalid", issue: "invalid-range" },
			{ id: "outside", status: "invalid", issue: "path-denied" },
			{ status: "invalid", issue: "invalid-shape" },
		]);
	});

	it("requires nonempty, existing, unambiguous graph IDs", async () => {
		const records = [
			evidence("valid", { kind: "flow-graph", nodeIds: ["notes"], edgeIds: ["save"] }),
			evidence("unknown", { kind: "flow-graph", nodeIds: ["save"], edgeIds: [] }),
			evidence("empty", { kind: "flow-graph", nodeIds: [], edgeIds: [] }),
		];
		expect(await verifyEvidence(records, { root, graph })).toEqual([
			{ id: "valid", status: "verified-graph" },
			{ id: "unknown", status: "invalid", issue: "unknown-graph-reference" },
			{ id: "empty", status: "invalid", issue: "missing-graph-reference" },
		]);
		const duplicateNodes = { ...graph, nodes: [...graph.nodes, ...graph.nodes] };
		expect(await verifyEvidence(records.slice(0, 1), { root, graph: duplicateNodes })).toEqual([
			{ id: "valid", status: "invalid", issue: "ambiguous-graph-reference" },
		]);
	});

	it("tracks inference chains without elevating them or attributions into verified facts", async () => {
		const records = [
			evidence("inference", { kind: "inference", basisEvidenceIds: ["intermediate", "stakeholder"] }),
			evidence("intermediate", { kind: "inference", basisEvidenceIds: ["doc"] }),
			evidence("doc", { kind: "documentation", reference: "Architecture guide" }),
			evidence("stakeholder", { kind: "stakeholder", attributedTo: "Notes maintainer" }),
			evidence("missing", { kind: "inference", basisEvidenceIds: ["absent"] }),
			evidence("derived", { kind: "inference", basisEvidenceIds: ["missing"] }),
			evidence("cycle-a", { kind: "inference", basisEvidenceIds: ["cycle-b"] }),
			evidence("cycle-b", { kind: "inference", basisEvidenceIds: ["cycle-a"] }),
			evidence("self", { kind: "inference", basisEvidenceIds: ["self"] }),
			evidence("duplicate", { kind: "documentation", reference: "Architecture guide" }),
			evidence("duplicate", { kind: "stakeholder", attributedTo: "Notes maintainer" }),
			evidence("ambiguous", { kind: "inference", basisEvidenceIds: ["duplicate"] }),
		];
		expect(await verifyEvidence(records, { root, graph })).toEqual([
			{ id: "inference", status: "inference" },
			{ id: "intermediate", status: "inference" },
			{ id: "doc", status: "attributed" },
			{ id: "stakeholder", status: "attributed" },
			{ id: "missing", status: "invalid", issue: "missing-basis" },
			{ id: "derived", status: "invalid", issue: "invalid-basis" },
			{ id: "cycle-a", status: "invalid", issue: "cyclic-basis" },
			{ id: "cycle-b", status: "invalid", issue: "cyclic-basis" },
			{ id: "self", status: "invalid", issue: "cyclic-basis" },
			{ id: "duplicate", status: "invalid", issue: "duplicate-id" },
			{ id: "duplicate", status: "invalid", issue: "duplicate-id" },
			{ id: "ambiguous", status: "invalid", issue: "invalid-basis" },
		]);
	});

	it("reports hash mismatch before out-of-range lines and enforces source read budgets cleanly", async () => {
		await writeFile(join(root, "second.txt"), "extra line\n");
		const sha256 = createHash("sha256").update(content).digest("hex");
		const records = [
			evidence("denied", { kind: "source", file: ".env.local", line: 1 }),
			evidence("hash-first", { kind: "source", file: "notes.txt", line: 1, endLine: 99, sha256: "f".repeat(64) }),
			evidence("cached", { kind: "source", file: "notes.txt", line: 1, endLine: 2, sha256 }),
			evidence("over-budget", { kind: "source", file: "second.txt", line: 1 }),
		];
		expect(await verifyEvidence(records, { root, graph, maxSourceReads: 1 })).toEqual([
			{ id: "denied", status: "invalid", issue: "path-denied" },
			{ id: "hash-first", status: "invalid", issue: "hash-mismatch" },
			{ id: "cached", status: "verified-source", sha256, hash: "matched" },
			{ id: "over-budget", status: "invalid", issue: "source-budget-exhausted" },
		]);
	});
});
