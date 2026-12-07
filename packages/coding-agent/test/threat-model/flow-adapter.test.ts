import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Value } from "typebox/value";
import { describe, expect, it } from "vitest";
import type { FlowGraph } from "../../src/flow/types.ts";
import type { Evidence } from "../../src/threat-model/architecture.ts";
import { adaptFlowGraph, hashFlowGraphSources } from "../../src/threat-model/scope/flow-adapter.ts";
import type { ManifestScan } from "../../src/threat-model/scope/manifest-scanner.ts";
import { checkWorkspaceFreshness } from "../../src/threat-model/workspace/staleness.ts";
import { ModelRecordsSchema, type ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

function ordersGraph(): FlowGraph {
	const nodes: FlowGraph["nodes"] = [
		{
			id: "orders",
			label: "Orders",
			kind: "process",
			boundary: "project",
			files: [],
			technologies: [],
			description: "",
		},
		{
			id: "api",
			parentId: "orders",
			label: "API",
			kind: "entry",
			boundary: "project",
			files: ["services/orders/api.ts"],
			technologies: [],
			description: "",
		},
		{
			id: "storage",
			label: "Local storage",
			kind: "store",
			boundary: "host",
			files: [],
			technologies: [],
			description: "",
		},
		{
			id: "reports",
			label: "Isolated reports",
			kind: "process",
			boundary: "project",
			files: [],
			technologies: [],
			description: "",
		},
	];
	const anchor = { file: "services/orders/api.ts", line: 4, text: "not retained", kind: "call" } as const;
	return {
		version: 1,
		project: {
			name: "Orders fixture",
			root: "/fixture",
			scannedAt: "",
			gitBranch: "",
			gitCommit: "abc123",
			fileCount: 2,
			lineCount: 20,
			durationMs: 0,
			languages: ["TypeScript"],
		},
		nodes,
		edges: [
			{
				id: "write",
				kind: "write",
				source: "api",
				target: "storage",
				label: "Save order",
				confidence: "inferred",
				evidence: [anchor, anchor],
				count: 1,
			},
			{
				id: "dependency",
				kind: "dependency",
				source: "api",
				target: "reports",
				label: "Imports",
				confidence: "detected",
				evidence: [anchor],
				count: 1,
			},
			{
				id: "call",
				kind: "call",
				source: "api",
				target: "reports",
				label: "Calls",
				confidence: "detected",
				evidence: [anchor],
				count: 1,
			},
			{
				id: "missing",
				kind: "input",
				source: "storage",
				target: "api",
				label: "Reads",
				confidence: "detected",
				evidence: [{ ...anchor, file: "../outside" }],
				count: 1,
			},
			{
				id: "claim",
				kind: "flow",
				source: "api",
				target: "reports",
				label: "Reported flow",
				confidence: "inferred",
				evidence: [anchor],
				count: 1,
			},
		],
		files: [
			{ path: "services/reports/report.ts", componentId: "reports", language: "TypeScript", lines: 5 },
			{ path: "unassigned.ts", componentId: "", language: "TypeScript", lines: 5 },
		],
		warnings: ["Partial static coverage"],
	};
}

function manifestInventory(): ManifestScan {
	const evidence: Evidence = {
		id: "manifest:orders",
		summary: "Package manifest",
		provenance: { kind: "source", file: "services/orders/package.json", line: 1 },
	};
	return {
		modules: [
			{ directory: "services/orders", title: "Orders module", evidenceIds: [evidence.id] },
			{ directory: "services", title: "Services", evidenceIds: [] },
			{ directory: "services/reports", title: "Reports", evidenceIds: [] },
		],
		evidence: [evidence],
		warnings: [],
	};
}

describe("adaptFlowGraph", () => {
	it("preserves nested modules and analyzer groups, including isolated and unassigned components", () => {
		const result = adaptFlowGraph(ordersGraph(), manifestInventory());
		const scopes = Object.fromEntries(result.scopes.map((scope) => [scope.title, scope]));
		expect(scopes["Orders module"].parentId).toBe(scopes.Services.id);
		expect(scopes["Orders module"].evidenceIds).toContain("manifest:orders");
		expect(scopes.Orders.parentId).toBe(scopes["Orders module"].id);
		expect(scopes.Orders.flowNodeIds).toEqual(["api", "orders"]);
		expect(scopes.Reports.flowNodeIds).toEqual(["reports"]);
		expect(scopes["Orders fixture"].flowNodeIds).toEqual(["storage"]);
		expect(result.warnings).toEqual(["Partial static coverage"]);
		const { scopes: modelScopes, trustZones, dataFlows, evidence } = result;
		expect(
			Value.Check(ModelRecordsSchema, {
				scopes: modelScopes,
				trustZones,
				dataFlows,
				evidence,
				objectives: [],
				scenarios: [],
				controlObservations: [],
				impactAssessments: [],
				mitigationPriorities: [],
				contests: [],
				decisions: [],
			}),
		).toBe(true);
	});

	it("separates structural links and unconfirmed claims from source-anchored I/O", () => {
		const result = adaptFlowGraph(ordersGraph());
		expect(result.relationships.map(({ edgeId, classification }) => [edgeId, classification])).toEqual([
			["call", "structural"],
			["claim", "unconfirmed-data-movement"],
			["dependency", "structural"],
			["missing", "unconfirmed-data-movement"],
			["write", "source-supported-data-movement"],
		]);
		expect(result.dataFlows).toMatchObject([
			{
				scopeId: result.rootScopeId,
				title: "Save order",
				sourceZoneId: "zone:project",
				targetZoneId: "zone:host",
				dataCategories: [],
				flowEdgeIds: ["write"],
			},
		]);
		const evidence = result.evidence.filter((item) => result.dataFlows[0].evidenceIds.includes(item.id));
		expect(evidence.map((item) => item.provenance.kind)).toEqual(["source", "flow-graph", "inference"]);
		expect(evidence[0].provenance).toEqual({
			kind: "source",
			file: "services/orders/api.ts",
			line: 4,
			revision: "abc123",
		});
		expect(JSON.stringify(result)).not.toContain("not retained");
		expect(result.trustZones.every((zone) => zone.trustAssumptions[0].includes("Provisional"))).toBe(true);
	});

	it("does not invent a cross-module placement for shared components and is deterministic", () => {
		const graph = ordersGraph();
		graph.nodes[1].files.push("services/reports/shared.ts");
		const manifests = manifestInventory();
		const result = adaptFlowGraph(graph, manifests);
		const scopes = Object.fromEntries(result.scopes.map((scope) => [scope.title, scope]));
		expect(scopes.Orders.parentId).toBe(scopes.Services.id);
		for (const edge of graph.edges) edge.evidence.reverse();
		graph.nodes.reverse();
		graph.edges.reverse();
		graph.files.reverse();
		manifests.modules.reverse();
		expect(adaptFlowGraph(graph, manifests)).toEqual(result);
	});

	it("attaches standalone deployment evidence without inventing a module", () => {
		const manifests = manifestInventory();
		manifests.evidence.push({
			id: "manifest:container",
			summary: "Container configuration",
			provenance: { kind: "source", file: "services/orders/infra/Dockerfile", line: 1 },
		});
		const model = adaptFlowGraph(ordersGraph(), manifests);
		expect(model.scopes.find((scope) => scope.title === "Orders module")?.evidenceIds).toContain(
			"manifest:container",
		);
		expect(model.scopes.some((scope) => scope.title === "infra")).toBe(false);
	});

	it("does not treat a definition-only location as evidence of movement", () => {
		const graph = ordersGraph();
		graph.edges[0].evidence = [{ ...graph.edges[0].evidence[0], kind: "definition" }];
		const model = adaptFlowGraph(graph);
		expect(model.dataFlows).toEqual([]);
		expect(model.relationships.find(({ edgeId }) => edgeId === "write")?.classification).toBe(
			"unconfirmed-data-movement",
		);
	});

	it("rejects cycles and dangling graph references", () => {
		const graph = ordersGraph();
		graph.nodes[0].parentId = "api";
		expect(() => adaptFlowGraph(graph)).toThrow("cycle");
		delete graph.nodes[0].parentId;
		graph.edges[0].target = "unknown";
		expect(() => adaptFlowGraph(graph)).toThrow("unknown endpoint");
	});

	it("records source hashes for graph anchors from host hashes or hashed manifests", () => {
		const graph = ordersGraph();
		const manifestHash = "a".repeat(64);
		const hostHash = "b".repeat(64);
		const manifests = manifestInventory();
		manifests.evidence[0].provenance = {
			kind: "source",
			file: "services/orders/package.json",
			line: 1,
			sha256: manifestHash,
		};
		graph.nodes[0].references = [{ file: "services/orders/package.json", line: 1, text: "", kind: "reference" }];
		const anchored = graph.edges.flatMap(({ evidence }) => evidence).find(({ file }) => file !== "../outside")!;
		const sourceHashes = new Map([
			[anchored.file, hostHash],
			["services/orders/ignored.ts", "not-a-digest"],
		]);
		const hashes = (model: ReturnType<typeof adaptFlowGraph>) =>
			Object.fromEntries(
				model.evidence.flatMap(({ id, provenance }) =>
					id.startsWith("evidence:graph-source:") && provenance.kind === "source"
						? [[provenance.file, provenance.sha256]]
						: [],
				),
			);
		expect(hashes(adaptFlowGraph(graph, manifests, { sourceHashes }))).toEqual({
			"services/orders/package.json": manifestHash,
			[anchored.file]: hostHash,
		});
		expect(Object.values(hashes(adaptFlowGraph(graph)))).toEqual([undefined, undefined]);
	});

	it("hashes cited scanner files so editing one marks its evidence stale", async () => {
		const root = await realpath(await mkdtemp(join(tmpdir(), "tm-flow-hashes-")));
		try {
			const graph = ordersGraph();
			await mkdir(join(root, "services", "orders"), { recursive: true });
			await writeFile(join(root, "services", "orders", "api.ts"), "export function save() {}\n".repeat(5));
			await writeFile(join(root, "outside.ts"), "export const outside = 1;\n");
			graph.edges[0].evidence.push({ file: "linked.ts", line: 1, text: "", kind: "call" });
			await symlink(join(root, "outside.ts"), join(root, "linked.ts"));

			const sourceHashes = await hashFlowGraphSources(root, graph);
			// Symlinks and paths outside the root are never read or hashed.
			expect([...sourceHashes.keys()]).toEqual(["services/orders/api.ts"]);
			const architecture = adaptFlowGraph(graph, undefined, { sourceHashes });
			const cited = architecture.evidence.filter(
				({ provenance }) => provenance.kind === "source" && provenance.file === "services/orders/api.ts",
			);
			expect(cited.length).toBeGreaterThan(0);
			const workspace: ThreatModelWorkspace = {
				version: 1,
				flowGraph: graph,
				rootScopeId: architecture.rootScopeId,
				records: {
					...Value.Create(ModelRecordsSchema),
					scopes: architecture.scopes,
					trustZones: architecture.trustZones,
					dataFlows: architecture.dataFlows,
					evidence: architecture.evidence,
				},
				completions: [],
			};
			const status = async () =>
				new Map(
					(await checkWorkspaceFreshness(workspace, { root })).evidence.map(({ evidenceId, ...rest }) => [
						evidenceId,
						rest,
					]),
				);
			const before = await status();
			for (const { id } of cited) expect(before.get(id)).toEqual({ status: "fresh", reason: "matching-hash" });

			await writeFile(join(root, "services", "orders", "api.ts"), "export function save(order) {}\n".repeat(5));
			const after = await status();
			for (const { id } of cited) expect(after.get(id)).toEqual({ status: "stale", reason: "source-hash-changed" });
		} finally {
			await rm(root, { recursive: true, force: true });
		}
	});
});
