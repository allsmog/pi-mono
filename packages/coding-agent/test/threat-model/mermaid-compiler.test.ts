import { describe, expect, it } from "vitest";
import type { FlowGraph } from "../../src/flow/types.ts";
import { compileMermaidDfd } from "../../src/threat-model/dfd/mermaid-compiler.ts";
import { adaptFlowGraph } from "../../src/threat-model/scope/flow-adapter.ts";

function diagramGraph(componentCount = 3): FlowGraph {
	return {
		version: 1,
		project: {
			name: "Orders fixture",
			root: "/fixture",
			scannedAt: "",
			gitBranch: "",
			fileCount: 1,
			lineCount: 1,
			durationMs: 0,
			languages: ["TypeScript"],
		},
		nodes: Array.from({ length: componentCount }, (_, i) => ({
			id: `part-${String(i).padStart(2, "0")}`,
			label: i === 0 ? 'Checkout "express" [beta]\r\n✓' : `Component ${i}`,
			kind: "process",
			boundary: i === 0 ? "project" : "host",
			files: i === 0 ? ["orders/api.ts"] : [],
			technologies: [],
			description: "",
		})),
		edges: [
			{
				id: "send",
				label: "Order | receipt <preview>",
				kind: "write",
				confidence: "inferred",
				source: "part-00",
				target: `part-${String(componentCount - 1).padStart(2, "0")}`,
				evidence: [{ file: "orders/api.ts", line: 1, text: "storeReceipt()" }],
				count: 1,
			},
			{
				id: "import",
				label: "Shared utilities",
				kind: "dependency",
				confidence: "detected",
				source: "part-00",
				target: "part-01",
				evidence: [],
				count: 1,
			},
		],
		files: [],
		warnings: [],
	};
}

describe("compileMermaidDfd", () => {
	it("labels crossings, escapes punctuation and line breaks, and preserves isolates without drawing structural links", () => {
		const graph = diagramGraph();
		const architecture = adaptFlowGraph(graph);
		const [shard] = compileMermaidDfd(graph, architecture, architecture.rootScopeId);
		expect(shard.componentIds).toEqual(["part-00", "part-01", "part-02"]);
		expect(shard.dataFlowIds).toEqual(["data-flow:send"]);
		expect(shard.source).toContain("Trust crossing: Project components to Host resources");
		expect(shard.source).toContain("Checkout #34;express#34; #91;beta#93; #10003;");
		expect(shard.source).toContain("Order #124; receipt #60;preview#62;");
		expect(shard.source).not.toContain("Shared utilities");
		expect(shard.source).not.toContain("<preview>");
		expect(shard.source).toContain('n1["Component 1"]');
	});

	it("projects scoped views with named continuations rather than importing out-of-scope components", () => {
		const graph = diagramGraph();
		const records = adaptFlowGraph(graph, {
			evidence: [],
			warnings: [],
			modules: [{ directory: "orders", title: "Orders", evidenceIds: [] }],
		});
		const [shard] = compileMermaidDfd(graph, records, "scope:module:orders");
		expect(shard.componentIds).toEqual(["part-00"]);
		expect(shard.source).toContain("continuation");
		expect(shard.source).toContain("to Component 2 #40;outside scope#41;");
		expect(shard.source).not.toContain('n1["Component 1"]');
	});

	it("limits total rendered nodes per shard, accounts for continuations, and remains deterministic", () => {
		const graph = diagramGraph(41);
		const records = adaptFlowGraph(graph);
		const result = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(result).toHaveLength(3);
		expect(result.flatMap((shard) => shard.componentIds)).toHaveLength(41);
		for (const shard of result)
			expect(shard.source.match(/^\s+(?:n\d+|continuation)\[/gm)?.length).toBeLessThanOrEqual(20);
		expect(result[0].source).toContain("to Component 40 #40;view 3#41;");
		expect(result[2].source).toContain("from Checkout");
		graph.nodes.reverse();
		graph.edges.reverse();
		for (const scope of records.scopes) scope.flowNodeIds.reverse();
		records.trustZones.reverse();
		expect(compileMermaidDfd(graph, records, records.rootScopeId)).toEqual(result);
	});

	it("keeps a 20-component scope together and renders reviewed zone-only flows", () => {
		const graph = diagramGraph(20);
		const records = adaptFlowGraph(graph);
		expect(compileMermaidDfd(graph, records, records.rootScopeId)).toHaveLength(1);
		records.dataFlows.push({
			...records.dataFlows[0],
			id: "manual",
			title: "Reviewed receipt channel",
			flowEdgeIds: [],
		});
		const views = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(views.flatMap((shard) => shard.dataFlowIds)).toContain("manual");
		expect(views.map((shard) => shard.source).join("\n")).toContain("zone only");
	});

	it("keeps other flows and uses zone-only endpoints for mismatched static associations", () => {
		const graph = diagramGraph();
		const records = adaptFlowGraph(graph);
		const [original] = records.dataFlows;
		records.dataFlows.push({
			...original,
			id: "reviewed-return",
			title: "Reviewed return",
			sourceZoneId: original.targetZoneId,
			targetZoneId: original.sourceZoneId,
		});

		const [shard] = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(shard.dataFlowIds).toEqual([original.id, "reviewed-return"]);
		expect(shard.source).toContain('n0 -->|"Trust crossing: Project components to Host resources');
		expect(shard.source).toMatch(
			/subgraph z\d+\["Host resources"\][\s\S]*?n3\["Host resources #40;zone only#41;"\]\n {2}end/u,
		);
		expect(shard.source).toContain('n3 -->|"Trust crossing: Host resources to Project components - Reviewed return');
		expect(shard.source).not.toContain(
			'n2 -->|"Trust crossing: Host resources to Project components - Reviewed return',
		);
	});

	it("rejects dangling scope references while falling back to zone-only for unresolved or structural flow edges", () => {
		const graph = diagramGraph();
		const records = adaptFlowGraph(graph);
		expect(() => compileMermaidDfd(graph, records, "missing")).toThrow("Unknown DFD scope");
		records.scopes[0].flowNodeIds.push("missing");
		expect(() => compileMermaidDfd(graph, records, records.rootScopeId)).toThrow("unknown graph node");
		records.scopes[0].flowNodeIds.pop();

		records.dataFlows[0].flowEdgeIds = ["unknown"];
		const [unresolvedShard] = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(unresolvedShard.dataFlowIds).toEqual(["data-flow:send"]);
		expect(unresolvedShard.source).toContain("zone only");

		records.dataFlows[0].flowEdgeIds = ["import"];
		const [structuralShard] = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(structuralShard.dataFlowIds).toEqual(["data-flow:send"]);
		expect(structuralShard.source).toContain("zone only");
		expect(structuralShard.source).not.toContain("Shared utilities");
	});

	it("preserves local flows when all linked edges are outside the selected scope", () => {
		const graph = diagramGraph(3);
		graph.edges.push({
			id: "remote-write",
			label: "Remote store sync",
			kind: "write",
			confidence: "detected",
			source: "part-01",
			target: "part-02",
			evidence: [{ file: "store/sync.ts", line: 1, text: "sync()" }],
			count: 1,
		});
		const records = adaptFlowGraph(graph, {
			evidence: [],
			warnings: [],
			modules: [{ directory: "orders", title: "Orders", evidenceIds: [] }],
		});
		records.dataFlows.push({
			id: "local-out-of-scope-edge",
			scopeId: "scope:module:orders",
			title: "Orders remote sync",
			sourceZoneId: "zone:host",
			targetZoneId: "zone:host",
			dataCategories: [],
			flowEdgeIds: ["remote-write"],
			evidenceIds: [],
		});
		const [shard] = compileMermaidDfd(graph, records, "scope:module:orders");
		expect(shard.dataFlowIds).toContain("local-out-of-scope-edge");
		expect(shard.source).toContain("Orders remote sync");
		expect(shard.source).toContain("zone only");
	});

	it("splits high-edge shards strictly below 512 edges (<= 500 per shard)", () => {
		const graph = diagramGraph(2);
		graph.edges = Array.from({ length: 505 }, (_, i) => ({
			id: `edge-${String(i).padStart(3, "0")}`,
			label: `Flow ${i}`,
			kind: "write" as const,
			confidence: "detected" as const,
			source: "part-00",
			target: "part-01",
			evidence: [{ file: "orders/api.ts", line: i + 1, text: "write()" }],
			count: 1,
		}));
		const records = adaptFlowGraph(graph);
		const shards = compileMermaidDfd(graph, records, records.rootScopeId);
		expect(shards).toHaveLength(2);
		const edgeCounts = shards.map((shard) => shard.source.match(/^\s+(?:n\d+|continuation) -->\|/gm)?.length ?? 0);
		expect(edgeCounts).toEqual([500, 5]);
		for (const count of edgeCounts) {
			expect(count).toBeLessThanOrEqual(500);
			expect(count).toBeLessThan(512);
		}
		expect(new Set(shards.flatMap((shard) => shard.dataFlowIds)).size).toBe(505);
	});
});
