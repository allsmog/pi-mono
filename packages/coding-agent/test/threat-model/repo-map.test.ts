import { describe, expect, it } from "vitest";
import type { FlowGraph } from "../../src/flow/types.ts";
import type { ManifestScan } from "../../src/threat-model/scope/manifest-scanner.ts";
import { buildRepoMap } from "../../src/threat-model/scope/repo-map.ts";

describe("static repository map", () => {
	it("keeps only allowlisted topology endpoints and ranks visible architecture signals", () => {
		const privateText = "SYNTHETIC SOURCE AND CONFIG VALUE";
		const node = {
			label: privateText,
			kind: "process",
			boundary: "project",
			description: privateText,
			files: [],
			technologies: [],
		} satisfies Omit<FlowGraph["nodes"][number], "id">;
		const edge = {
			source: "visible",
			label: privateText,
			kind: "dependency",
			confidence: "inferred",
			count: 1,
		} as const;
		const graph: Pick<FlowGraph, "files" | "nodes" | "edges" | "warnings"> = {
			files: [
				{ path: "src/main.ts", language: "TypeScript", lines: 10, componentId: "visible" },
				{ path: "other/src/unscoped.ts", language: "TypeScript", lines: 10, componentId: "outside" },
			],
			nodes: [
				{ ...node, id: "visible" },
				{ ...node, id: "outside" },
				{ ...node, id: "disk", boundary: "host" },
			],
			edges: [
				{ ...edge, id: "local", target: "disk", evidence: [{ file: "src/main.ts", line: 4, text: privateText }] },
				{
					...edge,
					id: "outside",
					target: "outside",
					evidence: [{ file: "src/ordinary.ts", line: 4, text: privateText }],
				},
			],
			warnings: [privateText],
		};
		const manifests: ManifestScan = {
			modules: [],
			evidence: [
				{ id: "config", summary: privateText, provenance: { kind: "source", file: "package.json", line: 1 } },
			],
			warnings: [privateText],
			topologyWarnings: [privateText],
			topology: [
				{ kind: "npm-entry", file: "package.json", line: 2, target: "src/main.js" },
				{ kind: "npm-entry", file: "package.json", line: 3, target: "other/src/unscoped.ts" },
				{ kind: "npm-entry", file: "other/package.json", line: 1, target: "src/ordinary.ts" },
				{ kind: "npm-workspace", file: "package.json", line: 4, target: "packages/*" },
				{ kind: "npm-workspace", file: "package.json", line: 5, target: "packages/skipped", excluded: true },
				{ kind: "cargo-entry", file: "Cargo.toml", line: 3, target: "src/runner.rs" },
				{ kind: "tsconfig-reference", file: "tsconfig.json", line: 5, target: "packages/core" },
			],
		};
		const allowedFiles = new Set([
			"package.json",
			"Cargo.toml",
			"tsconfig.json",
			"src/main.ts",
			"src/runner.rs",
			"src/ordinary.ts",
			"packages/core/package.json",
			"packages/core/tsconfig.json",
			"packages/skipped/package.json",
			".env.local",
		]);
		const map = buildRepoMap(graph, manifests, { scopeId: "notebook", allowedFiles, tier: "medium" });
		expect(map).toMatchObject({ scopeId: "notebook", kind: "static-hints-not-runtime", tier: "medium" });
		expect(map.coverage).toEqual({
			allowedFiles: 9,
			analyzedSourceFiles: 1,
			includedFiles: 9,
			omittedFiles: 0,
			includedTopology: 6,
			omittedTopology: 0,
			unresolvedDeclarations: 1,
			topologyWarnings: 1,
			surveyWarnings: 2,
		});
		expect(map.topology).toEqual([
			{ kind: "cargo-entry", file: "Cargo.toml", line: 3, targetFile: "src/runner.rs" },
			{ kind: "npm-entry", file: "package.json", line: 2, targetFile: "src/main.ts" },
			{ kind: "npm-workspace", file: "package.json", line: 4, targetFile: "packages/core/package.json" },
			{
				kind: "npm-workspace",
				file: "package.json",
				line: 5,
				targetFile: "packages/skipped/package.json",
				excluded: true,
			},
			{ kind: "tsconfig-reference", file: "tsconfig.json", line: 5, targetFile: "packages/core/tsconfig.json" },
			{ kind: "npm-entry", file: "package.json", line: 3 },
		]);
		expect(map.files.slice(0, 2)).toEqual([
			{ path: "src/main.ts", score: 27, signals: ["dependency", "entry"] },
			{ path: "src/runner.rs", score: 26, signals: ["entry"] },
		]);
		expect(map.files).toContainEqual({ path: "src/ordinary.ts", score: 1, signals: [] });
		expect(map.files).toContainEqual({ path: "package.json", score: 2, signals: ["configuration"] });
		const serialized = JSON.stringify(map);
		for (const excluded of [privateText, "src/main.js", "other/", ".env.local", "packages/*"]) {
			expect(serialized).not.toContain(excluded);
		}
	});

	it("caps serialized tiers and accounts for per-declaration and budget omissions in a medium inventory", () => {
		const paths = Array.from(
			{ length: 1_200 },
			(_, n) => `src/features/notebook/página-${String(n).padStart(4, "0")}.ts`,
		);
		const priority = ["src/cli.ts", "src/server-routes.ts", "src/auth.ts", "src/note-store.ts"];
		const graph: Pick<FlowGraph, "files" | "nodes" | "edges"> = {
			files: [...paths, ...priority].map((path) => ({ path, language: "TypeScript", lines: 9, componentId: "" })),
			nodes: [],
			edges: [],
		};
		const topology = [1, 2, 3, 4].map((line) => ({
			kind: "tsconfig-alias" as const,
			file: "tsconfig.json",
			line,
			target: "src/features/notebook/*",
		}));
		const manifests: ManifestScan = { modules: [], evidence: [], warnings: [], topology };
		const files = [...paths, ...priority, "tsconfig.json"];
		const allowedFiles = new Set(files);
		const small = buildRepoMap(graph, manifests, { scopeId: "notebook", allowedFiles, tier: "small" });
		const medium = buildRepoMap(graph, manifests, { scopeId: "notebook", allowedFiles, tier: "medium" });
		const large = buildRepoMap(graph, manifests, { scopeId: "notebook", allowedFiles, tier: "large" });
		expect([small.tokenBudget, medium.tokenBudget, large.tokenBudget]).toEqual([1_200, 3_200, 6_500]);
		expect(medium.estimatedTokens).toBeGreaterThanOrEqual(3_000);
		expect(small.files.length).toBeLessThan(medium.files.length);
		expect(medium.files.length).toBeLessThan(large.files.length);
		for (const map of [small, medium, large]) {
			const bytes = Buffer.byteLength(JSON.stringify(map));
			expect(bytes).toBeLessThanOrEqual(map.tokenBudget * 3);
			expect(map.estimatedTokens).toBeLessThanOrEqual(map.tokenBudget);
			// The estimate starts with a one-digit placeholder, then reserves three bytes for itself.
			const bytesWithPlaceholder = Buffer.byteLength(JSON.stringify({ ...map, estimatedTokens: 0 }));
			expect(map.estimatedTokens).toBe(Math.ceil((bytesWithPlaceholder + 3) / 3));
			expect(map.coverage).toMatchObject({
				allowedFiles: 1_205,
				analyzedSourceFiles: 1_204,
				includedFiles: map.files.length,
				omittedFiles: files.length - map.files.length,
				includedTopology: map.topology.length,
				omittedTopology: topology.length * paths.length - map.topology.length,
				unresolvedDeclarations: 0,
			});
			expect(map.coverage.omittedFiles).toBeGreaterThan(0);
			expect(map.topology.length).toBeGreaterThan(0);
			for (const { line } of topology) {
				expect(map.topology.filter((item) => item.line === line).length).toBeLessThanOrEqual(24);
			}
			expect(map.files.slice(0, 4).map(({ path }) => path)).toEqual([
				"src/server-routes.ts",
				"src/auth.ts",
				"src/cli.ts",
				"src/note-store.ts",
			]);
		}
		expect(medium.topology.filter(({ line }) => line === 1)).toHaveLength(24);
		expect(medium.topology.length).toBeLessThan(24 * topology.length);
		expect(
			buildRepoMap(
				{ ...graph, files: [...graph.files].reverse() },
				{ ...manifests, topology: [...topology].reverse() },
				{ scopeId: "notebook", allowedFiles: new Set([...files].reverse()), tier: "medium" },
			),
		).toEqual(medium);
	});
});
