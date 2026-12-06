import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { analyzeProject } from "../src/flow/analyzer.ts";
import { startFlowServer } from "../src/flow/server.ts";
import type { FlowGraph } from "../src/flow/types.ts";

vi.mock("../src/flow/analyzer.ts", () => ({ analyzeProject: vi.fn() }));

const graph: FlowGraph = {
	version: 1,
	project: {
		name: "fixture",
		root: "/fixture",
		scannedAt: "2026-01-01T00:00:00.000Z",
		gitBranch: "main",
		fileCount: 0,
		lineCount: 0,
		durationMs: 0,
		languages: [],
	},
	nodes: [],
	edges: [],
	files: [],
	warnings: [],
};

const directories: string[] = [];
afterEach(async () => {
	await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe("project flow server shutdown", () => {
	it("aborts an in-flight rescan instead of waiting for it to finish", async () => {
		const directory = await mkdtemp(join(tmpdir(), "pi-flow-abort-"));
		directories.push(directory);
		let rescanSignal: AbortSignal | undefined;
		vi.mocked(analyzeProject)
			.mockResolvedValueOnce(graph)
			.mockImplementationOnce((_root, options) => {
				rescanSignal = options?.signal;
				// Never finishes unless aborted, like a scan of a very large tree.
				return new Promise<FlowGraph>((_resolve, reject) => {
					options?.signal?.addEventListener("abort", () => reject(options.signal?.reason), { once: true });
				});
			});
		const server = await startFlowServer(directory);
		const scan = server.rescan();
		expect(rescanSignal?.aborted).toBe(false);
		await server.close();
		expect(rescanSignal?.aborted).toBe(true);
		await expect(scan).rejects.toThrow("closed");
		expect(server.graph).toBe(graph);
	});
});
