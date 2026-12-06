import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	fauxAssistantMessage,
	fauxToolCall,
	getCurrentSystemPrompt,
	type TranscriptContext,
} from "@earendil-works/pi-ai";
import { type FlowGraph, type Scope, WorkspaceStore } from "@earendil-works/pi-threat-model";
import { afterEach, describe, expect, it, vi } from "vitest";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { createHarness, createTestUiContext, getMessageText } from "./suite/harness.ts";

const ioKinds = new Set(["read", "write", "input", "output", "network", "event"]);
const groups = Array.from({ length: 16 }, (_, index) => `packages/archive-module-${String(index).padStart(2, "0")}`);
const ioSource = `import { readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
export async function archiveReport() {
  const input = process.stdin;
  const locale = process.env.REPORT_LOCALE;
  const template = readFileSync("report-template.txt", "utf8");
  writeFileSync("report.txt", template);
  console.info(locale);
  await fetch("https://archive.invalid/report-format");
  return { input, server: createServer() };
}
`;
const objective = {
	id: "archive-continuity",
	title: "Keep generated reports available",
	description: "Review the intended report generation and archive boundaries.",
	evidenceIds: [],
};
const cleanups: Array<() => void | Promise<void>> = [];

afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function setup(kind: "dense" | "pure") {
	const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-scale-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const project = join(base, "report-archive");
	await mkdir(project);
	await writeFile(join(project, "package.json"), JSON.stringify({ name: "report-archive", private: true }));
	// These files are only fed to the static analyzer; none are imported or executed by the test.
	for (const [index, group] of groups.entries()) {
		const directory = join(project, group);
		await mkdir(directory, { recursive: true });
		if (index < 7) await writeFile(join(directory, "package.json"), JSON.stringify({ name: `archive-${index}` }));
		const next = groups[(index + 1) % groups.length].split("/")[1];
		const body = kind === "dense" ? ioSource : "export const format = 'plain text';\n";
		await writeFile(join(directory, "report.js"), body);
		for (let offset = 0; offset < 6; offset++) {
			await writeFile(join(directory, `format-${offset}.js`), `export { format } from "../${next}/report.js";\n`);
		}
	}
	const config = join(base, "agent");
	vi.stubEnv("PI_CODING_AGENT_DIR", config);
	const key = createHash("sha256").update(project).digest("hex");
	const store = new WorkspaceStore(join(config, "threat-model"), key);
	const harness = await createHarness({
		extensionFactories: [threatModelExtension],
		initialActiveToolNames: ["read"],
	});
	cleanups.push(harness.cleanup);
	await rm(harness.tempDir, { recursive: true });
	await symlink(project, harness.tempDir, "junction");
	const alerts: string[] = [];
	await harness.session.bindExtensions({
		mode: "tui",
		uiContext: createTestUiContext({ notify: (message, level) => alerts.push(`${level}: ${message}`) }),
		onError: ({ error }) => alerts.push(error),
	});
	return {
		harness,
		alerts,
		async load() {
			const stored = await store.load();
			if (!stored) throw new Error("Expected the surveyed workspace to be saved");
			return stored.workspace;
		},
	};
}

type IOPreview = {
	id: string;
	kind: FlowGraph["edges"][number]["kind"];
	source: { id: string };
	target: { id: string };
	evidenceIds: string[];
	sourceAnchors: Array<{ file: string; line: number }>;
};
type Inventory = { scopes: Scope[]; ioCoverage: { shown: number; eligible: number }; ioHints: IOPreview[] };

function readInventory(context: TranscriptContext, stage: string) {
	expect(getCurrentSystemPrompt(context.messages)).toContain(`Defensive architecture workbench — ${stage}`);
	const users = context.messages.filter(({ role }) => role === "user");
	expect(users).toHaveLength(1);
	const match = /\[UNTRUSTED DATA ([a-f0-9]+)\]\n([\s\S]+)\n\[END UNTRUSTED DATA \1\]$/.exec(getMessageText(users[0]));
	if (!match) throw new Error(`Missing complete ${stage} inventory`);
	return { bytes: Buffer.byteLength(match[2]), inventory: JSON.parse(match[2]) as Inventory };
}

const emptyDraft = fauxAssistantMessage(fauxToolCall("tm_commit_stage", { records: {} }), { stopReason: "toolUse" });

describe("offline threat-model survey at scale", () => {
	it("preserves hidden scope links through S1 and presents whole, bounded, cross-module S2 coverage", async () => {
		const { harness, load, alerts } = await setup("dense");
		let seeded: Scope | undefined;
		let verifiedCoverage = false;
		let providerFailure: unknown;
		harness.setResponses([
			async (context) => {
				try {
					const baseline = await load();
					expect(baseline.snapshots).toMatchObject([{ stage: "S1", kind: "seed" }]);
					const scope = baseline.records.scopes.find(({ id }) => id === baseline.rootScopeId)!;
					seeded = scope;
					const { inventory } = readInventory(context, "S1");
					expect(scope.flowNodeIds.length).toBeGreaterThan(12);
					expect(scope.evidenceIds.length).toBeGreaterThan(6);
					expect(inventory.scopes[0].flowNodeIds).toEqual(scope.flowNodeIds.slice(0, 12));
					expect(inventory.scopes[0].evidenceIds).toEqual(scope.evidenceIds.slice(0, 6));
					return fauxAssistantMessage(
						fauxToolCall("tm_commit_stage", {
							records: {
								objectives: [objective],
								scopes: [{ ...inventory.scopes[0], objectiveIds: [objective.id] }],
							},
						}),
						{ stopReason: "toolUse" },
					);
				} catch (error) {
					providerFailure = error;
					throw error;
				}
			},
			async (context) => {
				try {
					expect(seeded).toBeDefined();
					const baseline = seeded!;
					const workspace = await load();
					expect(workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S1"]);
					expect(workspace.records.scopes.find(({ id }) => id === baseline.id)).toEqual({
						...baseline,
						objectiveIds: [objective.id],
					});
					expect(workspace.flowGraph.project.fileCount).toBe(112);
					const edges = workspace.flowGraph.edges.filter(({ kind }) => ioKinds.has(kind));
					expect(edges).toHaveLength(112);
					expect(workspace.flowGraph.edges.filter(({ kind }) => kind === "dependency")).toHaveLength(16);
					const { bytes, inventory } = readInventory(context, "S2");
					expect(bytes).toBeGreaterThan(27_000);
					expect(bytes).toBeLessThanOrEqual(28_000);
					const hints = inventory.ioHints;
					expect(inventory.ioCoverage).toEqual({ shown: hints.length, eligible: edges.length });
					expect(hints.length).toBeGreaterThan(16);
					expect(hints.length).toBeLessThan(edges.length);
					expect(new Set(hints.map(({ id }) => id)).size).toBe(hints.length);
					expect(new Set(hints.map(({ kind }) => kind))).toEqual(
						new Set(["read", "write", "input", "output", "network"]),
					);
					const shownOwners = new Set(
						hints.flatMap(({ sourceAnchors }) =>
							sourceAnchors.map(({ file }) => file.split("/").slice(0, 2).join("/")),
						),
					);
					expect(groups.slice(0, 7).filter((group) => shownOwners.has(group)).length).toBeGreaterThan(1);
					expect(groups.slice(7).filter((group) => shownOwners.has(group)).length).toBeGreaterThan(1);
					const byId = new Map(edges.map((edge) => [edge.id, edge]));
					for (const hint of hints) {
						const edge = byId.get(hint.id);
						expect(edge).toMatchObject({ kind: hint.kind, source: hint.source.id, target: hint.target.id });
						expect(edge?.evidence).toEqual(
							expect.arrayContaining(hint.sourceAnchors.map((anchor) => expect.objectContaining(anchor))),
						);
						expect(hint.evidenceIds.length).toBeGreaterThan(0);
						for (const id of hint.evidenceIds) {
							expect(workspace.records.evidence.find((item) => item.id === id)?.provenance).toMatchObject({
								kind: "flow-graph",
								edgeIds: [hint.id],
							});
						}
					}
					verifiedCoverage = true;
					return emptyDraft;
				} catch (error) {
					providerFailure = error;
					throw error;
				}
			},
			emptyDraft,
			emptyDraft,
			emptyDraft,
			emptyDraft,
		]);
		await harness.session.prompt("/threat-model");
		if (providerFailure) throw providerFailure;
		expect(verifiedCoverage).toBe(true);
		expect(alerts).toEqual([]);
		expect(harness.getPendingResponseCount()).toBe(0);
		expect((await load()).snapshots.map(({ stage }) => stage)).toEqual([
			"S1",
			"S1",
			"S2",
			"S3",
			"S4",
			"S5",
			"S6",
			"S7",
		]);
	});

	it("shows exact zero movement for a pure workspace with structural dependencies", async () => {
		const { harness, load, alerts } = await setup("pure");
		let projected: ReturnType<typeof readInventory> | undefined;
		harness.setResponses([
			emptyDraft,
			(context) => {
				projected = readInventory(context, "S2");
				return emptyDraft;
			},
			emptyDraft,
			emptyDraft,
			emptyDraft,
			emptyDraft,
		]);
		await harness.session.prompt("/threat-model");
		expect(alerts).toEqual([]);
		expect(harness.getPendingResponseCount()).toBe(0);
		expect(projected?.inventory.ioCoverage).toEqual({ shown: 0, eligible: 0 });
		expect(projected?.inventory.ioHints).toEqual([]);
		const workspace = await load();
		expect(workspace.flowGraph.project.fileCount).toBe(112);
		expect(workspace.flowGraph.edges).toHaveLength(16);
		expect(new Set(workspace.flowGraph.edges.map(({ kind }) => kind))).toEqual(new Set(["dependency"]));
		expect(workspace.records.dataFlows).toEqual([]);
		expect(workspace.snapshots.map(({ stage }) => stage)).toEqual(["S1", "S1", "S2", "S3", "S4", "S5", "S6", "S7"]);
	});
});
