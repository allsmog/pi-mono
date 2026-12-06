import type { ThreatModelWorkspace } from "@earendil-works/pi-threat-model";
import * as threatModel from "@earendil-works/pi-threat-model";
import { type Component, stripTerminalSequences, type TUI } from "@earendil-works/pi-tui";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import { inspectThreatModel } from "../src/extensions/threat-model/tui.ts";
import { initTheme, theme } from "../src/modes/interactive/theme/theme.ts";
import { createHarness, createTestUiContext } from "./suite/harness.ts";

vi.mock("@earendil-works/pi-threat-model", async (importOriginal) => {
	const actual = await importOriginal<typeof import("@earendil-works/pi-threat-model")>();
	return { ...actual, sanitizeToolResult: vi.fn(actual.sanitizeToolResult) };
});

const cleanups: Array<() => void> = [];
beforeAll(() => initTheme("dark"));
afterEach(() => {
	for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function workspace(scenarioCount: number): ThreatModelWorkspace {
	const scope = { objectiveIds: [], flowNodeIds: [], evidenceIds: [] };
	return {
		version: 1,
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root: "/notes-fixture",
				scannedAt: "2026-01-02T00:00:00.000Z",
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
		},
		rootScopeId: "notes",
		focus: { scopeId: "notes", stage: "S3" },
		records: {
			scopes: [
				{ id: "notes", title: "Notes", description: "Notebook", ...scope },
				{ id: "archive", parentId: "notes", title: "Archive", description: "Archived notes", ...scope },
			],
			trustZones: [
				{
					id: "archive-tray",
					scopeId: "archive",
					title: "Archive tray",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			objectives: [],
			dataFlows: [
				{
					id: "draft-archive",
					scopeId: "archive",
					title: "Draft copy",
					sourceZoneId: "archive-tray",
					targetZoneId: "archive-tray",
					dataCategories: ["Notes"],
					flowEdgeIds: [],
					evidenceIds: [],
				},
			],
			scenarios: Array.from({ length: scenarioCount }, (_, index) => ({
				id: `scenario-${index}`,
				scopeId: "notes",
				title: `Review notebook path ${index}`,
				concern: `Notebook path ${index} has no stated retention period.`,
				architecturalAssumptions: [],
				objectiveIds: [],
				trustZoneIds: [],
				dataFlowIds: [],
				evidenceIds: [],
			})),
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [],
			contests: Array.from({ length: scenarioCount }, (_, index) => ({
				id: `contest-${index}`,
				scopeId: "notes",
				target: { kind: "scenario" as const, id: `scenario-${index}` },
				raisedBy: "Pi reviewer",
				concern: `Confirm path ${index}.`,
				evidenceIds: [],
				raisedAt: "2026-01-02T00:00:00.000Z",
			})),
			decisions: [],
		},
		snapshots: [],
	};
}

async function inspect(model: ThreatModelWorkspace, drive: (inspector: Component, frame: () => string) => void) {
	const tui = { terminal: { rows: 40 }, requestRender: vi.fn() } as unknown as TUI;
	const ui = createTestUiContext({
		custom: async (factory) => {
			const inspector = await factory(tui, theme, new KeybindingsManager(), () => {});
			drive(inspector, () => stripTerminalSequences(inspector.render(120).join("\n")));
			return undefined as never;
		},
	});
	const harness = await createHarness({ withConfiguredAuth: false });
	cleanups.push(harness.cleanup);
	await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
	await inspectThreatModel(harness.session.extensionRunner.createContext(), model, {});
}

describe("threat-model inspector navigation", () => {
	it("keeps sanitized display text for every record when switching views on a large model", async () => {
		const sanitize = vi.mocked(threatModel.sanitizeToolResult);
		const model = workspace(3_000);
		await inspect(model, (inspector, frame) => {
			const cycle = () => {
				for (const key of ["3", "0", "5"]) {
					inspector.handleInput?.(key);
					frame();
				}
			};
			cycle();
			const warm = sanitize.mock.calls.length;
			cycle();
			// Above the old 2,048-entry FIFO, every switch re-sanitized thousands of titles and concerns.
			expect(sanitize.mock.calls.length - warm).toBeLessThan(50);
			const decisions = frame();
			expect(decisions).toContain("Contest: Review notebook path 0 (scenario)");
		});
	});

	it("opens a contested record from Decisions through the target index", async () => {
		await inspect(workspace(500), (inspector, frame) => {
			inspector.handleInput?.("5");
			for (let row = 0; row < 3; row++) inspector.handleInput?.("j");
			inspector.handleInput?.("\x1b[C");
			const opened = frame();
			expect(opened).toContain("Threat model · Scenarios");
			expect(opened).toContain("scenario scenario-3 ·");
		});
	});

	it("lets Left pop the scope in Mermaid mode when there is only one shard", async () => {
		const model = workspace(0);
		model.focus = { scopeId: "archive", stage: "S2" };
		await inspect(model, (inspector, frame) => {
			// Scope → Ego → Mermaid.
			inspector.handleInput?.("m");
			inspector.handleInput?.("m");
			const mermaid = frame();
			expect(mermaid).toContain("Notes › Archive");
			expect(mermaid).toContain("Mermaid");
			inspector.handleInput?.("\x1b[D");
			const parent = frame();
			expect(parent).not.toContain("Notes › Archive");
			expect(parent).toContain("Level 1 · Zones");
		});
	});
});
