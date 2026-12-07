import { type Component, stripTerminalSequences, type TUI } from "@earendil-works/pi-tui";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { KeybindingsManager } from "../src/core/keybindings.ts";
import { initTheme, theme } from "../src/modes/interactive/theme/theme.ts";
import * as resultSanitizer from "../src/threat-model/security/result-sanitizer.ts";
import type { ThreatModelWorkspace } from "../src/threat-model/workspace.ts";
import { createTestUiContext } from "./suite/harness.ts";
import { inspectWorkspace, notesWorkspace } from "./threat-model-fixtures.ts";

vi.mock("../src/threat-model/security/result-sanitizer.ts", async (importOriginal) => {
	const actual = await importOriginal<typeof resultSanitizer>();
	return { ...actual, sanitizeToolResult: vi.fn(actual.sanitizeToolResult) };
});

beforeAll(() => initTheme("dark"));

/** The notes workspace at S3 with one archive zone and flow, and `scenarioCount` scenarios each under contest. */
function workspace(scenarioCount: number): ThreatModelWorkspace {
	const model = notesWorkspace("/notes-fixture");
	model.focus = { scopeId: "notes", stage: "S3" };
	const { records } = model;
	records.trustZones = [{ ...records.trustZones[0], id: "archive-tray", scopeId: "archive", title: "Archive tray" }];
	records.dataFlows = [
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
	];
	records.scenarios = Array.from({ length: scenarioCount }, (_, index) => ({
		id: `scenario-${index}`,
		scopeId: "notes",
		title: `Review notebook path ${index}`,
		concern: `Notebook path ${index} has no stated retention period.`,
		architecturalAssumptions: [],
		objectiveIds: [],
		trustZoneIds: [],
		dataFlowIds: [],
		evidenceIds: [],
	}));
	records.contests = Array.from({ length: scenarioCount }, (_, index) => ({
		id: `contest-${index}`,
		scopeId: "notes",
		target: { kind: "scenario" as const, id: `scenario-${index}` },
		raisedBy: "Pi reviewer",
		concern: `Confirm path ${index}.`,
		evidenceIds: [],
		raisedAt: "2026-01-02T00:00:00.000Z",
	}));
	return model;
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
	await inspectWorkspace(ui, model);
}

describe("threat-model inspector navigation", () => {
	it("keeps sanitized display text for every record when switching views on a large model", async () => {
		const sanitize = vi.mocked(resultSanitizer.sanitizeToolResult);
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

	it("lets Left pop the scope from the DFD diagram", async () => {
		const model = workspace(0);
		model.focus = { scopeId: "archive", stage: "S2" };
		await inspect(model, (inspector, frame) => {
			const child = frame();
			expect(child).toContain("Notes › Archive");
			expect(child).toContain("Level 2 · Scope");
			inspector.handleInput?.("\x1b[D");
			const parent = frame();
			expect(parent).not.toContain("Notes › Archive");
			expect(parent).toContain("Level 1 · Zones");
		});
	});

	it("shows a zero-width-joined emoji title as one emoji and drops bidi overrides", async () => {
		const family = "👩\u200d👩\u200d👧\u200d👦";
		const model = workspace(1);
		model.records.scenarios[0].title = `${family} shared\u202e notebook`;
		await inspect(model, (inspector, frame) => {
			inspector.handleInput?.("3");
			const scenarios = frame();
			expect(scenarios).toContain(`Scenario: ${family} shared notebook`);
			expect(scenarios).not.toContain("\u202e");
		});
	});
});
