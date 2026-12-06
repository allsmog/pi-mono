import { describe, expect, test } from "vitest";
import type { ExtensionDisplayStream } from "../src/core/extensions/types.ts";
import { SessionManager, sessionEntryToContextMessages } from "../src/core/session-manager.ts";
import { buildStageCardMessage, createThreatModelStageDisplay } from "../src/extensions/threat-model/stream-ui.ts";
import { createTestUiContext } from "./suite/harness.ts";

describe("threat-model stage cards", () => {
	test("are custom entries outside the model context projection", () => {
		const session = SessionManager.inMemory();
		const card = buildStageCardMessage({ kind: "stage-complete", stage: "S2", filesRead: 17 });
		session.appendMessage({ role: "user", content: "Review the notebook.", timestamp: 1 });
		session.appendCustomEntry(card.customType, { content: card.content });
		expect(session.getBranch()[1]).toMatchObject({ type: "custom", data: { content: card.content } });
		expect(session.getBranch().flatMap(sessionEntryToContextMessages)).toHaveLength(1);
		expect(JSON.stringify(session.buildSessionProjection().messages)).not.toContain(card.content);
	});
});

describe("threat-model stage activity display", () => {
	test("runs without a live display when the UI context has none", () => {
		const ui = createTestUiContext();
		expect(ui.openDisplayStream).toBeUndefined();
		expect(createThreatModelStageDisplay(ui, "S1")).toBeUndefined();
	});

	test("pairs tool results with their own call by tool-call ID", () => {
		const finished: Array<{ row: number; ok: boolean; summary: string }> = [];
		let rows = 0;
		const stream: ExtensionDisplayStream = {
			appendText: () => {},
			startTool: () => {
				const row = rows++;
				return { finish: (result) => void finished.push({ row, ...result }) };
			},
			finish: () => {},
			dispose: () => {},
		};
		const display = createThreatModelStageDisplay(createTestUiContext({ openDisplayStream: () => stream }), "S1")!;
		display.onProgress({ kind: "tool-call", stage: "S1", name: "tm_read_slice", toolCallId: "first" });
		display.onProgress({ kind: "tool-call", stage: "S1", name: "tm_read_slice", toolCallId: "second" });
		display.onProgress({
			kind: "tool-result",
			stage: "S1",
			name: "tm_read_slice",
			toolCallId: "second",
			ok: false,
			summary: { kind: "read-rejected", reason: "outside-scope" },
		});
		expect(finished).toEqual([{ row: 1, ok: false, summary: "outside scope" }]);
		display.onProgress({
			kind: "tool-result",
			stage: "S1",
			name: "tm_read_slice",
			toolCallId: "first",
			ok: true,
			summary: { kind: "read-batch" },
		});
		display.finish();
		expect(finished).toEqual([
			{ row: 1, ok: false, summary: "outside scope" },
			{ row: 0, ok: true, summary: "scoped source batch read" },
		]);
	});
});
