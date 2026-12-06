import * as util from "node:util";
import { beforeAll, describe, expect, test, vi } from "vitest";
import { Container } from "../../tui/src/tui.ts";
import type { ExtensionDisplayStream, ExtensionUIContext } from "../src/core/extensions/types.ts";
import { InteractiveMode } from "../src/modes/interactive/interactive-mode.ts";
import { initTheme } from "../src/modes/interactive/theme/theme.ts";

// Count how much text the display stream cleans, to check that each chunk is not re-cleaned with all earlier text.
vi.mock("node:util", async (importOriginal) => {
	const actual = await importOriginal<typeof util>();
	return { ...actual, stripVTControlCharacters: vi.fn(actual.stripVTControlCharacters) };
});

function fixture() {
	const proto = InteractiveMode.prototype;
	const context = {
		isInitialized: true,
		chatContainer: new Container(),
		outputPad: 1,
		ui: { requestRender: vi.fn() },
		settingsManager: { getCodeBlockIndent: () => "  " },
		getMarkdownThemeWithSettings: Reflect.get(proto, "getMarkdownThemeWithSettings"),
		openExtensionDisplayStream: Reflect.get(proto, "openExtensionDisplayStream"),
	};
	const createUI: (this: typeof context) => ExtensionUIContext = Reflect.get(proto, "createExtensionUIContext");
	const ui = createUI.call(context);
	const stream: ExtensionDisplayStream | undefined = ui.openDisplayStream?.({ label: "Display" });
	if (!stream) throw new Error("Display stream was not opened");
	return { stream, chatContainer: context.chatContainer };
}

function renderedText(container: Container): string {
	return container
		.render(200)
		.map((line) => util.stripVTControlCharacters(line).trimEnd())
		.join("\n");
}

describe("InteractiveMode display stream text", () => {
	beforeAll(() => initTheme("dark"));

	test("cleans each appended chunk with only its open line, not the whole segment", () => {
		const strip = vi.mocked(util.stripVTControlCharacters);
		const { stream } = fixture();
		strip.mockClear();
		const chunk = "word ".repeat(10);
		let appended = 0;
		for (let i = 0; i < 2_000; i++) {
			const delta = i % 4 === 3 ? `${chunk}\n` : chunk;
			stream.appendText(delta);
			appended += delta.length;
		}
		const cleaned = strip.mock.calls.reduce((total, [text]) => total + text.length, 0);
		// Re-cleaning the segment on every chunk would clean about appended * 1000 characters.
		expect(cleaned).toBeLessThan(appended * 4);
	});

	test("handles control sequences and CRLF split across chunks like whole text", () => {
		const whole =
			"# Head\r\nred \u001b[31mtext\u001b[0m and \u001b]8;;https://x\u0007link\u001b]8;;\u0007\r\nlast \u0007line";
		const split = fixture();
		for (const delta of [
			"# He",
			"ad\r",
			"\nred \u001b[3",
			"1mtext\u001b",
			"[0m and \u001b]8;;htt",
			"ps://x\u0007link\u001b]8",
			";;\u0007\r",
			"\nlast \u0007",
			"line",
		]) {
			split.stream.appendText(delta);
		}
		const once = fixture();
		once.stream.appendText(whole);

		const output = renderedText(split.chatContainer);
		expect(output).toBe(renderedText(once.chatContainer));
		expect(output).toContain("red text and link");
		expect(output).toContain("last line");
		expect(output).not.toMatch(/\[3|1m|8;;|https/);
	});
});
