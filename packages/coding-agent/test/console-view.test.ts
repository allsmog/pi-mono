import { describe, expect, it } from "vitest";
import { renderConsolePage } from "../src/console/view.ts";

const options = { projectName: "Orders", websocketPath: "/terminal", csrfToken: "a".repeat(64) };

describe("live console page", () => {
	it("links to the upstream repository instead of a hardcoded fork", () => {
		const page = renderConsolePage("nonce", options);
		expect(page).not.toContain("allsmog");
		expect(page).toContain('href="https://github.com/earendil-works/pi"');
	});

	it("accepts an escaped HTTPS source link and rejects other schemes", () => {
		const page = renderConsolePage("nonce", { ...options, sourceUrl: 'https://example.invalid/pi?a="b"' });
		expect(page).toContain('href="https://example.invalid/pi?a=%22b%22"');
		expect(() => renderConsolePage("nonce", { ...options, sourceUrl: "javascript:alert(1)" })).toThrow("HTTPS");
	});
});
