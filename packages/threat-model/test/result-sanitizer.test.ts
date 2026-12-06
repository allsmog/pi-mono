import { describe, expect, it } from "vitest";
import { sanitizeToolResult } from "../src/security/result-sanitizer.ts";

describe("tool result sanitization", () => {
	it("labels repository text as untrusted with a fresh marker per result", () => {
		const first = sanitizeToolResult("Notes on storage boundaries");
		const second = sanitizeToolResult("Notes on storage boundaries");
		expect(first.nonce).toMatch(/^[a-f0-9]{32}$/);
		expect(first.nonce).not.toBe(second.nonce);
		expect(first.text).toBe(
			`[UNTRUSTED DATA ${first.nonce}]\nNotes on storage boundaries\n[END UNTRUSTED DATA ${first.nonce}]`,
		);
	});

	it("redacts literals and conservative credential patterns before byte clipping", () => {
		const literal = "example.placeholder+secret";
		const result = sanitizeToolResult(
			`${literal}\nOPENAI_API_KEY=fake-placeholder\nNote: ghp_1234567890fake\nVisible note`,
			{ secrets: [literal], maxBytes: 52 },
		);
		expect(result.text).toContain("[redacted]\n[redacted]\nNote: [redacted]\nVisible note");
		expect(result.text).not.toMatch(/placeholder|ghp_/);
		const clipped = sanitizeToolResult(literal, { secrets: [literal], maxBytes: 3 });
		expect(clipped.text).not.toContain("exa");
		expect(clipped.truncated).toBe(true);
	});

	it("does not split UTF-8 characters and omits input over the processing budget", () => {
		const clipped = sanitizeToolResult("界🙂text", { maxBytes: 6 });
		expect(clipped.text.split("\n")[1]).toBe("界");
		expect(clipped.truncated).toBe(true);
		const oversized = sanitizeToolResult("n".repeat(70_000));
		expect(oversized.text.split("\n")[1]).toBe("");
		expect(oversized.truncated).toBe(true);
	});

	it("omits an output with a private-key marker and strips display controls", () => {
		const key = sanitizeToolResult("-----BEGIN RSA PRIVATE KEY-----\nplaceholder");
		expect(key.text.split("\n")[1]).toBe("[redacted]");
		const pgpKey = sanitizeToolResult("-----BEGIN PGP PRIVATE KEY BLOCK-----\nplaceholder");
		expect(pgpKey.text.split("\n")[1]).toBe("[redacted]");
		const control = sanitizeToolResult(`a${String.fromCodePoint(27, 0x202e)}b`);
		expect(control.text.split("\n")[1]).toBe("ab");
	});

	it("splits multi-line host secrets and deduplicates repeated entries", () => {
		const multiLine = "line-one-secret\r\nxy\r\nline-two-secret";
		const duplicates = Array.from({ length: 70 }, () => multiLine);
		const result = sanitizeToolResult("keep xy\nleak line-two-secret\nfull line-one-secret\nxy\nline-two-secret", {
			secrets: duplicates,
		});
		expect(result.truncated).toBe(false);
		expect(result.text).toContain("keep xy\nleak [redacted]\nfull [redacted]");
		expect(result.text).not.toContain("line-one-secret");
		expect(result.text).not.toContain("line-two-secret");
	});

	it("redacts camelCase and quoted secret keys and next-line YAML block values", () => {
		const input = [
			'const myApiKey = "secret-a";',
			'"clientSecret": "secret-b",',
			"subtoken = safeValue",
			"password: |",
			"",
			"  multiline-secret-value",
			"api_key:",
			"  next-line-secret",
			"visible trailing line",
		].join("\n");
		const result = sanitizeToolResult(input);
		const lines = result.text.split("\n").slice(1, -1);
		expect(lines).toEqual([
			"[redacted]",
			"[redacted]",
			"subtoken = safeValue",
			"[redacted]",
			"",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"visible trailing line",
		]);
		expect(result.text).not.toMatch(/secret-a|secret-b|multiline-secret-value|next-line-secret/);
	});
});
