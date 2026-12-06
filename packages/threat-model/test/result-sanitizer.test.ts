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

	it("redacts common cloud, registry, and session credential formats", () => {
		const secrets = {
			aws: `AKIA${"ABCDEFGHIJ234567"}`,
			awsSession: `ASIA${"QRSTUVWXYZ234567"}`,
			google: `AIza${"Sy0123456789abcdefghijklmnopqrstu-_"}`,
			stripe: `sk_live_${"4eC39HqLyjWDarjtT1zdp7dc"}`,
			stripeRestricted: `rk_live_${"51H8abcdefghijklmnop"}`,
			npm: `npm_${"a".repeat(18)}${"B1".repeat(9)}`,
			gitlab: `glpat-${"xYz12AbC34dEf56GhI78"}`,
			github: `ghs_${"16C7e42F292c6912E7710c838347Ae178B4a"}`,
			jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			password: "hunter2-not-real",
		};
		const input = [
			`aws ${secrets.aws} and ${secrets.awsSession}`,
			`maps(${secrets.google})`,
			`charge with ${secrets.stripe} or ${secrets.stripeRestricted}`,
			`registry ${secrets.npm}`,
			`gitlab ${secrets.gitlab}`,
			`app ${secrets.github}`,
			`Bearer ${secrets.jwt}`,
			`DATABASE_URL=postgres://admin:${secrets.password}@db.internal:5432/app`,
			'"private_key": "fixture-private-value",',
			'"private_key_id": "fixture-key-id",',
			"client_secret = fixture-client-value",
			"see https://example.com/docs and eyJ.short",
		].join("\n");
		const lines = sanitizeToolResult(input).text.split("\n").slice(1, -1);
		expect(lines).toEqual([
			"aws [redacted] and [redacted]",
			"maps([redacted])",
			"charge with [redacted] or [redacted]",
			"registry [redacted]",
			"gitlab [redacted]",
			"app [redacted]",
			"Bearer [redacted]",
			"DATABASE_URL=postgres://[redacted]@db.internal:5432/app",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"see https://example.com/docs and eyJ.short",
		]);
		for (const value of Object.values(secrets)) expect(lines.join("\n")).not.toContain(value);
		expect(lines.join("\n")).not.toMatch(/fixture-(?:private|key-id|client)/);
	});

	it("matches credential URL patterns in linear time on hostile input", () => {
		const hostile = `${"a.".repeat(16_000)}${"x://".repeat(2_000)}${"u:".repeat(4_000)}`;
		const started = performance.now();
		const result = sanitizeToolResult(hostile, { maxBytes: 16 });
		expect(performance.now() - started).toBeLessThan(500);
		expect(result.truncated).toBe(true);
	});
});
