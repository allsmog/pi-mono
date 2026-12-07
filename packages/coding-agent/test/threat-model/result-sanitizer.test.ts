import { describe, expect, it } from "vitest";
import {
	createSecretRedactor,
	sanitizeToolResult,
	unwrapUntrustedPayload,
} from "../../src/threat-model/security/result-sanitizer.ts";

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

	it("keeps zero-width joiners inside emoji and removes them anywhere else", () => {
		const family = "👩\u200d👩\u200d👧\u200d👦";
		const skinTone = "👩🏽\u200d💻";
		const text = `${family} ${skinTone} a\u200db \u200d👩 👩\u200d \u2066x\u2069`;
		expect(unwrapUntrustedPayload(sanitizeToolResult(text))).toBe(`${family} ${skinTone} ab 👩 👩 x`);
		// A joiner inside a credential cannot hide it from the patterns or from a host-known literal.
		const token = `ghp_1234567890\u200dfake`;
		expect(unwrapUntrustedPayload(sanitizeToolResult(`Note: ${token}`))).toBe("Note: [redacted]");
		expect(createSecretRedactor(["host\u200dsecret"])("value hostsecret")).toBe("value [redacted]");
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
	it("redacts private-key blocks from BEGIN through END and keeps surrounding text", () => {
		const body = ["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ", "AAAAMwAAAAtzc2gtZWQyNTUxOQAAACBkZXRhaWxz"];
		const redact = createSecretRedactor();
		expect(
			redact(
				[
					"before",
					"-----BEGIN OPENSSH PRIVATE KEY-----",
					...body,
					"-----END OPENSSH PRIVATE KEY-----",
					"after",
				].join("\n"),
			),
		).toBe("before\n[redacted]\nafter");
		const escaped = `{"pem": "-----BEGIN PRIVATE KEY-----\\n${body[0]}\\n-----END PRIVATE KEY-----\\n", "next": 1}`;
		expect(redact(escaped)).toBe('{"pem": "[redacted]\\n", "next": 1}');
		// Without an END line the rest of the text may be key material.
		expect(redact(`notes\n-----BEGIN EC PRIVATE KEY-----\n${body[1]}\nnotes`)).toBe("notes\n[redacted]");
	});

	it("redacts bare AWS secret access keys beside their key ID or label", () => {
		const id = `AKIA${"QRSTUVWXYZ234567"}`;
		const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKE";
		const redact = createSecretRedactor();
		expect(redact(`${id},${secret}`)).toBe("[redacted],[redacted]");
		expect(redact(`[profile]\nkey ${id}\n${secret}\nvisible`)).toBe("[profile]\nkey [redacted]\n[redacted]\nvisible");
		expect(redact(`AWS secret key\n  ${secret}`)).toBe("AWS secret key\n  [redacted]");
		// A 40-character Git commit far from AWS context stays readable.
		const commit = "0123456789abcdef0123456789abcdef01234567";
		expect(redact(`commit ${commit}`)).toBe(`commit ${commit}`);
	});

	it("redacts config-file password assignments in env, ini, YAML, JSON, and properties syntax", () => {
		const input = [
			"PGPASSWORD=env-secret-value",
			"REDIS_PASS=env-pass-value",
			"password = ini-secret-value",
			"  passwd: yaml-secret-value",
			'{"pwd": "json-secret-value"}',
			"db.password=properties-secret-value",
			"MYSQL_PWD=mysql-secret-value",
			"bypass = visible",
			"compass: visible",
		].join("\n");
		expect(createSecretRedactor()(input)?.split("\n")).toEqual([
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"[redacted]",
			"bypass = visible",
			"compass: visible",
		]);
	});

	it("redacts Slack, provider, and connection-string credentials", () => {
		const secrets = {
			slackHook: `hooks.slack.com/services/T0000${"0000"}/B0000${"0000"}/XXXXXXXXXXXXXXXXXXXXXXXX`,
			slackBot: `xoxb-${"1234567890"}-${"1234567890"}-abcdefABCDEF`,
			slackApp: `xapp-1-A0123456789-${"1234567890"}-abcdef`,
			discord: `discord.com/api/webhooks/${"1234567890"}/abcdefghijklmnop`,
			anthropic: `sk-ant-api03-${"a1B2c3D4e5F6g7H8"}`,
			openai: `sk-proj-${"a1B2c3D4e5F6g7H8i9"}`,
			githubFine: `github_pat_${"11ABCDEFG0123456789_abcdefghij"}`,
			gitlabRunner: `glrt-${"abcdefghij0123456789"}`,
			huggingFace: `hf_${"abcdefghijklmnopqrstuvwxyz"}`,
			sendgrid: `SG.${"abcdefghijklmnopqrstuv"}.${"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}`,
			googleOauth: `ya29.${"a0AfH6SMBxxxxxxxxxxxxxxxxx"}`,
			opaque: "opaque0123456789opaque",
			redis: "redis-only-password",
			mongo: "mongo-password",
			signature: "abcdef0123456789",
		};
		const input = [
			`post to https://${secrets.slackHook} now`,
			`bot ${secrets.slackBot} app ${secrets.slackApp}`,
			`notify https://${secrets.discord}`,
			`claude ${secrets.anthropic} openai ${secrets.openai}`,
			`gh ${secrets.githubFine} runner ${secrets.gitlabRunner}`,
			`hf ${secrets.huggingFace} mail ${secrets.sendgrid}`,
			`google ${secrets.googleOauth}`,
			`Authorization header: Bearer ${secrets.opaque}`.replace("Authorization header: ", ""),
			`cache redis://:${secrets.redis}@cache.internal:6379/0`,
			`db mongodb+srv://reader:${secrets.mongo}@cluster0.example.net/app`,
			`https://storage.example.com/file?X-Amz-Signature=${secrets.signature}&size=1`,
			"https://example.com/search?design=blue&q=notes",
		].join("\n");
		const output = createSecretRedactor()(input) ?? "";
		for (const value of Object.values(secrets)) expect(output).not.toContain(value);
		expect(output.split("\n")).toEqual([
			"post to https://[redacted] now",
			"bot [redacted] app [redacted]",
			"notify https://[redacted]",
			"claude [redacted] openai [redacted]",
			"gh [redacted] runner [redacted]",
			"hf [redacted] mail [redacted]",
			"google [redacted]",
			"Bearer [redacted]",
			"cache redis://[redacted]@cache.internal:6379/0",
			"db mongodb+srv://[redacted]@cluster0.example.net/app",
			"https://storage.example.com/file?X-Amz-Signature=[redacted]&size=1",
			"https://example.com/search?design=blue&q=notes",
		]);
	});

	it("shares the redactor with tool-result framing and omits text over its budgets", () => {
		const literal = "host-secret-literal";
		const redact = createSecretRedactor([literal]);
		const input = `note ${literal}\npassword: x\nvisible`;
		const framed = sanitizeToolResult(input, { secrets: [literal] });
		expect(framed.text).toBe(
			`[UNTRUSTED DATA ${framed.nonce}]\n${redact(input)}\n[END UNTRUSTED DATA ${framed.nonce}]`,
		);
		expect(unwrapUntrustedPayload(framed)).toBe(redact(input));
		expect(redact("n".repeat(70_000))).toBeUndefined();
		expect(createSecretRedactor(Array.from({ length: 65 }, (_, index) => `secret-${index}`))("text")).toBeUndefined();
	});

	it("redacts every credential pattern in linear time on hostile input", () => {
		const redact = createSecretRedactor(["fixture-host-secret"]);
		const hostile = [
			"eyJ-".repeat(16_000),
			`eyJ${"a".repeat(8)}.`.repeat(5_000),
			"sk-".repeat(21_000),
			"-----BEGIN ".repeat(5_000),
			`-----BEGIN ${"A ".repeat(30_000)}`,
			`-----BEGIN PRIVATE KEY-----${"-----END ".repeat(5_000)}`,
			"Bearer ".repeat(9_000),
			"&".concat("a".repeat(95)).repeat(600),
			"x://".repeat(2_000) + "u:".repeat(20_000),
			`AKIA${"A".repeat(16)} ${"A/".repeat(30_000)}`,
			"token ".repeat(10_000),
			"hooks.slack.com/services/".repeat(2_500),
			"a".repeat(65_000),
		];
		for (const text of hostile) {
			const started = performance.now();
			redact(text);
			expect(performance.now() - started, text.slice(0, 24)).toBeLessThan(250);
		}
	});
});
