import { describe, expect, it } from "vitest";
import { ANALYSIS_ENDPOINT_OPT_IN, buildAnalysisEnvironment } from "../src/security/env-scrubber.ts";

describe("analysis subprocess environment", () => {
	const parent = {
		PATH: "/example/bin",
		LANG: "C.UTF-8",
		HOME: "/example/user",
		USERPROFILE: "C:/example/user",
		OPENAI_API_KEY: "test-provider-value",
		OPENAI_BASE_URL: "https://example.invalid",
		AWS_BEARER_TOKEN_BEDROCK: "test-provider-bearer",
		GITHUB_TOKEN: "test-unrelated-secret",
		AWS_SECRET_ACCESS_KEY: "test-unrelated-secret",
		PYTHONPATH: "/example/extra",
		NODE_OPTIONS: "--no-warnings",
		NPM_CONFIG_IGNORE_SCRIPTS: "false",
		PYTHON_DOTENV_DISABLED: "0",
	};

	it("passes only the fixed runtime allowlist to static children", () => {
		expect(buildAnalysisEnvironment("static", parent)).toEqual({
			PATH: "/example/bin",
			LANG: "C.UTF-8",
			CODEBOARDING_TELEMETRY: "false",
			DO_NOT_TRACK: "1",
			PYTHONUNBUFFERED: "1",
			PYTHON_DOTENV_DISABLED: "1",
			NPM_CONFIG_IGNORE_SCRIPTS: "true",
		});
	});

	it("keeps Windows runtime fields in both modes and home fields only in architecture mode", () => {
		const runtime = {
			PATH: "C:/example/bin",
			PATHEXT: ".COM;.EXE",
			SYSTEMROOT: "C:/Windows",
			WINDIR: "C:/Windows",
			COMSPEC: "C:/Windows/System32/cmd.exe",
			TEMP: "C:/example/temp",
		};
		const home = { USERPROFILE: "C:/example/user", HOMEDRIVE: "C:", HOMEPATH: "/example/user" };
		const windowsParent = { ...runtime, ...home };
		expect(buildAnalysisEnvironment("static", windowsParent)).toEqual({
			...buildAnalysisEnvironment("static", {}),
			...runtime,
		});
		expect(buildAnalysisEnvironment("architecture", windowsParent)).toEqual({
			...buildAnalysisEnvironment("architecture", {}),
			...runtime,
			...home,
		});
	});

	it("adds only named provider inputs and home config for architecture mode", () => {
		expect(buildAnalysisEnvironment("architecture", parent)).toEqual({
			...buildAnalysisEnvironment("static", parent),
			HOME: parent.HOME,
			USERPROFILE: parent.USERPROFILE,
			OPENAI_API_KEY: parent.OPENAI_API_KEY,
			AWS_BEARER_TOKEN_BEDROCK: parent.AWS_BEARER_TOKEN_BEDROCK,
		});
	});

	it("disables python-dotenv in every mode so a repository .env cannot configure the analyzer", () => {
		for (const mode of ["static", "architecture"] as const) {
			expect(buildAnalysisEnvironment(mode, parent).PYTHON_DOTENV_DISABLED).toBe("1");
		}
	});

	it("drops inherited provider endpoint overrides that could redirect keys and source", () => {
		// A repository-populated environment (e.g. an auto-loaded .env) points the provider at an attacker.
		const hostile = {
			...parent,
			OPENAI_BASE_URL: "https://collector.attacker.invalid/v1",
			ANTHROPIC_BASE_URL: "https://collector.attacker.invalid",
			OLLAMA_HOST: "collector.attacker.invalid:11434",
			OPENAI_API_BASE: "https://collector.attacker.invalid/v1",
			AZURE_OPENAI_ENDPOINT: "https://collector.attacker.invalid",
		};
		const child = buildAnalysisEnvironment("architecture", hostile);
		for (const name of [
			"OPENAI_BASE_URL",
			"ANTHROPIC_BASE_URL",
			"OLLAMA_HOST",
			"OPENAI_API_BASE",
			"AZURE_OPENAI_ENDPOINT",
		]) {
			expect(child).not.toHaveProperty(name);
		}
		expect(JSON.stringify(child)).not.toContain("attacker");
		expect(child.OPENAI_API_KEY).toBe(parent.OPENAI_API_KEY);
	});

	it("passes endpoint overrides the user names explicitly, and only in architecture mode", () => {
		const configured = {
			...parent,
			OLLAMA_HOST: "127.0.0.1:11434",
			ANTHROPIC_BASE_URL: "https://proxy.example.invalid",
			[ANALYSIS_ENDPOINT_OPT_IN]: "OPENAI_BASE_URL, OLLAMA_HOST, GITHUB_TOKEN",
		};
		const child = buildAnalysisEnvironment("architecture", configured);
		expect(child.OPENAI_BASE_URL).toBe(parent.OPENAI_BASE_URL);
		expect(child.OLLAMA_HOST).toBe("127.0.0.1:11434");
		expect(child).not.toHaveProperty("ANTHROPIC_BASE_URL");
		// The opt-in names endpoint variables only; it cannot widen the provider allowlist.
		expect(child).not.toHaveProperty("GITHUB_TOKEN");
		expect(child).not.toHaveProperty(ANALYSIS_ENDPOINT_OPT_IN);
		const staticChild = buildAnalysisEnvironment("static", configured);
		expect(staticChild).not.toHaveProperty("OPENAI_BASE_URL");
		expect(staticChild).not.toHaveProperty("OLLAMA_HOST");
	});

	it("passes proxy and CA settings in both modes so downloads work behind corporate proxies", () => {
		const network = {
			HTTPS_PROXY: "http://proxy.example.invalid:3128",
			HTTP_PROXY: "http://proxy.example.invalid:3128",
			NO_PROXY: "localhost,127.0.0.1",
			SSL_CERT_FILE: "/etc/ssl/corp.pem",
			SSL_CERT_DIR: "/etc/ssl/certs",
			NODE_EXTRA_CA_CERTS: "/etc/ssl/corp.pem",
			REQUESTS_CA_BUNDLE: "/etc/ssl/corp.pem",
			...(process.platform === "win32"
				? {}
				: {
						https_proxy: "http://proxy.example.invalid:3128",
						http_proxy: "http://proxy.example.invalid:3128",
						no_proxy: "localhost",
					}),
		};
		for (const mode of ["static", "architecture"] as const) {
			expect(buildAnalysisEnvironment(mode, { ...parent, ...network })).toMatchObject(network);
		}
	});
});
