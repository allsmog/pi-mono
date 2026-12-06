import { describe, expect, it } from "vitest";
import { buildAnalysisEnvironment } from "../src/security/env-scrubber.ts";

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
		const expected = buildAnalysisEnvironment("static", parent);
		delete expected.PYTHON_DOTENV_DISABLED;
		expect(buildAnalysisEnvironment("architecture", parent)).toEqual({
			...expected,
			HOME: parent.HOME,
			USERPROFILE: parent.USERPROFILE,
			OPENAI_API_KEY: parent.OPENAI_API_KEY,
			OPENAI_BASE_URL: parent.OPENAI_BASE_URL,
			AWS_BEARER_TOKEN_BEDROCK: parent.AWS_BEARER_TOKEN_BEDROCK,
		});
	});
});
