export type AnalysisEnvironmentMode = "static" | "architecture";

const systemKeys = [
	"PATH",
	"PATHEXT",
	"SYSTEMROOT",
	"WINDIR",
	"COMSPEC",
	"TMPDIR",
	"TEMP",
	"TMP",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
] as const;

// Only architecture mode can use the upstream home config or its explicitly named provider inputs.
const architectureKeys = [
	"HOME",
	"USERPROFILE",
	"HOMEDRIVE",
	"HOMEPATH",
	"AGENT_MODEL",
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_BASE_URL",
	"AWS_BEARER_TOKEN_BEDROCK",
	"AWS_DEFAULT_REGION",
	"CEREBRAS_API_KEY",
	"DEEPSEEK_API_KEY",
	"DEEPSEEK_BASE_URL",
	"GLM_API_KEY",
	"GLM_BASE_URL",
	"GOOGLE_API_KEY",
	"KIMI_API_KEY",
	"KIMI_BASE_URL",
	"LITELLM_API_KEY",
	"LITELLM_BASE_URL",
	"OLLAMA_API_KEY",
	"OLLAMA_BASE_URL",
	"OLLAMA_HOST",
	"OPENAI_API_KEY",
	"OPENAI_BASE_URL",
	"OPENROUTER_API_KEY",
	"OPENROUTER_BASE_URL",
	"OPPER_API_KEY",
	"OPPER_BASE_URL",
	"ORCAROUTER_API_KEY",
	"ORCAROUTER_BASE_URL",
	"REQUESTY_API_KEY",
	"REQUESTY_BASE_URL",
	"VERCEL_API_KEY",
	"VERCEL_BASE_URL",
] as const;

/** Construct a child environment from exact names; static mode does not inherit the parent home or provider variables. */
export function buildAnalysisEnvironment(mode: AnalysisEnvironmentMode, parent: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
	const child: NodeJS.ProcessEnv = {
		CODEBOARDING_TELEMETRY: "false",
		DO_NOT_TRACK: "1",
		PYTHONUNBUFFERED: "1",
		NPM_CONFIG_IGNORE_SCRIPTS: "true",
	};
	if (mode === "static") child.PYTHON_DOTENV_DISABLED = "1";
	const allowed = mode === "architecture" ? [...systemKeys, ...architectureKeys] : systemKeys;
	for (const key of allowed) {
		// Windows treats environment names case-insensitively. Return only one spelling per allowed key.
		const actualKey = Object.hasOwn(parent, key)
			? key
			: process.platform === "win32"
				? Object.keys(parent).find((name) => name.toUpperCase() === key)
				: undefined;
		const value = actualKey === undefined ? undefined : parent[actualKey];
		if (value !== undefined) child[key] = value;
	}
	return child;
}
