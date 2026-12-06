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

// Tool downloads and provider calls must keep working behind corporate proxies and private CAs.
const networkKeys = [
	"HTTPS_PROXY",
	"HTTP_PROXY",
	"NO_PROXY",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
] as const;
// POSIX tools also read lowercase proxy names; Windows names are case-insensitive, so one spelling suffices there.
const posixNetworkKeys = ["https_proxy", "http_proxy", "no_proxy"] as const;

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

/**
 * Comma-separated endpoint variable names the user explicitly allows to reach the analyzer,
 * e.g. `OPENAI_BASE_URL,OLLAMA_HOST`. Inherited endpoint overrides are otherwise dropped, so an
 * environment populated from a repository (`.env` loaders, direnv) cannot redirect provider keys and source.
 */
export const ANALYSIS_ENDPOINT_OPT_IN = "PI_CODEBOARDING_ENDPOINTS";

const ENDPOINT_NAME = /_(?:BASE_URL|API_BASE|ENDPOINT|HOST)$/;

function lookup(parent: NodeJS.ProcessEnv, key: string): string | undefined {
	// Windows treats environment names case-insensitively. Return only one spelling per allowed key.
	const actualKey = Object.hasOwn(parent, key)
		? key
		: process.platform === "win32"
			? Object.keys(parent).find((name) => name.toUpperCase() === key)
			: undefined;
	return actualKey === undefined ? undefined : parent[actualKey];
}

/** Construct a child environment from exact names; static mode does not inherit the parent home or provider variables. */
export function buildAnalysisEnvironment(mode: AnalysisEnvironmentMode, parent: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
	const child: NodeJS.ProcessEnv = {
		CODEBOARDING_TELEMETRY: "false",
		DO_NOT_TRACK: "1",
		PYTHONUNBUFFERED: "1",
		// The child's working directory is the analyzed repository; never let its .env configure the analyzer.
		PYTHON_DOTENV_DISABLED: "1",
		NPM_CONFIG_IGNORE_SCRIPTS: "true",
	};
	const explicitEndpoints = new Set(
		(lookup(parent, ANALYSIS_ENDPOINT_OPT_IN) ?? "")
			.split(",")
			.map((name) => name.trim())
			.filter(Boolean),
	);
	const allowed = [
		...systemKeys,
		...networkKeys,
		...(process.platform === "win32" ? [] : posixNetworkKeys),
		...(mode === "architecture"
			? architectureKeys.filter((key) => !ENDPOINT_NAME.test(key) || explicitEndpoints.has(key))
			: []),
	];
	for (const key of allowed) {
		const value = lookup(parent, key);
		if (value !== undefined) child[key] = value;
	}
	return child;
}
