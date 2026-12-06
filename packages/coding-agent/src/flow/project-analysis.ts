/** Select a project flow analyzer; only the CodeBoarding modes launch its Python runtime. */
import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, lstat, mkdir, mkdtemp, open, realpath, rename, rm } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { buildAnalysisEnvironment } from "@earendil-works/pi-threat-model";
import { getAgentDir, getPackageDir } from "../config.ts";
import { spawnProcess, waitForChildProcess } from "../utils/child-process.ts";
import { killProcessTree, trackDetachedChildPid, untrackDetachedChildPid } from "../utils/shell.ts";
import { analyzeProject } from "./analyzer.ts";
import { loadCodeboardingAnalysis } from "./codeboarding.ts";
import type { FlowGraph } from "./types.ts";

export type FlowAnalysisMode = "codeboarding" | "static" | "quick" | "predigest";

export interface ProjectAnalysisOptions {
	signal?: AbortSignal;
	onProgress?: (message: string) => void;
	refresh?: boolean;
	mode?: FlowAnalysisMode;
}

const SECRET_ENV_NAME = /(?:key|token|password|passwd|secret|auth|cred|bearer|cookie|url|dsn|proxy)/i;
const URL_ENV_NAME = /(?:url|dsn|proxy)/i;
const SENSITIVE_QUERY_PARAM = /(?:token|key|secret|password|passwd|auth|sig|signature|credential)/i;
const BASIC_AUTH_URL = /(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s"'`@]+@)/gi;
const AUTH_SCHEME_VALUE = /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}/gi;
const PROVIDER_SECRET_TOKEN =
	/\b(?:(?:sk-(?:ant-|proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|glpat-|npm_|hf_|pypi-|(?:sk|pk|rk)_(?:live|test)_)[A-Za-z0-9_-]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g;
const PRIVATE_KEY_BLOCK =
	/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|$)/gi;

/** Analyze locally or load/run CodeBoarding, according to the host-selected mode. */
export async function analyzeProjectFlow(root: string, options: ProjectAnalysisOptions = {}): Promise<FlowGraph> {
	options.signal?.throwIfAborted();
	const directory = await realpath(resolve(root));
	if (!(await lstat(directory)).isDirectory()) throw new Error("Project flow requires a directory.");
	const mode = options.mode ?? "codeboarding";
	if (mode === "quick" || mode === "predigest") {
		options.onProgress?.(
			mode === "predigest"
				? "Collecting local static architecture hints…"
				: "Running the optional quick I/O scanner…",
		);
		const graph = await analyzeProject(directory, { mode, signal: options.signal });
		options.signal?.throwIfAborted();
		return graph;
	}

	const projectKey = createHash("sha256").update(directory).digest("hex").slice(0, 24);
	const cache = join(getAgentDir(), "cache", "project-flow", projectKey, mode);
	const saved = join(cache, "analysis.json");
	const importOptions = { mode: mode === "static" ? ("static" as const) : ("architecture" as const) };
	const skippedWarnings: string[] = [];
	if (!options.refresh) {
		const candidates = mode === "static" ? [saved] : [saved, join(directory, ".codeboarding", "analysis.json")];
		for (const candidate of candidates) {
			if (
				!(await isRegularFile(candidate, () => {
					skippedWarnings.push("Skipped a saved CodeBoarding analysis because it is not a regular file.");
				}))
			)
				continue;
			if (candidate !== saved) {
				const actual = await realpath(candidate);
				const path = relative(directory, actual);
				if (path === ".." || path.startsWith(`..${sep}`) || isAbsolute(path)) {
					throw new Error("The project's saved CodeBoarding analysis must remain inside the project directory.");
				}
			}
			options.onProgress?.("Loading saved CodeBoarding analysis…");
			const graph = await loadCodeboardingAnalysis(directory, candidate, importOptions);
			options.signal?.throwIfAborted();
			graph.warnings.push("Loaded a saved CodeBoarding analysis. Use Actions → Rescan after changing source files.");
			if (skippedWarnings.length) graph.warnings.push(...skippedWarnings);
			return graph;
		}
	}

	const installation = join(getAgentDir(), "codeboarding");
	const python =
		process.env.PI_CODEBOARDING_PYTHON ||
		join(
			installation,
			"upstream",
			".venv",
			...(process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"]),
		);
	try {
		await access(python, constants.X_OK);
	} catch {
		throw new Error(
			"CodeBoarding is not installed. From the Pi fork, run: python3 tools/codeboarding/setup.py\n" +
				"For an existing installation, set PI_CODEBOARDING_PYTHON to its Python 3.12 virtualenv executable.",
		);
	}
	const bridge = (await isRegularFile(join(installation, "bridge.py")))
		? join(installation, "bridge.py")
		: resolve(getPackageDir(), "..", "..", "tools", "codeboarding", "bridge.py");
	if (mode === "static" && !(await isRegularFile(bridge))) {
		throw new Error("CodeBoarding's Pi bridge is missing. Run python3 tools/codeboarding/setup.py again.");
	}

	// Fresh output directories keep upstream pickle caches from untrusted repositories out of the run.
	const privateCache = await ensurePrivateDirectory(cache, "CodeBoarding requires a private cache directory.");
	const output = await mkdtemp(join(privateCache, "run-"));
	const temporary = join(privateCache, `analysis-${randomUUID()}.json`);
	const finalSaved = join(privateCache, "analysis.json");
	try {
		// Isolated Python prevents similarly named modules in the inspected repo from shadowing upstream.
		const args =
			mode === "static"
				? ["-I", bridge, "--project", directory, "--output-dir", output]
				: ["-I", "-m", "codeboarding_cli.main", "full", "--local", directory, "--output-dir", output, "--force"];
		if (process.env.PI_CODEBOARDING_TOOLS_DIR) {
			args.push("--binary-location", process.env.PI_CODEBOARDING_TOOLS_DIR);
		}
		options.onProgress?.(
			mode === "static"
				? "Running CodeBoarding's static analysis and clustering…"
				: "Running CodeBoarding's full architecture analysis…",
		);
		const env = await codeboardingEnvironment(mode);
		await runCodeboarding(python, args, directory, env, options);
		options.signal?.throwIfAborted();
		const generated = join(output, "analysis.json");
		const graph = await loadCodeboardingAnalysis(directory, generated, importOptions);
		options.signal?.throwIfAborted();
		await copyPrivateRegularFile(generated, temporary);
		await rename(temporary, finalSaved);
		if (graph.analysis) graph.analysis.sourcePath = finalSaved;
		if (skippedWarnings.length) graph.warnings.push(...skippedWarnings);
		return graph;
	} finally {
		await rm(temporary, { force: true });
		await rm(output, { recursive: true, force: true });
	}
}

async function ensurePrivateDirectory(target: string, errorMessage: string): Promise<string> {
	await mkdir(target, { recursive: true, mode: 0o700 });
	const info = await lstat(target);
	const expectedUid = process.getuid?.();
	if (
		!info.isDirectory() ||
		info.isSymbolicLink() ||
		(process.platform !== "win32" &&
			((info.mode & 0o077) !== 0 || (expectedUid !== undefined && info.uid !== expectedUid)))
	) {
		throw new Error(errorMessage);
	}
	const resolvedAgent = resolve(getAgentDir());
	const resolvedTarget = resolve(target);
	const expectedRelative = relative(resolvedAgent, resolvedTarget);
	const canonicalAgent = await realpath(resolvedAgent);
	const canonicalTarget = await realpath(resolvedTarget);
	if (
		!expectedRelative ||
		expectedRelative === ".." ||
		expectedRelative.startsWith(`..${sep}`) ||
		isAbsolute(expectedRelative) ||
		canonicalTarget !== join(canonicalAgent, expectedRelative)
	) {
		throw new Error(errorMessage);
	}
	return canonicalTarget;
}

async function copyPrivateRegularFile(source: string, destination: string): Promise<void> {
	const reader = await open(source, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		const stat = await reader.stat();
		if (!stat.isFile()) throw new Error("CodeBoarding generated output must be a regular file.");
		const writer = await open(
			destination,
			constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
			0o600,
		);
		try {
			const chunk = Buffer.alloc(64 * 1024);
			for (;;) {
				const { bytesRead } = await reader.read(chunk, 0, chunk.length, null);
				if (bytesRead === 0) break;
				let written = 0;
				while (written < bytesRead) {
					const result = await writer.write(chunk, written, bytesRead - written);
					written += result.bytesWritten;
				}
			}
		} finally {
			await writer.close();
		}
	} finally {
		await reader.close();
	}
}

async function isRegularFile(path: string, onNonRegular?: () => void): Promise<boolean> {
	try {
		const info = await lstat(path);
		if (!info.isFile() || info.isSymbolicLink()) {
			onNonRegular?.();
			return false;
		}
		return true;
	} catch (error) {
		if (error instanceof Error && "code" in error && (error.code === "ENOENT" || error.code === "ENOTDIR")) {
			return false;
		}
		throw error;
	}
}

async function codeboardingEnvironment(
	mode: Extract<FlowAnalysisMode, "codeboarding" | "static">,
): Promise<NodeJS.ProcessEnv> {
	const env = buildAnalysisEnvironment(mode === "static" ? "static" : "architecture", process.env);
	if (mode === "static") {
		// Upstream uses Path.home() for both config and the tools cache. Reuse only
		// a dedicated analyzer home so rescans don't have to download tools again.
		const home = await ensurePrivateDirectory(
			resolve(getAgentDir(), "cache", "codeboarding-static-home"),
			"CodeBoarding static analysis requires a private analyzer home directory.",
		);
		env.HOME = home;
		env.USERPROFILE = home;
	}
	return env;
}

function safeDecodeUriComponent(value: string): string {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
}

function collectEnvironmentSecrets(source: NodeJS.ProcessEnv): string[] {
	const found = new Set<string>();
	const addSecret = (candidate: string, minLength = 8): void => {
		if (candidate.length >= minLength) found.add(candidate);
	};
	for (const [name, value] of Object.entries(source)) {
		if (!value || !SECRET_ENV_NAME.test(name)) continue;
		addSecret(value, 8);
		for (const line of value.split(/\r\n|\r|\n/)) addSecret(line, 8);
		if (URL_ENV_NAME.test(name) || value.includes("://")) {
			try {
				const parsed = new URL(value);
				if (parsed.password) {
					addSecret(parsed.password, 4);
					addSecret(safeDecodeUriComponent(parsed.password), 4);
				}
				if (parsed.username) {
					addSecret(parsed.username, 8);
					addSecret(safeDecodeUriComponent(parsed.username), 8);
				}
				if (parsed.username && parsed.password) {
					addSecret(`${parsed.username}:${parsed.password}`, 4);
					addSecret(`${safeDecodeUriComponent(parsed.username)}:${safeDecodeUriComponent(parsed.password)}`, 4);
				}
				for (const [param, paramValue] of parsed.searchParams) {
					if (SENSITIVE_QUERY_PARAM.test(param)) addSecret(paramValue, 6);
				}
			} catch {
				const match = /[a-z][a-z0-9+.-]*:\/\/([^/\s@]+)@/i.exec(value);
				if (match?.[1]) {
					addSecret(match[1], 4);
					const colon = match[1].indexOf(":");
					if (colon !== -1) {
						const pass = match[1].slice(colon + 1);
						addSecret(pass, 4);
						addSecret(safeDecodeUriComponent(pass), 4);
					}
				}
			}
		}
	}
	return [...found].sort((a, b) => b.length - a.length);
}

async function runCodeboarding(
	python: string,
	args: string[],
	cwd: string,
	env: NodeJS.ProcessEnv,
	options: ProjectAnalysisOptions,
): Promise<void> {
	options.signal?.throwIfAborted();
	const child = spawnProcess(python, args, {
		cwd,
		detached: process.platform !== "win32",
		windowsHide: true,
		stdio: ["ignore", "pipe", "pipe"],
		env,
	});
	if (child.pid) trackDetachedChildPid(child.pid);
	const secrets = collectEnvironmentSecrets(process.env);
	const tails = { stdout: "", stderr: "" };
	let lastProgress = 0;
	const receive = (stream: "stdout" | "stderr", chunk: string): void => {
		tails[stream] = (tails[stream] + chunk).slice(-12000);
		if (Date.now() - lastProgress < 200) return;
		// Never forward arbitrary provider logs into the TUI. They may contain credentials,
		// including values split across chunks. Only known phase labels are displayed live.
		const recent = tails[stream].slice(-1000);
		const phase = /cluster|scope|hierarchy/i.test(recent)
			? "CodeBoarding is grouping source components…"
			: /llm|agent|model|architecture/i.test(recent)
				? "CodeBoarding is analyzing architecture…"
				: /language server|pyright|gopls|lsp/i.test(recent)
					? "CodeBoarding is resolving source symbols…"
					: "CodeBoarding is analyzing the repository…";
		options.onProgress?.(phase);
		lastProgress = Date.now();
	};
	child.stdout.setEncoding("utf8");
	child.stderr.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => receive("stdout", chunk));
	child.stderr.on("data", (chunk: string) => receive("stderr", chunk));
	const abort = (): void => {
		if (child.pid) killProcessTree(child.pid);
	};
	options.signal?.addEventListener("abort", abort, { once: true });
	if (options.signal?.aborted) abort();
	try {
		const status = await waitForChildProcess(child);
		options.signal?.throwIfAborted();
		if (status !== 0) {
			let tail = `${tails.stdout}\n${tails.stderr}`
				.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
				.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
				.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");
			for (const secret of secrets) tail = tail.split(secret).join("[redacted]");
			tail = tail
				.replace(PRIVATE_KEY_BLOCK, "[redacted]")
				.replace(BASIC_AUTH_URL, "$1[redacted]@")
				.replace(AUTH_SCHEME_VALUE, "$1[redacted]")
				.replace(PROVIDER_SECRET_TOKEN, "[redacted]");
			if (/No LLM provider selected|LLM provider not configured|Multiple LLM providers selected/i.test(tail)) {
				throw new Error(
					"CodeBoarding needs one configured model provider for AI architecture analysis. " +
						"Configure ~/.codeboarding/config.toml or your provider environment variables. " +
						"Use /flow static to run CodeBoarding's real source analysis without a model.",
				);
			}
			throw new Error(`CodeBoarding exited ${status ?? "after a signal"}. ${tail.trim().slice(-1800)}`);
		}
	} finally {
		options.signal?.removeEventListener("abort", abort);
		if (child.pid) untrackDetachedChildPid(child.pid);
	}
}
