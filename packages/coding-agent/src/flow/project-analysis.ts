/** Select a project flow analyzer; only explicitly authorized CodeBoarding runs launch its Python runtime. */
import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, lstat, mkdir, mkdtemp, open, realpath, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { buildAnalysisEnvironment } from "@earendil-works/pi-threat-model";
import { getAgentDir, getPackageDir } from "../config.ts";
import { spawnProcess, waitForChildProcess } from "../utils/child-process.ts";
import { killProcessTree, trackDetachedChildPid, untrackDetachedChildPid } from "../utils/shell.ts";
import { analyzeProject } from "./analyzer.ts";
import { loadCodeboardingAnalysis } from "./codeboarding.ts";
import type { FlowGraph } from "./types.ts";

/**
 * `saved` opens previously generated results (or the quick scanner) and never starts CodeBoarding.
 * `static` and `codeboarding` start language servers, and `codeboarding` also sends source to a model provider.
 */
export type FlowAnalysisMode = "saved" | "codeboarding" | "static" | "quick" | "predigest";

export interface ProjectAnalysisOptions {
	signal?: AbortSignal;
	onProgress?: (message: string) => void;
	refresh?: boolean;
	mode?: FlowAnalysisMode;
	/** Whether a repository-committed `.codeboarding/analysis.json` may be loaded. Defaults to false. */
	projectTrusted?: boolean;
	/**
	 * Permit starting CodeBoarding. Its language servers can execute project build scripts, so callers must
	 * establish project trust and explicit user confirmation first. Defaults to false.
	 */
	allowRun?: boolean;
	/** Overall CodeBoarding run limit. Defaults to PI_CODEBOARDING_TIMEOUT_MS, else 30 minutes. */
	timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 30 * 60 * 1000;
const SECRET_ENV_NAME = /(?:key|token|password|passwd|secret|auth|cred|bearer|cookie|url|dsn|proxy)/i;
const URL_ENV_NAME = /(?:url|dsn|proxy)/i;
const SENSITIVE_QUERY_PARAM = /(?:token|key|secret|password|passwd|auth|sig|signature|credential)/i;
const BASIC_AUTH_URL = /(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s"'`@]+@)/gi;
const AUTH_SCHEME_VALUE = /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}/gi;
const PROVIDER_SECRET_TOKEN =
	/\b(?:(?:sk-(?:ant-|proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|glpat-|npm_|hf_|pypi-|(?:sk|pk|rk)_(?:live|test)_)[A-Za-z0-9_-]{12,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g;
const PRIVATE_KEY_BLOCK =
	/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|$)/gi;

/** Analyze locally, open saved results, or run CodeBoarding when the caller has authorized it. */
export async function analyzeProjectFlow(root: string, options: ProjectAnalysisOptions = {}): Promise<FlowGraph> {
	options.signal?.throwIfAborted();
	const directory = await realpath(resolve(root));
	if (!(await lstat(directory)).isDirectory()) throw new Error("Project flow requires a directory.");
	const mode = options.mode ?? "saved";
	if (mode === "quick" || mode === "predigest") return quickScan(directory, mode, options);

	const projectKey = createHash("sha256").update(directory).digest("hex").slice(0, 24);
	const cacheFor = (cacheMode: "codeboarding" | "static") =>
		join(getAgentDir(), "cache", "project-flow", projectKey, cacheMode);
	const skippedWarnings: string[] = [];
	const committed: SavedCandidate = { path: join(directory, ".codeboarding", "analysis.json"), mode: "architecture" };
	if (mode === "saved") {
		// Opening saved results must never start language servers or contact a model provider.
		const graph = await loadSavedAnalysis(
			directory,
			[
				{ path: join(cacheFor("codeboarding"), "analysis.json"), mode: "architecture" },
				{ path: join(cacheFor("static"), "analysis.json"), mode: "static" },
				committed,
			],
			options,
			skippedWarnings,
		);
		if (graph) {
			graph.warnings.push("Loaded a saved CodeBoarding analysis. /flow static or /flow full regenerates it.");
			graph.warnings.push(...skippedWarnings);
			return graph;
		}
		const scan = await quickScan(directory, "quick", options);
		scan.warnings.push(
			"No saved CodeBoarding analysis was found, so this is the quick source scan. " +
				"/flow static or /flow full runs CodeBoarding after confirmation.",
			...skippedWarnings,
		);
		return scan;
	}

	const cache = cacheFor(mode);
	const saved = join(cache, "analysis.json");
	const importOptions = { mode: mode === "static" ? ("static" as const) : ("architecture" as const) };
	if (!options.refresh) {
		const candidates: SavedCandidate[] = [{ path: saved, mode: importOptions.mode }];
		if (mode !== "static") candidates.push(committed);
		const graph = await loadSavedAnalysis(directory, candidates, options, skippedWarnings);
		if (graph) {
			graph.warnings.push("Loaded a saved CodeBoarding analysis. Use Actions → Rescan after changing source files.");
			graph.warnings.push(...skippedWarnings);
			return graph;
		}
	}

	if (!options.allowRun) {
		throw new Error(
			"CodeBoarding was not started. Its language servers can execute project build scripts, so a run " +
				"requires a trusted project and confirmation: use /flow static or /flow full in an interactive Pi terminal.",
		);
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
	// A killed run cannot clean up after itself; its temporary files live here and are removed below.
	const scratch = await mkdtemp(join(tmpdir(), "pi-codeboarding-"));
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
		env.TMPDIR = scratch;
		env.TEMP = scratch;
		env.TMP = scratch;
		await runCodeboarding(python, args, directory, env, { ...options, timeoutMs: resolveTimeout(options.timeoutMs) });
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
		await rm(scratch, { recursive: true, force: true });
	}
}

interface SavedCandidate {
	path: string;
	mode: "architecture" | "static";
}

async function quickScan(
	directory: string,
	mode: "quick" | "predigest",
	options: ProjectAnalysisOptions,
): Promise<FlowGraph> {
	options.onProgress?.(
		mode === "predigest" ? "Collecting local static architecture hints…" : "Running the optional quick I/O scanner…",
	);
	const graph = await analyzeProject(directory, { mode, signal: options.signal });
	options.signal?.throwIfAborted();
	return graph;
}

/** Load the first saved analysis; the repository's committed artifact is used only for trusted projects. */
async function loadSavedAnalysis(
	directory: string,
	candidates: SavedCandidate[],
	options: ProjectAnalysisOptions,
	warnings: string[],
): Promise<FlowGraph | undefined> {
	const committed = join(directory, ".codeboarding", "analysis.json");
	for (const candidate of candidates) {
		const projectFile = candidate.path === committed;
		if (
			!(await isRegularFile(candidate.path, () => {
				warnings.push("Skipped a saved CodeBoarding analysis because it is not a regular file.");
			}))
		)
			continue;
		if (projectFile) {
			if (!options.projectTrusted) {
				warnings.push(
					"Ignored the project's .codeboarding/analysis.json because this project is not trusted. Use /trust to allow it.",
				);
				continue;
			}
			const actual = await realpath(candidate.path);
			const path = relative(directory, actual);
			if (path === ".." || path.startsWith(`..${sep}`) || isAbsolute(path)) {
				throw new Error("The project's saved CodeBoarding analysis must remain inside the project directory.");
			}
		}
		options.onProgress?.("Loading saved CodeBoarding analysis…");
		const graph = await loadCodeboardingAnalysis(directory, candidate.path, { mode: candidate.mode });
		options.signal?.throwIfAborted();
		return graph;
	}
	return undefined;
}

function resolveTimeout(explicit: number | undefined): number {
	if (explicit !== undefined) return explicit;
	const configured = Number(process.env.PI_CODEBOARDING_TIMEOUT_MS);
	return Number.isFinite(configured) && configured > 0 ? configured : DEFAULT_TIMEOUT_MS;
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
	options: ProjectAnalysisOptions & { timeoutMs: number },
): Promise<void> {
	options.signal?.throwIfAborted();
	// Detached children lead their own process group, so cancellation reaches language servers too.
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
	let timedOut = false;
	// Some language servers wait forever for workspace readiness; bound the whole run.
	const timer = setTimeout(() => {
		timedOut = true;
		abort();
	}, options.timeoutMs);
	options.signal?.addEventListener("abort", abort, { once: true });
	if (options.signal?.aborted) abort();
	try {
		const status = await waitForChildProcess(child);
		options.signal?.throwIfAborted();
		if (timedOut) {
			throw new Error(
				`CodeBoarding did not finish within ${formatDuration(options.timeoutMs)} and was stopped. ` +
					"Set PI_CODEBOARDING_TIMEOUT_MS (milliseconds) to change the limit.",
			);
		}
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
		clearTimeout(timer);
		options.signal?.removeEventListener("abort", abort);
		if (child.pid) untrackDetachedChildPid(child.pid);
	}
}

function formatDuration(milliseconds: number): string {
	if (milliseconds >= 60_000 && milliseconds % 60_000 === 0) return `${milliseconds / 60_000} minute(s)`;
	return milliseconds >= 1000 ? `${Math.round(milliseconds / 1000)} second(s)` : `${milliseconds} ms`;
}
