/** Select a project flow source: the quick scanner, or the project's CodeBoarding analysis.json after user approval. */
import { lstat, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { analyzeProject } from "./analyzer.ts";
import { loadCodeboardingAnalysis } from "./codeboarding.ts";
import type { FlowGraph } from "./types.ts";

/**
 * `codeboarding` imports the project's `.codeboarding/analysis.json`. That file is repository content, so callers
 * load it only after the user approved it. Pi never runs CodeBoarding itself.
 */
export type FlowAnalysisMode = "codeboarding" | "quick" | "predigest";

export interface ProjectAnalysisOptions {
	signal?: AbortSignal;
	onProgress?: (message: string) => void;
	/** Defaults to `quick`. */
	mode?: FlowAnalysisMode;
}

/** Scan the project locally, or import its approved CodeBoarding analysis. */
export async function analyzeProjectFlow(root: string, options: ProjectAnalysisOptions = {}): Promise<FlowGraph> {
	options.signal?.throwIfAborted();
	const directory = await realpath(resolve(root));
	if (!(await lstat(directory)).isDirectory()) throw new Error("Project flow requires a directory.");
	const mode = options.mode ?? "quick";
	if (mode === "codeboarding") {
		const path = await findCodeboardingAnalysis(directory);
		if (!path) throw new Error("This project has no regular .codeboarding/analysis.json file inside it.");
		options.onProgress?.("Loading the project's CodeBoarding analysis…");
		const graph = await loadCodeboardingAnalysis(directory, path);
		options.signal?.throwIfAborted();
		graph.warnings.push(
			"Loaded the project's .codeboarding/analysis.json. Regenerate it with CodeBoarding after changing source files; /flow quick shows the quick scan.",
		);
		return graph;
	}
	options.onProgress?.(
		mode === "predigest" ? "Collecting local static architecture hints…" : "Running the quick I/O scanner…",
	);
	const graph = await analyzeProject(directory, { mode, signal: options.signal });
	options.signal?.throwIfAborted();
	return graph;
}

/** Return the project's `.codeboarding/analysis.json` when it is a regular file reached without symlinks. */
export async function findCodeboardingAnalysis(root: string): Promise<string | undefined> {
	const directory = await realpath(resolve(root));
	const path = join(directory, ".codeboarding", "analysis.json");
	try {
		// A symlinked file or `.codeboarding` directory could point outside the project.
		const info = await lstat(path);
		return info.isFile() && (await realpath(path)) === path ? path : undefined;
	} catch (error) {
		if (error instanceof Error && "code" in error && (error.code === "ENOENT" || error.code === "ENOTDIR")) {
			return undefined;
		}
		throw error;
	}
}
