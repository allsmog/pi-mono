/** Built-in project flow command: the quick scanner, or a CodeBoarding analysis.json the user approved. */
import type { ExtensionAPI, ExtensionContext } from "../../core/extensions/types.ts";
import { findCodeboardingAnalysis } from "../../flow/project-analysis.ts";
import { type FlowScreenMode, showProjectFlow } from "../../flow/tui.ts";

export default function dataFlowExtension(pi: ExtensionAPI): void {
	// Analysis files the user approved in this session, by real path.
	const approved = new Set<string>();
	let screen: AbortController | undefined;
	let startupScreen: ReturnType<typeof setTimeout> | undefined;

	const close = (): void => {
		clearTimeout(startupScreen);
		startupScreen = undefined;
		screen?.abort();
		screen = undefined;
		approved.clear();
	};

	const open = async (ctx: ExtensionContext, requested?: FlowScreenMode): Promise<void> => {
		if (ctx.mode !== "tui") {
			ctx.ui.notify("/flow requires an interactive Pi terminal.", "warning");
			return;
		}
		screen?.abort();
		const controller = new AbortController();
		screen = controller;
		try {
			const mode = requested ?? (await selectSource(ctx, approved, controller.signal));
			if (!controller.signal.aborted) await showProjectFlow(ctx, mode, controller.signal);
		} catch (error) {
			if (!controller.signal.aborted) {
				ctx.ui.notify(`Project flow: ${error instanceof Error ? error.message : String(error)}`, "error");
			}
		} finally {
			if (screen === controller) screen = undefined;
		}
	};

	pi.registerFlag("flow", {
		description: "Open this project's flow screen at startup (same as /flow)",
		type: "boolean",
		default: false,
	});
	pi.registerCommand("flow", {
		description: "Explore project flow: the project's CodeBoarding analysis after confirmation, else the quick scan",
		handler: async (args, ctx) => {
			const subcommand = args.trim();
			if (subcommand === "quick") await open(ctx, "quick");
			else if (subcommand) ctx.ui.notify("Usage: /flow or /flow quick", "warning");
			else await open(ctx);
		},
	});
	pi.on("session_start", async (_event, ctx) => {
		if (ctx.mode !== "tui" || pi.getFlag("flow") !== true) return;
		// Session start handlers run in sequence; never hold up other extensions while the screen is open.
		clearTimeout(startupScreen);
		startupScreen = setTimeout(() => {
			startupScreen = undefined;
			void open(ctx);
		}, 0);
	});
	pi.on("session_shutdown", async () => close());
}

/** A committed `.codeboarding/analysis.json` is repository content: load it only after the user approves it. */
async function selectSource(
	ctx: ExtensionContext,
	approved: Set<string>,
	signal: AbortSignal,
): Promise<FlowScreenMode> {
	const path = await findCodeboardingAnalysis(ctx.cwd);
	if (!path) return "quick";
	if (approved.has(path)) return "codeboarding";
	const confirmed = await ctx.ui.confirm(
		"Load this project's CodeBoarding analysis?",
		[
			`${ctx.cwd} contains .codeboarding/analysis.json.`,
			"It comes from the repository: its components, descriptions and relationships are unverified claims, and Pi shows source lines from the project files it cites.",
			"Decline to see the quick source scan instead.",
		].join("\n"),
	);
	// A session that ended while the dialog was open must not leave an approval behind.
	if (!confirmed || signal.aborted) return "quick";
	approved.add(path);
	return "codeboarding";
}
