/** Built-in project flow command; resources start only after a session begins. */
import type { ExtensionAPI, ExtensionContext } from "../../core/extensions/types.ts";
import { openFlowBrowser, startFlowServer } from "../../flow/server.ts";
import { type FlowScreenMode, showProjectFlow } from "../../flow/tui.ts";

type FlowServer = Awaited<ReturnType<typeof startFlowServer>>;

export default function dataFlowExtension(pi: ExtensionAPI): void {
	let running: Promise<FlowServer> | undefined;
	let runningRoot: string | undefined;
	let lifecycle = 0;
	let nativeScreen: AbortController | undefined;
	let startupScreen: ReturnType<typeof setTimeout> | undefined;

	const close = async (): Promise<void> => {
		lifecycle++;
		clearTimeout(startupScreen);
		startupScreen = undefined;
		nativeScreen?.abort();
		nativeScreen = undefined;
		const pending = running;
		running = undefined;
		runningRoot = undefined;
		// A failed startup has already been reported by the command that initiated it.
		const server = await pending?.catch(() => undefined);
		await server?.close();
	};

	const openWeb = async (ctx: ExtensionContext): Promise<void> => {
		if (ctx.mode !== "tui") {
			ctx.ui.notify("Use /flow in interactive mode, or run pi flow from a terminal.", "warning");
			return;
		}
		try {
			if (running && runningRoot !== ctx.cwd) await close();
			const generation = lifecycle;
			const rescan = running !== undefined;
			if (!running) {
				runningRoot = ctx.cwd;
				running = startFlowServer(ctx.cwd);
			}
			const server = await running;
			if (generation !== lifecycle) return;
			const graph = rescan ? await server.rescan() : server.graph;
			if (generation !== lifecycle) return;
			const opened = await openFlowBrowser(server.url);
			if (generation !== lifecycle) return;
			ctx.ui.setStatus("project-flow", `Flow: ${graph.project.fileCount} files`);
			ctx.ui.notify(`${opened ? "Project flow" : "Open project flow"}: ${server.url}`, "info");
		} catch (error) {
			await close();
			ctx.ui.notify(`Project flow: ${error instanceof Error ? error.message : String(error)}`, "error");
		}
	};

	const openNative = async (ctx: ExtensionContext, mode: FlowScreenMode = "saved"): Promise<void> => {
		if (ctx.mode !== "tui") {
			ctx.ui.notify(
				mode === "static" || mode === "codeboarding"
					? "CodeBoarding runs need confirmation in an interactive Pi terminal; it was not started."
					: "/flow requires an interactive Pi terminal.",
				"warning",
			);
			return;
		}
		const runAuthorized = mode === "static" || mode === "codeboarding";
		if (runAuthorized && !(await authorizeCodeboardingRun(ctx, mode))) return;
		nativeScreen?.abort();
		const controller = new AbortController();
		nativeScreen = controller;
		try {
			await showProjectFlow(ctx, controller.signal, mode, { runAuthorized });
		} catch (error) {
			if (!controller.signal.aborted) {
				ctx.ui.notify(`Project flow: ${error instanceof Error ? error.message : String(error)}`, "error");
			}
		} finally {
			if (nativeScreen === controller) nativeScreen = undefined;
		}
	};

	pi.registerFlag("flow", {
		description: "Open this project's saved data-flow results inside the interactive Pi harness",
		type: "boolean",
		default: false,
	});
	pi.registerCommand("flow", {
		description:
			"Explore saved project flow (/flow quick, /flow static, /flow full run analysis; /flow web, /flow close)",
		handler: async (args, ctx) => {
			const subcommand = args.trim();
			if (subcommand === "close") {
				await close();
				ctx.ui.setStatus("project-flow", undefined);
				ctx.ui.notify("Project flow closed.", "info");
			} else if (subcommand === "web") {
				await openWeb(ctx);
			} else if (subcommand === "static" || subcommand === "quick") {
				await openNative(ctx, subcommand);
			} else if (subcommand === "full") {
				await openNative(ctx, "codeboarding");
			} else if (subcommand) {
				ctx.ui.notify("Usage: /flow, /flow quick, /flow static, /flow full, /flow web, or /flow close", "warning");
			} else {
				await openNative(ctx);
			}
		},
	});
	pi.on("session_start", async (_event, ctx) => {
		if (ctx.mode !== "tui" || pi.getFlag("flow") !== true) return;
		// Session start handlers run in sequence; never hold up other extensions while the screen is open.
		clearTimeout(startupScreen);
		startupScreen = setTimeout(() => {
			startupScreen = undefined;
			void openNative(ctx);
		}, 0);
	});
	pi.on("session_shutdown", async () => close());
}

/** CodeBoarding's language servers can execute project code, and full mode sends source to a model provider. */
async function authorizeCodeboardingRun(
	ctx: ExtensionContext,
	mode: Extract<FlowScreenMode, "static" | "codeboarding">,
): Promise<boolean> {
	if (!ctx.hasUI) {
		ctx.ui.notify(
			"CodeBoarding runs need confirmation in an interactive Pi terminal; it was not started.",
			"warning",
		);
		return false;
	}
	if (!ctx.isProjectTrusted()) {
		ctx.ui.notify(
			"CodeBoarding was not started: this project is not trusted. Run /trust first, or use /flow quick.",
			"warning",
		);
		return false;
	}
	const lines = [
		`CodeBoarding will start language servers in ${ctx.cwd}.`,
		"Language servers can execute this project's build scripts and code (for example Gradle builds, Rust build scripts and proc macros, or go list).",
		mode === "codeboarding"
			? "Full mode also sends source code to CodeBoarding's configured model provider."
			: "Static mode does not use a model provider.",
	];
	const confirmed = await ctx.ui.confirm(
		mode === "codeboarding" ? "Run CodeBoarding full analysis?" : "Run CodeBoarding static analysis?",
		lines.join("\n"),
	);
	if (!confirmed) ctx.ui.notify("CodeBoarding was not started.", "info");
	return confirmed;
}
