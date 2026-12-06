/** Loads `pi flow` and its scanner only when the command runs (see ../cli.ts). */
export const loadFlowCommand = () => import("./cli.ts");

/**
 * `pi flow` is a subcommand only as the first argument, like `pi mcp` or `pi install`.
 * `pi -- flow` or `pi -p flow` send the word "flow" as a prompt instead.
 */
export function isFlowCommand(args: readonly string[]): boolean {
	return args[0] === "flow";
}
