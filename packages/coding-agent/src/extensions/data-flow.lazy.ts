/** Loads the project flow screens and server only when the built-in extension is enabled (see data-flow/index.ts). */
export const loadDataFlowExtension = () => import("./data-flow/index.ts");
