/** Loads the threat-model workbench and its storage only when the built-in extension is enabled (see threat-model/index.ts). */
export const loadThreatModelExtension = () => import("./threat-model/index.ts");
