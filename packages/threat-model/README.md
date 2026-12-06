# `@earendil-works/pi-threat-model`

Serializable TypeBox schemas and TypeScript types for a defensive architectural threat-model workbench. `FlowGraphSchema` accepts the coding agent's version 1 project flow graph without a runtime dependency on `coding-agent`. `ThreatModelWorkspaceSchema` describes the resulting workspace document, including captured scope records and independent UI focus.

| Stage | Architectural review |
| --- | --- |
| S1 | Identify business objectives and define the scope hierarchy. |
| S2 | Describe trust zones and data flows. |
| S3 | Describe scenarios as design concerns tied to objectives and assumptions. |
| S4 | Record control observations; `unknown` is not `absent`. |
| S5 | Describe potential business impact without asserting a confirmed finding. |
| S6 | Prioritize defensive mitigations and record the rationale. |
| S7 | Review claims, record disagreements and decisions, and capture scope snapshots. |

Evidence provenance distinguishes source locations, flow graph references, documentation, stakeholder input, and inferences. Inferences name the evidence they rely on.

These schemas validate document shape, not the truth of claims or cross-record invariants such as reference existence, acyclic scope hierarchy, or whether a decision resolves the same record as its contest. This package does not run stages or carry out vulnerability scanning, exploit development, attack reproduction, or attack execution.
