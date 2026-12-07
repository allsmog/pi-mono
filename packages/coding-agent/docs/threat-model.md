# Threat-model workbench

`/threat-model` opens a defensive threat-model workbench for the project in Pi's working directory. Pi surveys the project's architecture from local files, the current model drafts architectural records in stages, and you review them in a terminal inspector. Records are drafts for human review, not verified findings.

The workbench comes from the built-in `threat-model` extension:

- `pi --threat-model` opens the workbench when an interactive session starts.
- `--no-threat-model` disables the command and the flag.
- `pi --analysis-mode` runs the workbench against a folder you do not trust. See [Analysis mode](security.md#analysis-mode).

The workbench needs the interactive terminal. Print, JSON, and RPC sessions show a notice instead; only `/threat-model review` and `/threat-model resolve` work there. It does not open while Pi or another threat-model operation is running.

## Commands

| Command | What it does |
| --- | --- |
| `/threat-model` | Creates the threat model on first use, then opens the inspector. If the focused scope has unfinished stages and a model is selected, asks whether to inspect the saved draft or choose **Resume generation**. |
| `/threat-model drill [scope-id]` | Focuses a child of the current scope and drafts its unfinished stages. Without a scope ID, Pi lists the children to choose from. |
| `/threat-model regen` | Redrafts the current scope's records whose evidence changed or is unavailable, and S1 or S2 when the survey for that stage changed. |
| `/threat-model export [md\|html]` | Writes a Markdown (default) or HTML report. See [Exports](#exports). |
| `/threat-model review <record-id> accept\|reject\|defer\|revise [note]` | Records a review decision on a record. See [Reviewing records](#reviewing-records). |
| `/threat-model resolve <contest-id> uphold\|dismiss <note>` | Resolves an open contest. See [Reviewing records](#reviewing-records). |

Press Escape (`app.interrupt`) to cancel drafting. Each stage is saved only after its draft passes validation and the save succeeds, so a cancelled or failed stage leaves earlier stages intact.

## How a model is built

Each run first surveys the project with the quick source scanner from [Project flow](project-flow.md) and a scan of package and deployment manifests. The manifest scan reads at most 1,024 files (128 KiB each, 16 MiB in total), records only literal declarations, never follows references or expands globs, and skips hidden, generated, and secret-looking paths. Pi reads Git branch and commit from Git's files and never runs Git or any other repository tooling. When the project has not changed since the last survey in this session, Pi skips the survey.

The model is drafted per scope in seven stages:

| Stage | Records |
| --- | --- |
| S1 | Business objectives, their assumptions, and review scopes |
| S2 | Trust zones and directional data flows with evidence |
| S3 | Defensive design concerns (scenarios) tied to objectives, zones, and flows |
| S4 | Observations of intended protective controls, or `unknown` without source support |
| S5 | Qualitative impact on business objectives |
| S6 | Mitigations and review questions. Pi computes priority; drafts stay unranked. |
| S7 | Marks the scope's drafting complete. Contests and decisions appear in the Decisions view. |

When you resume generation with a model whose API supports prompt caching, Pi drafts stages in pairs: D1 (S1 and S2), A1 (S3 and S4), and A2 (S5 and S6). After A1, Pi reads source snippets for controls the draft left unknown and asks the model to classify them. Otherwise each stage is drafted on its own.

Each completed stage adds a card to the transcript. The card never enters model context.

### Cost bound

A stage or pass sends at most 16 coverage requests, in waves of up to 4, and every request and wave stops after 300 seconds. The exact per-stage limits are listed in [Drafting cost bound](security.md#drafting-cost-bound). Large scopes stop at the limit with `TM_STAGE_ROUND_LIMIT`: the drafts validated so far are saved, and **Resume generation** or `/threat-model drill <scope-id>` continues from them.

## The inspector

The inspector shows one scope at a time in six views:

| View | Shows |
| --- | --- |
| Triage | Records grouped as Risk, Unknown, and Action |
| Scopes | The current scope and its child scopes |
| DFD | Trust zones and data flows as a diagram, by zone or by scope |
| Scenarios | Design concerns and their control observations |
| Mitigations | Impact assessments and mitigations |
| Decisions | Contests and decisions for the scope |

Number keys switch views, Tab cycles them, `/` searches records (`!term` excludes a match), and `f` cycles the Boundary, Now, Unknown, Contested, and Stale filters. Stale uses only evidence Pi checked against the source files. `?` shows the active keys. All workbench keys are configurable; see [Threat Model Workbench keybindings](keybindings.md#threat-model-workbench).

From the inspector you can:

- **Ask Pi** (`a`): put a question about the selected record in the chat editor. Pi does not send it.
- **Contest** (`c`): describe a concern about the selected record and approve the exact edit before it is saved.
- **Regenerate** (`r`): redraft the current scope's stale records.
- **Export HTML** (`o`): write an HTML report.

## Reviewing records

A record without decisions is a draft. A review records a decision with your name, the time, and a note:

| Key | Command action | Decision | Note |
| --- | --- | --- | --- |
| `y` (`app.threatModel.accept`) | `accept` | Accepted | Optional |
| `x` (`app.threatModel.reject`) | `reject` | Rejected | Required |
| `d` (`app.threatModel.defer`) | `defer` | Deferred | Optional |
| `e` (`app.threatModel.requestRevision`) | `revise` | Revision requested | Required |

In the inspector, the key applies to the selected record and asks for the note; cancelling the prompt records nothing. `/threat-model review <record-id> <action> [note]` does the same without the inspector. When an ID exists in several record kinds, write `<kind>:<id>`, for example `scenario:<id>`. An empty optional note is recorded as "No note given."

A contest is an open question about a record. You raise one with `c`; the model raises one with `tm_contest`, recorded as raised by `Pi (model)`. While a contest is open, the record shows as Contested, whatever decisions it has. Resolve it with `shift+c` (`app.threatModel.resolveContest`) on the record or the contest, or with `/threat-model resolve <contest-id> uphold|dismiss <note>`. Both need a note:

- **Uphold**: the record needs a revision. Records a Revision requested decision linked to the contest.
- **Dismiss**: the record stands as drafted. Records an Accepted decision linked to the contest.

A resolved contest cannot be resolved again.

Review history is append-only: Pi refuses to save a workspace that changes or removes an earlier decision or contest. To change your mind, record a new decision; the latest one sets the record's status. An approved model edit shows as Edited until a later decision replaces it.

Decisions, your contests, and approved edits are recorded under the `threatModel.reviewer` setting (see [Settings](settings.md#threat-model)), else the operating-system user name. Model chat tools can propose edits and raise contests but never record decisions.

`u` (`app.threatModel.reviewFilter`) cycles the Needs review (drafts, contested records, and revision requests), Draft, Revision requested, Accepted, Rejected, Deferred, and Edited filters. Exports show each record's review status.

## Chat tools

After `/threat-model` opens in a session, chat can use `tm_query` to read the model and can propose edits (`tm_edit_control`, `tm_edit_boundary`, `tm_edit_scenario`, `tm_edit_objective`, `tm_contest`) and actions (`tm_drill`, `tm_regenerate`). Every edit shows the exact change for approval, with **Decline** as the default. An approved drill or regeneration runs after the current turn ends.

## Exports

`/threat-model export` and `o` write a new file to Pi's private threat-model directory and show its path. Exports never overwrite an existing file and are readable only by you. A report includes a provenance section (project, Git branch and commit, scan time, scope, and stage completions with the provider and model that drafted each stage and the Pi version that recorded it) and labels each piece of evidence by whether it matched the source at Pi's last check (fresh, stale, or not verified).

## Storage

The workbench keeps one SQLite workspace per project in `threat-model/` under Pi's agent directory (`~/.pi/agent` by default). Pi refuses to use the directory if it lies inside the surveyed project, is a symlink, or is accessible to other users. The saved workspace keeps a SHA-256 digest of each source anchor instead of the source excerpt.

## Safety boundaries

The workbench is built to read hostile repositories. In every mode:

- Drafting uses its own system prompt, without context files, `SYSTEM.md`, or skills. The model reads source only through drafting tools: a page of the scope's file inventory and bounded excerpts (at most 100 lines and 4,000 bytes per read) of listed files. The D1 pass adds read-only search and outline tools over listed files.
- Files with secret-looking names (`.env`, keys, credential stores) are never read. Secret-looking values are redacted from excerpts and tool results.
- Source, file names, records, and tool results reach the model inside marked untrusted-data blocks, and the prompts tell it not to follow directives found there.
- **Ask Pi** limits chat to the `tm_*` tools and `read`, `grep`, `find`, and `ls`. Those four refuse paths outside the project, secret-looking paths, and Pi's agent directory, and their output is redacted. Repository context files such as `AGENTS.md` stay out of handoff chat until you allow them once per project and session.

[The threat-model workbench and project trust](security.md#the-threat-model-workbench-and-project-trust) describes these rules in detail. The selected model provider still receives the prompts and source excerpts. Redaction and path checks are not an isolation boundary.

## Limits

- The survey is static. It does not run project code, and its data flows are hypotheses, not runtime traces.
- Coverage is bounded and partial. A missing observation does not establish absence, and Pi reports scoped rows the model left without a draft.
- A Now rank is not a verified finding, and control observations without source support stay `unknown`.
- Only one modeling operation runs at a time.
