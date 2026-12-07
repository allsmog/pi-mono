# Run Pi safely

Treat model-generated commands and code as untrusted. Pi can read, change, and execute files with the permissions of the account that started it, and it does not ask for approval before every tool call. Extensions, package installers, language servers, and other child processes run with those same permissions unless an operating-system or virtualization boundary restricts them.

Files, comments, instructions, command output, and model responses can steer the model through prompt injection. Project trust controls which project resources load at startup, but it does not make that content or the resulting actions safe.

Safety comes from limiting the files, credentials, processes, and network services Pi can access and affect if a generated action is wrong or hostile. Watching the transcript, using project trust, and reviewing changes do not create a security boundary.

## Choose how to run Pi

Different ways of running Pi place different limits on what generated commands can access:

| How Pi runs | What remains protected |
|---|---|
| Directly, with the permissions of its operating-system user | Anything that user cannot access. A dedicated user account can narrow those permissions, but Pi still shares the operating system and network with other users. |
| Entirely inside a container, virtual machine, or sandbox | Host files and processes that you do not expose to the environment. Credentials and network services remain accessible if you make them available inside it. This is usually the strongest practical option. |
| Outside the isolated environment, with only its built-in tools running inside | Host resources are protected from actions performed through those tools. Pi itself and other extensions remain outside the boundary, so this is a narrower form of isolation. |

The working folder controls resource discovery and the default location for tools, but it does not prevent commands from accessing other paths available to the Pi process.

Whichever option you choose, only provide the files and services required for the task. Keep credentials outside the environment where possible, or use narrowly scoped, short-lived credentials. Restrict network access when commands do not need it.

For setup instructions and the limitations of each isolation method, see [Run Pi in an isolated environment](containerization.md).

<a id="project-trust"></a>

## Understand project trust

Project trust controls whether Pi loads most settings and resources supplied by a working folder. It prevents a folder from silently loading executable extensions before you approve it.

Project trust is not a complete startup boundary. Pi reads the project `sessionDir` setting while selecting or creating a session, before it resolves project trust. Declining trust prevents the remaining project settings and protected resources from loading, but it cannot undo that initial session-directory lookup.

Project trust does not limit what tool calls can access or affect. After Pi starts, enabled tools still use the operating-system permissions of the Pi process. Instructions and other content in the folder can also influence the model.

### Resources protected by project trust

Pi requires a project-trust decision when it finds any of these resources from the current working directory:

- `.pi/settings.json`
- `.pi/mcp.json`
- `.pi/extensions`, `.pi/skills`, `.pi/prompts`, or `.pi/themes`
- `.pi/SYSTEM.md` or `.pi/APPEND_SYSTEM.md`
- project `.agents/skills` in the current directory or an ancestor directory

A bare `.pi` directory does not require project trust.

Granting project trust allows Pi to load:

- project settings
- project MCP servers from `.pi/mcp.json`
- extensions, skills, prompt templates, themes, and system-prompt files under `.pi`
- missing packages configured through project settings
- project-local and project-package extensions

Declining project trust skips those protected resources, except for the initial `sessionDir` lookup described above.

Context files such as `AGENTS.override.md`, `AGENTS.md`, and `CLAUDE.md` load regardless of project trust unless you disable context loading (`--no-context-files`) or run in [analysis mode](#analysis-mode). Treat instructions in a folder as untrusted input even when you decline project trust.

### How Pi chooses a trust decision

A command-line `--approve` or `--no-approve` override applies first. When protected resources exist and there is no command-line override:

1. User-level and command-line extensions can handle the `project_trust` event. The first extension that returns yes or no owns the decision.
2. If no extension decides, Pi looks for a saved decision for the current directory or one of its parents. The closest decision applies.
3. If no saved decision applies, Pi follows the global `defaultProjectTrust` setting, whose default is `"ask"`.

Saved decisions use canonical directory paths and live in:

```text
~/.pi/agent/trust.json
```

Use `/trust` to save a decision for future Pi processes.

### Project trust without an interactive prompt

Print, JSON, and RPC modes cannot show the built-in trust prompt. If no command-line override, extension, or saved decision applies:

- `defaultProjectTrust: "always"` loads protected project resources.
- `defaultProjectTrust: "ask"` or `"never"` skips them.

Use `--approve` or `--no-approve` when an automated run needs an explicit one-time decision.

<a id="analysis-mode"></a>

### Analysis mode

`pi --analysis-mode` runs the built-in `threat-model` extension against a folder you do not want to trust. For that run, Pi:

- treats the project as untrusted, even with `--approve` or a saved decision, and does not change the saved decision. Project settings, including `sessionDir`, and every resource listed in [Resources protected by project trust](#resources-protected-by-project-trust) stay unloaded.
- skips startup migrations, including those that rewrite project-local files, and first-time setup.
- loads no context files (user-level or project `AGENTS.md`/`CLAUDE.md`), no `SYSTEM.md` or `APPEND_SYSTEM.md`, and ignores `--system-prompt` and `--append-system-prompt`.
- loads no packages, no user-level or project extensions, no `-e`, `--skill`, `--prompt-template`, or `--theme` paths, and no SDK `extensionFactories`. Extensions cannot add resources through `resources_discover`.
- loads only the built-in `threat-model` extension. Other built-ins, including MCP, codemode, tool search, and data-flow, stay off. A user `extensions` setting such as `-builtin:threat-model` does not apply, but `--no-threat-model` makes Pi exit with an error.
- disables all built-in tools (`read`, `bash`, `edit`, `write`, and the rest) and ignores `--tools`. Only tools registered by the threat-model extension remain; `--no-tools` removes those too.
- refuses the `auth`, `config`, `install`, `list`, `mcp`, `remove`, `uninstall`, and `update` commands.

User-level settings, credentials, model configuration, and session storage still apply, and the selected model provider still receives the analysis prompts and the source excerpts the extension reads. Analysis mode limits what Pi loads from the folder; it is not a sandbox. Combine it with an [isolated environment](#choose-how-to-run-pi) when the folder may be hostile.

#### Drafting cost bound

A hostile or very large repository cannot make one drafting run send an unbounded number of model requests. For each stage or paired pass, one run:

- sends at most 16 coverage requests (stages S3 to S6 and the A1 and A2 passes), in waves of up to 4 parallel requests. S1, S2, and the D1 pass send one request.
- gives each request 1 model turn for S5 and S6, 2 turns (one repair) for the A1 and A2 passes and the control-evidence step, up to 4 turns for D1, and up to 10 turns for S1 to S4 drafted on their own. A request makes at most 32 tool calls (12 for D1).
- adds at most 4 control-evidence requests after the A1 pass.
- stops each request and each wave after 300 seconds, and each model turn after 90 seconds without output.

A stage that reaches its request limit (`TM_STAGE_ROUND_LIMIT`) saves the drafts validated so far without marking the stage complete. Choose **Resume generation** in `/threat-model` to draft the next bounded round, or run `/threat-model drill <scope-id>` to work on a smaller scope. See [Threat-model workbench](threat-model.md) for the stages.

#### The threat-model workbench and project trust

`/threat-model` does not check project trust, and a folder without protected resources counts as trusted. The workbench therefore relies on these rules in every mode:

- It runs no repository tooling. It reads Git branch and commit from Git's files instead of running Git, which could run hooks or `core.fsmonitor` from the repository's config. It never imports a CodeBoarding analysis.
- Stage drafting uses its own system prompt, without context files, `SYSTEM.md`, or skills. Source and manifest excerpts are bounded, redacted, and labeled as untrusted data. Files with secret-looking names (`.env`, keys, credential stores) are never read.
- **Ask Pi** hands a question to the main chat and limits its tools to the `tm_*` tools and `read`, `grep`, `find`, and `ls`. While the handoff lasts, those four tools refuse paths outside the project, including `~` and absolute paths, `..`, symlinks that lead outside, and Pi's agent directory. They also refuse secret-looking paths, drop `grep` matches from such files, and redact credentials in their output. In analysis mode these built-in tools are disabled entirely.
- Context files such as `AGENTS.md` come from the repository and load whatever the project trust. Handoff chat leaves out every context file outside Pi's agent directory until you confirm, once per project and session, that the workbench may use them. Without an interactive UI they stay out. Analysis mode loads no context files, so it never asks.

Redaction and path checks reduce what a hostile repository can steer the model into reading or repeating. They are not an isolation boundary.

## Reduce impact and improve recovery

These practices do not replace isolation, but they reduce exposure or make recovery easier:

- Give Pi access only to files and services required for the task.
- Use snapshots, backups, or version control before substantial changes.
- Review extensions and packages before loading them. Extensions execute inside the Pi process.
- Prefer narrowly scoped, short-lived credentials.
- Review diffs and generated output before applying results to another system.
- Review sessions before exporting or sharing them. They can contain prompts, tool arguments, command output, file contents, and credentials exposed during the conversation.

## Report a security issue

Follow the repository [Security Policy](https://github.com/earendil-works/pi/blob/main/SECURITY.md). Do not open a public issue for a security-sensitive report.

Expected local-agent behavior, prompt injection from untrusted content, lack of a built-in sandbox, and behavior from user-installed extensions or skills are generally outside the security boundary unless the report demonstrates a privilege-boundary bypass or access that the local user did not already have.
