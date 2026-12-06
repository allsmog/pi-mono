# Project flow

Pi has two project-flow views:

- A native terminal screen (`/flow`, `/flow static`, `/flow full`) that runs the [CodeBoarding](https://github.com/CodeBoarding/CodeBoarding) engine and displays its component hierarchy, architectural relationships, calls, and source references.
- A lightweight built-in scanner (`pi flow`, `/flow quick`, `/flow web`) that needs no model, Python, or external engine. See [Quick scanner and browser view](#quick-scanner-and-browser-view).

The project is the directory where you launch Pi.

## Install from a source checkout

Use Node.js 24, Git, and [uv](https://docs.astral.sh/uv/getting-started/installation/). The setup script asks uv to install Python 3.12 when necessary and installs CodeBoarding's frozen dependency lock. The source launcher below is intended for macOS, Linux, or WSL. From the root of a checkout of this repository:

```bash
npm ci --ignore-scripts
npm run hydrate:model-data
python3 tools/codeboarding/setup.py
```

The setup script downloads the unmodified CodeBoarding repository at commit `b5341f2e2af2dd951a5bbe87cccee4c48eaf8bf8` (version 0.15.6) into `~/.pi/agent/codeboarding/upstream`. It retains the upstream license and source. Pi adds a subprocess runner, a small bridge for the static mode, an importer for the upstream JSON format, and the native screen.

After updating the checkout, rerun the installation commands above. A full monorepo build is not required for the source launcher. The quick scanner and `pi flow` do not need `tools/codeboarding/setup.py`.

## Run it in your repository

```bash
cd /path/to/your/repository
/path/to/pi-mono/pi-test.sh
```

Then enter one of these commands inside Pi:

| Command | Analysis |
| --- | --- |
| `/flow` | The saved result: the last private CodeBoarding analysis, a repository-committed `.codeboarding/analysis.json` (trusted projects only), or else the quick scanner. Never starts a run. |
| `/flow static` | Runs CodeBoarding's source analysis, language servers, and deterministic clustering. No model or API key is required. |
| `/flow full` | Runs CodeBoarding's full architecture analysis. Sends source to the configured model provider. |
| `/flow quick` | The built-in I/O-pattern scanner described below. No model, API key, or CodeBoarding install is required. |

`/flow static` and `/flow full` start analysis tools in the project, so they require a trusted project and ask for confirmation first. Language servers may run the project's build scripts (for example Gradle under jdtls, Rust build scripts and proc macros, or `go list`), and `/flow full` sends source to the model provider. In print, JSON, and RPC sessions they refuse to run. Runs stop after `PI_CODEBOARDING_TIMEOUT_MS` (default 30 minutes).

The analysis process gets a scrubbed environment: python-dotenv is disabled, proxy and CA variables pass through, and inherited endpoint overrides such as `*_BASE_URL`, `*_API_BASE`, `*_ENDPOINT`, and `*_HOST` are dropped unless their names are listed in `PI_CODEBOARDING_ENDPOINTS` (comma-separated).

`/flow static` is the quickest way to verify the installation without model credentials. The first run may download upstream tools and the language servers required by the project. The screen shows progress while analysis runs; Escape cancels and returns to Pi. Failures remain visible, and Enter retries.

For full architecture analysis, configure a provider using CodeBoarding's own `~/.codeboarding/config.toml` or supported environment variables. Follow the [upstream configuration documentation](https://github.com/CodeBoarding/CodeBoarding/tree/b5341f2e2af2dd951a5bbe87cccee4c48eaf8bf8). Pi's own agent login is separate from CodeBoarding's model configuration. The full mode uses your chosen provider to analyze source and may incur model costs.

To open the saved result at startup, without starting a run:

```bash
cd /path/to/your/repository
/path/to/pi-mono/pi-test.sh --flow
```

The launcher preserves the current working directory. You do not need to copy this extension into each target repository. In a running session, `/flow` uses that session's working directory.

## Navigate the native screen

The screen starts at **Project overview**. Its backend label identifies CodeBoarding and whether the analysis is architecture or static.

- **Components:** select a component to inspect its neighborhood and source references. Enter expands a component that has children. The overview entry returns to the containing scope.
- **Connections:** inspect the original relationships, call-site evidence, definitions, and descriptions. The screen distinguishes detected calls from inferred relationships.
- **Actions:** rescan the current directory, toggle dependency visibility where applicable, or return to Pi.

Tab changes views; up/down selects; Enter inspects or activates; PageUp/PageDown scrolls; left/right pans wide diagrams; Escape returns to the agent. These use Pi's configurable keybindings. The screen resizes with the terminal. Large diagrams show their display limits, while the component and connection lists retain the imported graph.

Print, JSON, and RPC sessions do not automatically open the native screen. Leaving or reloading an interactive session closes its flow resources. `/flow close` also closes them.

## What comes from CodeBoarding

Full mode invokes upstream directly:

```text
python -I -m codeboarding_cli.main full --local PROJECT --output-dir PRIVATE_RUN --force
```

Static mode imports upstream `StaticAnalyzer`, `ClusteringService`, `ScopeAssembler`, relation builders, and the canonical `analysis.json` writer and reader. It uses upstream file clustering if an entire small package otherwise collapses into one component. The bridge does not implement a replacement parser, call resolver, or architecture model.

Pi imports CodeBoarding's versioned JSON, retaining nested components, method edges, source positions, and inference labels. Source hashes are checked before displaying saved snippets. A stale source reference is hidden and reported instead of presenting an old line as current evidence.

See [the integration README](../../../tools/codeboarding/README.md) for the source pin, engine details, and runtime overrides.

## Saved results and rescanning

Pi stores successful analysis JSON under `~/.pi/agent/cache/project-flow`, keyed by the real project path and analysis mode. Reopening the screen reuses that result. Default architecture mode can also open a project's existing `.codeboarding/analysis.json`. The UI warns when it loads a saved result.

Use **Actions → Rescan** after changing source files. Rescan invokes the selected engine again. Each run uses a fresh private output directory, and the static bridge disables upstream pickle-cache loading. Pi does not unpickle caches supplied by a target repository. The original project's source files are not rewritten by this integration.

Set `PI_CODING_AGENT_DIR` to relocate Pi's runtime and cache. An existing pinned installation can be selected with `PI_CODEBOARDING_PYTHON=/absolute/path/to/.venv/bin/python`.

## Coverage and limits

You can launch Pi in an arbitrary local repository. Diagram quality and static coverage depend on CodeBoarding's supported languages, available language servers, project configuration, and model configuration. An unsupported language or unresolved dynamic call is a limitation to report, not evidence that the relationship does not exist. No tool can guarantee a complete data-flow diagram for every repository.

The diagrams are architecture and static call views. Arrows do not prove end-to-end value propagation, runtime execution, or taint flow. Full-mode descriptions and inferred architectural relationships require review. Static mode resolves source relationships without a language model; it does not give the same semantic descriptions as full mode.

The adapter bounds document and source reads, excludes source references outside the project, omits secret-named files from displayed evidence, and reports missing or stale references. Upstream analysis has its own language/tool configuration and source-selection behavior. The display filters are not a replacement for controlling what source you send to a model provider.

## Quick scanner and browser view

The quick scanner is a bounded, local, static pass over TypeScript, JavaScript, Python, and Rust source. It records recognizable I/O call sites (files, console, environment, subprocesses, HTTP clients and servers, SQLite) and import dependencies between components. It powers `/flow quick`, `/flow web`, and `pi flow`.

### `pi flow`

```bash
cd /path/to/your/repository
pi flow [--port N] [--no-open]
```

`pi flow` scans the current directory, serves the diagram on a loopback-only URL with an unguessable path, and opens it in your browser. It does not create a model session and needs no API key. Ctrl+C stops it.

| Flag | Effect |
| --- | --- |
| `--port N` | Listen on `127.0.0.1:N`. `0` (the default) selects an available port. |
| `--no-open` | Print the URL without launching a browser. |
| `--help`, `-h` | Show usage. |

`flow` is a subcommand only when it is the first argument, like `pi install` or `pi mcp`. `pi --verbose flow` is a prompt. To send the word "flow" itself as a prompt, use `pi -- flow` or `pi -p flow`.

Inside an interactive session, `/flow web` starts the same browser view and `/flow close` stops it. Closing the view, or leaving the session, cancels a rescan that is still running.

The browser view's **Export** menu downloads the graph as JSON or as a Mermaid `flowchart`. Mermaid labels use Mermaid entity codes such as `#34;` for special characters.

### What the scanner never does

The scanner reads files; it never executes, imports, or builds project code, and it never runs Git. Branch and commit are read as plain text from the repository's `.git` directory (`HEAD`, loose refs, `packed-refs`, and a worktree's `.git` file), so repository configuration such as hooks or `core.fsmonitor` is not triggered. It makes no network requests. Rescans only read the current files again.

### Limits

| Limit | Value |
| --- | --- |
| Source files analyzed | 15,000 |
| Bytes per file | 256 KiB (source and manifests), 128 KiB (ignore files) |
| Total bytes read | 128 MiB |
| Directory entries inspected | 250,000 in total, 8,192 per directory |
| Directories | 10,000, at most 32 levels deep |

The traversal is depth-first in sorted name order, and limits are applied in that order before files are read, so a truncated scan selects the same files every time. A directory with more than 8,192 entries contributes its first 8,192 names in sorted order; one with more than 262,144 entries is skipped. Skipped files are counted in the coverage notes by reason: larger than the per-file limit, binary or non-UTF-8, or not safely readable.

### Exclusions

- Hidden files and directories, symlinks, and paths that look like secrets or credential stores (for example `.env`, `id_rsa`, `*.pem`). Source files whose names only mention credentials, such as `credential-provider.ts`, are scanned.
- Dependency, cache, test, and documentation directories at any depth: `node_modules`, `bower_components`, `jspm_packages`, `vendor`, `__pycache__`, `venv`, `test`, `tests`, `__tests__`, `testing`, `fixtures`, `__fixtures__`, `snapshots`, `__snapshots__`, `generated`, `__generated__`, `docs`, `examples`.
- Build-output and scratch directories beside a project or package manifest (`package.json`, `Cargo.toml`, `pyproject.toml`) or at the project root: `dist`, `build`, `out`, `target`, `coverage`, `tmp`, `temp`, `logs`. The same names deeper in source, such as `src/build/`, are scanned.
- Test, declaration, generated, minified, and bundled files (`*.test.*`, `*.spec.*`, `*.d.ts`, `*.generated.*`, `*.min.*`, `test_*.py`, `conftest.py`) and common tool configuration files.
- Paths matched by `.gitignore`, `.ignore`, or `.pi-flowignore` in any scanned directory.

Hard-linked files are read like other regular files: their path stays inside the project, and each file is opened without following symlinks and checked against its path before reading.

Relationships are heuristics, not a runtime trace or taint analysis. Server routes are inferred from known server modules (such as `node:http`, Express, Fastify, Flask, FastAPI, Axum) and app or router receivers; SQLite activity from database modules and receivers.

## Included example

The dependency-free Orders service in `examples/flow-orders` is available for trying both views. From its directory, run `../../pi-test.sh`, then `/flow static` for CodeBoarding or `/flow quick` for the quick scanner, or run `pi flow` from that directory for the browser view. Analysis does not start the Orders service.
