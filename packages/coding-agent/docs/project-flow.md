# Project flow

`/flow` opens a native terminal screen with a component diagram of the project in Pi's working directory. It shows one of two sources:

| Command | Source |
| --- | --- |
| `/flow` | The project's committed `.codeboarding/analysis.json`, after you confirm loading it. Without that file, or if you decline, the quick scanner. |
| `/flow quick` | The quick scanner. Never reads `.codeboarding/analysis.json`. |

Start Pi with `--flow` to run `/flow` when an interactive session starts. Print, JSON, and RPC sessions never open the screen. `--no-data-flow` disables the command and the flag.

Pi does not run CodeBoarding or any other analysis tool. Neither source executes, imports, or builds project code, and neither needs a model or API key.

## A committed CodeBoarding analysis

[CodeBoarding](https://github.com/CodeBoarding/CodeBoarding) writes its results as a versioned JSON document (`format_version` `v1`). When the project contains `.codeboarding/analysis.json`, `/flow` asks before loading it:

- The file is repository content. Its component names, descriptions, and relationships are claims by whoever generated or committed it, and the screen displays source lines from the project files it cites.
- Pi asks once per project per session. Declining shows the quick scan and asks again next time.
- A symlinked file or `.codeboarding` directory is ignored, so the analysis always comes from inside the project.

The importer validates the document against the v1 format and fails closed on unknown versions, inconsistent component or method ownership, and broken edge citations. It reads at most 32 MiB of JSON, 1,000 components, 100,000 methods, and 32 levels of nesting. For source evidence it reads at most 512 KiB per file and 32 MiB in total, skips paths outside the project, symlinks, `.git`, and secret-named files (such as `.env` or `id_rsa`), and compares each file with CodeBoarding's content hash. A changed file's snippets are hidden and reported as stale instead of showing an old line as current evidence.

### Generate an analysis yourself

Pi was tested against CodeBoarding at commit [`b5341f2e2af2dd951a5bbe87cccee4c48eaf8bf8`](https://github.com/CodeBoarding/CodeBoarding/tree/b5341f2e2af2dd951a5bbe87cccee4c48eaf8bf8) (version 0.15.6). Install it and configure a model provider as its README describes. Its full analysis starts language servers in the project, which can run the project's build scripts, and sends source to the configured provider. Only run it on code you trust.

At that commit, this invocation writes `analysis.json` into the output directory:

```bash
python -I -m codeboarding_cli.main full --local /path/to/repository --output-dir /path/to/output --force
```

Copy the result to `/path/to/repository/.codeboarding/analysis.json`, then enter `/flow` in Pi. Regenerate it after changing source files.

## Navigate the screen

The screen starts at **Project overview**. Its header names the source: CodeBoarding analysis or quick source scan.

- **Components:** select a component to inspect its neighborhood and source references. Enter expands a component that has children. The overview entry returns to the containing scope.
- **Connections:** inspect each relationship with its call sites, definitions, or source evidence. Detected calls are labeled separately from inferred relationships.
- **Actions:** analyze the project again, toggle import dependencies, or return to Pi.

Tab changes views; up/down selects; Enter inspects or activates; PageUp/PageDown scrolls; left/right pans wide diagrams; Escape returns to the agent. These use Pi's configurable keybindings. Large diagrams show their display limits, while the component and connection lists keep the whole graph. Leaving the session closes the screen and cancels a running scan.

Arrows are static views, not runtime traces. They do not prove value propagation, execution, or taint flow.

## Quick scanner

The quick scanner is a bounded, local, static pass over TypeScript, JavaScript, Python, and Rust source. It records recognizable I/O call sites (files, console, environment, subprocesses, HTTP clients and servers, databases, message queues, and cloud SDKs) and import dependencies between components.

The scanner reads files; it never runs Git. Branch and commit are read as plain text from the repository's `.git` directory (`HEAD`, loose refs, `packed-refs`, and a worktree's `.git` file), so repository configuration such as hooks or `core.fsmonitor` is not triggered. It makes no network requests.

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

### What it recognizes

The scanner classifies a call by the module its first name comes from, not by the name alone:

- **Imports.** Each file gets a table of the local names its imports bind: ES imports (default, named, namespace, and `as` aliases), CommonJS `require` with destructuring or a member (`require("fs").promises`), `import("x")` with a literal specifier, Python `import x as y` and `from x import a as b` (including parenthesized lists), and Rust `use` trees with groups, `self`, and `as`. With `import { readFile as rf } from "node:fs/promises"`, `rf()` is a file read; a local function named `open` is not. Rust paths such as `reqwest::get` or `std::fs::write` are recognized without a `use`.
- **Client objects.** A name assigned from a known module's constructor or factory becomes a client of that module's kind: `const pool = new Pool()`, `createClient()`, `axios.create()`, `s3 = boto3.client("s3")`, `redis.Redis()`, `let client = Client::new()`. So do `this.x` and `self.x` fields, Python `with ... as` targets, and names annotated with a client type (`db: Session`, `pool: Pool`). Clients returned by a client method such as `conn.cursor()` or `db.collection("orders")` are tracked too. Calls on a client count as I/O; connection management such as `on`, `close`, or `commit` does not.
- **Clients from other project files.** A call on a name imported from a project file (relative, workspace package, Python module, or Rust `crate::` path) counts when that file binds the name to a client: `export const db = new Pool()`, `export default new PrismaClient()`, or `cache = redis.Redis()` at the top of a Python module. Only clients created in that file are followed, one import deep.

The module catalog is a data table in `src/flow/catalog.ts`:

| Kind | Modules |
| --- | --- |
| Databases | `pg`, `pg-promise`, `mysql`, `mysql2`, `mariadb`, `mssql`, `mongodb`, `mongoose`, `redis`, `ioredis`, `@prisma/client`, `knex`, `sequelize`, `typeorm`, `drizzle-orm`, `@libsql/client`, `@neondatabase/serverless`, `@planetscale/database`, `@supabase/supabase-js`; Python `psycopg2`, `psycopg`, `psycopg_pool`, `asyncpg`, `pymysql`, `MySQLdb`, `mysql.connector`, `sqlalchemy`, `pymongo`, `motor`, `redis`, `django.db`; Rust `sqlx`, `diesel`, `tokio_postgres`, `postgres`, `redis`, `mongodb` |
| SQLite (local database) | `better-sqlite3`, `sqlite3`, `sqlite`; Python `sqlite3`, `aiosqlite`; Rust `rusqlite` |
| HTTP clients | `fetch`, `node:http`/`https`/`http2`/`net`, `undici`, `node-fetch`, `cross-fetch`, `isomorphic-fetch`, `axios`, `got`, `ky`, `superagent`, `ws`; Python `requests`, `httpx`, `aiohttp`, `urllib.request`, `urllib3`, `http.client`; Rust `reqwest`, `ureq`, `hyper`, `std::net`/`tokio::net` streams |
| Queues and cloud SDKs | `aws-sdk`, `@aws-sdk/client-*`, `@aws-sdk/lib-dynamodb`, `@google-cloud/*`, `@azure/*`, `openai`, `@anthropic-ai/sdk`, `kafkajs`, `amqplib`, `bullmq`, `bull`, `nats`, `mqtt`; Python `boto3`, `google.cloud`, `azure`, `openai`, `anthropic`, `kafka`, `confluent_kafka`, `pika`, `celery`; Rust `aws_sdk_*`, `lapin` |
| Servers | `node:http`/`https`/`http2`/`net`, `express`, `fastify`, `koa`, `@koa/router`, `koa-router`, `hono`, `@hono/node-server`, `@hapi/hapi`, `restify`, `polka`, `elysia`, `h3`, `@nestjs/core`, `ws`; Python `flask`, `fastapi`, `starlette`, `sanic`, `aiohttp.web`, `django.urls`; Rust `axum`, `actix_web`, `warp`, `hyper`, `std::net`/`tokio::net` listeners |
| Files and processes | `fs`, `fs/promises`, `fs-extra`, `graceful-fs`, `child_process`, `execa`, `cross-spawn`; Python `os`, `shutil`, `subprocess`, `asyncio` subprocesses; Rust `std::fs`, `tokio::fs`, `async_std::fs`, `std::process`, `tokio::process` |

Next.js API routes (default exports under `pages/api/` and `GET`/`POST`/... exports of `app/**/route.*`) and Django model managers (`Order.objects.filter(...)`) are recognized by convention. Database calls write when a string literal on the call's lines holds a writing SQL statement (`INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`, DDL) or a method name says so (`insert`, `update`, `delete`, `set`, `save`, ...); other data calls read. Queue calls publish (`send`, `publish`, `add`) or consume (`consume`, `subscribe`, `poll`). Databases other than SQLite appear as **Databases**, queues as **Message queues**, and cloud SDKs under **HTTP / APIs**.

Relationships follow imports within the project but remain heuristics, not a taint analysis. Names are tracked per file without scopes, so a reused name can pick up an unrelated assignment. Clients passed as arguments, returned from functions, or created by libraries outside the catalog are missed, as are dynamic dispatch and computed member names. Server routes are also inferred from app or router receivers in files that import a known server module, and SQLite activity from SQL text beside SQLite imports.

## Included example

The dependency-free Orders service in `examples/flow-orders` is available for trying the screen. From its directory, run `../../pi-test.sh --flow`. Analysis does not start the Orders service.
