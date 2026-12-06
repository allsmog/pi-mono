# Pi in a browser terminal

This console runs the **actual forked Pi TUI** in a POSIX pseudo-terminal and
forwards its input, output, and resize events over a private WebSocket. It is
not an RPC chat replacement or a saved diagram viewer.

The process starts in `examples/flow-orders` with `--flow`, which opens saved
CodeBoarding results or the quick source scan; it never starts an analysis run. The
project flow screen is part of Pi itself: Escape returns to Pi, and `/flow` opens it
again. `/flow static` and `/flow full` run CodeBoarding after a confirmation prompt.
Use arrows and Tab in the flow screen to inspect components, connections, and
source evidence. Try `!pwd` or `!node src/server.js` at the normal Pi prompt to
run commands in the example project. Ctrl+C stops the example server.

## Run from this checkout

Requirements: Node 24 or newer, Python 3, and a POSIX host (Linux or macOS).

```sh
npm ci --ignore-scripts
npm run hydrate:model-data
npm --prefix tools/flow-console ci --ignore-scripts
node tools/flow-console/server.mjs
```

Open the private console URL printed by the server. That URL grants control of
the process; keep it private. The server exchanges the launch token for a separate
random session cookie (HttpOnly, SameSite=Strict, valid for 12 hours, named after the
port) and redirects to `/`. The token itself is never accepted as a cookie; opening the
link again issues a new session.

Supervisors that cannot capture stdout can pass `--url-file PATH` (or
`PI_CONSOLE_URL_FILE`). The file is written with mode 0600 and must be outside the
state directory and the project. The state directory is Pi's agent directory, which
the Pi process and its extensions read, so the URL is never written there by default.
Pi's shell tools still run as the same user and could read a file that user can read;
put the file where only the supervisor's account can read it if that matters.

To work in another project:

```sh
node tools/flow-console/server.mjs --project /absolute/path/to/project --port 4317
```

The scanner does not need a provider account. To use Pi's model-backed coding
agent, run `/login` inside Pi and select your provider. The console does not
inherit provider keys or deployment tokens from its server environment.

## Deploy on a Linux server

Run as a dedicated, unprivileged user or in the supplied Docker container.
This is a **single-owner development console**: Pi has the filesystem and shell
permissions of that user. It is not a sandbox for unrelated public visitors.
Put it behind HTTPS and the host's access control; do not expose a shell over
plain HTTP.

```sh
docker build -f tools/flow-console/Dockerfile -t pi-flow-console .
```

Supply these deployment secrets/settings through the host's secret manager:

| Variable | Meaning |
| --- | --- |
| `PI_CONSOLE_TOKEN` | 64 lowercase hexadecimal characters; generate with `openssl rand -hex 32` |
| `PI_CONSOLE_ORIGIN` | Exact HTTPS origin, for example `https://pi.example.com` |
| `PI_CONSOLE_HOST` | `0.0.0.0` inside the container; the default outside Docker is loopback |
| `PI_CONSOLE_STATE` | Writable directory for Pi settings, sessions, and login state |
| `PI_CONSOLE_URL_FILE` | Optional 0600 file for the launch URL, outside the state directory and project |

The image keeps the application owned by root and read-only to the `node` runtime
user; only the example project and the state volume are writable. Base images are
referenced by tag; pin them by digest in your deployment pipeline.

Forward HTTPS and WebSocket upgrades to container port 4317. Preserve the
original Host and Origin headers. Mount a persistent volume at
`/home/node/pi-state` to retain Pi sessions and provider logins. The example
project is writable inside the container; mount a project directory and pass
`--project` if those edits must survive container replacement.

Each console instance runs one Pi process. Opening a second tab transfers
control to it. Reconnecting resumes the live process, with bounded terminal
replay; after ten disconnected minutes the process is stopped, together with any
tools Pi started in their own sessions. Pi session
files remain in the state directory. Reconnecting after a process exit starts
a new Pi process. The browser and server validate origin, authorization,
handshake, message size, and terminal dimensions.

## Focused verification

```sh
node --test tools/flow-console/test.mjs
```

Tests cover the authorization boundary, the real PTY and Pi process,
reconnection, and shutdown. No provider API calls are used.

The [native flow documentation](../../packages/coding-agent/docs/project-flow.md)
describes the static analysis limits and the optional companion browser graph.
