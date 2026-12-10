# Runtime session launch and continuation

## Recent terminal history

```sh
agent-capture -n 1000 --print
agent-capture --lines 200 --out agent-capture.txt
agent-capture --session agent:0.0 --out -
```

All existing flags, default file output, `AGENT_SESSION`, and tmux session/pane
target selection are retained. Newly created capture files are owner-only
(`0600`); permissions of an existing explicitly selected output file are not
changed. Treat captured text as potentially sensitive workspace data.

tmux does not retain scrollback from the alternate screen. Increasing its
`history-limit` cannot recover text a TUI already removed. Managed session launch
therefore attaches a generic `pipe-pane` recorder **before** starting the runtime
command. It observes output independently of browser/terminal attachment and
uses a read-only VT renderer (`python3-pyte`, included in the image) to retain
readable rows before scrolling, clearing, or cursor-addressed replacement. No
harness flags, transcript formats, browser storage, or agentd protocol changes
are involved. The recorder never injects input or terminal responses.

Forward-only output continues to use the original `tmux capture-pane` behavior,
including its ordinary scrollback and whitespace. After alternate-screen use or
destructive repaint, `agent-capture` returns recent rendered-text observations.
Identical recent rows are coalesced instead of writing a complete screen for
every redraw; control sequences, titles, clipboard payloads, links' hidden URLs,
and graphics payloads are not emitted. The visible text of a link is retained.
This also handles TUIs that redraw the primary screen rather than using the
alternate screen.

The buffer is per pane, **in memory only**, limited to 20,000 rows and 4 MiB of
UTF-8 text (whichever is reached first), with at most 4 KiB per row. The renderer
is bounded to 512 columns by 200 rows, escape sequences and combining runs are
bounded, and repeated-row tracking holds at most 2,048 rows. Each recorder has
an owner-only Unix socket (`0600`) in a private temporary directory (`0700`).
Closing the pane/output pipe ends the recorder and removes its socket. History
is not shared across panes, persisted in the workspace/home, or restored after
a session/container restart. Same-user processes can read it, just as they can
read the tmux pane; it is not a new security boundary.

Limits:

- This is a readable observation log, **not a lossless conversation transcript
  or terminal replay**. Repeated identical messages may be coalesced, changing
  progress/streamed lines may appear as several versions, and screen layout and
  blank padding are not preserved in observation mode.
- Text outside the rendering bounds, unsupported terminal extensions, and text
  a harness never writes to the terminal cannot be recovered. Resize dimensions
  are refreshed once per second; output in that interval can use the old width.
- Existing/unmanaged panes have native tmux capture only: installing new code
  cannot reconstruct earlier output. No running pane is automatically modified.
- An existing third-party output pipe is not replaced. Recorder startup failure
  warns and still launches the runtime; a failed recorder falls back to native
  capture with a sanitized warning. That fallback cannot recover erased text.
- A capture requested through the very same TUI can include previously rendered
  capture output; the recorder cannot distinguish tool output from conversation
  text without becoming harness-specific.

Verification is in `tests/runtime/terminal_history_test.py`, also run by the Go
runtime suite. It uses private tmux servers with no attached client: identifiable
text is rendered and erased in the alternate screen, native tmux history is
confirmed empty, and `agent-capture` must still return the erased text. Tests
also cover redraw coalescing, primary-screen replacement, Unicode/control
payloads, bounds, resize/alternate exit, flags, file modes, pane isolation,
cleanup, and unchanged ordinary scrollback. For source-tree tests install
`PyYAML` and `pyte==0.8.2` in the selected Python interpreter, plus tmux.

The optional `tests/runtime/terminal_history_cli_smoke.py [codex|claude]` check
launches installed CLIs with fresh homes, no credentials, and a Linux seccomp
filter that denies IPv4/IPv6 sockets. It exercises onboarding and resize, not a
model conversation. During implementation, Codex 0.172.0 passed; Claude Code
2.1.332 exited at its network-disabled startup connectivity check, so full
Claude TUI behavior was **not** validated (the script reports blocked/exit 2).
The hermetic VT fixtures and Go launcher integration remain the repeatable
regression, independent of either CLI or account availability.

## Optional code-server agent terminal

Code-server can open one dedicated integrated terminal and attach it to the
managed agent session when the workspace folder opens:

```yaml
code-server:
  agentTerminal:
    openOnStartup: true
```

The feature is disabled when `agentTerminal` is omitted or when
`openOnStartup` is `false`. When enabled, bootstrap atomically writes one
non-secret, mode `0600` NVT-owned enable marker under `NVT_STATE_DIR`. The
bundled workspace-side extension activates after code-server startup, reads
only that exact marker, creates one focused integrated terminal whose
executable is exactly `nvt-session-attach`, and reuses a surviving terminal
with the same stable NVT identity across extension activation or browser
reload. Before creating it, the extension obtains an atomic, short-lived claim
from that helper. The terminal adopts the claim for its process lifetime, so
independent extension hosts cannot create duplicate managed attachments. Stale
claims and exited processes are recovered automatically. It does not configure a default terminal profile, so manually created
terminals remain ordinary shells.

This mechanism does not create, parse, authorize, or execute user/workspace
tasks. In particular, bootstrap never sets `task.allowAutomaticTasks`, so a
repository-controlled `.vscode/tasks.json` entry with `runOn: folderOpen` does
not become authorized by this feature. Existing user `tasks.json` content,
including any task with the display label `NVT: Agent Session`, is untouched.

`nvt-session-attach` is the generic session attachment boundary. Its current
implementation waits up to 60 seconds for the managed session and then
attaches to it. It never creates or replaces a session. The implementation can
be replaced if the session backend changes without changing code-server
bootstrap or extension activation. `AGENT_SESSION` selects the managed session
name; the default is `agent`.

Disabling or omitting the feature removes only the NVT-owned enable marker.
Bootstrap and the extension do not read or modify any code-server setting or
task for this feature. Re-running bootstrap is idempotent. `agentTerminal` must
be an object and `openOnStartup` must be a boolean.

Runtime bootstrap accepts a provider-neutral command contract:

```yaml
runtime:
  command: generic-fresh-command
  args: [--fresh-option]
  env:
    RUNTIME_MODE: deployment-value
    SERVICE_ENDPOINT: https://service.example.test
  initial-prompt:
    delivery: argument
    text: Perform the initial task.
  resume:
    command: generic-resume-command
    args: [--resume-option]
```

`runtime.resume` is optional. When it is absent, launch and restart behavior is
unchanged: the runtime uses `runtime.command` and `runtime.args`, including the
configured initial-prompt argument, on every process start. No continuation
marker is read or written.

When `runtime.resume` is present, both its `command` and the fresh
`runtime.command` must be non-empty strings. Both argument fields are arrays of
strings and default to empty. The initial prompt is appended only to the fresh
arguments; it is never passed to the resume command. Commands and arguments are
deployment configuration, not secrets, and must not contain credentials.
Runtime core does not discover tool-owned sessions or add tool-specific flags.

`runtime.env` is an optional object whose names must be portable environment
variable names and whose values must be strings. Values are passed literally:
there is no shell parsing, variable interpolation, or path expansion. The same
map is inherited by the fresh and resume runtime children, and a configured
value overrides the corresponding inherited process value. It is not exported
to the container entrypoint, plugins, `agentd`, code-server, or plugin
supervisors. When `runtime.env` is absent, runtime launch behavior is unchanged.
This scoping applies to the `runtime.env` map itself; other bootstrap features
may independently install system trust or persist their own environment values
for components that source the generated container environment.

These values are deployment configuration stored inside the agent container
and in its generated runtime command document. They must not contain real,
long-lived secrets; use the repository's credential and mediation mechanisms
for sensitive material.

## Durable resume marker

The launcher owns one explicit marker at
`$NVT_STATE_DIR/runtime-session.json`. Its only version 1 form is:

```json
{"state":"resumable","version":1}
```

No command, argument, prompt, session identifier, credential, or other
tool-specific data is stored in the marker. Unknown versions, fields, states,
or malformed JSON fail startup.

For a missing marker, the launcher uses the fresh command. A resume-enabled
fresh launch gets one attempt, preventing the existing fast-exit retry loop
from delivering the initial prompt more than once. Only after the tmux session
survives the existing fast-exit stability window does the launcher atomically
write `resumable`, sync the containing directory, and publish the launcher
readiness marker consumed by `agentd`. A failed initial launch therefore leaves
no marker, and the next container start still uses the fresh command.

On a later process start, `resumable` selects `runtime.resume.command` and its
arguments. A failed resume is retried only within the existing bounded launcher
policy and then fails the container; it never falls back to the fresh command.
The marker remains `resumable`, so another process start cannot fall back to the
fresh command or replay its initial-prompt argument.

Marker replacement uses a mode `0600` temporary file in the same directory,
file flush and `fsync`, `os.replace`, and a directory `fsync`. This matches the
runtime's single-launcher container model and ensures readers see either the
previous complete state or the next complete state. Persistent AgentRun home
storage preserves the marker across Pod recreation. With ephemeral storage,
loss of the marker is intentionally best-effort and the next startup is fresh.

This state is independent of plugin-owned files under `NVT_STATE_DIR`. Runtime
core does not inspect, remove, or reinterpret GitHub watcher registry or seen
state, and `agentd` remains responsible only for session I/O, prompt queueing,
and event logging.

## Pending prompt queue

When `runtime.resume` is configured, generic startup gives `agentd` a durable
queue directory under `$NVT_STATE_DIR/agentd/prompt-queue`. `agentd` persists a
prompt before acknowledging it as queued, restores pending entries in FIFO
order after restart, and removes each entry only after successful terminal
injection. A failed injection remains durable for the next restart. The
queue is released only after the resumed session passes the normal readiness
gate. A failed resume therefore leaves pending prompts for a later restart and
never redirects them into a new session.

Queue entries are mode `0600` inside a mode `0700` directory and contain the
full prompt payload needed for recovery. They are prompt-queue data, not resume
state; the resume marker itself remains non-secret and contains no prompt or
provider data. A crash between terminal injection and durable acknowledgement
can cause at-least-once redelivery. Without `runtime.resume`, `agentd` retains
its existing in-memory-only queue behavior and no durable queue directory is
configured.
