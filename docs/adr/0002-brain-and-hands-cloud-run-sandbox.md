# ADR-0002: Brain and Hands separation with Cloud Run Sandbox

## Status

Accepted.

## Context

Running an autonomous agent harness on Cloud Run creates a security tension. The agent needs model credentials, session history, memory, and registry access, while also running skill scripts, shell commands, and generated code.

We compared two sandbox layouts: running `agy acp` itself inside each Cloud Run Sandbox container, versus splitting reasoning (Brain) in the main Cloud Run container (`sandboxLauncher: true`) from execution (Hands) in ephemeral Cloud Run Sandboxes.

## Decision

Adopt a strict Brain and Hands split:

- The Brain runs in the main Cloud Run container (`sandboxLauncher: true`), hosting the Go control plane and `agy acp`. It owns model calls, planning, session context, memory, and provider discovery, while the Go ACP client denies every host permission request for local shell or filesystem execution.
- Hands run as ephemeral Cloud Run Sandboxes launched via `sandbox run` against a preconfigured template (such as `hands-python`) mounted to an isolated per-session `subPath` on the shared in-memory `emptyDir` volume. Hands hold zero model or cloud-admin credentials.
- The Go control plane bridges the two layers through a local Hands MCP server (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `stage_skill`) attached to each ACP session via `mcpServers`. Because every ACP harness supports MCP, the isolation boundary survives swapping `agy` for another harness.

## Alternatives considered

Running `agy acp` inside Cloud Run Sandbox would jail built-in tools automatically, but it would put model credentials inside the sandbox and require piping long-lived bidirectional ACP stdio through sandbox invocations.

Relying solely on ACP `terminal/create` callbacks does not hold across harnesses: adapters like `pi-acp` execute locally by default, and ACP v2 is deprecating client-owned terminal and filesystem callbacks.

## Consequences

Model credentials and GCP IAM identities never enter untrusted execution containers. Sandbox runs stay bounded by per-call timeouts and confined to `/workspaces/<session_id>`. A `hands.Executor` Go interface also lets local development and unit tests swap in `LocalExecutor` (`HANDS_MODE=local`) without needing Cloud Run Sandbox locally.

The main container takes on two extra responsibilities: creating each resolved `subPath` directory before calling `sandbox run` (since Cloud Run `subPath` mounts do not create directories automatically), and validating `session_id` and every relative path against traversal.
