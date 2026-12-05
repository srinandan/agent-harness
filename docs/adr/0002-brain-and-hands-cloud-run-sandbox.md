# ADR-0002: Brain and Hands separation with Cloud Run Sandbox

## Status
Accepted.

## Context
Running an autonomous agent harness on Cloud Run creates a security tension:
the agent needs access to model credentials (GEAP ADC / API key), session
history, memory, and registry discovery, while also needing to execute skill
scripts, shell commands, and generated code safely.

Two sandbox topologies were evaluated:
1. **Whole-agent inside sandbox:** Spawn `agy acp` itself inside each Cloud Run
   Sandbox container.
2. **Brain and Hands split:** Keep the reasoning harness (**Brain**) in the
   main Cloud Run container (`sandboxLauncher: true`) and delegate predictable
   execution (**Hands**) into ephemeral **Cloud Run Sandboxes**.

## Decision
Adopt the **Brain and Hands** separation:

- **Brain (main Cloud Run container, `sandboxLauncher: true`):** Runs the Go
  control plane and `agy acp`. Owns model calls, planning, session context,
  memory, and provider discovery. The Go ACP client denies any host permission
  request for local shell execution (`run_command` / `bash`).
- **Hands (Cloud Run Sandbox templates):** Ephemeral sandbox containers
  launched via `sandbox run` / `sandbox do` against a preconfigured template
  (e.g., `hands-python`) with an isolated per-session `subPath` mount on the
  shared in-memory `emptyDir` volume. Hands hold zero model or cloud-admin
  credentials.
- **Bridge:** The Go control plane exposes a local **Hands MCP server**
  (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`) passed into every
  ACP session via `mcpServers`. All ACP harnesses support MCP, so the security
  boundary survives swapping `agy` for Pi or another harness.

## Alternatives Considered
- **Running `agy acp` inside Cloud Run Sandbox:** Automatically jails built-in
  tools, but requires placing model credentials inside the sandbox and piping
  long-lived bidirectional ACP stdio through sandbox invocations.
- **Relying only on ACP `terminal/create` callbacks:** Not all ACP harnesses
  (such as `pi-acp`) delegate shell calls back to the client, and ACP v2 is
  deprecating client-owned terminal/fs primitives.

## Consequences
- **Positive:** Model credentials and GCP IAM identities never enter untrusted
  execution containers.
- **Positive:** Sandbox execution is deterministic, bounded by per-call
  timeouts, and confined to `/workspaces/<session_id>`.
- **Positive:** A `hands.Executor` Go interface lets local development and unit
  tests swap in a restricted local directory executor (`HANDS_MODE=local`)
  without requiring Cloud Run Sandbox locally.
- **Trade-off:** The main container must create each resolved `subPath`
  directory before launching `sandbox run`/`sandbox do` (Cloud Run `subPath`
  does not auto-create directories), and must strictly validate `session_id`
  and relative paths against traversal.
