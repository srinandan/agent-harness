# ADR-0013: Opt-in Plan-Execute-Review execution mode

## Status

Accepted (tracked in #46; builds on ADR-0011 and ADR-0012).

## Context

By default, Agent Harness executes each user message as a single turn over `brain.Harness` (`agy acp`). Single-pass execution is fast and cost-effective for straightforward conversational tasks such as the 10-day weather briefing (~24s end-to-end).

However, complex multi-step workflows—such as multi-source research, data analysis, sandbox script synthesis, or high-stakes enterprise actions—expose two limitations of single-pass execution:

1. **Self-grading bias and silent drift**: A model operating inside a single rolling context window frequently overlooks missed requirements, accepts partial tool errors, or emits ungrounded conclusions without verifying its own work against the original goal.
2. **No structured plan visibility or caller approval gate**: Callers cannot inspect a plan before mutating tools run, nor enforce hard iteration limits or model separation (for example, using a stronger model for planning/review and a faster model for execution).

At the same time, making multi-pass loops the default would unnecessarily triple latency and token spend for simple requests, and running unbounded loops would risk exhausting Cloud Run's 300-second request timeout (`timeoutSeconds: 300`).

## Decision

Add an **opt-in** control-plane execution mode (`execution_mode: "plan_execute_review"`) orchestrated in Go above `brain.Harness`, leaving single-pass `"direct"` mode as the default:

1. **Opt-in API and session configuration**:
   - Support optional `execution_mode` (`"direct"` default, or `"plan_execute_review"`), `max_iterations` (default `2`, hard server cap `3`), and `require_plan_approval` (boolean, default `false`) on `POST /v1/sessions`, `POST /v1/sessions/{id}/messages`, and `POST /a2a` message metadata.
   - Persist session-level default `execution_mode` on `state.Session`, allowing per-turn overrides.

2. **Three-phase control-plane loop**:
   - **Phase 1 — Plan**:
     - Invoke the Brain with a read-only planning prompt and restricted tool policy (read-only skill/catalog discovery allowed; mutating tools such as `sandbox_write_file` and mutating commands denied) to produce a structured plan: ordered steps and explicit acceptance criteria.
     - Emit an SSE `plan` event (`steps`, `acceptance_criteria`, `iteration`).
     - If `require_plan_approval: true`, persist the pending plan on the session, emit `plan_pending_approval` (and map to A2A task state `input-required`), and pause until the caller approves or revises the plan in a follow-up turn.
   - **Phase 2 — Execute**:
     - Execute the approved plan via `brain.Harness.RunTurn` with the session's full Hands and MCP tool set.
     - Capture the complete per-turn `Trajectory` (ADR-0011), including staged skill `uid`/`revision`, tool calls, arguments, results, and candidate answer.
     - Continue buffering final `text_delta` output while Model Armor guardrails or Review iterations are active so unverified or unsafe text is never leaked prematurely.
   - **Phase 3 — Review**:
     - Pass the original user goal, plan acceptance criteria, candidate answer, and assembled `Trajectory` to an **independent reviewer** implemented over the `eval.Evaluator` / verifier seam (ADR-0012).
     - The reviewer runs via a direct Vertex AI / Gemini REST call (outside the executor's ACP context), eliminating self-grading bias and consuming zero additional `HARNESS_MAX_ACTIVE_SESSIONS` `agy` worker slots.
     - Emit an SSE `review` event (`iteration`, `verdict: "pass" | "revise"`, `score`, `critique`, `missing_items`).
   - **Loop termination and guardrails**:
     - If `verdict == "pass"`, run Model Armor response screening (`StageModelResponse`), flush the verified final response, persist the turn to `SessionStore`, and emit `done`.
     - If `verdict == "revise"` and `iteration < max_iterations` (and sufficient request deadline remains), feed the structured `critique` and `missing_items` into the next Execute iteration.
     - If `max_iterations` or the safety deadline margin is exhausted, screen and return the best candidate response along with review metadata in `done` so callers can tell the loop hit its iteration cap.

3. **Observability**:
   - Nest child spans (`plan_execute_review.plan`, `plan_execute_review.execute`, `plan_execute_review.review`) under the turn's `invoke_agent` span with attributes `harness.execution_mode`, `harness.plan.iteration`, `harness.plan.max_iterations`, and `harness.review.verdict`.
   - Preserve all ADR-0011 skill `uid`/`revision` attributes across every iteration.

4. **Security invariants preserved**:
   - Brain/Hands separation, credential-free Cloud Run Sandboxes, `ValidateSessionID` workspace confinement, and Model Armor zero-leak prompt/tool/response screening remain enforced identically across every phase and iteration.

## Alternatives considered

1. **Prompt-only planning inside `agents/default.md`**: Zero Go control-plane code, but offers no independent review context (high self-grading bias), no hard iteration/time enforcement, no read-only planning permission boundary, and no `require_plan_approval` pause/resume hook.
2. **Making Plan-Execute-Review the default mode**: Would degrade simple single-turn latency (~24s -> ~60–90s) and token efficiency for use cases that do not need multi-pass verification.
3. **Spawning a second `agy acp` session as the Reviewer**: Would double ACP worker memory usage inside the 2 GiB Cloud Run container and contend with `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`). A tool-free direct Vertex/Gemini verifier call is faster, cheaper, and isolates memory.

## Consequences

- **Higher reliability on complex tasks**: Separating planning, sandbox execution, and independent trajectory review catches missed constraints and tool errors before returning answers to callers.
- **Zero regression for standard traffic**: `"direct"` remains the default mode with unchanged latency and token cost.
- **Architectural reuse**: Reuses the exact `Trajectory` abstraction from ADR-0011 and the `eval.Evaluator` / Vertex verifier seam from ADR-0012, keeping the codebase concise and modular.
- **Timeout trade-off**: Multi-iteration loops consume more wall-clock time within Cloud Run's 300-second HTTP timeout; enforcing `max_iterations <= 3` and deadline checks keeps synchronous SSE turns safe while longer autonomous runs can leverage A2A task polling (`tasks/get`).
