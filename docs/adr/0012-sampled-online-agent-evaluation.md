# ADR-0012: Sampled online agent evaluation seam

## Status

Proposed (tracked in #45; builds on ADR-0011).

## Context

Offline evaluation suites catch regressions before deployment, but live production behavior drifts as foundation models update, Agent Registry skills roll to new revisions, memories accumulate, and real callers hit unexpected tool edge cases. Agent Harness already exports OpenTelemetry GenAI traces and metrics (ADR-0007), runs with Cloud Run CPU throttling disabled (`run.googleapis.com/cpu-throttling: "false"`) for bounded async post-turn work (`ASYNC_MEMORY_GENERATION`), and will assemble a complete per-turn `Trajectory` with skill `uid`/`revision` provenance under ADR-0011.

Running an LLM-as-judge synchronously on every turn would double latency and token cost, and coupling evaluation logic directly to a single vendor SDK would violate the repository's pluggable seam architecture.

## Decision

Introduce a pluggable `eval.Evaluator` seam under `internal/eval` that evaluates completed turns asynchronously without blocking callers, combining 100% deterministic trajectory checks with sampled LLM-as-judge scoring:

1. **Pluggable `eval.Evaluator` interface (`internal/eval`)**:
   - Define `Evaluator`:
     ```go
     type Evaluator interface {
         Name() string
         Enabled() bool
         Evaluate(ctx context.Context, traj Trajectory) (Report, error)
     }
     ```
   - `Report` carries a slice of `Result` entries (`Metric`, `Score` float64 in `[0,1]`, `Label` e.g. `"pass"`/`"fail"`, `Explanation`, `Category` `"deterministic" | "llm_judge"`).
   - Provide `NoopEvaluator` as the default when `EVAL_ENABLED=false` so local development and unit tests require zero GCP credentials or network calls.

2. **Two-tier online evaluation**:
   - **Tier 1 — Deterministic trajectory checks (100% of completed turns, zero model calls, sub-millisecond)**:
     - Tool error rate (`tool_errors / tool_calls`).
     - Redundant/looping tool call detection (repeated identical tool name + arguments).
     - Answer completeness check (non-empty final response when turn succeeded).
     - Turn latency and token budget threshold checks.
     - Guardrail block / fail-open indicators.
   - **Tier 2 — Sampled async LLM-as-judge (`EVAL_SAMPLE_RATE`, default `0.0` locally, recommended `0.05`–`0.10` in production)**:
     - Deterministically or probabilistically samples completed turns (plus optional forced sampling on deterministic anomalies such as tool errors or high latency).
     - Calls Vertex AI / Gemini REST API directly via `internal/gcpauth.TokenProvider` (reusing the service's Agent Identity and zero new `go.mod` dependencies). Crucially, the judge does **not** invoke `agy acp`, so it consumes zero `HARNESS_MAX_ACTIVE_SESSIONS` worker slots and avoids self-grading inside the executor's session.
     - Scores four core rubrics against the `Trajectory`:
       1. `trajectory_tool_use`: Did the agent choose appropriate tools/skills and valid arguments?
       2. `groundedness`: Are claims in the final answer grounded in tool outputs rather than fabricated?
       3. `instruction_following`: Did the response satisfy the user prompt and constraints?
       4. `memory_adherence`: When memories were injected, did the response honor recalled user preferences?

3. **Bounded async execution and graceful shutdown**:
   - Wire `scheduleEvaluation` into `api.Server` using the same bounded semaphore + `sync.WaitGroup` pattern as `scheduleMemoryGeneration` (`evalSem` capped at e.g. 2–4 concurrent jobs, per-job timeout e.g. 20s, drained by `Server.Close(ctx)` on `SIGTERM`).
   - If the queue is saturated, drop the evaluation job with a warning log rather than blocking or degrading live traffic on the `maxScale: 1` / `2Gi` Cloud Run container.

4. **OpenTelemetry GenAI export and skill-revision attribution**:
   - Emit each evaluation score as an OpenTelemetry `gen_ai.evaluation.result` log event (`gen_ai.evaluation.name`, `gen_ai.evaluation.score.value`, `gen_ai.evaluation.score.label`, `gen_ai.evaluation.explanation`) and a `gen_ai.evaluation.score` histogram metric correlated with `trace_id`, `gen_ai.conversation.id`, `gen_ai.response.model`, and the staged skill `harness.skill.uid` / `harness.skill.revision_id` attributes from ADR-0011.
   - This lets operators detect quality drops tied to a specific model rollout or Agent Registry skill revision directly in Cloud Monitoring and Cloud Trace.

5. **Privacy and safety boundary**:
   - Skip LLM-as-judge evaluation on turns blocked by Model Armor (`guardrail_block`) so unsafe or DLP-flagged prompts/outputs are never forwarded to an evaluation model.
   - Never emit raw prompt or response bodies in evaluation logs unless `OTEL_GENAI_CAPTURE_CONTENT=true`; log only rubric names, numeric scores, labels, and concise judge explanations by default.

## Alternatives considered

1. **Running online evaluation only via an external Cloud Logging / BigQuery batch pipeline**: Avoids in-process judge calls, but requires enabling `OTEL_GENAI_CAPTURE_CONTENT=true` for 100% of traffic, provisioning BigQuery sinks and scheduled Cloud Run Jobs, and loses real-time trace-correlated score emission on a single-service deployment. In-process sampled evaluation remains lightweight and optional while staying compatible with external BigQuery exports later.
2. **Running the judge inside `agy acp`**: Would contend for the limited `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`) worker pool inside the 2 GiB Brain container and incur unnecessary ACP subprocess and MCP startup overhead for a tool-free rubric call.
3. **Evaluating 100% of turns with an LLM judge**: Adds unnecessary Vertex AI token cost and risks hitting quota or memory pressure under burst traffic. Combining 100% deterministic checks with 5–10% sampled LLM judging gives continuous signal at predictable cost.

## Consequences

- **Continuous live quality signal**: Operators see tool-use quality, groundedness, and instruction-following metrics side by side with latency, token usage, and exact Agent Registry skill revisions.
- **Zero hot-path latency impact**: Callers receive the SSE `done` event immediately; evaluation runs asynchronously after the turn completes and drops cleanly under load.
- **Reusable verifier seam**: The `eval.Evaluator` contract and direct Vertex/Gemini judge implementation serve both asynchronous online monitoring (this ADR) and synchronous in-loop verification for Plan-Execute-Review mode (ADR-0013).
- **Operational trade-off**: Enabling sampled LLM-as-judge adds modest background Vertex AI token spend proportional to `EVAL_SAMPLE_RATE` and requires `roles/aiplatform.user` (already granted to the Agent Identity for GEAP/Vertex access).
