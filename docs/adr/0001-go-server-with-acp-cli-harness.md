# ADR-0001: Go HTTP/SSE control plane driving `agy` over ACP

## Status

Accepted.

## Context

We need a reusable Cloud Run agent harness powered by Antigravity (`agy`) that future demos and prototype apps can build on. Two main integration approaches exist:

1. A Python server built on the `google-antigravity` SDK. The public Antigravity SDK (`pip install google-antigravity`) is Python-only. It provides in-process hooks and native GEAP/ADC auth, at the cost of coupling the entire server to one Python SDK.
2. A Go server driving the `agy` CLI over Agent Client Protocol (ACP). Go serves HTTP and SSE traffic while speaking JSON-RPC over stdio to an `agy acp` subprocess behind a `brain.Harness` interface.

Harness swappability matters too. We want to swap `agy` for another ACP-compatible agent (such as Pi via `pi-acp`) later without rewriting the HTTP API, session coordinator, provider layer, or sandbox runner.

## Decision

Build the control plane in Go (`net/http`, SSE, `log/slog`) and speak ACP over stdio to `agy acp` behind a narrow `brain.Harness` interface.

## Alternatives considered

A Python server with `google-antigravity` offers tighter in-process hook ergonomics, but it ties the server to Python and a single vendor SDK rather than an open wire protocol.

Wrapping `agy -p --output-format stream-json` from Go works for one-shot prompts, yet it couples parsing and session flags to `agy`-specific CLI syntax instead of a cross-harness protocol.

## Consequences

Swapping `agy acp` for `pi-acp` or another ACP harness takes only a thin adapter covering command flags, auth environment variables, and skill staging paths. Compiling to a single Go binary also simplifies concurrency across SSE streams, ACP stdio framing, and sandbox subprocesses.

On the other hand, Go has to manage subprocess lifecycle cleanly: crash recovery, context cancellation, JSON-RPC framing, and headless `agy` authentication (`AGY_ADC_AUTH=true` or `GEMINI_API_KEY`). Because ACP v2 is moving away from client-owned `terminal/*` and `fs/*` callbacks (and adapters such as `pi-acp` run commands locally by default), sandbox isolation cannot depend on ACP terminal callbacks alone. See [ADR-0002](0002-brain-and-hands-cloud-run-sandbox.md).
