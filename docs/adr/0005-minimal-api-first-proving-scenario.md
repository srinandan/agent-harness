# ADR-0005: Headless API-only harness with 10-day weather proving sample

## Status

Accepted (amended 2026-12-16: switched weather retrieval from Open-Meteo to Google Maps MCP `lookup_weather` via Agent Identity Auth Manager and `internal/mcpproxy`, replacing `open-meteo-forecast` with the offline `weather-forecast-summary` skill so `SANDBOX_ALLOW_EGRESS` defaults to `false`).

## Context

This repository is a reusable foundation for personal demos and downstream agent applications such as `portfolio-copilot`. Packing a complex domain workflow or web UI into the base repository would obscure the Brain and Hands mechanics and add maintenance overhead unrelated to the harness itself.

## Decision

Keep v1 headless and API-first (REST and SSE, verified through `curl` and Go tests) with no web UI, per-user authentication, or multi-tenancy.

Validate every layer with a single 10-day weather forecast scenario:

- The Brain plans turns over `agy acp`.
- A predetermined local formatting skill (`weather-briefing`) pairs with a dynamically discovered Agent Registry skill (`open-meteo-forecast`) that uses the free Open-Meteo API with zero third-party API keys.
- Hands runs the Python forecast script inside Cloud Run Sandbox.
- GEAP Sessions and Memory Bank recall user preferences (such as Celsius and bullet summaries) in a second session.

## Alternatives considered

A support-ticket triage sample is familiar, yet pulls in ticket CRUD state, mock CRM endpoints, and domain schemas that distract from the harness itself.

Shipping a thin web chat UI adds Node and frontend build pipelines without exercising any backend harness path that SSE `curl` checks do not already verify.

## Consequences

The repository stays small, fast to test, and single-language (Go), making it easy to fork or embed into future projects. End-to-end validation runs without paid third-party API keys.

Visual demos require either a terminal SSE script or a separate downstream frontend repository.
