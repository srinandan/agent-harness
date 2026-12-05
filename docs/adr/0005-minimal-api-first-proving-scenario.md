# ADR-0005: Headless API-only harness with minimal 10-day weather sample

## Status
Accepted.

## Context
This repository is intended as a reusable foundational lego block for personal
demos and future agent applications (like `portfolio-copilot`). Building a
complex domain scenario (such as support ticket management or a web UI) into
the foundation repo would bloat the template, obscure the core Brain/Hands
mechanics, and create maintenance overhead unrelated to the harness itself.

## Decision
Keep v1 strictly **headless and API-first** (REST + SSE, tested via `curl` and
automated Go tests) with **no web frontend UI** and **no per-user auth or
multi-tenancy**.

Use a minimal **10-day weather forecast** scenario as the single end-to-end
proving sample:
- Exercises Brain planning (`agy acp`),
- Loads a predetermined local formatting skill plus a dynamically discovered
  Agent Registry skill/tool (or built-in search/Open-Meteo lookup with zero
  third-party API keys),
- Delegates forecast summary computation to Hands inside Cloud Run Sandbox,
- Demonstrates cross-session preference recall (for example, Celsius and bullet
  format) through GEAP Sessions & Memory Bank.

## Alternatives Considered
- **Support ticket triage workflow:** Familiar domain, but pulls in ticket CRUD
  state, mock CRM tooling, and domain schemas that distract from the harness
  lego block.
- **Include a thin web chat UI:** Adds Node/frontend build pipelines and CI
  overhead without testing any backend harness capability that SSE `curl` tests
  do not already verify.

## Consequences
- **Positive:** Small, fast, single-language (Go) repository that can be forked
  or imported cleanly into future projects.
- **Positive:** End-to-end validation requires zero paid third-party API keys.
- **Trade-off:** Visual demos require either a terminal SSE script or a
  downstream frontend app built in a separate repository.
