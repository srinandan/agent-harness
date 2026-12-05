---
name: codebase-design
description: >-
  Guidelines and patterns for module design, deepening shallow modules,
  defining seams and adapters, and exploring alternative interfaces ("Design
  It Twice"). Use when designing or refactoring module boundaries and
  interfaces.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Codebase design

Aim for deep modules (Ousterhout): a small, plain interface hiding real complexity behind a clean seam.

## Vocabulary

| Term | Meaning |
|---|---|
| Module | A cohesive Go package (`internal/<domain>`) that owns one clear responsibility and its invariants. |
| Interface | The small set of exported types and methods callers depend on. Fewer entry points with higher leverage beat wide, chatty APIs. |
| Seam | A boundary where behavior or transport can vary independently (`Harness`, `Executor`, `SkillProvider`, `ToolProvider`, `SessionStore`, `MemoryStore`). |
| Adapter | A concrete implementation behind a seam (`agy` ACP adapter, Cloud Run Sandbox executor, Agent Registry provider, in-memory test fake). |
| Leverage | The amount of complexity a caller avoids with each method call on an interface. |

## Design rules

1. Deepen shallow modules. Avoid pass-through wrappers and fragmented packages where callers have to wire three types together to do one logical job. See [DEEPENING.md](DEEPENING.md).
2. Design it twice. Before settling on a cross-package interface, sketch at least two genuinely different shapes and compare their depth, locality, and seam placement. See [DESIGN-IT-TWICE.md](DESIGN-IT-TWICE.md).
3. Keep seams honest. Back every external seam with at least two real adapters, such as Cloud Run production and a local or in-memory fallback. Skip speculative interfaces that only ever have one implementation.
4. Enforce invariants at the boundary. Reject invalid states centrally at the package boundary, such as host shell execution on the Brain or workspace path escapes in Hands, instead of expecting every caller to remember the check.
