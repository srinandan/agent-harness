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

Design modules to be **deep** (Ousterhout): a simple, narrow **interface**
hiding significant implementation complexity behind a clean **seam**.

## Vocabulary

- **Module**: A cohesive Go package (`internal/<domain>`) owning one clear
  responsibility and its invariants.
- **Interface**: The small set of exported types and methods callers depend
  on. Fewer entry points with higher **leverage** beat wide, chatty APIs.
- **Seam**: A boundary where behavior or transport can change independently
  (e.g., `Harness`, `HandsExecutor`, `SkillProvider`, `ToolProvider`,
  `SessionStore`, `MemoryStore`).
- **Adapter**: A concrete implementation sitting behind a seam (e.g.,
  `agy` ACP adapter, Cloud Run Sandbox adapter, Agent Registry adapter,
  in-memory test adapter).
- **Leverage**: How much complexity a caller avoids per method call at the
  interface.

## Design rules

1. **Deepen shallow modules.** Avoid pass-through wrappers and fragmented
   packages where callers must coordinate three types to perform one logical
   operation. See [DEEPENING.md](DEEPENING.md).
2. **Design it twice.** Before locking a non-trivial public or cross-package
   interface, sketch at least two genuinely different shapes and compare
   their depth, locality, and seam placement. See
   [DESIGN-IT-TWICE.md](DESIGN-IT-TWICE.md).
3. **Keep seams honest.** Every external seam should be backed by at least
   two real adapters (for example, Cloud Run production + local/in-memory
   fallback). Do not invent hypothetical seams with only one adapter.
4. **Enforce invariants at the boundary.** Make invalid states (e.g., host
   shell execution on the Brain, workspace path escape in Hands) impossible
   or rejected centrally at the module boundary rather than relying on
   callers to remember checks.
