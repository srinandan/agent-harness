---
name: concise-code
description: >-
  Engineering conventions for concise, maintainable Go and shell code —
  avoiding premature abstraction, dead code, and swallowed errors. Use when
  writing or reviewing any code in this repository.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Concise code

Applies to all code in this repository (`cmd/`, `internal/`, `scripts/`, and
sandbox helper scripts under `skills/`).

## Rules

1. **Prefer the straightforward implementation.** Don't introduce an interface,
   abstraction layer, or generic type unless there are at least two concrete
   cases that need it (for example, the documented architectural seams in
   `docs/adr/` — ACP harness, Hands executor, skill/tool providers, and
   session/memory stores). A single implementation doesn't need an interface
   in front of it "just in case."

2. **One function, one job.** If a function needs a comment to explain what
   its middle section does, that section is probably a function. Flag (don't
   silently accept) any function over ~50 lines or file over ~400 lines —
   either is a signal to split, not a hard rule to enforce blindly.

3. **No dead code.** No commented-out code, no unused functions "in case we
   need them later," no speculative config fields without a caller. Delete
   it; git history is the archive.

4. **Errors are handled, never swallowed.**
   - Go: every error is either returned (wrapped with
     `fmt.Errorf("doing X: %w", err)` for context) or explicitly handled —
     never `_ = err` or a bare ignored return.
   - Shell: start scripts with `set -euo pipefail`.

5. **Standard library over dependency, dependency over hand-rolled.** In that
   order of preference. Prefer Go's `net/http`, `encoding/json`, `log/slog`,
   `context`, and `os/exec` over third-party frameworks unless a dependency
   removes real complexity.

6. **Naming says what, types say shape.** Avoid redundant naming (`stringID`,
   `dataObj`). A name plus its type signature should make comments
   unnecessary for straightforward code.

## Anti-patterns to flag in review

- A new interface with one implementation and no architectural seam or test
  double justifying it
- A config struct with fields nothing reads yet
- A generic `utils.go` or `helpers.go` grab-bag file
- Deep nesting (>3 levels) instead of early returns / guard clauses
- Leaking Brain credentials or host environment variables into sandbox commands
