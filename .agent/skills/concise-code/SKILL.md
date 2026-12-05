---
name: concise-code
description: >-
  Engineering conventions for concise, maintainable Go and shell code: avoiding
  premature abstraction, dead code, and swallowed errors. Use when writing or
  reviewing any code in this repository.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Concise code

These conventions apply to all Go and script code in `cmd/`, `internal/`, `scripts/`, and helper scripts under `skills/`.

## Rules

1. Prefer the straightforward implementation. Wait until at least two concrete implementations exist before adding an interface or abstraction layer (like the seams documented in `docs/adr/`: ACP harness, Hands executor, skill and tool providers, and session and memory stores). A single implementation does not need an interface in front of it "just in case."
2. Give each function one job. If a function needs a comment explaining what its middle section does, pull that section into its own function. Treat functions over ~50 lines or files over ~400 lines as a signal to review and split, not a rigid rule.
3. Delete dead code. Skip commented-out blocks, unused helpers saved for later, and config fields with no caller. Git history keeps anything you might want back.
4. Handle errors explicitly.
   - In Go, either return the error wrapped with context (`fmt.Errorf("doing X: %w", err)`) or handle it on the spot. Never discard an error with `_ = err` or an unchecked return.
   - In shell scripts, start with `set -euo pipefail`.
5. Pick the standard library first, a focused dependency second, and hand-rolled code last. Reach for Go's `net/http`, `encoding/json`, `log/slog`, `context`, and `os/exec` before pulling in third-party frameworks.
6. Let names describe purpose and types describe shape. Skip redundant suffixes like `stringID` or `dataObj` so straightforward code reads cleanly without extra comments.

## Anti-patterns to flag in review

- A new interface with one implementation and no architectural seam or test double justifying it
- A config struct with fields nothing reads yet
- A generic `utils.go` or `helpers.go` grab-bag file
- Deep nesting beyond three levels where early returns or guard clauses would flatten the flow
- Brain credentials or host environment variables leaking into sandbox commands
