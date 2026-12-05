---
name: code-review
description: >-
  Review changes since a fixed point (commit, branch, tag, or merge-base) along
  two axes: Standards (does the code follow this repo's coding conventions?) and
  Spec (does the code match what the originating issue or spec asked for?). Runs
  both reviews in parallel sub-agents and reports them side by side. Use when
  reviewing a branch, PR, or work-in-progress diff.
---

# Code review

Review the diff between `HEAD` and a caller-supplied fixed point along two separate axes:

- Standards: check whether the code follows the conventions documented in this repository.
- Spec: check whether the code implements what the originating GitHub issue or spec asked for.

Run both axes in parallel sub-agents so neither review colors the other, then combine their reports at the end.

## Process

### 1. Pin the fixed point

Take the fixed point from the request (a commit SHA, branch name, tag, `main`, or `HEAD~5`). Ask for one if it is missing.

Record the diff command once as `git diff <fixed-point>...HEAD` (three dots, so the diff runs against the merge-base), and capture the commit list with `git log <fixed-point>..HEAD --oneline`.

Confirm that `git rev-parse <fixed-point>` resolves and that the diff is non-empty before spawning sub-agents. Stop early if the ref is invalid or the diff is empty.

### 2. Find the spec source

Look for the originating spec in this order:

1. Issue references in commit messages (`#123`, `Closes #45`), fetched with `gh issue view`.
2. A file path passed directly by the user.
3. A spec file under `docs/spec/` or an ADR under `docs/adr/` matching the branch or feature.
4. If none of those exist, ask the user where the spec lives. If there is no spec, skip the Spec sub-agent and note "no spec available" in the final report.

### 3. Find the standards sources

Collect the repository files that document how code should be written, starting with `AGENTS.md`, `CONTRIBUTING.md`, and `.agent/skills/`.

Alongside the repository docs, apply the smell baseline below (adapted from Fowler's *Refactoring*, ch. 3). A documented repository rule takes precedence over the baseline. Treat every smell as a judgement call ("possible Feature Envy") rather than an automatic failure, and skip anything already checked by `gofmt` or `go vet`.

| Smell | Signal | Fix |
|---|---|---|
| Mysterious Name | A function, variable, or type name hides what it does or holds. | Rename it. If no clear name fits, re-examine the design. |
| Duplicated Code | The same logic shape appears in more than one hunk or file. | Extract the shared logic and call it from both places. |
| Feature Envy | A method reaches into another struct's data more than its own. | Move the method onto the type whose data it uses. |
| Data Clumps | The same group of fields or parameters travels together across calls. | Bundle them into one struct and pass that instead. |
| Primitive Obsession | A raw string or int stands in for a real domain concept. | Give the concept its own small type. |
| Repeated Switches | The same `switch` or `if` cascade on one type appears in multiple places. | Replace with an interface method or a shared lookup map. |
| Shotgun Surgery | One logical change requires scattered edits across many files. | Group the things that change together into one package. |
| Divergent Change | One file or package changes for several unrelated reasons. | Split it so each module changes for one reason. |
| Speculative Generality | Interfaces, flags, or hooks exist for needs the spec does not ask for. | Delete them and inline until a second real caller appears. |
| Message Chains | Long `a.b().c().d()` call chains leak internal structure to callers. | Hide the traversal behind one method on the first object. |
| Middle Man | A struct or function only forwards calls onward without adding value. | Remove the wrapper and call the real target directly. |
| Refused Bequest | An implementation ignores or stubs out most of an interface it embeds. | Shrink the interface or use composition instead. |

### 4. Spawn both sub-agents in parallel

Launch two parallel sub-agents in a single turn.

For the Standards sub-agent, include the diff command, the commit list, the repository standards file paths from step 3, and the full smell baseline table above (the sub-agent cannot see it otherwise). Give it this brief: "Report per file or hunk: (a) every place the diff breaks a documented repository standard, citing the file and rule; and (b) any baseline smell you spot, naming the smell and quoting the hunk. Separate hard standard violations from judgement calls. A documented repository rule overrides the baseline. Skip anything enforced by tooling. Keep the report under 400 words."

For the Spec sub-agent, include the diff command, the commit list, and the spec path or issue body. Give it this brief: "Report: (a) spec requirements that are missing or incomplete; (b) behavior in the diff that was not requested; and (c) requirements that look wrong or buggy. Quote the relevant spec line for each finding. Keep the report under 400 words."

If no spec exists, skip the Spec sub-agent and record that fact in the summary.

### 5. Aggregate the reports

Present the two reports under `## Standards` and `## Spec` headings, keeping each axis intact. Do not merge or rerank findings across the two lists.

Close with a single summary line giving the finding count per axis and the most serious issue within each axis, if any. Avoid picking one overall winner across axes.

## Why two axes

A change can pass one check while failing the other. Code that follows every convention can still implement the wrong behavior (Standards pass, Spec fail). Code that matches the spec can still break project conventions (Spec pass, Standards fail). Reporting both axes side by side keeps one from hiding the other.
