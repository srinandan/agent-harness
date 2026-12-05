# Design It Twice

Use this parallel sub-agent workflow when exploring alternative interfaces for a deepening candidate. Following Ousterhout's "Design It Twice" principle, your first interface sketch is rarely the cleanest one.

This guide uses the vocabulary from [SKILL.md](SKILL.md): module, interface, seam, adapter, and leverage.

## Process

### 1. Frame the problem space

Before spawning sub-agents, write a short explanation of the problem space for the user:

- List the constraints any new interface has to satisfy.
- Note the dependencies involved and their categories from [DEEPENING.md](DEEPENING.md).
- Include a rough code sketch to make the constraints concrete without locking into a proposal.

Share this framing with the user and move straight into step 2 so they can read while the sub-agents run.

### 2. Spawn parallel sub-agents

Spawn three or more sub-agents in parallel, asking each to design a genuinely different interface for the deepened module.

Give each sub-agent a technical brief with file paths, coupling details, dependency categories from [DEEPENING.md](DEEPENING.md), and what sits behind the seam. Assign each agent a distinct constraint:

- Agent 1: minimize the interface to 1 to 3 entry points and maximize leverage per call.
- Agent 2: maximize flexibility for multiple callers and future extensions.
- Agent 3: optimize for the most common caller so the default path takes minimal code.
- Agent 4 (optional): structure the boundary around ports and adapters for cross-seam dependencies.

Include the terms from [SKILL.md](SKILL.md) and `docs/spec/` in each brief so all proposals speak the same architectural and domain language.

Ask each sub-agent to return:

1. The proposed interface (types, methods, parameters, invariants, ordering, and error modes).
2. A short usage example from the caller's side.
3. What the implementation hides behind the seam.
4. The dependency and adapter strategy from [DEEPENING.md](DEEPENING.md).
5. Honest trade-offs showing where leverage is strong and where it wears thin.

### 3. Present and compare

Show the designs one by one so the reader can absorb each option, then compare them directly in prose across depth (leverage at the interface), locality (where future changes land), and seam placement.

Close with a clear recommendation stating which design is strongest and why. If pieces from two proposals fit together well, sketch the hybrid and explain why you prefer it over a bare menu of options.
