---
name: weather-briefing
description: >-
  Formats concise 10-day weather forecasts, respects remembered user unit and
  style preferences, and orchestrates dynamic forecast skill discovery and
  sandboxed execution.
---

# Weather Briefing

Use this skill whenever a caller asks for a multi-day weather forecast.

## Workflow

1. **Check remembered preferences:** Apply any temperature unit (`celsius` or
   `fahrenheit`) or formatting preference injected from long-term memory. If
   none is specified, default to Celsius.
2. **Discover and stage forecast capability:**
   - If the `open-meteo-forecast` skill is not already staged under
     `.agents/skills/open-meteo-forecast/`, search Agent Registry via the
     `agentregistry` MCP server (`search_skills` with query `"weather forecast"`),
     then call `stage_skill` (on the `hands` MCP server) with the discovered
     skill ID (e.g., `open-meteo-forecast`) to materialize its script into the
     isolated sandbox workspace.
3. **Execute inside Hands (Cloud Run Sandbox):**
   - Never run host shell commands. Invoke `sandbox_exec` on the `hands` MCP
     server to run:
     ```json
     {
       "command": [
         "python3",
         ".agents/skills/open-meteo-forecast/scripts/fetch_forecast.py",
         "--city", "<CITY>",
         "--days", "10",
         "--unit", "<celsius|fahrenheit>"
       ],
       "timeout_seconds": 30
     }
     ```
4. **Summarize cleanly:** Present a brief header (city, unit, 10-day high/low
   range, rainy day count) followed by concise daily bullets and 1-2 lines of
   practical packing advice.
