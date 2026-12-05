---
name: weather-briefing
description: >-
  Formats concise 10-day weather forecasts, respects remembered user unit and
  style preferences, and orchestrates dynamic forecast skill discovery and
  sandboxed execution.
---

# Weather Briefing

Use this skill when a caller asks for a multi-day weather forecast.

## Workflow

1. Check remembered preferences. Apply any temperature unit (`celsius` or `fahrenheit`) or formatting preference injected from long-term memory, defaulting to Celsius when none is set.
2. Discover and stage the forecast script. If `open-meteo-forecast` is not already staged under `.agents/skills/open-meteo-forecast/`, search Agent Registry via the `agentregistry` MCP server (`search_skills` with query `"weather forecast"`), then call `stage_skill` on the `hands` MCP server with the discovered skill ID (`open-meteo-forecast`) to unpack the script into the sandbox workspace.
3. Run the script inside Hands. Do not run host shell commands. Pass `--lat` and `--lon` whenever you know the city's coordinates so the script skips the geocoding request. Call `sandbox_exec` on the `hands` MCP server with:
   ```json
   {
     "command": [
       "python3",
       ".agents/skills/open-meteo-forecast/scripts/fetch_forecast.py",
       "--city", "<CITY>",
       "--lat", "<LATITUDE>",
       "--lon", "<LONGITUDE>",
       "--days", "10",
       "--unit", "<celsius|fahrenheit>"
     ],
     "timeout_seconds": 30
   }
   ```
4. Format the response. Open with a short summary line (city, unit, 10-day temperature range, and rainy-day count), followed by concise daily bullets and one or two lines of practical packing advice.
