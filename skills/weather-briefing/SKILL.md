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
2. Resolve location coordinates when needed. If the `google_maps` MCP server is attached and the caller asks about a landmark, neighborhood, venue, or ambiguous location (or asks for nearby places), call `search_places` on `google_maps` to obtain exact latitude/longitude coordinates and local context before running the forecast script.
3. Discover and stage the forecast script. If `open-meteo-forecast` is not already staged under `.agents/skills/open-meteo-forecast/`, search Agent Registry via the `agentregistry` MCP server (`search_skills` with query `"weather forecast"`), then call `stage_skill` on the `hands` MCP server with the discovered skill ID (`open-meteo-forecast`) to unpack the script into the sandbox workspace.
4. Run the script inside Hands. Do not run host shell commands. Pass `--lat` and `--lon` whenever you have the location's coordinates (from `google_maps` or general knowledge) so the script skips the geocoding request. Call `sandbox_exec` on the `hands` MCP server with:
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
5. Format the response. Open with a short summary line (location, unit, 10-day temperature range, and rainy-day count), followed by concise daily bullets and one or two lines of practical packing advice.
