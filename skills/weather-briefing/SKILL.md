---
name: weather-briefing
description: >-
  Formats concise multi-day weather forecasts (up to 10 days), respects
  remembered user unit and style preferences, fetches forecasts via the Google
  Maps MCP lookup_weather tool, and summarizes them offline in the Hands sandbox.
---

# Weather Briefing

Use this skill when a caller asks for current weather or a multi-day weather forecast.

## Workflow

1. Check remembered preferences. Apply any temperature unit (`celsius` -> `METRIC`, `fahrenheit` -> `IMPERIAL`) or formatting preference injected from long-term memory, defaulting to Celsius (`METRIC`) when none is set.
2. Resolve ambiguous locations when needed. If the caller asks about a landmark, neighborhood, venue, or ambiguous location (or asks for nearby places), call `search_places` or `resolve_names` on `google_maps` first to get the canonical place ID or address.
3. Fetch weather data via `google_maps`. Call `lookup_weather` on the `google_maps` MCP server (`capabilities: ["WEATHER"]`, `unitsSystem: "METRIC"` or `"IMPERIAL"`). Include `"AIR_QUALITY"` or `"POLLEN"` only if the caller asks for them.
   - `lookup_weather` returns current conditions when `date` is omitted, and a single daily forecast when `date` (`{year, month, day}`) is set (supported range: today through +9 days, up to 10 days total).
   - Default to current weather (omit `date`, 1 call) when the caller asks for today's weather or does not specify a multi-day range. For explicit multi-day requests, cap at 10 days and issue one `lookup_weather` call per day (in parallel when possible) using consecutive local dates starting from today.
4. Discover and stage the offline summary skill. If `weather-forecast-summary` is not already staged under `.agents/skills/weather-forecast-summary/`, search Agent Registry via the `agentregistry` MCP server (`search_skills` with query `"weather forecast summary"`), then call `stage_skill` on the `hands` MCP server with `{"skill_id": "weather-forecast-summary"}` to unpack the script into the sandbox workspace.
5. Summarize offline inside Hands. Do not run host shell commands and do not make outbound network calls from the sandbox. Save the array of returned `lookup_weather` JSON objects to `forecast-input.json` using `sandbox_write_file`, then call `sandbox_exec` on the `hands` MCP server with:
   ```json
   {
     "command": [
       "python3",
       ".agents/skills/weather-forecast-summary/scripts/summarize_forecast.py",
       "--city", "<CITY>",
       "--unit", "<celsius|fahrenheit>",
       "--input", "forecast-input.json"
     ],
     "timeout_seconds": 30
   }
   ```
6. Format the response. Open with a short summary line (location, unit, temperature range, and rainy-day count when precipitation data is present), followed by concise daily bullets and one or two lines of practical packing advice. Include the Google Weather attribution link if present in the tool output.
