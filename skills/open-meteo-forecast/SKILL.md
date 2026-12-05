---
name: open-meteo-forecast
description: >-
  Fetches a 10-day weather forecast for any city using the free Open-Meteo API
  (no API key required) and computes high/low/precipitation summary statistics
  inside the isolated Hands sandbox.
---

# Open-Meteo Forecast

This skill provides a zero-dependency Python 3 script that queries the public
Open-Meteo geocoding and forecast endpoints and prints structured JSON summary
statistics.

## Execution

Run the script inside the isolated Cloud Run Sandbox using `sandbox_exec` on
the `hands` MCP server:

```json
{
  "command": [
    "python3",
    ".agents/skills/open-meteo-forecast/scripts/fetch_forecast.py",
    "--city", "Tokyo",
    "--days", "10",
    "--unit", "celsius"
  ],
  "timeout_seconds": 30
}
```

## Output Schema

Returns a JSON object containing:
- `city`, `country`, `latitude`, `longitude`, `unit`
- `summary`: `min_temp`, `max_temp`, `total_precip_mm`, `rainy_days`
- `days`: array of `{date, temp_min, temp_max, precip_mm}` entries
