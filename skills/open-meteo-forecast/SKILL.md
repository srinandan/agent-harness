---
name: open-meteo-forecast
description: >-
  Fetches a 10-day weather forecast for any city using the free Open-Meteo API
  (no API key required) and computes high/low/precipitation summary statistics
  inside the isolated Hands sandbox.
---

# Open-Meteo Forecast

This skill bundles a zero-dependency Python 3 script that calls the public Open-Meteo geocoding and forecast APIs and prints a structured JSON summary.

## Execution

Run the script inside the isolated Cloud Run Sandbox by calling `sandbox_exec` on the `hands` MCP server. Pass `--lat` and `--lon` when you already know the city's coordinates so the script skips the geocoding lookup:

```json
{
  "command": [
    "python3",
    ".agents/skills/open-meteo-forecast/scripts/fetch_forecast.py",
    "--city", "Tokyo",
    "--lat", "35.6895",
    "--lon", "139.6917",
    "--days", "10",
    "--unit", "celsius"
  ],
  "timeout_seconds": 30
}
```

## Output schema

The script writes a JSON object to stdout containing:

- `city`, `country`, `latitude`, `longitude`, and `unit`
- `summary` with `min_temp`, `max_temp`, `total_precip_mm`, and `rainy_days`
- `days` as an array of `{date, temp_min, temp_max, precip_mm}` entries
