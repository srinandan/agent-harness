---
name: weather-forecast-summary
description: >-
  Summarizes daily weather forecast JSON returned by the Google Maps MCP
  lookup_weather tool offline inside the isolated Hands sandbox (zero network
  access and zero API keys).
---

# Weather Forecast Summary (Offline)

This skill bundles a zero-dependency Python 3 script that aggregates daily forecast records returned by `lookup_weather` (on the `google_maps` MCP server) or flat daily objects into a structured JSON summary. It performs no network requests and requires no API keys.

## Execution

1. Save the array of daily forecast JSON objects to a file in the session workspace (for example, `forecast-input.json`) using `sandbox_write_file` on the `hands` MCP server.
2. Run the script inside the isolated Cloud Run Sandbox using `sandbox_exec` on the `hands` MCP server:

```json
{
  "command": [
    "python3",
    ".agents/skills/weather-forecast-summary/scripts/summarize_forecast.py",
    "--city", "Tokyo",
    "--unit", "celsius",
    "--input", "forecast-input.json"
  ],
  "timeout_seconds": 30
}
```

You may also pass the JSON array inline via `--json '[...]'` instead of `--input`.

## Accepted input shapes

Each element in the input JSON array (or object with a `"days"` array) can be either:

- A raw `lookup_weather` response object containing `weather.date` (`{year, month, day}`), `weather.minTemperature.degrees`, `weather.maxTemperature.degrees`, and optional `weather.precipitation`, `weather.weatherCondition`, `weather.attribution`, or `weather.temperature`.
- A flat object containing `date` (`YYYY-MM-DD`), `temp_min`, `temp_max`, and optional `precip_mm`, `precip_probability`, and `condition`.

## Output schema

The script writes a JSON object to stdout containing:

- `city`, `unit`, and optional `attribution` (`title`, `url`)
- `summary` with `days_count`, `min_temp`, `max_temp`, `total_precip_mm`, `rainy_days`
- `days` sorted chronologically as `{date, temp_min, temp_max, precip_mm, precip_probability, condition}` entries
