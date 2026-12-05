#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Fetch a multi-day weather forecast from Open-Meteo (zero external deps)."""

import argparse
import json
import socket
import sys
import urllib.parse
import urllib.request

GEOCODE_URL = "https://geocoding-api.open-meteo.com/v1/search"
FORECAST_URL = "https://api.open-meteo.com/v1/forecast"

# Prefer IPv4 endpoints to avoid IPv6 TLS handshake timeouts in sandboxes
# without IPv6 egress routing.
_orig_getaddrinfo = socket.getaddrinfo


def _prefer_ipv4_getaddrinfo(*args, **kwargs):
    results = _orig_getaddrinfo(*args, **kwargs)
    ipv4 = [entry for entry in results if entry[0] == socket.AF_INET]
    return ipv4 or results


socket.getaddrinfo = _prefer_ipv4_getaddrinfo


def fetch_json(url: str, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "agent-harness/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def geocode_city(city: str) -> dict:
    params = urllib.parse.urlencode({"name": city, "count": 1, "language": "en", "format": "json"})
    data = fetch_json(f"{GEOCODE_URL}?{params}")
    results = data.get("results") or []
    if not results:
        raise ValueError(f"City not found: {city}")
    return results[0]


def fetch_forecast(lat: float, lon: float, days: int, unit: str) -> dict:
    params = urllib.parse.urlencode({
        "latitude": lat,
        "longitude": lon,
        "daily": "temperature_2m_max,temperature_2m_min,precipitation_sum",
        "temperature_unit": unit,
        "forecast_days": days,
        "timezone": "auto",
    })
    return fetch_json(f"{FORECAST_URL}?{params}")


def summarize(place: dict, forecast: dict, unit: str) -> dict:
    daily = forecast.get("daily") or {}
    dates = daily.get("time") or []
    highs = daily.get("temperature_2m_max") or []
    lows = daily.get("temperature_2m_min") or []
    precips = daily.get("precipitation_sum") or []

    rows = []
    for i, date in enumerate(dates):
        rows.append({
            "date": date,
            "temp_min": lows[i] if i < len(lows) else None,
            "temp_max": highs[i] if i < len(highs) else None,
            "precip_mm": precips[i] if i < len(precips) else 0.0,
        })

    valid_lows = [r["temp_min"] for r in rows if r["temp_min"] is not None]
    valid_highs = [r["temp_max"] for r in rows if r["temp_max"] is not None]
    rainy_days = sum(1 for r in rows if (r["precip_mm"] or 0.0) >= 1.0)
    total_precip = round(sum((r["precip_mm"] or 0.0) for r in rows), 2)

    return {
        "city": place.get("name"),
        "country": place.get("country"),
        "latitude": place.get("latitude"),
        "longitude": place.get("longitude"),
        "unit": unit,
        "summary": {
            "min_temp": min(valid_lows) if valid_lows else None,
            "max_temp": max(valid_highs) if valid_highs else None,
            "total_precip_mm": total_precip,
            "rainy_days": rainy_days,
        },
        "days": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch 10-day weather summary via Open-Meteo")
    parser.add_argument("--city", required=True, help="City name (e.g., Tokyo)")
    parser.add_argument("--lat", type=float, default=None, help="Optional latitude (skips geocoding API when paired with --lon)")
    parser.add_argument("--lon", type=float, default=None, help="Optional longitude (skips geocoding API when paired with --lat)")
    parser.add_argument("--days", type=int, default=10, help="Forecast days (1-16)")
    parser.add_argument("--unit", choices=["celsius", "fahrenheit"], default="celsius")
    args = parser.parse_args()

    days = max(1, min(16, args.days))
    try:
        if args.lat is not None and args.lon is not None:
            place = {"name": args.city, "country": "", "latitude": args.lat, "longitude": args.lon}
        else:
            place = geocode_city(args.city)
        raw = fetch_forecast(place["latitude"], place["longitude"], days, args.unit)
        result = summarize(place, raw, args.unit)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
