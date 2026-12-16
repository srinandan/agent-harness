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

"""Summarize daily weather forecast JSON offline (zero external deps, zero network)."""

import argparse
import json
import sys
from typing import Any


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _convert_temp(value: float | None, src_unit: str | None, dst_unit: str) -> float | None:
    if value is None or not src_unit:
        return value
    src = src_unit.strip().upper()
    dst = dst_unit.strip().lower()
    if src == "CELSIUS" and dst == "fahrenheit":
        return round((value * 9.0 / 5.0) + 32.0, 1)
    if src == "FAHRENHEIT" and dst == "celsius":
        return round((value - 32.0) * 5.0 / 9.0, 1)
    return value


def _format_date(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        year = raw.get("year")
        month = raw.get("month")
        day = raw.get("day")
        if all(isinstance(v, int) and v > 0 for v in (year, month, day)):
            return f"{year:04d}-{month:02d}-{day:02d}"
    return ""


def _extract_precip(weather: dict[str, Any]) -> tuple[float | None, float | None]:
    for container in (
        weather.get("precipitation"),
        (weather.get("daytimeForecast") or {}).get("precipitation") if isinstance(weather.get("daytimeForecast"), dict) else None,
    ):
        if not isinstance(container, dict):
            continue
        qpf = container.get("qpf") if isinstance(container.get("qpf"), dict) else {}
        qty = _as_float(qpf.get("quantity"))
        qpf_unit = str(qpf.get("unit") or "").upper()
        if qty is not None and qpf_unit == "INCHES":
            qty = round(qty * 25.4, 2)
        prob_obj = container.get("probability") if isinstance(container.get("probability"), dict) else {}
        prob = _as_float(prob_obj.get("percent"))
        if qty is not None or prob is not None:
            return qty, prob
    return None, None


def _extract_condition(weather: dict[str, Any]) -> str:
    for container in (
        weather.get("weatherCondition"),
        (weather.get("daytimeForecast") or {}).get("weatherCondition") if isinstance(weather.get("daytimeForecast"), dict) else None,
    ):
        if not isinstance(container, dict):
            continue
        desc = container.get("description")
        if isinstance(desc, dict) and desc.get("text"):
            return str(desc["text"]).strip()
        if isinstance(desc, str) and desc.strip():
            return desc.strip()
        if container.get("type"):
            return str(container["type"]).strip().replace("_", " ").title()
    return ""


def normalize_record(record: dict[str, Any], target_unit: str) -> tuple[dict[str, Any], dict[str, str] | None, str]:
    """Normalize a raw lookup_weather response or flat daily forecast record."""
    if not isinstance(record, dict):
        raise ValueError("each forecast record must be a JSON object")

    city_hint = ""
    returned_loc = record.get("returnedLocation")
    if isinstance(returned_loc, dict) and returned_loc.get("address"):
        city_hint = str(returned_loc["address"]).strip()

    weather = record.get("weather")
    if isinstance(weather, dict):
        date_str = _format_date(weather.get("date"))
        min_obj = weather.get("minTemperature") if isinstance(weather.get("minTemperature"), dict) else {}
        max_obj = weather.get("maxTemperature") if isinstance(weather.get("maxTemperature"), dict) else {}
        cur_obj = weather.get("temperature") if isinstance(weather.get("temperature"), dict) else {}

        temp_min = _convert_temp(_as_float(min_obj.get("degrees")), min_obj.get("unit"), target_unit)
        temp_max = _convert_temp(_as_float(max_obj.get("degrees")), max_obj.get("unit"), target_unit)
        if temp_min is None and temp_max is None and cur_obj:
            cur_val = _convert_temp(_as_float(cur_obj.get("degrees")), cur_obj.get("unit"), target_unit)
            temp_min = cur_val
            temp_max = cur_val

        precip_mm, precip_prob = _extract_precip(weather)
        condition = _extract_condition(weather)

        attribution = None
        raw_attr = weather.get("attribution")
        if isinstance(raw_attr, dict) and (raw_attr.get("title") or raw_attr.get("url")):
            attribution = {
                "title": str(raw_attr.get("title") or "").strip(),
                "url": str(raw_attr.get("url") or "").strip(),
            }

        row: dict[str, Any] = {
            "date": date_str,
            "temp_min": temp_min,
            "temp_max": temp_max,
            "precip_mm": precip_mm,
            "precip_probability": precip_prob,
            "condition": condition,
        }
        return row, attribution, city_hint

    date_str = _format_date(record.get("date"))
    temp_min = _as_float(record.get("temp_min"))
    temp_max = _as_float(record.get("temp_max"))
    precip_mm = _as_float(record.get("precip_mm"))
    precip_prob = _as_float(record.get("precip_probability"))
    condition = str(record.get("condition") or "").strip()
    return (
        {
            "date": date_str,
            "temp_min": temp_min,
            "temp_max": temp_max,
            "precip_mm": precip_mm,
            "precip_probability": precip_prob,
            "condition": condition,
        },
        None,
        city_hint,
    )


def summarize(city: str, payload: Any, unit: str) -> dict[str, Any]:
    if isinstance(payload, dict) and isinstance(payload.get("days"), list):
        records = payload["days"]
        if not city and payload.get("city"):
            city = str(payload["city"]).strip()
    elif isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        records = [payload]
    else:
        raise ValueError("input JSON must be an array of daily forecast objects")

    rows: list[dict[str, Any]] = []
    attribution: dict[str, str] | None = None
    inferred_city = ""
    for item in records:
        row, attr, hint = normalize_record(item, unit)
        rows.append(row)
        if attribution is None and attr is not None:
            attribution = attr
        if not inferred_city and hint:
            inferred_city = hint

    if not rows:
        raise ValueError("no forecast records provided")

    rows.sort(key=lambda r: (r["date"] == "", r["date"]))
    valid_lows = [r["temp_min"] for r in rows if r["temp_min"] is not None]
    valid_highs = [r["temp_max"] for r in rows if r["temp_max"] is not None]
    valid_precips = [r["precip_mm"] for r in rows if r["precip_mm"] is not None]
    rainy_days = sum(
        1
        for r in rows
        if (r["precip_mm"] is not None and r["precip_mm"] >= 1.0)
        or (r["precip_probability"] is not None and r["precip_probability"] >= 50.0)
    )

    result: dict[str, Any] = {
        "city": city or inferred_city,
        "unit": unit,
        "summary": {
            "days_count": len(rows),
            "min_temp": min(valid_lows) if valid_lows else None,
            "max_temp": max(valid_highs) if valid_highs else None,
            "total_precip_mm": round(sum(valid_precips), 2) if valid_precips else None,
            "rainy_days": rainy_days,
        },
        "days": rows,
    }
    if attribution:
        result["attribution"] = attribution
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize daily weather forecast JSON offline")
    parser.add_argument("--city", default="", help="City name (e.g., Tokyo)")
    parser.add_argument("--unit", choices=["celsius", "fahrenheit"], default="celsius")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Path to a JSON file containing forecast records")
    group.add_argument("--json", dest="json_payload", help="Inline JSON string containing forecast records")
    args = parser.parse_args(argv)

    try:
        if args.input:
            with open(args.input, encoding="utf-8") as fh:
                payload = json.load(fh)
        else:
            payload = json.loads(args.json_payload)
        result = summarize(args.city.strip(), payload, args.unit)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
