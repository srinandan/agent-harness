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

"""Unit tests for skills/weather-forecast-summary/scripts/summarize_forecast.py."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import summarize_forecast  # noqa: E402


class SummarizeForecastTest(unittest.TestCase):
    def test_summarizes_raw_lookup_weather_responses_and_sorts_by_date(self):
        records = [
            {
                "returnedLocation": {"address": "Tokyo, Japan"},
                "weather": {
                    "date": {"year": 2026, "month": 12, "day": 18},
                    "minTemperature": {"degrees": 4, "unit": "CELSIUS"},
                    "maxTemperature": {"degrees": 11, "unit": "CELSIUS"},
                    "precipitation": {
                        "qpf": {"quantity": 3.5, "unit": "MILLIMETERS"},
                        "probability": {"percent": 60},
                    },
                    "weatherCondition": {"description": {"text": "Light rain"}},
                },
            },
            {
                "returnedLocation": {"address": "Tokyo, Japan"},
                "weather": {
                    "date": {"year": 2026, "month": 12, "day": 17},
                    "minTemperature": {"degrees": 5, "unit": "CELSIUS"},
                    "maxTemperature": {"degrees": 9, "unit": "CELSIUS"},
                    "attribution": {
                        "title": "Weather for Tokyo, Japan - Google",
                        "url": "https://www.google.com/search?q=Weather+for+Tokyo%2C%20Japan",
                    },
                },
            },
        ]

        out = summarize_forecast.summarize("", records, "celsius")
        self.assertEqual(out["city"], "Tokyo, Japan")
        self.assertEqual(out["unit"], "celsius")
        self.assertEqual([d["date"] for d in out["days"]], ["2026-12-17", "2026-12-18"])
        self.assertEqual(
            out["summary"],
            {
                "days_count": 2,
                "min_temp": 4.0,
                "max_temp": 11.0,
                "total_precip_mm": 3.5,
                "rainy_days": 1,
            },
        )
        self.assertEqual(out["attribution"]["title"], "Weather for Tokyo, Japan - Google")

    def test_converts_celsius_and_inches_when_requested(self):
        records = [
            {
                "weather": {
                    "date": {"year": 2026, "month": 12, "day": 17},
                    "minTemperature": {"degrees": 0, "unit": "CELSIUS"},
                    "maxTemperature": {"degrees": 10, "unit": "CELSIUS"},
                    "daytimeForecast": {
                        "precipitation": {"qpf": {"quantity": 1, "unit": "INCHES"}},
                        "weatherCondition": {"type": "PARTLY_CLOUDY"},
                    },
                }
            }
        ]

        out = summarize_forecast.summarize("London", records, "fahrenheit")
        self.assertEqual(out["summary"]["min_temp"], 32.0)
        self.assertEqual(out["summary"]["max_temp"], 50.0)
        self.assertEqual(out["summary"]["total_precip_mm"], 25.4)
        self.assertEqual(out["summary"]["rainy_days"], 1)
        self.assertEqual(out["days"][0]["condition"], "Partly Cloudy")

    def test_accepts_flat_records_via_input_file(self):
        payload = {
            "city": "Seattle",
            "days": [
                {"date": "2026-12-17", "temp_min": 3, "temp_max": 8, "precip_probability": 70, "condition": "Rain"},
                {"date": "2026-12-18", "temp_min": 4, "temp_max": 9, "precip_probability": 10, "condition": "Cloudy"},
            ],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(payload, fh)
            path = fh.name
        try:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = summarize_forecast.main(["--unit", "celsius", "--input", path])
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["city"], "Seattle")
            self.assertEqual(parsed["summary"]["rainy_days"], 1)
            self.assertIsNone(parsed["summary"]["total_precip_mm"])
        finally:
            os.unlink(path)

    def test_accepts_current_conditions_record_without_date(self):
        record = {
            "returnedLocation": {"address": "Tokyo, Japan"},
            "weather": {
                "temperature": {"degrees": 8.1, "unit": "CELSIUS"},
                "weatherCondition": {"description": {"text": "Cloudy"}},
                "precipitation": {
                    "probability": {"percent": 0},
                    "qpf": {"quantity": 0, "unit": "MILLIMETERS"},
                },
            },
        }
        out = summarize_forecast.summarize("", [record], "celsius")
        self.assertEqual(out["city"], "Tokyo, Japan")
        self.assertEqual(out["summary"]["days_count"], 1)
        self.assertEqual(out["summary"]["min_temp"], 8.1)
        self.assertEqual(out["summary"]["max_temp"], 8.1)
        self.assertEqual(out["summary"]["rainy_days"], 0)
        self.assertEqual(out["days"][0]["condition"], "Cloudy")

    def test_rejects_empty_records(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = summarize_forecast.main(["--json", "[]"])
        self.assertEqual(rc, 1)
        self.assertIn("no forecast records provided", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
