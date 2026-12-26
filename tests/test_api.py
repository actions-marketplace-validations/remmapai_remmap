"""Tests for OpenAPI / Swagger Security Auditor (API001 - API008)."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.scanners.api import scan_api


def test_api_all_rules_triggered(tmp_path: Path):
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Test API", "version": "1.0.0"},
        "servers": [{"url": "http://api.example.com/v1"}],
        "components": {
            "securitySchemes": {
                "queryKey": {"type": "apiKey", "in": "query", "name": "api_key"},
                "basicAuth": {"type": "http", "scheme": "basic"},
            }
        },
        "paths": {
            "/v1/items/delete": {
                "get": {"summary": "Delete via GET"},
            },
            "/v1/fetch": {
                "post": {
                    "security": [],
                    "parameters": [
                        {"name": "callback_url", "in": "query", "schema": {"type": "string"}}
                    ],
                }
            },
            "/v1/webhooks/events": {
                "post": {
                    "parameters": [],
                    "description": "Example key: AKIAIOSFODNN7EXAMPLE",
                }
            },
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    ids = {f.rule_id for f in scan_api(p).findings}
    for expected in [f"API{i:03d}" for i in range(1, 9)]:
        assert expected in ids, f"Missing {expected} in {ids}"


def test_api_clean_spec(tmp_path: Path):
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Secure API", "version": "1.0.0"},
        "servers": [{"url": "https://api.remmap.com/v1"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
            }
        },
        "paths": {
            "/v1/webhooks/events": {
                "post": {
                    "parameters": [
                        {"name": "X-Webhook-Signature", "in": "header", "schema": {"type": "string"}}
                    ]
                }
            }
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    assert scan_api(p).findings == []
