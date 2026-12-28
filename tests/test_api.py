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
                    "operationId": "receiveWebhookEvent",
                    "description": "Receive a cryptographically signed webhook event with HMAC verification.",
                    "parameters": [
                        {
                            "name": "X-Webhook-Signature",
                            "in": "header",
                            "description": "HMAC-SHA256 signature header for payload authenticity.",
                            "schema": {"type": "string", "maxLength": 128},
                            "example": "sha256=abcdef0123456789",
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Event accepted.",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {"status": {"type": "string", "maxLength": 32}},
                                    },
                                    "example": {"status": "accepted"},
                                }
                            },
                        },
                        "400": {"description": "Invalid event payload."},
                        "401": {"description": "Unauthorized caller."},
                        "403": {"description": "Forbidden caller."},
                        "429": {"description": "Rate limit exceeded."},
                    },
                }
            }
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    assert scan_api(p).findings == []
