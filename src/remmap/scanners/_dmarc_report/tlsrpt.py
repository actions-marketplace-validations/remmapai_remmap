"""Offline SMTP TLS Reporting (TLS-RPT, RFC 8460) JSON and .json.gz report parser."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

DEFAULT_MAX_JSON_BYTES = 50 * 1024 * 1024
_MAX_JSON_DEPTH = 64

# RFC 8460 section 4.3 result types.
TLSRPT_RESULT_TYPES = frozenset({
    "starttls-not-supported",
    "certificate-host-mismatch",
    "certificate-expired",
    "certificate-not-trusted",
    "validation-failure",
    "tlsa-invalid",
    "dnssec-invalid",
    "dane-required",
    "sts-policy-fetch-error",
    "sts-policy-invalid",
    "sts-webpki-invalid",
})

CERTIFICATE_RESULT_TYPES = frozenset({
    "certificate-host-mismatch",
    "certificate-expired",
    "certificate-not-trusted",
    "validation-failure",
    "sts-webpki-invalid",
    "tlsa-invalid",
})

STS_RESULT_TYPES = frozenset({
    "sts-policy-fetch-error",
    "sts-policy-invalid",
})


@dataclass(frozen=True)
class TlsRptFailure:
    result_type: str
    failed_session_count: int
    sending_mta_ip: str = ""
    receiving_mx_hostname: str = ""
    receiving_ip: str = ""
    failure_reason_code: str = ""


@dataclass(frozen=True)
class TlsRptPolicy:
    policy_type: str
    policy_domain: str
    successful_sessions: int
    failed_sessions: int
    policy_strings: tuple[str, ...] = ()
    mx_hosts: tuple[str, ...] = ()
    failures: tuple[TlsRptFailure, ...] = ()


@dataclass(frozen=True)
class TlsRptReport:
    organization_name: str
    report_id: str
    start_datetime: str
    end_datetime: str
    policies: tuple[TlsRptPolicy, ...]
    source_file: str = ""
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def successful_sessions(self) -> int:
        return sum(p.successful_sessions for p in self.policies)

    @property
    def failed_sessions(self) -> int:
        return sum(p.failed_sessions for p in self.policies)

    @property
    def domains(self) -> tuple[str, ...]:
        return tuple(sorted({p.policy_domain for p in self.policies if p.policy_domain}))

    def to_dict(self) -> dict[str, Any]:
        total = self.successful_sessions + self.failed_sessions
        return {
            "organization_name": self.organization_name,
            "report_id": self.report_id,
            "start_datetime": self.start_datetime,
            "end_datetime": self.end_datetime,
            "source_file": self.source_file,
            "successful_sessions": self.successful_sessions,
            "failed_sessions": self.failed_sessions,
            "success_rate": round(self.successful_sessions / total * 100.0, 2) if total else 100.0,
            "policies": [
                {
                    "policy_type": p.policy_type,
                    "policy_domain": p.policy_domain,
                    "successful_sessions": p.successful_sessions,
                    "failed_sessions": p.failed_sessions,
                    "mx_hosts": list(p.mx_hosts),
                    "failures": [
                        {
                            "result_type": f.result_type,
                            "failed_session_count": f.failed_session_count,
                            "sending_mta_ip": f.sending_mta_ip,
                            "receiving_mx_hostname": f.receiving_mx_hostname,
                            "receiving_ip": f.receiving_ip,
                            "failure_reason_code": f.failure_reason_code,
                        }
                        for f in p.failures
                    ],
                }
                for p in self.policies
            ],
            "warnings": list(self.warnings),
        }


def looks_like_json(data: bytes) -> bool:
    head = data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
    return head in (b"{", b"[")


def _depth_ok(obj: Any, depth: int = 0) -> bool:
    if depth > _MAX_JSON_DEPTH:
        return False
    if isinstance(obj, dict):
        return all(_depth_ok(v, depth + 1) for v in obj.values())
    if isinstance(obj, list):
        return all(_depth_ok(v, depth + 1) for v in obj)
    return True


def _nonneg_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and value.is_integer():
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(value.strip()))
        except ValueError:
            return 0
    return 0


def _str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value)


def _str_list(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, list):
        return tuple(_str(v) for v in value if _str(v))
    return ()


def is_tlsrpt_document(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if not isinstance(obj.get("policies"), list):
        return False
    return any(k in obj for k in ("organization-name", "report-id", "date-range"))


def parse_tlsrpt_json_bytes(
    data: bytes,
    source_file: str = "<json>",
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> TlsRptReport:
    """Parse an RFC 8460 TLS-RPT JSON report. Raises ValueError if it is not TLS-RPT."""
    if len(data) > max_bytes:
        raise ValueError(f"JSON payload size ({len(data)} bytes) exceeds limit ({max_bytes} bytes): {source_file}")
    try:
        obj = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid JSON in {source_file}: {exc}") from exc
    try:
        deep_ok = _depth_ok(obj)
    except RecursionError:
        deep_ok = False
    if not deep_ok:
        raise ValueError(f"JSON nesting depth exceeds maximum allowed ({_MAX_JSON_DEPTH}): {source_file}")
    if not is_tlsrpt_document(obj):
        raise ValueError(f"JSON file is not an SMTP TLS Reporting (RFC 8460) report: {source_file}")

    warnings: list[str] = []
    date_range = obj.get("date-range") if isinstance(obj.get("date-range"), dict) else {}
    start = _str(date_range.get("start-datetime"))
    end = _str(date_range.get("end-datetime"))
    if not start or not end:
        warnings.append("missing date-range start-datetime/end-datetime")

    policies: list[TlsRptPolicy] = []
    for idx, pol in enumerate(obj.get("policies", [])):
        if not isinstance(pol, dict):
            warnings.append(f"policies[{idx}] is not an object")
            continue
        pinfo = pol.get("policy") if isinstance(pol.get("policy"), dict) else {}
        summary = pol.get("summary") if isinstance(pol.get("summary"), dict) else {}
        failures: list[TlsRptFailure] = []
        raw_failures = pol.get("failure-details") or []
        if isinstance(raw_failures, list):
            for fd in raw_failures:
                if not isinstance(fd, dict):
                    continue
                rtype = _str(fd.get("result-type")).lower() or "unknown"
                if rtype not in TLSRPT_RESULT_TYPES:
                    warnings.append(f"unknown TLS-RPT result-type '{rtype[:40]}'")
                failures.append(
                    TlsRptFailure(
                        result_type=rtype,
                        failed_session_count=_nonneg_int(fd.get("failed-session-count")),
                        sending_mta_ip=_str(fd.get("sending-mta-ip")),
                        receiving_mx_hostname=_str(fd.get("receiving-mx-hostname")).lower(),
                        receiving_ip=_str(fd.get("receiving-ip")),
                        failure_reason_code=_str(fd.get("failure-reason-code"))[:200],
                    )
                )
        policies.append(
            TlsRptPolicy(
                policy_type=_str(pinfo.get("policy-type")).lower() or "no-policy-found",
                policy_domain=_str(pinfo.get("policy-domain")).lower(),
                successful_sessions=_nonneg_int(summary.get("total-successful-session-count")),
                failed_sessions=_nonneg_int(summary.get("total-failure-session-count")),
                policy_strings=_str_list(pinfo.get("policy-string")),
                mx_hosts=tuple(h.lower() for h in _str_list(pinfo.get("mx-host"))),
                failures=tuple(failures),
            )
        )

    return TlsRptReport(
        organization_name=_str(obj.get("organization-name")) or "unknown",
        report_id=_str(obj.get("report-id")),
        start_datetime=start,
        end_datetime=end,
        policies=tuple(policies),
        source_file=source_file,
        warnings=tuple(dict.fromkeys(warnings)),
    )


def parse_iso_date(value: str) -> str:
    """Return YYYY-MM-DD (UTC) for an RFC 3339 timestamp, or empty string."""
    if not value:
        return ""
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value[:10] if len(value) >= 10 else ""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d")
