"""Dynamic rulepack synchronization, cryptographic verification, and offline cache management.

Supports crypto-agile manifest verification (required SHA-256 baseline digest, optional
extensible digests such as SHA-512 / SHA3-512, and optional PQC signature metadata such as
NIST ML-DSA / SLH-DSA). Remote fetches enforce HTTPS and block SSRF / private / loopback /
link-local / CGNAT / metadata addresses. Only declarative YAML rulepacks are permitted.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from remmap.rulepacks import (
    PACK_MANIFEST_NAMES,
    Rulepack,
    RulepackManifest,
    RulepackValidationError,
    find_pack_manifest,
    load_rulepack,
)
from remmap.yaml_rules import RuleValidationError, load_yaml_rules, validate_rule_paths

DEFAULT_RULES_MANIFEST_URL = "https://remmap.com/rules/manifest.json"
DEFAULT_SYNC_TIMEOUT = 20.0
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_PACK_ARCHIVE_BYTES = 10 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 256
MAX_EXTRACTED_BYTES = 20 * 1024 * 1024

_PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_ALLOWED_ARCHIVE_SUFFIXES = frozenset({".yaml", ".yml", ".md", ".txt", ".json"})
_ALLOWED_BASENAMES = frozenset({"license", "license.txt", "license.md", "readme", "readme.md"})
_SUPPORTED_HASH_ALGS: dict[str, tuple[Any, int]] = {
    "sha256": (hashlib.sha256, 64),
    "sha512": (hashlib.sha512, 128),
    "sha3_256": (hashlib.sha3_256, 64),
    "sha3_512": (hashlib.sha3_512, 128),
}


class RuleSyncError(RuntimeError):
    """Raised when dynamic rule sync, URL validation, or digest verification fails."""


@dataclass(frozen=True)
class SignatureMetadata:
    """Crypto-agile detached signature entry (reserved for NIST ML-DSA / SLH-DSA, etc.)."""

    alg: str
    key_id: str
    sig: str

    def to_dict(self) -> dict[str, str]:
        return {"alg": self.alg, "key_id": self.key_id, "sig": self.sig}


@dataclass(frozen=True)
class FeedPackEntry:
    """A single published rulepack entry from manifest.json."""

    name: str
    version: str
    url: str
    sha256: str
    rule_count: int = 0
    description: str = ""
    digests: dict[str, str] = field(default_factory=dict)
    signatures: tuple[SignatureMetadata, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "version": self.version,
            "url": self.url,
            "sha256": self.sha256,
            "rule_count": self.rule_count,
            "description": self.description,
        }
        if self.digests:
            out["digests"] = dict(self.digests)
        if self.signatures:
            out["signatures"] = [s.to_dict() for s in self.signatures]
        return out


@dataclass(frozen=True)
class FeedManifest:
    """Parsed dynamic rule feed manifest.json."""

    schema_version: int
    updated_at: str
    packs: tuple[FeedPackEntry, ...]


@dataclass
class SyncReport:
    """Result of remmap rules sync."""

    source_url: str
    cache_dir: str
    offline: bool = False
    fallback_used: bool = False
    synced: list[dict[str, Any]] = field(default_factory=list)
    cached: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "source_url": self.source_url,
            "cache_dir": self.cache_dir,
            "offline": self.offline,
            "fallback_used": self.fallback_used,
            "synced": list(self.synced),
            "cached": list(self.cached),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }


def get_rules_cache_dir(override: str | Path | None = None) -> Path:
    """Resolve the verified rulepack cache directory."""
    if override is not None and str(override).strip():
        return Path(override).expanduser().resolve()
    env_dir = os.environ.get("REMMAP_RULES_CACHE", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".cache" / "remmap" / "rules").resolve()


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def validate_remote_url(url: str, *, allow_local_test: bool = False) -> str:
    """Validate that a remote rulepack URL uses HTTPS and does not target private/SSRF addresses."""
    raw = (url or "").strip()
    if not raw:
        raise RuleSyncError("Remote rulepack URL must not be empty.")
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        if not (allow_local_test and scheme == "http"):
            raise RuleSyncError(f"Only HTTPS remote URLs are allowed (got {scheme or 'missing'}://): {raw}")
    if parsed.username or parsed.password:
        raise RuleSyncError("Remote rulepack URLs must not contain embedded credentials.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise RuleSyncError(f"Remote rulepack URL is missing a hostname: {raw}")

    if allow_local_test and host in ("127.0.0.1", "localhost", "::1"):
        return raw

    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise RuleSyncError(f"Blocked internal/metadata hostname in rulepack URL: {host}")

    # Direct IP literal check
    try:
        ip_lit = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_lit = None
    if ip_lit is not None:
        if _is_non_public_ip(ip_lit):
            raise RuleSyncError(f"Blocked non-public IP address in rulepack URL: {host}")
        return raw

    # DNS resolution check to prevent SSRF to private/loopback/metadata IPs
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RuleSyncError(f"Could not resolve hostname {host!r}: {exc}") from exc

    if not infos:
        raise RuleSyncError(f"Hostname {host!r} resolved to no addresses.")

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        addr_str = str(sockaddr[0])
        try:
            addr = ipaddress.ip_address(addr_str)
        except ValueError:
            continue
        if _is_non_public_ip(addr):
            raise RuleSyncError(
                f"Blocked SSRF target: hostname {host!r} resolved to non-public IP {addr}"
            )
    return raw


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate every redirect target against SSRF/HTTPS policy."""

    def __init__(self, *, allow_local_test: bool = False) -> None:
        super().__init__()
        self._allow_local_test = allow_local_test

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        validate_remote_url(newurl, allow_local_test=self._allow_local_test)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: float = DEFAULT_SYNC_TIMEOUT,
    allow_local_test: bool = False,
) -> bytes:
    safe_url = validate_remote_url(url, allow_local_test=allow_local_test)
    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_local_test=allow_local_test))
    req = urllib.request.Request(
        safe_url,
        headers={
            "User-Agent": "remmap-rules-sync/0.23.0",
            "Accept": "application/json, application/gzip, application/octet-stream, text/yaml, */*",
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuleSyncError(f"Remote payload exceeded size limit ({max_bytes} bytes): {safe_url}")
            chunks.append(chunk)
        return b"".join(chunks)


def parse_manifest(data: Any) -> FeedManifest:
    """Parse and validate a crypto-agile rulepack manifest.json payload."""
    if not isinstance(data, dict):
        raise RuleSyncError("Rulepack manifest must be a JSON object.")
    sv = data.get("schema_version")
    if not isinstance(sv, int) or sv < 1:
        raise RuleSyncError("Rulepack manifest requires integer 'schema_version' >= 1.")
    updated_at = str(data.get("updated_at") or "").strip()
    if not updated_at:
        raise RuleSyncError("Rulepack manifest requires 'updated_at'.")
    raw_packs = data.get("packs")
    if not isinstance(raw_packs, list):
        raise RuleSyncError("Rulepack manifest requires a 'packs' list.")

    packs: list[FeedPackEntry] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(raw_packs):
        if not isinstance(item, dict):
            raise RuleSyncError(f"Manifest packs[{idx}] must be an object.")
        name = str(item.get("name") or "").strip()
        if not name or not _PACK_NAME_RE.match(name):
            raise RuleSyncError(f"Manifest packs[{idx}] has invalid pack name: {name!r}")
        if name in seen_names:
            raise RuleSyncError(f"Manifest contains duplicate pack name: {name!r}")
        seen_names.add(name)

        version = str(item.get("version") or "").strip()
        if not version or "/" in version or "\\" in version or ".." in version:
            raise RuleSyncError(f"Manifest pack {name!r} has invalid version: {version!r}")

        url = str(item.get("url") or "").strip()
        if not url:
            raise RuleSyncError(f"Manifest pack {name!r} is missing 'url'.")

        sha256 = str(item.get("sha256") or "").strip().lower()
        if len(sha256) != 64 or not _HEX_RE.match(sha256):
            raise RuleSyncError(f"Manifest pack {name!r} requires a valid 64-char hex 'sha256'.")

        digests: dict[str, str] = {}
        raw_digests = item.get("digests")
        if raw_digests is not None:
            if not isinstance(raw_digests, dict):
                raise RuleSyncError(f"Manifest pack {name!r} 'digests' must be an object.")
            for alg, val in raw_digests.items():
                alg_key = str(alg).strip().lower()
                hex_val = str(val).strip().lower()
                if not alg_key or not hex_val or not _HEX_RE.match(hex_val):
                    raise RuleSyncError(f"Manifest pack {name!r} has invalid digest entry {alg!r}.")
                if alg_key == "sha256" and hex_val != sha256:
                    raise RuleSyncError(
                        f"Manifest pack {name!r} digests.sha256 does not match top-level sha256."
                    )
                digests[alg_key] = hex_val

        signatures: list[SignatureMetadata] = []
        raw_sigs = item.get("signatures")
        if raw_sigs is not None:
            if not isinstance(raw_sigs, list):
                raise RuleSyncError(f"Manifest pack {name!r} 'signatures' must be a list.")
            for s_idx, sig_obj in enumerate(raw_sigs):
                if not isinstance(sig_obj, dict):
                    raise RuleSyncError(f"Manifest pack {name!r} signatures[{s_idx}] must be an object.")
                alg = str(sig_obj.get("alg") or "").strip()
                key_id = str(sig_obj.get("key_id") or "").strip()
                sig = str(sig_obj.get("sig") or "").strip()
                if not alg or not key_id or not sig:
                    raise RuleSyncError(
                        f"Manifest pack {name!r} signatures[{s_idx}] requires alg, key_id, and sig."
                    )
                signatures.append(SignatureMetadata(alg=alg, key_id=key_id, sig=sig))

        raw_rc = item.get("rule_count", 0)
        rule_count = int(raw_rc) if isinstance(raw_rc, int) and raw_rc >= 0 else 0
        description = str(item.get("description") or "").strip()
        packs.append(
            FeedPackEntry(
                name=name,
                version=version,
                url=url,
                sha256=sha256,
                rule_count=rule_count,
                description=description,
                digests=digests,
                signatures=tuple(signatures),
            )
        )

    return FeedManifest(schema_version=sv, updated_at=updated_at, packs=tuple(packs))


def verify_digests(
    payload: bytes,
    expected_sha256: str,
    digests: dict[str, str] | None = None,
) -> dict[str, str]:
    """Verify required SHA-256 and any supported optional digests (SHA-512, SHA3-512, etc.)."""
    exp = expected_sha256.strip().lower()
    if len(exp) != 64 or not _HEX_RE.match(exp):
        raise RuleSyncError(f"Invalid expected sha256 digest: {expected_sha256!r}")

    actual_sha256 = hashlib.sha256(payload).hexdigest()
    if actual_sha256 != exp:
        raise RuleSyncError(
            f"SHA-256 checksum mismatch: expected {exp}, got {actual_sha256}"
        )

    verified: dict[str, str] = {"sha256": actual_sha256}
    if digests:
        for alg, expected_hex in digests.items():
            alg_l = alg.strip().lower()
            exp_l = expected_hex.strip().lower()
            if alg_l in _SUPPORTED_HASH_ALGS:
                hasher_cls, exp_len = _SUPPORTED_HASH_ALGS[alg_l]
                if len(exp_l) != exp_len or not _HEX_RE.match(exp_l):
                    raise RuleSyncError(f"Invalid expected {alg_l} digest length/format.")
                actual_hex = hasher_cls(payload).hexdigest()
                if actual_hex != exp_l:
                    raise RuleSyncError(
                        f"{alg_l.upper()} checksum mismatch: expected {exp_l}, got {actual_hex}"
                    )
                verified[alg_l] = actual_hex
            else:
                # Preserve unknown future digest algorithms for crypto-agility without failing
                verified[alg_l] = exp_l
    return verified


def _validate_archive_member_path(member_name: str) -> Path:
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise RuleSyncError(f"Rejected absolute path in rulepack archive: {member_name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise RuleSyncError(f"Rejected path traversal in rulepack archive: {member_name!r}")
    rel = Path(*parts)
    suffix = rel.suffix.lower()
    base_l = rel.name.lower()
    if suffix not in _ALLOWED_ARCHIVE_SUFFIXES and base_l not in _ALLOWED_BASENAMES:
        raise RuleSyncError(
            f"Rejected non-declarative or executable file in rulepack archive: {member_name!r}"
        )
    return rel


def _extract_safe_archive_or_yaml(
    payload: bytes,
    stage_dir: Path,
    *,
    pack_name: str,
    version: str,
    url: str,
) -> None:
    """Safely materialize a YAML rule file or .tar.gz/.zip pack into stage_dir."""
    url_path = urllib.parse.urlparse(url).path.lower()
    is_gzip_tar = url_path.endswith((".tar.gz", ".tgz")) or payload[:2] == b"\x1f\x8b"
    is_zip = url_path.endswith(".zip") or payload[:4] == b"PK\x03\x04"

    if is_gzip_tar:
        try:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
                members = tf.getmembers()
                if len(members) > MAX_ARCHIVE_MEMBERS:
                    raise RuleSyncError(f"Archive contains too many entries ({len(members)}).")
                total_bytes = 0
                for member in members:
                    if member.isdir():
                        continue
                    if member.issym() or member.islnk() or not member.isfile():
                        raise RuleSyncError(
                            f"Rejected symlink, hardlink, or special file in archive: {member.name!r}"
                        )
                    rel = _validate_archive_member_path(member.name)
                    if member.size < 0 or total_bytes + member.size > MAX_EXTRACTED_BYTES:
                        raise RuleSyncError("Archive extracted size exceeds safety limit.")
                    total_bytes += member.size
                    dest = (stage_dir / rel).resolve()
                    try:
                        dest.relative_to(stage_dir.resolve())
                    except ValueError as exc:
                        raise RuleSyncError(f"Archive member escapes staging dir: {member.name!r}") from exc
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    dest.write_bytes(extracted.read())
        except tarfile.TarError as exc:
            raise RuleSyncError(f"Invalid tar.gz rulepack archive: {exc}") from exc
    elif is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_MEMBERS:
                    raise RuleSyncError(f"Zip archive contains too many entries ({len(infos)}).")
                total_bytes = 0
                for info in infos:
                    if info.is_dir():
                        continue
                    # Reject Unix symlinks stored in zip external_attr (0o120000)
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        raise RuleSyncError(f"Rejected symlink in zip archive: {info.filename!r}")
                    rel = _validate_archive_member_path(info.filename)
                    if info.file_size < 0 or total_bytes + info.file_size > MAX_EXTRACTED_BYTES:
                        raise RuleSyncError("Zip extracted size exceeds safety limit.")
                    total_bytes += info.file_size
                    dest = (stage_dir / rel).resolve()
                    try:
                        dest.relative_to(stage_dir.resolve())
                    except ValueError as exc:
                        raise RuleSyncError(f"Zip member escapes staging dir: {info.filename!r}") from exc
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info))
        except zipfile.BadZipFile as exc:
            raise RuleSyncError(f"Invalid zip rulepack archive: {exc}") from exc
    else:
        # Single declarative YAML rule file
        if b"\x00" in payload[:4096]:
            raise RuleSyncError("Rejected binary payload; expected declarative YAML or tar.gz/zip pack.")
        rules_dir = stage_dir / "rules"
        rules_dir.mkdir(parents=True, exist_ok=True)
        (rules_dir / f"{pack_name}.yaml").write_bytes(payload)
        manifest_text = (
            f"name: {pack_name}\n"
            f"version: {version}\n"
            f"description: Synced rulepack {pack_name}\n"
            f"rules:\n"
            f"  - rules/*.yaml\n"
        )
        (stage_dir / "remmap-pack.yaml").write_text(manifest_text, encoding="utf-8")

    # If archive extracted into a single top-level directory containing remmap-pack.yaml, flatten cleanly
    if find_pack_manifest(stage_dir) is None:
        children = [c for c in stage_dir.iterdir() if c.is_dir()]
        if len(children) == 1 and find_pack_manifest(children[0]) is not None:
            inner = children[0]
            for item in list(inner.iterdir()):
                shutil.move(str(item), str(stage_dir / item.name))
            inner.rmdir()

    # If archive contained YAML rule files without a remmap-pack.yaml, synthesize a clean manifest
    if find_pack_manifest(stage_dir) is None:
        yaml_files = sorted(
            f for f in stage_dir.rglob("*") if f.is_file() and f.suffix.lower() in (".yaml", ".yml")
        )
        if not yaml_files:
            raise RuleSyncError("Rulepack archive contains no YAML rule files.")
        rels = [f.relative_to(stage_dir).as_posix() for f in yaml_files]
        lines = [f"name: {pack_name}", f"version: {version}", "rules:"]
        lines.extend(f"  - {r}" for r in rels)
        (stage_dir / "remmap-pack.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _load_cache_index(cache_dir: Path) -> dict[str, Any]:
    idx_path = cache_dir / "index.json"
    if not idx_path.is_file():
        return {"schema_version": 1, "updated_at": "", "packs": {}}
    try:
        data = json.loads(idx_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("packs"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"schema_version": 1, "updated_at": "", "packs": {}}


def _write_cache_index_atomic(cache_dir: Path, index: dict[str, Any]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    idx_path = cache_dir / "index.json"
    tmp_path = cache_dir / f".index.json.{os.getpid()}.tmp"
    tmp_path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, idx_path)


def _install_verified_pack_atomic(
    *,
    payload: bytes,
    pack_name: str,
    version: str,
    url: str,
    expected_sha256: str,
    digests: dict[str, str] | None,
    signatures: tuple[SignatureMetadata, ...],
    description: str,
    cache_dir: Path,
) -> dict[str, Any]:
    verified_digests = verify_digests(payload, expected_sha256, digests)
    cache_dir.mkdir(parents=True, exist_ok=True)
    pack_parent = cache_dir / pack_name
    pack_parent.mkdir(parents=True, exist_ok=True)
    final_dir = pack_parent / version

    stage_dir = Path(tempfile.mkdtemp(prefix=f".stage-{pack_name}-", dir=str(pack_parent)))
    try:
        _extract_safe_archive_or_yaml(
            payload, stage_dir, pack_name=pack_name, version=version, url=url
        )
        # Validate declarative rules & manifest BEFORE atomic activation
        try:
            loaded = load_rulepack(stage_dir, source_kind="cached", source_ref=pack_name)
        except (RulepackValidationError, RuleValidationError) as exc:
            raise RuleSyncError(f"Rulepack {pack_name!r} failed validation: {exc}") from exc

        # Atomic swap into <cache_dir>/<pack_name>/<version>
        backup_dir: Path | None = None
        if final_dir.exists():
            backup_dir = pack_parent / f".old-{version}-{os.getpid()}"
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            os.replace(final_dir, backup_dir)
        try:
            os.replace(stage_dir, final_dir)
        except OSError:
            if backup_dir is not None and backup_dir.exists():
                os.replace(backup_dir, final_dir)
            raise
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
    except Exception:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    entry_meta: dict[str, Any] = {
        "name": pack_name,
        "version": version,
        "url": url,
        "sha256": verified_digests["sha256"],
        "digests": verified_digests,
        "rule_count": len(loaded.rules),
        "description": description or loaded.manifest.description,
        "path": str(final_dir),
        "synced_at": datetime.now(timezone.utc).isoformat(),
    }
    if signatures:
        entry_meta["signatures"] = [s.to_dict() for s in signatures]

    index = _load_cache_index(cache_dir)
    index["updated_at"] = datetime.now(timezone.utc).isoformat()
    index.setdefault("packs", {})[pack_name] = entry_meta
    _write_cache_index_atomic(cache_dir, index)
    return entry_meta


def list_cached_packs(cache_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Return verified rulepacks currently indexed in the local cache."""
    cdir = get_rules_cache_dir(cache_dir)
    index = _load_cache_index(cdir)
    out: list[dict[str, Any]] = []
    for name in sorted(index.get("packs", {})):
        meta = index["packs"][name]
        if not isinstance(meta, dict):
            continue
        p = Path(str(meta.get("path") or ""))
        if p.is_dir() and find_pack_manifest(p) is not None:
            out.append(dict(meta))
    return out


def sync_rulepacks(
    *,
    source_url: str = DEFAULT_RULES_MANIFEST_URL,
    cache_dir: str | Path | None = None,
    offline: bool = False,
    allow_local_test: bool = False,
    timeout: float = DEFAULT_SYNC_TIMEOUT,
) -> SyncReport:
    """Sync verified rulepacks from a manifest URL, with offline and network-failure fallback."""
    cdir = get_rules_cache_dir(cache_dir)
    report = SyncReport(source_url=source_url, cache_dir=str(cdir), offline=offline)

    if offline:
        report.cached = list_cached_packs(cdir)
        report.warnings.append(
            f"Offline mode enabled; using {len(report.cached)} cached verified rulepack(s)."
        )
        return report

    try:
        raw_manifest = _fetch_bytes(
            source_url,
            max_bytes=MAX_MANIFEST_BYTES,
            timeout=timeout,
            allow_local_test=allow_local_test,
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        cached = list_cached_packs(cdir)
        report.cached = cached
        report.fallback_used = True
        report.warnings.append(
            f"Network unavailable ({exc}); falling back to {len(cached)} cached verified rulepack(s)."
        )
        return report
    except RuleSyncError as exc:
        report.errors.append(str(exc))
        return report

    try:
        manifest_json = json.loads(raw_manifest.decode("utf-8"))
        manifest = parse_manifest(manifest_json)
    except (UnicodeDecodeError, json.JSONDecodeError, RuleSyncError) as exc:
        report.errors.append(f"Invalid manifest from {source_url}: {exc}")
        return report

    for entry in manifest.packs:
        try:
            payload = _fetch_bytes(
                entry.url,
                max_bytes=MAX_PACK_ARCHIVE_BYTES,
                timeout=timeout,
                allow_local_test=allow_local_test,
            )
            meta = _install_verified_pack_atomic(
                payload=payload,
                pack_name=entry.name,
                version=entry.version,
                url=entry.url,
                expected_sha256=entry.sha256,
                digests=entry.digests,
                signatures=entry.signatures,
                description=entry.description,
                cache_dir=cdir,
            )
            report.synced.append(meta)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            report.warnings.append(f"Pack {entry.name!r} download failed ({exc}); keeping cached copy if present.")
            report.fallback_used = True
        except RuleSyncError as exc:
            report.errors.append(f"Pack {entry.name!r}: {exc}")

    report.cached = list_cached_packs(cdir)
    return report


def pull_rulepack(
    target: str,
    *,
    sha256: str | None = None,
    source_url: str = DEFAULT_RULES_MANIFEST_URL,
    cache_dir: str | Path | None = None,
    offline: bool = False,
    allow_local_test: bool = False,
    timeout: float = DEFAULT_SYNC_TIMEOUT,
) -> dict[str, Any]:
    """Pull a single named pack from a manifest or a direct HTTPS pack URL with SHA-256 verification."""
    cdir = get_rules_cache_dir(cache_dir)
    ref = (target or "").strip()
    if not ref:
        raise RuleSyncError("Specify a pack name or HTTPS pack URL to pull.")

    if offline:
        cached = {p["name"]: p for p in list_cached_packs(cdir)}
        if ref in cached:
            return {"status": "cached_offline", "pack": cached[ref]}
        raise RuleSyncError(f"Offline mode enabled and pack {ref!r} is not in local cache ({cdir}).")

    is_url = "://" in ref
    if is_url:
        if not sha256 or not sha256.strip():
            raise RuleSyncError("Direct URL pulls require --sha256 <hex> for integrity verification.")
        validate_remote_url(ref, allow_local_test=allow_local_test)
        payload = _fetch_bytes(
            ref, max_bytes=MAX_PACK_ARCHIVE_BYTES, timeout=timeout, allow_local_test=allow_local_test
        )
        raw_stem = Path(urllib.parse.urlparse(ref).path).name
        for suf in (".tar.gz", ".tgz", ".zip", ".yaml", ".yml"):
            if raw_stem.lower().endswith(suf):
                raw_stem = raw_stem[: -len(suf)]
                break
        pack_name = re.sub(r"[^a-z0-9._-]+", "-", raw_stem.lower()).strip("-._") or "pulled-pack"
        if not pack_name[0].isalnum():
            pack_name = f"pack-{pack_name}"
        meta = _install_verified_pack_atomic(
            payload=payload,
            pack_name=pack_name,
            version="1.0.0",
            url=ref,
            expected_sha256=sha256,
            digests=None,
            signatures=(),
            description=f"Pulled from {ref}",
            cache_dir=cdir,
        )
        return {"status": "pulled", "pack": meta}

    # Named pack lookup from manifest
    raw_manifest = _fetch_bytes(
        source_url, max_bytes=MAX_MANIFEST_BYTES, timeout=timeout, allow_local_test=allow_local_test
    )
    try:
        manifest = parse_manifest(json.loads(raw_manifest.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuleSyncError(f"Invalid manifest JSON from {source_url}: {exc}") from exc

    entry = next((p for p in manifest.packs if p.name == ref), None)
    if entry is None:
        raise RuleSyncError(f"Pack {ref!r} not found in manifest {source_url}.")
    if sha256 and sha256.strip().lower() != entry.sha256:
        raise RuleSyncError(
            f"Provided --sha256 ({sha256.strip().lower()}) does not match manifest sha256 ({entry.sha256}) for {ref!r}."
        )
    payload = _fetch_bytes(
        entry.url, max_bytes=MAX_PACK_ARCHIVE_BYTES, timeout=timeout, allow_local_test=allow_local_test
    )
    meta = _install_verified_pack_atomic(
        payload=payload,
        pack_name=entry.name,
        version=entry.version,
        url=entry.url,
        expected_sha256=entry.sha256,
        digests=entry.digests,
        signatures=entry.signatures,
        description=entry.description,
        cache_dir=cdir,
    )
    return {"status": "pulled", "pack": meta}


def resolve_rulepack_ref(
    ref: str,
    *,
    base_dir: Path | None = None,
    cache_dir: str | Path | None = None,
) -> Rulepack:
    """Resolve a rulepack reference (local path or cached synced pack name) into a loaded Rulepack."""
    raw = (ref or "").strip()
    if not raw:
        raise RulepackValidationError(["Empty rulepack reference"])

    # 1. Local path (absolute or relative to base_dir / cwd)
    candidates: list[Path] = []
    p = Path(raw).expanduser()
    if p.is_absolute():
        candidates.append(p)
    else:
        if base_dir is not None:
            candidates.append((base_dir / p).resolve())
        candidates.append(p.resolve())

    for cand in candidates:
        if cand.exists():
            if find_pack_manifest(cand) is not None:
                return load_rulepack(cand, source_kind="local", source_ref=raw)
            raise RulepackValidationError([f"{cand}: remmap-pack.yaml not found in rulepack path"])

    # 2. Cached synced pack by name (or name@version)
    cdir = get_rules_cache_dir(cache_dir)
    if "@" in raw:
        pname, pver = raw.split("@", 1)
        ver_dir = cdir / pname / pver
        if ver_dir.is_dir() and find_pack_manifest(ver_dir) is not None:
            return load_rulepack(ver_dir, source_kind="cached", source_ref=raw)

    index = _load_cache_index(cdir)
    meta = index.get("packs", {}).get(raw)
    if isinstance(meta, dict):
        cached_path = Path(str(meta.get("path") or ""))
        if cached_path.is_dir() and find_pack_manifest(cached_path) is not None:
            return load_rulepack(cached_path, source_kind="cached", source_ref=raw)

    raise FileNotFoundError(
        f"Rulepack not found locally or in synced cache ({cdir}): {ref!r}. "
        f"Run 'remmap rules pull {ref}' or pass a local pack directory."
    )


def list_all_rulepacks(
    *,
    cache_dir: str | Path | None = None,
    target_root: str | Path = ".",
    config_path: str | None = None,
    include_plugins: bool = False,
) -> dict[str, Any]:
    """List bundled security packs, cached synced rulepacks, local configured packs, and optional plugins."""
    from remmap.packs import list_packs as list_bundled_packs
    from remmap.policy import load_policy

    bundled = list_bundled_packs().get("packs", [])
    cached = list_cached_packs(cache_dir)

    local_packs: list[dict[str, Any]] = []
    try:
        policy = load_policy(str(target_root), config_path=config_path)
        base_dir = Path(policy.config_source).parent if policy.config_source else Path(target_root).resolve()
        for ref in policy.rulepacks:
            try:
                rp = resolve_rulepack_ref(ref, base_dir=base_dir, cache_dir=cache_dir)
                local_packs.append(
                    {
                        "name": rp.name,
                        "version": rp.version,
                        "rule_count": len(rp.rules),
                        "source_kind": rp.source_kind,
                        "ref": ref,
                        "description": rp.manifest.description,
                        "status": "ready",
                    }
                )
            except (FileNotFoundError, RulepackValidationError) as exc:
                local_packs.append(
                    {
                        "name": ref,
                        "version": "",
                        "rule_count": 0,
                        "source_kind": "configured",
                        "ref": ref,
                        "description": "",
                        "status": f"error: {exc}",
                    }
                )
    except (OSError, ValueError):
        pass

    result: dict[str, Any] = {
        "cache_dir": str(get_rules_cache_dir(cache_dir)),
        "bundled": bundled,
        "cached": cached,
        "configured": local_packs,
    }
    if include_plugins:
        from remmap.plugins import discover_plugins

        result["plugins"] = [p.to_dict() for p in discover_plugins()]
    return result
