import json
import ssl
from unittest import mock

import pytest

from remmap import site_deep
from remmap.scanners._k8s_iac_audit.kustomize_auditor import is_kustomize_file
from remmap.scanners._telemetry_lint.scrub import scrub_text
from remmap.scanners._tls_audit import live
from remmap.watch_logs import scrub_obj, scrub_secrets

SYNTHETIC = "SyntheticCredentialValue123"


@pytest.mark.parametrize("field", ["password", "api_key", "accessToken", "client_secret", "DEMO_API_KEY"])
def test_structured_credentials_are_redacted(field):
    data = {"nested": [{field: SYNTHETIC}], "token_count": 3, "enabled": True}
    assert SYNTHETIC not in json.dumps(scrub_obj(data))
    assert scrub_obj(data)["token_count"] == 3
    assert SYNTHETIC not in scrub_secrets("mcp " + json.dumps(data))
    for normalize in ("none", "ocsf", "ecs"):
        out, stats = scrub_text(json.dumps(data), normalize=normalize)
        assert SYNTHETIC not in out
        assert stats["secrets_redacted"] == 1
    unparsed, _ = scrub_text(json.dumps(data) + " trailing text")
    assert SYNTHETIC not in unparsed


def test_redaction_preserves_nonsecret_and_reference_values():
    data = {"password": "", "secret": "[REDACTED]", "token": "${DEMO_TOKEN}", "max_tokens": 100, "message": "ordinary message"}
    assert scrub_obj(data) == data
    out, stats = scrub_text(json.dumps(data))
    assert json.loads(out) == data
    assert stats["secrets_redacted"] == 0
    assert scrub_secrets("mcp token=123") == "mcp token=123"


def test_kustomize_api_group_requires_exact_match():
    assert is_kustomize_file({"apiVersion": "kustomize.config.k8s.io/v1beta1"}, "custom.yaml")
    assert is_kustomize_file({"apiVersion": "kustomize.config.k8s.io/v1alpha1"}, "custom.yaml")
    assert not is_kustomize_file({"apiVersion": "example.com/kustomize.config.k8s.io/v1"}, "custom.yaml")
    assert not is_kustomize_file({"apiVersion": "kustomize.config.k8s.io.example.com/v1"}, "custom.yaml")


def test_tls_connections_require_modern_protocols():
    contexts = []

    def capture(self, sock, **kwargs):
        contexts.append(self)
        if len(contexts) == 2:
            error = ssl.SSLCertVerificationError("synthetic certificate error")
            error.verify_code = 18
            error.verify_message = "synthetic certificate error"
            raise error
        raise ssl.SSLError("stop after capturing context")

    with mock.patch("socket.create_connection"), mock.patch.object(ssl.SSLContext, "wrap_socket", capture):
        with pytest.raises(ssl.SSLError):
            site_deep._default_tls_inspect("example.com")
        live._default_ssl_handshake("192.0.2.1", 443, "example.com", 1)

    assert len(contexts) == 3
    assert all(ctx.minimum_version == ssl.TLSVersion.TLSv1_2 for ctx in contexts)
