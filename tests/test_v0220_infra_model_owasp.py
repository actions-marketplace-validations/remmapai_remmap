"""v0.22.0 tests: Network/Routing (Cisco IOS/NX-OS, Junos, FRR, BIRD), ML Supply Chain, and OWASP Agentic / EU AI Act Compliance."""

from __future__ import annotations

import json
import pickle
import struct
from pathlib import Path

import pytest

from remmap.cli import main as cli_main
from remmap.compliance import build_compliance_report, format_compliance
from remmap.modules import MODULES, resolve_modules
from remmap.rules import RULES
from remmap.rules_v022 import EU_AI_ACT_ARTICLES, OWASP_AGENTIC_TOP10
from remmap.scanners.auto import scan_auto
from remmap.scanners.bgp import scan_bgp
from remmap.scanners.model import is_model_file, scan_model
from remmap.scanners.network import scan_network


# ---------------------------------------------------------------------------
# 1. Foundational Network & Routing Config Scanner (Cisco IOS/NX-OS, Junos, FRR, BIRD)
# ---------------------------------------------------------------------------


def test_nxos_hierarchical_bgp_neighbor_blocks_vulnerable_and_hardened(tmp_path: Path) -> None:
    vuln = tmp_path / "nxos-vuln.cfg"
    vuln.write_text(
        "hostname nxos-edge-1\n"
        "feature bgp\n"
        "router bgp 65010\n"
        "  neighbor 198.51.100.2\n"
        "    remote-as 65020\n"
        "    address-family ipv4 unicast\n"
        "      soft-reconfiguration inbound\n",
        encoding="utf-8",
    )
    res = scan_bgp(vuln)
    ids = {f.rule_id for f in res.findings}
    assert {"BGP001", "BGP002", "BGP003", "BGP005", "BGP008", "BGP016", "BGP025"}.issubset(ids)

    hardened = tmp_path / "nxos-hardened.cfg"
    hardened.write_text(
        "hostname nxos-edge-2\n"
        "rpki\n"
        " rpki cache 198.51.100.50 323 ssh preference 1\n"
        "exit\n"
        "router bgp 64510\n"
        "  log-neighbor-changes\n"
        "  bgp graceful-shutdown\n"
        "  bgpsec enable\n"
        "  neighbor 198.51.100.2\n"
        "    remote-as 64520\n"
        "    local-role provider\n"
        "    password 3 abcdef0123456789abcdef\n"
        "    ttl-security hops 1\n"
        "    bfd\n"
        "    address-family ipv4 unicast\n"
        "      maximum-prefix 5000\n"
        "      prefix-list PL-IN in\n"
        "      prefix-list PL-OUT out\n"
        "route-map RM-RPKI deny 10\n"
        "  match rpki invalid\n",
        encoding="utf-8",
    )
    h_res = scan_bgp(hardened)
    h_ids = {f.rule_id for f in h_res.findings}
    assert {"BGP001", "BGP002", "BGP003", "BGP005", "BGP008", "BGP016", "BGP025"}.isdisjoint(h_ids)


def test_cisco_ios_no_password_encryption_telnet_http_snmp_ospf(tmp_path: Path) -> None:
    cfg = tmp_path / "ios-core.cfg"
    cfg.write_text(
        "hostname ios-core-1\n"
        "no service password-encryption\n"
        "enable password 7 0822455D0A16\n"
        "ip http server\n"
        "snmp-server community public RO\n"
        "snmp-server community private RW\n"
        "router ospf 1\n"
        " network 192.0.2.0 0.0.0.255 area 0\n"
        "line vty 0 4\n"
        " transport input telnet ssh\n",
        encoding="utf-8",
    )
    res = scan_network(cfg)
    ids = {f.rule_id for f in res.findings}
    assert {"NET001", "NET002", "NET003", "NET009", "NET010"}.issubset(ids)
    assert any("no service password-encryption" in f.message for f in res.findings)


def test_bird_conf_ospf_and_bgp_auditing(tmp_path: Path) -> None:
    bad_bird = tmp_path / "bird.conf"
    bad_bird.write_text(
        "router id 198.51.100.1;\n"
        "protocol ospf v2 core_ospf {\n"
        "  area 0.0.0.0 {\n"
        "    interface \"eth0\" {\n"
        "      authentication simple;\n"
        "      password \"ospfpass\";\n"
        "    };\n"
        "  };\n"
        "}\n"
        "protocol bgp transit_a {\n"
        "  local 198.51.100.1 as 64500;\n"
        "  neighbor 198.51.100.2 as 64501;\n"
        "  import all;\n"
        "  export all;\n"
        "}\n",
        encoding="utf-8",
    )
    net_res = scan_network(bad_bird)
    net_ids = {f.rule_id for f in net_res.findings}
    assert {"NET003", "NET006", "NET007", "NET008", "NET012"}.issubset(net_ids)

    bgp_res = scan_bgp(bad_bird)
    bgp_ids = {f.rule_id for f in bgp_res.findings}
    assert {"BGP001", "BGP002", "BGP003", "BGP005", "BGP008", "BGP025"}.issubset(bgp_ids)

    # Unauthenticated OSPF area (no authentication directive at all)
    noauth_bird = tmp_path / "bird6.conf"
    noauth_bird.write_text(
        "log syslog all;\n"
        "router id 198.51.100.1;\n"
        "protocol ospf v2 area0 {\n"
        "  area 0.0.0.0 {\n"
        "    interface \"eth0\";\n"
        "  };\n"
        "}\n",
        encoding="utf-8",
    )
    noauth_res = scan_network(noauth_bird)
    assert "NET010" in {f.rule_id for f in noauth_res.findings}

    # Hardened BIRD config with cryptographic OSPF + RPKI + ASPA + password + filters
    good_bird = tmp_path / "good-bird.conf"
    good_bird.write_text(
        "log syslog all;\n"
        "router id 198.51.100.1;\n"
        "protocol rpki roa_validator {\n"
        "  transport ssh;\n"
        "}\n"
        "protocol ospf v2 core_ospf {\n"
        "  area 0.0.0.0 {\n"
        "    interface \"eth0\" {\n"
        "      authentication cryptographic;\n"
        "      password \"S3cure-Long-OSPF-Key-2026\";\n"
        "    };\n"
        "  };\n"
        "}\n"
        "filter ebgp_in {\n"
        "  if roa_check(r4, net, bgp_path.last) == ROA_INVALID then reject;\n"
        "  # aspa check enabled\n"
        "  if (65535, 0) ~ bgp_community then bgp_local_pref = 0;\n"
        "  accept;\n"
        "}\n"
        "protocol bgp transit_a {\n"
        "  local 198.51.100.1 as 64500;\n"
        "  neighbor 198.51.100.2 as 64501;\n"
        "  local role customer;\n"
        "  password \"VeryStrongBgpSessionKey2026!\";\n"
        "  ttl security on;\n"
        "  bfd on;\n"
        "  import limit 5000 action block;\n"
        "  import filter ebgp_in;\n"
        "  export filter ebgp_out;\n"
        "}\n",
        encoding="utf-8",
    )
    good_bgp_ids = {f.rule_id for f in scan_bgp(good_bird).findings}
    assert {"BGP001", "BGP002", "BGP005", "BGP006", "BGP008", "BGP025"}.isdisjoint(good_bgp_ids)
    good_net_ids = {f.rule_id for f in scan_network(good_bird).findings}
    assert {"NET006", "NET007", "NET008", "NET010", "NET012"}.isdisjoint(good_net_ids)


def test_frr_and_junos_routing_audit(tmp_path: Path) -> None:
    frr = tmp_path / "frr.conf"
    frr.write_text(
        "frr version 9.1\n"
        "hostname frr-r1\n"
        "router ospf\n"
        " network 198.51.100.0/24 area 0\n"
        "router bgp 65100\n"
        " neighbor 198.51.100.9 remote-as 65200\n",
        encoding="utf-8",
    )
    assert {"BGP001", "BGP005", "BGP008", "BGP025"}.issubset({f.rule_id for f in scan_bgp(frr).findings})
    assert "NET010" in {f.rule_id for f in scan_network(frr).findings}

    junos = tmp_path / "edge.junos"
    junos.write_text(
        "set protocols bgp group transit type external\n"
        "set protocols bgp group transit peer-as 64511\n",
        encoding="utf-8",
    )
    junos_ids = {f.rule_id for f in scan_bgp(junos).findings}
    assert {"BGP001", "BGP002", "BGP005", "BGP008", "BGP025"}.issubset(junos_ids)


# ---------------------------------------------------------------------------
# 2. ML Model Supply-Chain Scanner (Pickle, SafeTensors, GGUF, Python AST)
# ---------------------------------------------------------------------------


def test_pickle_static_opcode_inspection_safe_vs_malicious(tmp_path: Path) -> None:
    # Safe dict pickle (never executed, only MDL001 format warning, no MDL002/MDL011)
    safe_pkl = tmp_path / "safe_weights.pkl"
    safe_pkl.write_bytes(pickle.dumps({"weights": [1.0, 2.0, 3.0]}, protocol=4))
    safe_ids = {f.rule_id for f in scan_model(safe_pkl).findings}
    assert "MDL001" in safe_ids
    assert "MDL002" not in safe_ids
    assert "MDL011" not in safe_ids

    # Synthetic malicious pickle stream using raw opcodes (STACK_GLOBAL subprocess.Popen + REDUCE)
    # Constructed purely as static bytes — never unpickled!
    evil_bytes = (
        b"\x80\x04"  # PROTO 4
        b"\x8c\x0asubprocess"  # SHORT_BINUNICODE 'subprocess'
        b"\x8c\x05Popen"  # SHORT_BINUNICODE 'Popen'
        b"\x93"  # STACK_GLOBAL
        b"\x8c\x02id"  # SHORT_BINUNICODE 'id'
        b"\x85"  # TUPLE1
        b"R"  # REDUCE
        b"."  # STOP
    )
    evil_pkl = tmp_path / "evil_checkpoint.pt"
    evil_pkl.write_bytes(evil_bytes)
    evil_ids = {f.rule_id for f in scan_model(evil_pkl).findings}
    assert "MDL002" in evil_ids


def test_safetensors_and_gguf_synthetic_headers(tmp_path: Path) -> None:
    # Valid SafeTensors file -> 0 findings
    valid_hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode("utf-8")
    valid_st = tmp_path / "clean.safetensors"
    valid_st.write_bytes(struct.pack("<Q", len(valid_hdr)) + valid_hdr + b"\x00\x00\x00\x00")
    assert scan_model(valid_st).findings == []

    # Suspicious metadata SafeTensors -> MDL005
    bad_hdr = json.dumps({
        "__metadata__": {"note": "os.system('id')"},
        "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    }).encode("utf-8")
    bad_st = tmp_path / "suspicious.safetensors"
    bad_st.write_bytes(struct.pack("<Q", len(bad_hdr)) + bad_hdr + b"\x00\x00\x00\x00")
    assert "MDL005" in {f.rule_id for f in scan_model(bad_st).findings}

    # Valid GGUF v3 header vs bad magic GGUF -> MDL006
    bad_gguf = tmp_path / "corrupt.gguf"
    bad_gguf.write_bytes(b"NOPE" + struct.pack("<I", 99) + b"\x00" * 16)
    assert "MDL006" in {f.rule_id for f in scan_model(bad_gguf).findings}


def test_python_ml_supply_chain_ast_rules_positive_and_negative(tmp_path: Path) -> None:
    bad_py = tmp_path / "load_model.py"
    bad_py.write_text(
        "import torch\n"
        "from transformers import AutoModel, AutoTokenizer\n"
        "from datasets import load_dataset\n\n"
        'm1 = AutoModel.from_pretrained("org/custom-llm", trust_remote_code=True)\n'
        't1 = AutoTokenizer.from_pretrained("meta-llama/Llama-3-8B", revision="main")\n'
        'ds = load_dataset("org/private-ds", trust_remote_code=True)\n'
        'ckpt1 = torch.load("weights.pt")\n'
        'ckpt2 = torch.load("weights.pt", weights_only=False)\n',
        encoding="utf-8",
    )
    assert is_model_file(bad_py)
    res = scan_model(bad_py)
    ids = {f.rule_id for f in res.findings}
    assert {"MDL038", "MDL039", "MDL040"} == ids

    # Auto-discovery via scan_auto picks up the Python ML loader file
    auto_res = scan_auto(tmp_path)
    assert "model" in auto_res.scanners_run
    assert {"MDL038", "MDL039", "MDL040"}.issubset({f.rule_id for f in auto_res.findings})

    # Clean / hardened Python ML loader -> 0 findings (zero false positives!)
    good_dir = tmp_path / "clean_ml"
    good_dir.mkdir()
    good_py = good_dir / "safe_loader.py"
    sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    good_py.write_text(
        "# Never use trust_remote_code=True or torch.load(f, weights_only=False)\n"
        "import torch\n"
        "from transformers import AutoModel\n\n"
        f'm_pinned = AutoModel.from_pretrained("org/model", revision="{sha}", trust_remote_code=False)\n'
        'm_local = AutoModel.from_pretrained("./local_weights")\n'
        'ckpt = torch.load("weights.pt", weights_only=True)\n',
        encoding="utf-8",
    )
    assert scan_model(good_py).findings == []

    # Non-ML Python file is ignored by is_model_file
    plain_py = good_dir / "utils.py"
    plain_py.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    assert not is_model_file(plain_py)


# ---------------------------------------------------------------------------
# 3. OWASP Agentic AI Top 10 & EU AI Act Compliance Mapping + CLI
# ---------------------------------------------------------------------------


def test_owasp_agentic_and_eu_ai_act_rule_metadata_coverage() -> None:
    assert set(OWASP_AGENTIC_TOP10.keys()) == {f"ASI{i:02d}" for i in range(1, 11)}
    assert {"Art. 9", "Art. 11", "Art. 12", "Art. 13", "Art. 14", "Art. 15"}.issubset(EU_AI_ACT_ARTICLES.keys())

    # All ML model rules (MDL001-MDL040) carry OWASP Agentic and EU AI Act metadata
    mdl_rules = [r for rid, r in RULES.items() if rid.startswith("MDL")]
    assert len(mdl_rules) == 40
    for r in mdl_rules:
        assert r.owasp_agentic, f"{r.rule_id} missing owasp_agentic"
        assert r.eu_ai_act, f"{r.rule_id} missing eu_ai_act"
        assert any(t.startswith("EU-AI-Act/") for t in r.tags)

    # New v0.22 rules are registered in the expected modules
    assert "bgp" in MODULES["network"].scanners
    assert "model" in MODULES["ai-security"].scanners
    _, net_scanners = resolve_modules(modules=["network"])
    assert {"network", "bgp", "rpki"}.issubset(net_scanners)


def test_cli_scan_compliance_flag_and_compliance_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    py_file = tmp_path / "infer.py"
    py_file.write_text(
        "import torch\n"
        "from transformers import AutoModel\n"
        'm = AutoModel.from_pretrained("org/model", trust_remote_code=True)\n'
        'w = torch.load("m.pt", weights_only=False)\n',
        encoding="utf-8",
    )

    # JSON output with --compliance
    rc = cli_main(["scan", str(tmp_path), "--format", "json", "--compliance"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert "compliance" in out
    comp = out["compliance"]
    assert "ASI04" in comp["frameworks"]["owasp_agentic"]
    assert "ASI05" in comp["frameworks"]["owasp_agentic"]
    assert any(k.startswith("Art. 15") for k in comp["frameworks"]["eu_ai_act"])
    assert comp["owasp_agentic_catalog"]["ASI04"] == "Agentic Supply Chain Vulnerabilities"

    # Text output with --compliance owasp_agentic
    rc2 = cli_main(["scan", str(tmp_path), "--compliance", "owasp_agentic"])
    assert rc2 == 0
    txt = capsys.readouterr().out
    assert "OWASP Agentic AI Top 10:" in txt
    assert "ASI04 (Agentic Supply Chain Vulnerabilities)" in txt

    # Direct remmap compliance --framework eu_ai_act
    rc3 = cli_main(["compliance", str(tmp_path), "--framework", "eu_ai_act", "--format", "json"])
    assert rc3 == 0
    eu_out = json.loads(capsys.readouterr().out)
    assert eu_out["summary"]["eu_ai_act"]["status"] == "attention_required"
    assert any(k.startswith("Art. 15") for k in eu_out["frameworks"]["eu_ai_act"])

    # Direct build_compliance_report + format_compliance check
    scan_res = scan_auto(tmp_path)
    rep = build_compliance_report(scan_res)
    rendered_text = format_compliance(rep, "text")
    assert "EU AI Act Articles:" in rendered_text
    assert all("eu_ai_act" in f.to_dict() for f in scan_res.findings)

