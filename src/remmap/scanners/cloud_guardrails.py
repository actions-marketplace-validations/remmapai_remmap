"""Static audit of cloud provider guardrail configuration (GRD004 - GRD010).

Covers Amazon Bedrock Guardrails (Terraform aws_bedrock_guardrail and
CloudFormation AWS::Bedrock::Guardrail), Google Cloud Model Armor (Terraform
google_model_armor_template / google_model_armor_floorsetting and JSON/YAML
exports using the REST field names), and Azure AI content filter policies
(Terraform azurerm_cognitive_account_rai_policy and Bicep/ARM
Microsoft.CognitiveServices/accounts/raiPolicies).

Only explicitly configured literal values are judged. Values that come from
variables, references, interpolations, conditionals, or dynamic expressions are
treated as unresolved and never reported.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from remmap.models import Finding
from remmap.rules import make_finding

CLOUD_GUARDRAIL_EXTS = {".tf", ".json", ".yaml", ".yml", ".bicep", ".template"}

_MARKERS = (
    "aws_bedrock_guardrail",
    "AWS::Bedrock::Guardrail",
    "google_model_armor_template",
    "google_model_armor_floorsetting",
    "piAndJailbreakFilterSettings",
    "pi_and_jailbreak_filter_settings",
    "azurerm_cognitive_account_rai_policy",
    "raiPolicies",
)

_BEDROCK_HARM_TYPES = {"SEXUAL", "VIOLENCE", "HATE", "INSULTS", "MISCONDUCT"}


def has_cloud_guardrail_marker(text: str) -> bool:
    return any(m in text for m in _MARKERS)


@dataclass
class _Node:
    kind: str  # "block" | "attr" | "item"
    name: str
    value: str = ""
    line: int = 1
    children: list["_Node"] = field(default_factory=list)
    raw: str = ""


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


_QUOTED_RE = re.compile(r"""^\s*(?:"([^"]*)"|'([^']*)')\s*$""")


def _literal(value: str) -> str | None:
    """Return the literal scalar text, or None when the value is unresolved."""
    v = value.strip().rstrip(",").strip()
    if not v:
        return None
    m = _QUOTED_RE.match(v)
    if m:
        inner = m.group(1) if m.group(1) is not None else m.group(2)
        if "$" in inner or "{" in inner:
            return None
        return inner
    if v in {"true", "false"}:
        return v
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_:./-]*", v):
        # Bare YAML/Bicep enum such as HIGH or INSPECT_ONLY.
        return v
    return None


def _is_false(value: str | None) -> bool:
    return value == "false"


def _eq(value: str | None, expected: str) -> bool:
    return value is not None and value.upper() == expected.upper()


def _strip_hash_comments(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        res: list[str] = []
        quote = None
        i = 0
        while i < len(line):
            c = line[i]
            if quote:
                res.append(c)
                if c == "\\" and i + 1 < len(line):
                    res.append(line[i + 1])
                    i += 2
                    continue
                if c == quote:
                    quote = None
            elif c in "\"'":
                quote = c
                res.append(c)
            elif c == "#" or line.startswith("//", i):
                break
            else:
                res.append(c)
            i += 1
        out.append("".join(res))
    return "\n".join(out)


_PAIR_RE = re.compile(r"""["']?([A-Za-z_][\w-]*)["']?\s*[:=]\s*("[^"]*"|'[^']*'|[^,}\]\s]+)""")


def _inline_pairs(node: _Node, value: str, lineno: int) -> None:
    for km in _PAIR_RE.finditer(value):
        node.children.append(_Node("attr", km.group(1), value=km.group(2), line=lineno))


_OPEN_RE = re.compile(r"^(.*?)\{\s*$")
_ATTR_RE = re.compile(r"""^\s*"?([A-Za-z_][\w-]*)"?\s*[:=]\s*(.+?)\s*$""")


def _parse_braces(text: str) -> _Node:
    """Parse HCL or Bicep into blocks, attributes, and inline object items."""
    root = _Node("block", "__root__")
    stack = [root]
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        lineno = i + 1
        if not s:
            i += 1
            continue
        j = i
        opens = s.count("[") + s.count("(")
        closes = s.count("]") + s.count(")")
        while opens > closes and j + 1 < len(lines):
            j += 1
            opens += lines[j].count("[") + lines[j].count("(")
            closes += lines[j].count("]") + lines[j].count(")")
        if j > i:
            s = " ".join(x.strip() for x in lines[i: j + 1])
        i = j + 1

        if s.startswith("}"):
            if len(stack) > 1:
                stack.pop()
            continue
        if s.startswith("{"):
            node = _Node("item", "", line=lineno, raw=s)
            stack[-1].children.append(node)
            if s.rstrip(",").endswith("}") and len(s) > 1:
                _inline_pairs(node, s, lineno)
            else:
                stack.append(node)
            continue
        mo = _OPEN_RE.match(s)
        if mo and not s.startswith("["):
            header = re.sub(r"\s*[:=]\s*$", "", mo.group(1).strip())
            parts = header.split()
            name = parts[0].strip('"') if parts else ""
            if name == "dynamic" and len(parts) > 1:
                name = parts[1].strip('"')
            node = _Node("block", name, line=lineno, raw=header)
            stack[-1].children.append(node)
            stack.append(node)
            continue
        if s[0] in "]}":
            continue
        m = _ATTR_RE.match(s)
        if m:
            value = m.group(2)
            node = _Node("attr", m.group(1), value=value, line=lineno)
            stack[-1].children.append(node)
            if value.startswith("[") or value.startswith("{"):
                groups = re.findall(r"\{[^{}]*\}", value)
                if groups:
                    for g in groups:
                        item = _Node("item", "", line=lineno, raw=g)
                        _inline_pairs(item, g, lineno)
                        node.children.append(item)
                elif value.startswith("{"):
                    _inline_pairs(node, value, lineno)
    return root


_YAML_KEY_RE = re.compile(r"""^["']?([A-Za-z_][\w./:-]*)["']?\s*:(?:\s+(.*))?$""")


def _parse_yaml(text: str) -> _Node:
    root = _Node("block", "__root__")
    stack: list[tuple[int, _Node]] = [(-1, root)]
    for idx, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = raw.rstrip()
        cut = re.search(r"\s#", line)
        if cut and line.count('"') % 2 == 0 and line.count("'") % 2 == 0:
            line = line[: cut.start()]
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if stripped.startswith("- ") or stripped == "-":
            while len(stack) > 1 and (stack[-1][0] > indent or (stack[-1][0] == indent and stack[-1][1].kind == "item")):
                stack.pop()
            item = _Node("item", "", line=idx)
            stack[-1][1].children.append(item)
            stack.append((indent, item))
            rest = stripped[1:].strip()
            if rest.startswith("{"):
                _inline_pairs(item, rest, idx)
                continue
            m = _YAML_KEY_RE.match(rest)
            if m:
                _yaml_pair(item, m, idx, stack, indent + 2)
            continue
        while len(stack) > 1 and stack[-1][0] >= indent:
            stack.pop()
        m = _YAML_KEY_RE.match(stripped)
        if m:
            _yaml_pair(stack[-1][1], m, idx, stack, indent)
    return root


def _yaml_pair(parent: _Node, m: re.Match[str], idx: int, stack: list, indent: int) -> None:
    key, value = m.group(1), (m.group(2) or "").strip()
    if value == "" or value in ("|", ">"):
        node = _Node("block", key, line=idx)
        parent.children.append(node)
        stack.append((indent, node))
        return
    node = _Node("attr", key, value=value, line=idx)
    parent.children.append(node)
    if value.startswith("{") or value.startswith("["):
        for g in re.findall(r"\{[^{}]*\}", value):
            item = _Node("item", "", line=idx, raw=g)
            _inline_pairs(item, g, idx)
            node.children.append(item)


def _from_json(obj, lines: dict[int, int], name: str = "__root__", line: int = 1) -> _Node:
    node = _Node("block", name, line=line)
    if isinstance(obj, dict):
        for k, v in obj.items():
            ln = lines.get(id(v), line)
            if isinstance(v, dict):
                node.children.append(_from_json(v, lines, str(k), ln))
            elif isinstance(v, list):
                child = _Node("block", str(k), line=ln)
                node.children.append(child)
                for el in v:
                    if isinstance(el, (dict, list)):
                        item = _from_json(el, lines, "", lines.get(id(el), ln))
                        item.kind = "item"
                        child.children.append(item)
                    else:
                        child.children.append(_Node("attr", "", value=json.dumps(el), line=ln))
            else:
                if isinstance(v, str):
                    val = json.dumps(v)
                elif v is True:
                    val = "true"
                elif v is False:
                    val = "false"
                else:
                    val = str(v)
                node.children.append(_Node("attr", str(k), value=val, line=ln))
    elif isinstance(obj, list):
        for el in obj:
            item = _from_json(el, lines, "", lines.get(id(el), line))
            item.kind = "item"
            node.children.append(item)
    return node


def _json_tree(text: str) -> _Node | None:
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None
    lines: dict[int, int] = {}
    cursor = 0

    def visit(o):
        nonlocal cursor
        if isinstance(o, dict):
            for k, v in o.items():
                pos = text.find(json.dumps(str(k)), cursor)
                if pos >= 0:
                    cursor = pos + 1
                    lines[id(v)] = text.count("\n", 0, pos) + 1
                visit(v)
        elif isinstance(o, list):
            for el in o:
                visit(el)

    visit(obj)
    return _from_json(obj, lines)


def _walk(node: _Node):
    for c in node.children:
        yield c
        yield from _walk(c)


def _attrs(node: _Node) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for c in node.children:
        if c.kind == "attr":
            out.setdefault(_norm(c.name), (c.value, c.line))
            if not c.value.startswith("["):
                for g in c.children:
                    if g.kind == "attr":
                        out.setdefault(_norm(g.name), (g.value, g.line))
        elif c.kind == "block" and c.name == "content":
            for k, v in _attrs(c).items():
                out.setdefault(k, v)
        elif c.kind == "item":
            # Terraform state / plan JSON renders nested blocks as lists of objects.
            for k, v in _attrs(c).items():
                out.setdefault(k, v)
    return out


def _child_blocks(node: _Node):
    for c in node.children:
        if c.kind == "block":
            yield c
            if c.name == "content":
                yield from (g for g in c.children if g.kind == "block")


def _blocks(node: _Node, *names: str) -> list[_Node]:
    wanted = {_norm(n) for n in names}
    found: list[_Node] = []
    for c in _child_blocks(node):
        if _norm(c.name) in wanted:
            found.append(c)
    for c in node.children:
        if c.kind == "attr" and _norm(c.name) in wanted:
            found.append(c)
    return found


def _repeated(parent: _Node, *names: str) -> list[_Node]:
    """Entries of repeated blocks or lists under parent."""
    out: list[_Node] = []
    wanted = {_norm(n) for n in names}
    candidates: list[_Node] = []
    for c in _child_blocks(parent):
        if _norm(c.name) in wanted:
            candidates.append(c)
    for c in parent.children:
        if c.kind == "attr" and _norm(c.name) in wanted:
            candidates.append(c)
    for b in candidates:
        if b.kind == "block" and any(ch.kind == "block" and ch.name == "content" for ch in b.children):
            out.extend(ch for ch in b.children if ch.kind == "block" and ch.name == "content")
            continue
        nested = [ch for ch in b.children if ch.kind in ("item", "block")]
        has_attrs = any(ch.kind == "attr" for ch in b.children)
        if nested and not has_attrs:
            out.extend(nested)
        else:
            out.append(b)
    return out


def _lit(attrs: dict[str, tuple[str, int]], *names: str) -> tuple[str | None, int]:
    for n in names:
        k = _norm(n)
        if k in attrs:
            raw, ln = attrs[k]
            return _literal(raw), ln
    return None, 0


def _audit_bedrock(res: _Node, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for policy in _blocks(res, "content_policy_config"):
        for f in _repeated(policy, "filters_config"):
            a = _attrs(f)
            ftype, _ = _lit(a, "type")
            if ftype is None:
                continue
            ftype = ftype.upper()
            ins, ins_ln = _lit(a, "input_strength")
            outs, _ = _lit(a, "output_strength")
            in_en, in_en_ln = _lit(a, "input_enabled")
            out_en, _ = _lit(a, "output_enabled")
            in_act, in_act_ln = _lit(a, "input_action")
            out_act, _ = _lit(a, "output_action")
            if ftype == "PROMPT_ATTACK":
                # Prompt attack detection evaluates prompts. output_strength NONE is
                # the usual setting for this filter and is not a weakness.
                reason = None
                ln = f.line
                if _eq(ins, "NONE"):
                    reason, ln = "input_strength is NONE", ins_ln
                elif _is_false(in_en):
                    reason, ln = "input_enabled is false", in_en_ln
                elif _eq(in_act, "NONE"):
                    reason, ln = "input_action is NONE (detect only)", in_act_ln
                if reason:
                    findings.append(make_finding(
                        "GRD004", rel,
                        f"Bedrock Guardrail prompt attack filter is configured but not enforced on prompts: {reason}.",
                        line=ln or f.line, evidence=f"PROMPT_ATTACK: {reason}",
                    ))
            elif ftype in _BEDROCK_HARM_TYPES:
                reason = None
                ln = f.line
                if _eq(ins, "NONE") and _eq(outs, "NONE"):
                    reason, ln = "input_strength and output_strength are both NONE", ins_ln
                elif _is_false(in_en) and _is_false(out_en):
                    reason, ln = "input_enabled and output_enabled are both false", in_en_ln
                elif _eq(in_act, "NONE") and _eq(out_act, "NONE"):
                    reason, ln = "input_action and output_action are both NONE (detect only)", in_act_ln
                if reason:
                    findings.append(make_finding(
                        "GRD005", rel,
                        f"Bedrock Guardrail content filter {ftype} is configured but does not act on prompts or responses: {reason}.",
                        line=ln or f.line, evidence=f"{ftype}: {reason}",
                    ))
    for policy in _blocks(res, "sensitive_information_policy_config"):
        for kind, names in (("PII entity", ("pii_entities_config",)), ("regex", ("regexes_config",))):
            for f in _repeated(policy, *names):
                a = _attrs(f)
                act, act_ln = _lit(a, "action")
                in_act, in_act_ln = _lit(a, "input_action")
                out_act, _ = _lit(a, "output_action")
                in_en, in_en_ln = _lit(a, "input_enabled")
                out_en, _ = _lit(a, "output_enabled")
                # A direction-specific action overrides the shared action when present.
                eff_in = in_act if in_act is not None else (None if "inputaction" in a else act)
                eff_out = out_act if out_act is not None else (None if "outputaction" in a else act)
                in_known = eff_in is not None or "inputenabled" in a
                out_known = eff_out is not None or "outputenabled" in a
                in_off = _eq(eff_in, "NONE") or _is_false(in_en)
                out_off = _eq(eff_out, "NONE") or _is_false(out_en)
                if in_known and out_known and in_off and out_off:
                    label, _ = _lit(a, "type", "name")
                    findings.append(make_finding(
                        "GRD006", rel,
                        f"Bedrock Guardrail sensitive information {kind} filter{' ' + label if label else ''} takes no action on input or output.",
                        line=act_ln or in_act_ln or in_en_ln or f.line, evidence=f"{kind}: no action on input or output",
                    ))
    return findings


def _audit_model_armor(res: _Node, rel: str, floor: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for fc in _blocks(res, "filter_config"):
        for pi in _repeated(fc, "pi_and_jailbreak_filter_settings"):
            a = _attrs(pi)
            enf, ln = _lit(a, "filter_enforcement")
            if _eq(enf, "DISABLED"):
                findings.append(make_finding(
                    "GRD007", rel,
                    "Model Armor prompt injection and jailbreak filter is explicitly DISABLED.",
                    line=ln, evidence="filter_enforcement = DISABLED",
                ))
    for md in _blocks(res, "template_metadata"):
        a = _attrs(md)
        et, ln = _lit(a, "enforcement_type")
        if _eq(et, "INSPECT_ONLY"):
            findings.append(make_finding(
                "GRD008", rel,
                "Model Armor template enforcement_type is INSPECT_ONLY, so filters report detections but take no action.",
                line=ln, evidence="enforcement_type = INSPECT_ONLY",
            ))
    if floor:
        a = _attrs(res)
        en, ln = _lit(a, "enable_floor_setting_enforcement")
        if _is_false(en):
            findings.append(make_finding(
                "GRD008", rel,
                "Model Armor floor setting enforcement is disabled (enable_floor_setting_enforcement = false).",
                line=ln, evidence="enable_floor_setting_enforcement = false",
            ))
        for svc in _blocks(res, "ai_platform_floor_setting", "google_mcp_server_floor_setting"):
            sa = _attrs(svc)
            io, ln = _lit(sa, "inspect_only")
            if io == "true":
                findings.append(make_finding(
                    "GRD008", rel,
                    "Model Armor floor setting runs filters in inspect-only mode, so no action is taken on requests.",
                    line=ln, evidence="inspect_only = true",
                ))
    return findings


def _audit_azure(res: _Node, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    scopes = [res] + _blocks(res, "properties")
    for scope in scopes:
        for cf in _repeated(scope, "content_filter", "contentFilters"):
            a = _attrs(cf)
            name, _ = _lit(a, "name")
            label = f" '{name}'" if name else ""
            en, en_ln = _lit(a, "filter_enabled", "enabled")
            bl, bl_ln = _lit(a, "block_enabled", "blocking")
            act, act_ln = _lit(a, "action")
            raw_act = a.get("action", ("", 0))[0].strip().strip("\"'")
            if _is_false(en):
                findings.append(make_finding(
                    "GRD009", rel,
                    f"Azure AI content filter{label} is disabled.",
                    line=en_ln, evidence="filter enabled = false",
                ))
                continue
            if _is_false(bl) or _eq(act, "ANNOTATING") or raw_act == "None":
                findings.append(make_finding(
                    "GRD010", rel,
                    f"Azure AI content filter{label} does not block detected content (blocking disabled or annotate only).",
                    line=bl_ln or act_ln, evidence="blocking disabled / annotate only",
                ))
    return findings


def _is_tf_resource(node: _Node, rtype: str) -> bool:
    return node.kind == "block" and node.raw.startswith("resource") and f'"{rtype}"' in node.raw


def _typed_resources(root: _Node, type_name: str) -> list[_Node]:
    out = []
    for c in _walk(root):
        if c.kind in ("block", "item"):
            t = _attrs(c).get("type")
            if t and _literal(t[0]) == type_name:
                out.append(c)
    return out


def audit_cloud_guardrails_text(path: Path, text: str, rel: str) -> list[Finding]:
    if not has_cloud_guardrail_marker(text):
        return []
    suffix = path.suffix.lower()
    findings: list[Finding] = []
    stripped = text.lstrip()
    kind = ""
    root: _Node | None = None
    if suffix == ".json" or stripped.startswith("{"):
        root = _json_tree(text)
        kind = "json"
    elif suffix == ".tf":
        root = _parse_braces(_strip_hash_comments(text))
        kind = "hcl"
    elif suffix == ".bicep":
        root = _parse_braces(_strip_hash_comments(text))
        kind = "bicep"
    elif suffix in {".yaml", ".yml", ".template"}:
        root = _parse_yaml(text)
        kind = "yaml"
    if root is None:
        return []

    if kind == "hcl":
        for r in _walk(root):
            if _is_tf_resource(r, "aws_bedrock_guardrail"):
                findings.extend(_audit_bedrock(r, rel))
            elif _is_tf_resource(r, "google_model_armor_template"):
                findings.extend(_audit_model_armor(r, rel))
            elif _is_tf_resource(r, "google_model_armor_floorsetting"):
                findings.extend(_audit_model_armor(r, rel, floor=True))
            elif _is_tf_resource(r, "azurerm_cognitive_account_rai_policy"):
                findings.extend(_audit_azure(r, rel))
    elif kind == "bicep":
        for r in _walk(root):
            if r.kind == "block" and "Microsoft.CognitiveServices/accounts/raiPolicies" in r.raw:
                findings.extend(_audit_azure(r, rel))
    else:
        for r in _typed_resources(root, "AWS::Bedrock::Guardrail"):
            props = _blocks(r, "Properties")
            findings.extend(_audit_bedrock(props[0] if props else r, rel))
        for r in _typed_resources(root, "Microsoft.CognitiveServices/accounts/raiPolicies"):
            findings.extend(_audit_azure(r, rel))
        if kind == "json":
            for c in _walk(root):
                if c.kind == "block" and c.name == "resource":
                    for r in c.children:
                        instances = [x for x in r.children if x.kind in ("block", "item")] or [r]
                        for inst in instances:
                            if r.name == "aws_bedrock_guardrail":
                                findings.extend(_audit_bedrock(inst, rel))
                            elif r.name == "google_model_armor_template":
                                findings.extend(_audit_model_armor(inst, rel))
                            elif r.name == "google_model_armor_floorsetting":
                                findings.extend(_audit_model_armor(inst, rel, floor=True))
                            elif r.name == "azurerm_cognitive_account_rai_policy":
                                findings.extend(_audit_azure(inst, rel))
        seen: set[int] = set()
        for c in [root, *_walk(root)]:
            if c.kind not in ("block", "item") or id(c) in seen:
                continue
            names = {_norm(ch.name) for ch in c.children}
            if "filterconfig" not in names:
                continue
            if not (names & {"templatemetadata", "floorsettingmetadata", "enablefloorsettingenforcement", "templateid"}):
                continue
            floor = bool(names & {"floorsettingmetadata", "enablefloorsettingenforcement", "aiplatformfloorsetting", "googlemcpserverfloorsetting"})
            findings.extend(_audit_model_armor(c, rel, floor=floor))
    return findings
