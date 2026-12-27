"""Tests for cloud provider guardrail audits in the guardrails scanner (GRD004 - GRD010)."""

from __future__ import annotations

from pathlib import Path

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.guardrails import scan_guardrails

BEDROCK_TF_BAD = '''
resource "aws_bedrock_guardrail" "bad" {
  name                      = "bad"
  blocked_input_messaging   = "blocked"
  blocked_outputs_messaging = "blocked"
  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "NONE"
      output_strength = "NONE"
    }
    filters_config {
      type            = "HATE"
      input_strength  = "NONE"
      output_strength = "NONE"
    }
  }
  sensitive_information_policy_config {
    pii_entities_config {
      type   = "EMAIL"
      action = "NONE"
    }
  }
}
'''

BEDROCK_TF_GOOD = '''
resource "aws_bedrock_guardrail" "good" {
  name                      = "good"
  blocked_input_messaging   = "blocked"
  blocked_outputs_messaging = "blocked"
  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
    filters_config {
      type            = "HATE"
      input_strength  = "HIGH"
      output_strength = "HIGH"
    }
    filters_config {
      type            = "MISCONDUCT"
      input_strength  = "NONE"
      output_strength = "MEDIUM"
    }
  }
  sensitive_information_policy_config {
    pii_entities_config {
      type   = "EMAIL"
      action = "ANONYMIZE"
    }
    regexes_config {
      name           = "acct"
      pattern        = "[0-9]{8}"
      action         = "BLOCK"
      output_enabled = false
    }
  }
}
'''

BEDROCK_TF_VARS = '''
resource "aws_bedrock_guardrail" "vars" {
  name = var.name
  content_policy_config {
    dynamic "filters_config" {
      for_each = var.filters
      content {
        type            = "PROMPT_ATTACK"
        input_strength  = var.prompt_attack_strength
        output_strength = "NONE"
        input_enabled   = var.input_enabled
      }
    }
    filters_config {
      type            = each.value.type
      input_strength  = "NONE"
      output_strength = "NONE"
    }
  }
  sensitive_information_policy_config {
    pii_entities_config {
      type   = "EMAIL"
      action = var.pii_action
    }
  }
}
'''

BEDROCK_CFN_BAD = '''
Resources:
  Guardrail:
    Type: AWS::Bedrock::Guardrail
    Properties:
      Name: bad
      ContentPolicyConfig:
        FiltersConfig:
          - Type: HATE
            InputStrength: HIGH
            OutputStrength: HIGH
          - Type: PROMPT_ATTACK
            InputStrength: HIGH
            InputEnabled: false
            OutputStrength: NONE
          - Type: VIOLENCE
            InputStrength: !Ref Strength
            OutputStrength: NONE
      SensitiveInformationPolicyConfig:
        PiiEntitiesConfig:
          - Type: PHONE
            Action: NONE
'''

BEDROCK_CFN_GOOD = '''
Resources:
  Guardrail:
    Type: AWS::Bedrock::Guardrail
    Properties:
      Name: good
      ContentPolicyConfig:
        FiltersConfig:
          - Type: SEXUAL
            InputStrength: HIGH
            OutputStrength: HIGH
          - Type: PROMPT_ATTACK
            InputStrength: MEDIUM
            OutputStrength: NONE
      SensitiveInformationPolicyConfig:
        PiiEntitiesConfig:
          - Type: PHONE
            Action: BLOCK
'''

ARMOR_TF_BAD = '''
resource "google_model_armor_template" "bad" {
  location    = "us-central1"
  template_id = "bad"
  filter_config {
    pi_and_jailbreak_filter_settings {
      filter_enforcement = "DISABLED"
    }
  }
  template_metadata {
    enforcement_type = "INSPECT_ONLY"
  }
}

resource "google_model_armor_floorsetting" "bad" {
  location                         = "global"
  parent                           = "projects/example"
  enable_floor_setting_enforcement = false
  filter_config {
  }
}
'''

ARMOR_TF_GOOD = '''
resource "google_model_armor_template" "good" {
  location    = "us-central1"
  template_id = "good"
  filter_config {
    pi_and_jailbreak_filter_settings {
      filter_enforcement = "ENABLED"
      confidence_level   = "MEDIUM_AND_ABOVE"
    }
    malicious_uri_filter_settings {
      filter_enforcement = var.uris ? "ENABLED" : "DISABLED"
    }
  }
  template_metadata {
    enforcement_type = "INSPECT_AND_BLOCK"
  }
}
'''

ARMOR_JSON_BAD = '''
{
  "name": "projects/example/locations/us/templates/t",
  "filterConfig": {
    "piAndJailbreakFilterSettings": {
      "filterEnforcement": "DISABLED",
      "confidenceLevel": "MEDIUM_AND_ABOVE"
    }
  },
  "templateMetadata": {
    "enforcementType": "INSPECT_ONLY"
  }
}
'''

AZURE_TF_BAD = '''
resource "azurerm_cognitive_account_rai_policy" "bad" {
  name             = "bad"
  base_policy_name = "Microsoft.Default"
  content_filter {
    name           = "Jailbreak"
    filter_enabled = false
    block_enabled  = true
    source         = "Prompt"
  }
  content_filter {
    name               = "Hate"
    filter_enabled     = true
    block_enabled      = false
    severity_threshold = "High"
    source             = "Prompt"
  }
}
'''

AZURE_TF_GOOD = '''
resource "azurerm_cognitive_account_rai_policy" "good" {
  name             = "good"
  base_policy_name = "Microsoft.Default"
  content_filter {
    name           = "Jailbreak"
    filter_enabled = true
    block_enabled  = true
    source         = "Prompt"
  }
  content_filter {
    name               = "Hate"
    filter_enabled     = var.filter_enabled
    block_enabled      = var.block_enabled
    severity_threshold = "High"
    source             = "Prompt"
  }
}
'''

AZURE_BICEP_BAD = '''
resource raiPolicy 'Microsoft.CognitiveServices/accounts/raiPolicies@2024-10-01' = {
  name: 'bad'
  properties: {
    basePolicyName: 'Microsoft.Default'
    contentFilters: [
      {
        blocking: true
        enabled: false
        name: 'Hate'
        severityThreshold: 'High'
        source: 'Prompt'
      }
      {
        blocking: false
        enabled: true
        name: 'Sexual'
        source: 'Completion'
      }
    ]
  }
}
'''

AZURE_ARM_GOOD = '''
{
  "resources": [
    {
      "type": "Microsoft.CognitiveServices/accounts/raiPolicies",
      "apiVersion": "2024-10-01",
      "name": "acct/good",
      "properties": {
        "basePolicyName": "Microsoft.Default",
        "contentFilters": [
          {"name": "Hate", "enabled": true, "blocking": true, "severityThreshold": "High", "source": "Prompt"}
        ]
      }
    }
  ]
}
'''


def _ids(tmp_path: Path, name: str, content: str) -> set[str]:
    p = tmp_path / name
    p.write_text(content)
    return {f.rule_id for f in scan_guardrails(tmp_path).findings}


def test_cloud_rules_registered_with_metadata():
    for rid in ("GRD004", "GRD005", "GRD006", "GRD007", "GRD008", "GRD009", "GRD010"):
        rule = RULES[rid]
        assert rule.scanner == "guardrails"
        assert rule.remediation
        assert rule.cwe and rule.owasp_agentic and rule.mitre_atlas


def test_bedrock_terraform_positive(tmp_path: Path):
    assert {"GRD004", "GRD005", "GRD006"} <= _ids(tmp_path, "main.tf", BEDROCK_TF_BAD)


def test_bedrock_terraform_negative(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "main.tf", BEDROCK_TF_GOOD) if i.startswith("GRD")}


def test_bedrock_terraform_variables_are_not_flagged(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "main.tf", BEDROCK_TF_VARS) if i.startswith("GRD")}


def test_bedrock_cloudformation_positive(tmp_path: Path):
    ids = _ids(tmp_path, "guardrail.yaml", BEDROCK_CFN_BAD)
    assert {"GRD004", "GRD006"} <= ids
    assert "GRD005" not in ids  # VIOLENCE strengths come from !Ref and stay unresolved


def test_bedrock_cloudformation_negative(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "guardrail.yaml", BEDROCK_CFN_GOOD) if i.startswith("GRD")}


def test_model_armor_terraform_positive(tmp_path: Path):
    assert {"GRD007", "GRD008"} <= _ids(tmp_path, "armor.tf", ARMOR_TF_BAD)


def test_model_armor_terraform_negative(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "armor.tf", ARMOR_TF_GOOD) if i.startswith("GRD")}


def test_model_armor_json_export_positive(tmp_path: Path):
    assert {"GRD007", "GRD008"} <= _ids(tmp_path, "template.json", ARMOR_JSON_BAD)


def test_azure_terraform_positive(tmp_path: Path):
    assert {"GRD009", "GRD010"} <= _ids(tmp_path, "rai.tf", AZURE_TF_BAD)


def test_azure_terraform_negative_and_variables(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "rai.tf", AZURE_TF_GOOD) if i.startswith("GRD")}


def test_azure_bicep_positive(tmp_path: Path):
    assert {"GRD009", "GRD010"} <= _ids(tmp_path, "rai.bicep", AZURE_BICEP_BAD)


def test_azure_arm_negative(tmp_path: Path):
    assert not {i for i in _ids(tmp_path, "rai.json", AZURE_ARM_GOOD) if i.startswith("GRD")}


def test_unified_scan_includes_cloud_guardrails(tmp_path: Path):
    (tmp_path / "main.tf").write_text(BEDROCK_TF_BAD)
    result = scan_auto(tmp_path)
    assert "guardrails" in result.scanners_run
    assert "GRD004" in {f.rule_id for f in result.findings}
