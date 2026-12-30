# Example Modular Rulepack (`agent-org-policy`)

Demonstrates a complete RemMap modular rulepack with `remmap-pack.yaml`, declarative YAML rules, inline fixture markers (`# ruleid:` / `# ok:`), and declarative YAML test cases.

```bash
remmap rules validate examples/rulepack
remmap rules test examples/rulepack
remmap scan . --rulepack examples/rulepack
```
