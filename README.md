# OPA templates for LLM agents

Starting Rego policies for a control plane in front of LLM agents: Prompt Guard, ФЗ-152 / GDPR / HIPAA, HITL, workflow budget stop.

These are **teaching templates**, not a production security program. Substring rules catch crude attacks; add tests, a classifier, and code review before a hot path.

License: MIT.

## Layout

| File | What it decides |
|------|-----------------|
| `templates/guard.rego` | Prompt injection / leakage / jailbreak on `input.prompt` |
| `templates/fz152.rego` | Personal data, cross-border transfer, RU localization |
| `templates/gdpr.rego` | Consent / purpose for personal data |
| `templates/hipaa.rego` | PHI export and authorization |
| `templates/workflow.rego` | Workflow steps, budget fail-closed, HITL |
| `templates/hitl.rego` | Approval before critical actions |
| `templates/custom.rego` | Allow/deny lists for tenant actions |
| `templates/main.rego` | Aggregator: `allow`, `reason`, `required_approval` |

Input shape (except Guard): `action`, `resource`, `context.*`. Guard uses `input.prompt`.

## Run with OPA

```bash
# https://www.openpolicyagent.org/docs/latest/#running-opa

opa eval -d templates/guard.rego -i examples/guard-deny.json 'data.guard.main.decision'
opa eval -d templates/fz152.rego -i examples/fz152-deny.json 'data.aegisai.fz152.deny'
opa eval -d templates/workflow.rego -i examples/workflow-budget.json 'data.aegisai.workflow.deny'
```

Expected: Guard `allow=false` / `prompt_injection=true`; FZ-152 deny on cross-border without approval; workflow deny on `budget_exceeded`.

## Tests

Put `input` / `expected allow` tables in CI the same way as application policy. Do not ship `contains()`-only Guard as the only control.

## Not in this repo

Orchestrator, UI, billing, deploy configs. Policies only — plug into OPA, Envoy, or your own middleware.
