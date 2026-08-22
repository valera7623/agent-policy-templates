# Main decision aggregator for AegisAI / AgentOps security layer
package aegisai

import rego.v1
import data.aegisai.gdpr
import data.aegisai.hipaa
import data.aegisai.fz152
import data.aegisai.hitl
import data.aegisai.custom
import data.aegisai.workflow

default allow := false
default required_approval := false
default risk_score := 0.5
default reason := "Access denied by security policy"

all_modules_allow if {
	gdpr.allow
	hipaa.allow
	fz152.allow
	custom.allow
	hitl.allow
	workflow_ok
}

# Workflow package only constrains workflow.* actions; other actions pass through.
workflow_ok if {
	not startswith(input.action, "workflow.")
}

workflow_ok if {
	startswith(input.action, "workflow.")
	workflow.allow
	count(workflow.deny) == 0
}

allow if {
	all_modules_allow
	not hitl.deny_critical
}

required_approval if {
	hitl.required_approval
}

required_approval if {
	gdpr.required_approval
}

required_approval if {
	workflow.required_approval
}

risk_score := max([gdpr.risk_score, hipaa.risk_score, fz152.risk_score, hitl.risk_score, custom.risk_score, workflow.risk_score])

reason := msg if {
	gdpr.deny[msg]
}

reason := msg if {
	hipaa.deny[msg]
}

reason := msg if {
	fz152.deny[msg]
}

reason := msg if {
	custom.deny[msg]
}

reason := msg if {
	workflow.deny[msg]
}

reason := "Human approval required for critical operation" if {
	required_approval
	not allow
}

decision := {
	"allow": allow,
	"reason": reason,
	"required_approval": required_approval,
	"risk_score": risk_score,
	"metadata": {"engine": "opa", "modules": ["gdpr", "hipaa", "fz152", "hitl", "custom", "workflow"]},
}
