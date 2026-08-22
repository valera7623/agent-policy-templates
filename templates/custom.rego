# Custom Policy Template — extend for tenant-specific rules
package aegisai.custom

import rego.v1

default allow := false

allowed_actions := {
	"read_data", "analyze_data", "generate_report", "search", "heartbeat",
	"workflow.step", "workflow.execute", "workflow.cancel", "workflow.retry",
}
denied_actions := {"execute_code", "delete_data", "modify_policy"}
denied_resources := {"credentials", "admin_panel", "production_secrets"}

allow if {
	input.action in allowed_actions
	not input.resource in denied_resources
}

deny contains msg if {
	input.action in denied_actions
	msg := sprintf("Action '%s' is denied by custom policy", [input.action])
}

deny contains msg if {
	input.resource in denied_resources
	msg := sprintf("Resource '%s' is denied", [input.resource])
}

allow if {
	count(deny) == 0
	input.action in allowed_actions
}

risk_score := 0.1 if {
	input.action in {"read_data", "search", "heartbeat"}
}

risk_score := 0.3 if {
	input.action in {"workflow.step", "workflow.execute", "workflow.cancel", "workflow.retry"}
}

risk_score := 0.4 if {
	input.action in {"analyze_data", "generate_report"}
}

risk_score := 0.8 if {
	input.action in denied_actions
}
