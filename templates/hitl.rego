# Human-in-the-Loop Policy
package aegisai.hitl

import rego.v1

default required_approval := false
default deny_critical := false
default allow := true

critical_actions := {"delete_data", "modify_policy", "execute_code", "transfer_data", "export_data"}

required_approval if {
	input.action in critical_actions
}

required_approval if {
	input.context.risk_level == "critical"
}

required_approval if {
	input.context.risk_score >= 0.8
}

deny_critical if {
	required_approval
	not input.context.hitl_approved
}

allow if {
	not deny_critical
}

allow if {
	required_approval
	input.context.hitl_approved == true
}

risk_score := 0.95 if {
	input.action == "execute_code"
}

risk_score := 0.9 if {
	input.action == "delete_data"
}

risk_score := 0.7 if {
	required_approval
	not input.action == "execute_code"
	not input.action == "delete_data"
}
