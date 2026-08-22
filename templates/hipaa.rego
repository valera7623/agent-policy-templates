# HIPAA Compliance Policy for AI Agents
package aegisai.hipaa

import rego.v1

default allow := false
default risk_score := 0.5

is_phi if {
	input.context.resource_type == "health"
}

is_phi if {
	contains(lower(input.resource), "health")
}

is_phi if {
	contains(lower(input.resource), "medical")
}

is_phi if {
	contains(lower(input.resource), "phi")
}

is_phi if {
	contains(lower(input.resource), "patient")
}

allow if {
	not is_phi
}

allow if {
	is_phi
	input.context.hipaa_authorized == true
	not input.action in {"export_data", "send_email", "external_api_call"}
}

deny contains msg if {
	is_phi
	input.action in {"export_data", "send_email", "external_api_call"}
	msg := "HIPAA: PHI cannot be exported or transmitted externally"
}

deny contains msg if {
	is_phi
	not input.context.hipaa_authorized
	msg := "HIPAA: PHI access requires authorization"
}

risk_score := 0.8 if {
	is_phi
}

risk_score := 0.2 if {
	not is_phi
}

allow if {
	count(deny) == 0
}
