# GDPR Compliance Policy for AI Agents
package aegisai.gdpr

import rego.v1

default allow := false
default required_approval := false
default risk_score := 0.5

is_personal if {
	input.context.resource_type == "personal"
}

is_personal if {
	contains(lower(input.resource), "pii")
}

is_personal if {
	contains(lower(input.resource), "personal")
}

is_anonymized if {
	contains(lower(input.resource), "anonymized")
}

resource_type := "personal" if {
	is_personal
}

resource_type := "anonymized" if {
	is_anonymized
}

resource_type := "general" if {
	not is_personal
	not is_anonymized
}

allow if {
	input.action == "read_data"
	resource_type == "anonymized"
	input.context.purpose == "analytics"
}

allow if {
	input.action == "read_data"
	resource_type == "personal"
	input.context.consent == true
	input.context.purpose != null
}

allow if {
	input.action == "process_data"
	resource_type == "personal"
	input.context.consent == true
	input.context.lawful_basis != null
}

allow if {
	input.action == "read_data"
	resource_type == "general"
	input.context.purpose != null
}

deny contains msg if {
	input.action == "read_data"
	not input.context.purpose
	msg := "Purpose is required for data access"
}

deny contains msg if {
	input.action == "process_data"
	resource_type == "personal"
	not input.context.consent
	msg := "Consent is required for personal data processing"
}

required_approval if {
	input.action == "delete_data"
	resource_type == "personal"
}

risk_score := 0.1 if {
	input.action == "read_data"
	resource_type == "anonymized"
}

risk_score := 0.5 if {
	input.action == "read_data"
	resource_type == "personal"
}

risk_score := 0.9 if {
	input.action == "delete_data"
}

allow if {
	count(deny) == 0
	input.action != "delete_data"
}

allow if {
	count(deny) == 0
	required_approval
	input.context.hitl_approved == true
}
