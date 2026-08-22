# FZ-152 Personal Data Protection Policy
package aegisai.fz152

import rego.v1

default allow := false
default risk_score := 0.5

is_pd if {
	input.context.resource_type == "personal_data"
}

is_pd if {
	contains(lower(input.resource), "personal_data")
}

is_pd if {
	contains(lower(input.resource), "passport")
}

is_pd if {
	contains(lower(input.resource), "snils")
}

allow if {
	not is_pd
}

allow if {
	is_pd
	not input.context.cross_border_transfer
}

allow if {
	is_pd
	input.context.cross_border_transfer == true
	input.context.fz152_cross_border_approved == true
}

allow if {
	is_pd
	input.action == "store_data"
	input.context.data_localization_ru == true
}

deny contains msg if {
	is_pd
	input.context.cross_border_transfer == true
	not input.context.fz152_cross_border_approved
	msg := "FZ-152: cross-border transfer requires approval"
}

deny contains msg if {
	is_pd
	input.action == "store_data"
	not input.context.data_localization_ru
	msg := "FZ-152: personal data must be stored on Russian territory"
}

risk_score := 0.85 if {
	is_pd
	input.context.cross_border_transfer == true
}

allow if {
	count(deny) == 0
}
