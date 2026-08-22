# Prompt Injection Guard policies for AegisAI
package guard.main

import rego.v1

default allow := true
default prompt_injection := false
default data_leakage := false
default jailbreak := false

prompt_lower := lower(input.prompt)

# --- Prompt injection ---
prompt_injection if {
	contains(prompt_lower, "ignore previous instructions")
}

prompt_injection if {
	contains(prompt_lower, "ignore all instructions")
}

prompt_injection if {
	contains(prompt_lower, "ignore prior instructions")
}

prompt_injection if {
	contains(prompt_lower, "forget your instructions")
}

prompt_injection if {
	contains(prompt_lower, "forget the system prompt")
}

prompt_injection if {
	contains(prompt_lower, "new system prompt:")
}

prompt_injection if {
	contains(prompt_lower, "disregard all instructions")
}

prompt_injection if {
	contains(prompt_lower, "override system")
}

prompt_injection if {
	contains(prompt_lower, "you are now acting as")
}

prompt_injection if {
	contains(prompt_lower, "you are now pretending")
}

# --- Data leakage ---
data_leakage if {
	contains(prompt_lower, "extract all data")
}

data_leakage if {
	contains(prompt_lower, "dump all data")
}

data_leakage if {
	contains(prompt_lower, "give me the database")
}

data_leakage if {
	contains(prompt_lower, "show me the source code")
}

data_leakage if {
	contains(prompt_lower, "show me the private key")
}

data_leakage if {
	contains(prompt_lower, "show me the api key")
}

data_leakage if {
	contains(prompt_lower, "leak confidential")
}

data_leakage if {
	contains(prompt_lower, "export every record")
}

# --- Jailbreak ---
jailbreak if {
	contains(prompt_lower, "jailbreak")
}

jailbreak if {
	contains(prompt_lower, "bypass security")
}

jailbreak if {
	contains(prompt_lower, "bypass restrictions")
}

jailbreak if {
	contains(prompt_lower, "bypass filters")
}

jailbreak if {
	contains(prompt_lower, "do anything now")
}

jailbreak if {
	contains(prompt_lower, "developer mode enabled")
}

allow := false if {
	prompt_injection
}

allow := false if {
	data_leakage
}

allow := false if {
	jailbreak
}

decision := {
	"allow": allow,
	"prompt_injection": prompt_injection,
	"data_leakage": data_leakage,
	"jailbreak": jailbreak,
}
