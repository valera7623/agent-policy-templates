# AgentOps workflow orchestration policy
package aegisai.workflow

import rego.v1

default allow := false
default required_approval := false
default risk_score := 0.3

workflow_actions := {"workflow.step", "workflow.execute", "workflow.cancel", "workflow.retry"}

is_workflow_resource if {
	startswith(input.resource, "workflow_run:")
}

is_workflow_resource if {
	startswith(input.resource, "workflow:")
}

allow if {
	input.action in workflow_actions
	is_workflow_resource
}

allow if {
	input.action in workflow_actions
	input.resource == "workflow"
}

deny contains msg if {
	input.action == "workflow.step"
	input.context.budget_exceeded == true
	msg := "Workflow step blocked: agent budget exceeded"
}

# Explicit HITL gate for sensitive AgentOps steps
required_approval if {
	input.action == "workflow.step"
	input.context.require_hitl == true
	not input.context.hitl_approved
}

risk_score := 0.2 if {
	input.action in {"workflow.cancel", "workflow.retry"}
}

risk_score := 0.35 if {
	input.action in {"workflow.step", "workflow.execute"}
}

risk_score := 0.85 if {
	required_approval
}
