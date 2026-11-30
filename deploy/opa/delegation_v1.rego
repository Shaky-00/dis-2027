package dis.delegation_v1

version := "v1"

default allow := false

allow_delegation := allow

allow if {
	input.decider.kind == "user"
	input.subject.kind == "user"
	input.grant.DU_DOI == input.subject.doi
	input.grant.Executor_DOI == input.subject.doi
	input.grant.Recipient_DOI == input.subject.doi
	input.grant.Scope.Actions == ["read"]
	input.grant.Scope.Fields == ["label", "category"]
	allowed := input.grant.Delegable_Scope
	allowed.Actions == ["read"]
	allowed.Fields == ["label"]
	count(allowed.Executors) == 1
	allowed.Executors == allowed.Recipients
	allowed.Recipients[0] != input.subject.doi
}
