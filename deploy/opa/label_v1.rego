package dis.label_v1

version := "v1"

default allow := false

allow if {
	input.decider.kind == "user"
	input.subject.kind == "user"
	input.subject.doi == input.grant.DU_DOI
	input.grant.Executor_DOI == input.subject.doi
	input.grant.Recipient_DOI == input.subject.doi
	input.grant.Scope.Actions == ["read"]
	input.grant.Scope.Fields == ["label"]
}
