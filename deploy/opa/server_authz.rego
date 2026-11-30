package system.authz

default allow := false

allow if {
	input.method == "GET"
	input.path == ["health"]
}

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "dis", "label_v1"]
}

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "dis", "delegation_v1"]
}
