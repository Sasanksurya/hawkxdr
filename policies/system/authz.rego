# The only things OPA's API serves: the guard decision and the health check. Nothing
# on the network can read, add or replace a policy.
package system.authz

default allow := false

allow if {
	input.method == "GET"
	input.path == ["health"]
}

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "hawkxdr", "guard", "decision"]
}
