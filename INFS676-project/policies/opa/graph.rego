package cloud_twin.graph

import rego.v1

default result := {
	"allowedEdges": [],
	"blockedEdges": [],
}

approved_service_account(account) if {
	some approved in input.policy.approvedServiceAccounts
	approved == account
}

profile_uses(profile, rule) if {
	profile == rule
}

profile_uses(profile, rule) if {
	profile == "defense-in-depth"
	rule in {
		"approved-readers",
		"deny-wildcard-rbac",
		"namespace-boundary",
		"stop-role-chaining",
		"sensitive-s3-boundary",
	}
}

wildcard_secret_grant(edge) if {
	some verb in object.get(edge, "verbs", [])
	verb == "*"
}

wildcard_secret_grant(edge) if {
	some resource in object.get(edge, "resources", [])
	resource == "*"
}

sensitive_s3_target(edge) if {
	some node in input.graph.nodes
	node.id == edge.target
	node.type == "s3_bucket"
	contains(lower(node.name), "sensitive")
}

blocked_edge(edge) if {
	input.policy.enabled
	profile_uses(input.policy.profileId, "approved-readers")
	edge.relation == "can_read_secret"
	not approved_service_account(edge.serviceAccount)
}

blocked_edge(edge) if {
	input.policy.enabled
	profile_uses(input.policy.profileId, "deny-wildcard-rbac")
	edge.relation == "can_read_secret"
	wildcard_secret_grant(edge)
}

blocked_edge(edge) if {
	input.policy.enabled
	profile_uses(input.policy.profileId, "namespace-boundary")
	edge.relation == "can_read_secret"
	edge.crossNamespace == true
}

blocked_edge(edge) if {
	input.policy.enabled
	profile_uses(input.policy.profileId, "stop-role-chaining")
	edge.relation == "can_assume_role"
}

blocked_edge(edge) if {
	input.policy.enabled
	profile_uses(input.policy.profileId, "sensitive-s3-boundary")
	edge.relation == "can_access"
	sensitive_s3_target(edge)
}

result := {
	"allowedEdges": [edge | some edge in input.graph.edges; not blocked_edge(edge)],
	"blockedEdges": [edge | some edge in input.graph.edges; blocked_edge(edge)],
}
