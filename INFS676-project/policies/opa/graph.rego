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

blocked_edge(edge) if {
	input.policy.enforceApprovedSecretReaders
	edge.relation == "can_read_secret"
	not approved_service_account(edge.serviceAccount)
}

result := {
	"allowedEdges": [edge | some edge in input.graph.edges; not blocked_edge(edge)],
	"blockedEdges": [edge | some edge in input.graph.edges; blocked_edge(edge)],
}
