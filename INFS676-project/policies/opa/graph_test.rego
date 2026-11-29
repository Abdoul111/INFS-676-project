package cloud_twin.graph_test

import rego.v1

edges := [
	{"source": "sa:a/web", "capability": "read_secret", "target": "secret:a/db"},
	{"source": "sa:a/api", "capability": "read_secret", "target": "secret:a/db"},
	{"source": "sa:a/web", "capability": "exec", "target": "workload:a/api"},
	{"source": "workload:a/web", "capability": "connect:8080", "target": "workload:a/api"},
]

test_blocks_secret_read_for_unapproved_service_account if {
	result := data.cloud_twin.graph.result with input as {"graph": {"edges": edges}, "policy": {
		"enforceApprovedSecretReaders": true, "approvedServiceAccounts": ["sa:a/api"]}}
	result.blockedEdges == [edges[0]]
}

test_blocks_capabilities_including_ports if {
	result := data.cloud_twin.graph.result with input as {"graph": {"edges": edges}, "policy": {
		"blockedCapabilities": ["exec", "connect"]}}
	count(result.blockedEdges) == 2
	count(result.allowedEdges) == 2
}

test_no_policy_blocks_nothing if {
	result := data.cloud_twin.graph.result with input as {"graph": {"edges": edges}, "policy": {}}
	count(result.allowedEdges) == 4
}

test_blocks_specific_edges if {
	result := data.cloud_twin.graph.result with input as {"graph": {"edges": edges}, "policy": {
		"blockedEdges": [["sa:a/web", "exec", "workload:a/api"]]}}
	result.blockedEdges == [edges[2]]
}
