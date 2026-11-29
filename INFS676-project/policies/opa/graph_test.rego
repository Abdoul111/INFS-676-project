package cloud_twin.graph_test

import rego.v1

test_blocks_secret_read_for_unapproved_service_account if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"edges": [
				{
					"source": "service-account:cloud-twin:web-sa",
					"serviceAccount": "service-account:cloud-twin:web-sa",
					"relation": "can_read_secret",
					"target": "secret:cloud-twin:sensitive-config",
				},
				{
					"source": "workload:cloud-twin:web-pod",
					"relation": "uses_service_account",
					"target": "service-account:cloud-twin:web-sa",
				},
			],
		},
		"policy": {
			"enforceApprovedSecretReaders": true,
			"approvedServiceAccounts": ["service-account:cloud-twin:api-sa"],
		},
	}

	count(result.blockedEdges) == 1
	count(result.allowedEdges) == 1
}

test_keeps_secret_read_for_approved_service_account if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"edges": [
				{
					"source": "service-account:cloud-twin:web-sa",
					"serviceAccount": "service-account:cloud-twin:web-sa",
					"relation": "can_read_secret",
					"target": "secret:cloud-twin:sensitive-config",
				},
			],
		},
		"policy": {
			"enforceApprovedSecretReaders": true,
			"approvedServiceAccounts": ["service-account:cloud-twin:web-sa"],
		},
	}

	count(result.blockedEdges) == 0
	count(result.allowedEdges) == 1
}
