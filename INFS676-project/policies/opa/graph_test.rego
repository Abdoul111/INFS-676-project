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
			"profileId": "approved-readers",
			"enabled": true,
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
			"profileId": "approved-readers",
			"enabled": true,
			"enforceApprovedSecretReaders": true,
			"approvedServiceAccounts": ["service-account:cloud-twin:web-sa"],
		},
	}

	count(result.blockedEdges) == 0
	count(result.allowedEdges) == 1
}

test_blocks_wildcard_but_keeps_narrow_secret_grant if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"nodes": [],
			"edges": [
				{
					"relation": "can_read_secret",
					"serviceAccount": "service-account:team:web",
					"target": "secret:team:one",
					"verbs": ["*"],
					"resources": ["*"],
				},
				{
					"relation": "can_read_secret",
					"serviceAccount": "service-account:team:web",
					"target": "secret:team:two",
					"verbs": ["get"],
					"resources": ["secrets"],
				},
			],
		},
		"policy": {
			"profileId": "deny-wildcard-rbac",
			"enabled": true,
			"approvedServiceAccounts": [],
		},
	}

	count(result.blockedEdges) == 1
	result.blockedEdges[0].target == "secret:team:one"
	count(result.allowedEdges) == 1
	result.allowedEdges[0].target == "secret:team:two"
}

test_blocks_cross_namespace_but_keeps_same_namespace_secret_access if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"nodes": [],
			"edges": [
				{
					"relation": "can_read_secret",
					"target": "secret:shared:one",
					"crossNamespace": true,
				},
				{
					"relation": "can_read_secret",
					"target": "secret:team:two",
					"crossNamespace": false,
				},
			],
		},
		"policy": {
			"profileId": "namespace-boundary",
			"enabled": true,
			"approvedServiceAccounts": [],
		},
	}

	count(result.blockedEdges) == 1
	result.blockedEdges[0].target == "secret:shared:one"
	count(result.allowedEdges) == 1
	result.allowedEdges[0].target == "secret:team:two"
}

test_stops_role_chaining_without_blocking_public_s3_access if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"nodes": [],
			"edges": [
				{
					"relation": "can_assume_role",
					"target": "iam-role:api",
				},
				{
					"relation": "can_access",
					"target": "s3-bucket:public",
				},
			],
		},
		"policy": {
			"profileId": "stop-role-chaining",
			"enabled": true,
			"approvedServiceAccounts": [],
		},
	}

	count(result.blockedEdges) == 1
	result.blockedEdges[0].relation == "can_assume_role"
	count(result.allowedEdges) == 1
	result.allowedEdges[0].relation == "can_access"
}

test_protects_sensitive_s3_without_blocking_public_bucket if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"nodes": [
				{
					"id": "s3-bucket:cloud-twin-sensitive",
					"type": "s3_bucket",
					"name": "cloud-twin-sensitive",
				},
				{
					"id": "s3-bucket:cloud-twin-public",
					"type": "s3_bucket",
					"name": "cloud-twin-public",
				},
			],
			"edges": [
				{
					"relation": "can_access",
					"target": "s3-bucket:cloud-twin-sensitive",
				},
				{
					"relation": "can_access",
					"target": "s3-bucket:cloud-twin-public",
				},
			],
		},
		"policy": {
			"profileId": "sensitive-s3-boundary",
			"enabled": true,
			"approvedServiceAccounts": [],
		},
	}

	count(result.blockedEdges) == 1
	result.blockedEdges[0].target == "s3-bucket:cloud-twin-sensitive"
	count(result.allowedEdges) == 1
	result.allowedEdges[0].target == "s3-bucket:cloud-twin-public"
}

test_disabling_a_guardrail_keeps_matching_edges if {
	result := data.cloud_twin.graph.result with input as {
		"graph": {
			"nodes": [],
			"edges": [
				{
					"relation": "can_read_secret",
					"target": "secret:shared:one",
					"crossNamespace": true,
				},
			],
		},
		"policy": {
			"profileId": "namespace-boundary",
			"enabled": false,
			"approvedServiceAccounts": [],
		},
	}

	count(result.blockedEdges) == 0
	count(result.allowedEdges) == 1
}
