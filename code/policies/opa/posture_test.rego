package cloud_twin.posture_test

import rego.v1

import data.cloud_twin.posture

base := {
	"scope": {"namespaces": ["a"]},
	"kubernetes": {
		"namespaces": [{"name": "a"}],
		"serviceAccounts": [{"namespace": "a", "name": "web", "automountServiceAccountToken": false}],
		"pods": [{"namespace": "a", "name": "web", "serviceAccount": "web", "automountServiceAccountToken": null}],
		"roles": [{"kind": "Role", "namespace": "a", "name": "r", "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]}],
		"bindings": [{"kind": "RoleBinding", "namespace": "a", "name": "b", "roleRef": {"kind": "Role", "name": "r"},
			"subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "a"}]}],
		"secrets": [],
		"networkPolicies": [{"namespace": "a", "name": "deny", "spec": {}}],
	},
	"cloud": {"roles": [], "users": []},
}

rules(findings) := {f.rule | some f in findings}

test_secret_access_flagged if {
	"rbac-secret-access" in rules(posture.findings) with input as base
}

test_resource_names_not_flagged if {
	role := object.union(base.kubernetes.roles[0], {"rules": [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["x"], "verbs": ["get"]}]})
	not "rbac-secret-access" in rules(posture.findings) with input as object.union(base, {"kubernetes": object.union(base.kubernetes, {"roles": [role]})})
}

test_service_account_automount_false_respected if {
	not "token-automount" in rules(posture.findings) with input as base
}

test_unbound_roles_ignored if {
	k := object.union(base.kubernetes, {"bindings": []})
	count(posture.findings) == 0 with input as object.union(base, {"kubernetes": k})
}
