# Configuration posture rules (isolated-misconfiguration baseline).
#
# This is the "scanner" baseline the project compares attack-path prediction
# against: each rule inspects one object in isolation, in the style of the
# CIS Kubernetes Benchmark (section 5) and common AWS IAM checks. It does not
# chain findings together.
#
# Input: the collected state produced by `python -m twin` (state.json).
# Query: data.cloud_twin.posture.findings
package cloud_twin.posture

import rego.v1

read_verbs := {"get", "list", "watch", "*"}

escalation_verbs := {"impersonate", "bind", "escalate", "*"}

system_groups := {"system:serviceaccounts", "system:authenticated", "system:unauthenticated"}

scoped(namespace) if namespace in input.scope.namespaces

# Roles referenced by a binding in scope (ClusterRoles are only reported when
# something in scope is bound to them, so built-in system roles stay quiet).
bound_roles contains [binding.roleRef.kind, role_namespace, binding.roleRef.name] if {
	some binding in input.kubernetes.bindings
	some subject in binding.subjects
	subject_in_scope(binding, subject)
	role_namespace := object.get(binding, "namespace", "")
}

subject_in_scope(binding, subject) if {
	subject.kind == "ServiceAccount"
	scoped(object.get(subject, "namespace", object.get(binding, "namespace", "")))
}

subject_in_scope(binding, subject) if {
	subject.kind == "Group"
	scoped(binding.namespace)
}

role_in_scope(role) if {
	role.kind == "Role"
	["Role", role.namespace, role.name] in bound_roles
}

role_in_scope(role) if {
	role.kind == "ClusterRole"
	some entry in bound_roles
	entry[0] == "ClusterRole"
	entry[2] == role.name
}

role_ref(role) := sprintf("%s/%s/%s", [role.kind, object.get(role, "namespace", ""), role.name])

rule_has(rule, field, values) if {
	some value in rule[field]
	value in values
}

# CIS 5.1.2 Minimize access to secrets
findings contains {"rule": "rbac-secret-access", "control": "CIS-K8s 5.1.2", "object": role_ref(role),
	"message": "Role grants read access to Secrets"} if {
	some role in input.kubernetes.roles
	role_in_scope(role)
	some rule in role.rules
	rule_has(rule, "resources", {"secrets", "*"})
	rule_has(rule, "verbs", read_verbs)
	count(object.get(rule, "resourceNames", [])) == 0
}

# CIS 5.1.3 Minimize wildcard use in Roles and ClusterRoles
findings contains {"rule": "rbac-wildcard", "control": "CIS-K8s 5.1.3", "object": role_ref(role),
	"message": "Role uses wildcard resources or verbs"} if {
	some role in input.kubernetes.roles
	role_in_scope(role)
	some rule in role.rules
	"*" in array.concat(object.get(rule, "resources", []), object.get(rule, "verbs", []))
}

# CIS 5.1.4 Minimize access to create pods
findings contains {"rule": "rbac-pod-create", "control": "CIS-K8s 5.1.4", "object": role_ref(role),
	"message": "Role allows creating pods"} if {
	some role in input.kubernetes.roles
	role_in_scope(role)
	some rule in role.rules
	rule_has(rule, "resources", {"pods", "*"})
	rule_has(rule, "verbs", {"create", "*"})
}

# Exec into pods (only the documented 'create' verb is checked, as in most scanners)
findings contains {"rule": "rbac-pod-exec", "control": "CIS-K8s 5.1.4 (ext.)", "object": role_ref(role),
	"message": "Role allows exec into pods"} if {
	some role in input.kubernetes.roles
	role_in_scope(role)
	some rule in role.rules
	rule_has(rule, "resources", {"pods/exec", "*"})
	rule_has(rule, "verbs", {"create", "*"})
}

# CIS 5.1.8 Limit use of the Bind, Impersonate and Escalate permissions; token minting
findings contains {"rule": "rbac-identity-escalation", "control": "CIS-K8s 5.1.8", "object": role_ref(role),
	"message": "Role allows impersonation, bind/escalate or minting ServiceAccount tokens"} if {
	some role in input.kubernetes.roles
	role_in_scope(role)
	some rule in role.rules
	rule_escalates(rule)
}

rule_escalates(rule) if rule_has(rule, "verbs", escalation_verbs)

rule_escalates(rule) if {
	rule_has(rule, "resources", {"serviceaccounts/token"})
	rule_has(rule, "verbs", {"create", "*"})
}

# Bindings to broad system groups
findings contains {"rule": "rbac-broad-group", "control": "CIS-K8s 5.1.1 (ext.)",
	"object": sprintf("%s/%s/%s", [binding.kind, object.get(binding, "namespace", ""), binding.name]),
	"message": sprintf("Binding grants a role to group %s", [subject.name])} if {
	some binding in input.kubernetes.bindings
	some subject in binding.subjects
	subject.kind == "Group"
	subject_in_scope(binding, subject)
	some prefix in system_groups
	startswith(subject.name, prefix)
}

# CIS 5.1.6 Ensure ServiceAccount tokens are only mounted where necessary
findings contains {"rule": "token-automount", "control": "CIS-K8s 5.1.6",
	"object": sprintf("Pod/%s/%s", [pod.namespace, pod.name]),
	"message": "Pod automounts its ServiceAccount token"} if {
	some pod in input.kubernetes.pods
	scoped(pod.namespace)
	automount(pod)
}

automount(pod) if pod.automountServiceAccountToken == true

automount(pod) if {
	pod.automountServiceAccountToken == null
	some account in input.kubernetes.serviceAccounts
	account.namespace == pod.namespace
	account.name == pod.serviceAccount
	account.automountServiceAccountToken != false
}

# CIS 5.3.2 Ensure that all Namespaces have NetworkPolicies defined
findings contains {"rule": "namespace-without-networkpolicy", "control": "CIS-K8s 5.3.2",
	"object": sprintf("Namespace/%s", [namespace.name]),
	"message": "Namespace has no NetworkPolicy"} if {
	some namespace in input.kubernetes.namespaces
	not namespace_has_policy(namespace.name)
}

namespace_has_policy(name) if {
	some policy in input.kubernetes.networkPolicies
	policy.namespace == name
}

# Cloud credentials stored in a Kubernetes Secret
findings contains {"rule": "secret-cloud-credentials", "control": "CIS-AWS 1.x / K8s 5.4.1",
	"object": sprintf("Secret/%s/%s", [secret.namespace, secret.name]),
	"message": "Secret contains long-lived AWS access keys"} if {
	some secret in input.kubernetes.secrets
	secret.awsAccessKeyId
}

# IAM statements with wildcard resources or NotAction
findings contains {"rule": "iam-wildcard", "control": "AWS IAM best practice",
	"object": sprintf("IAM/%s", [principal.arn]),
	"message": "Allow statement with Resource \"*\" or NotAction"} if {
	some principal in array.concat(input.cloud.roles, input.cloud.users)
	some document in principal.policies
	some statement in as_array(document.Statement)
	statement.Effect == "Allow"
	broad(statement)
}

broad(statement) if "*" in as_array(object.get(statement, "Resource", []))

broad(statement) if statement.NotAction

as_array(value) := value if is_array(value)

as_array(value) := [value] if not is_array(value)
