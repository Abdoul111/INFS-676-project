# What-if security controls over the attack graph.
#
# Input: {"graph": {"edges": [{source, capability, target}, ...]},
#         "policy": {"blockedCapabilities": [...],
#                    "blockedEdges": [[source, capability, target], ...],
#                    "enforceApprovedSecretReaders": bool,
#                    "approvedServiceAccounts": [...]}}
# Output: data.cloud_twin.graph.result = {allowedEdges, blockedEdges}
#
# The dashboard uses this to predict how a control (e.g. "no pods/exec",
# "only approved Secret readers") would shrink the blast radius. It is a
# prediction over the graph, not an observed result.
package cloud_twin.graph

import rego.v1

default result := {"allowedEdges": [], "blockedEdges": []}

base_capability(edge) := split(edge.capability, ":")[0]

blocked_edge(edge) if base_capability(edge) in object.get(input.policy, "blockedCapabilities", [])

blocked_edge(edge) if {
	some blocked in object.get(input.policy, "blockedEdges", [])
	blocked == [edge.source, edge.capability, edge.target]
}

blocked_edge(edge) if {
	object.get(input.policy, "enforceApprovedSecretReaders", false)
	edge.capability == "read_secret"
	not edge.source in object.get(input.policy, "approvedServiceAccounts", [])
}

result := {
	"allowedEdges": [edge | some edge in input.graph.edges; not blocked_edge(edge)],
	"blockedEdges": [edge | some edge in input.graph.edges; blocked_edge(edge)],
}
