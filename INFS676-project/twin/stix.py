"""STIX 2.1 export of the experiment, one bundle per scenario.

Each bundle documents the scenario as threat intelligence grounded in the lab:

* ``attack-pattern`` objects for every MITRE ATT&CK technique involved;
* the attack path(s) the oracle *observed* from the compromised start
  workload to sensitive data, as a MITRE CTID Attack Flow 2.0
  (``attack-flow`` / ``attack-action`` / ``attack-asset``), where every action
  records which models (v1/v2/v3) predicted that step;
* ``course-of-action`` objects for the validated remediations, linked to the
  techniques they target, with the lab outcome (effective or not);
* a ``report`` that ties it together and carries the measured metrics.

IDs are deterministic (UUIDv5), so regenerating a bundle produces stable diffs.

    python -m twin stix [--run ci-kind]
"""

import json
import uuid
from pathlib import Path

from . import RESULTS_DIR

NAMESPACE = uuid.UUID("6b3d9d0e-6f7a-4b5e-9f0c-2a1d6c4e8f10")
AF_EXTENSION = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"
AF_SCHEMA = Path(__file__).with_name("data") / "attack-flow-schema-2.0.0.json"

TECHNIQUES = {
    "T1190": ("Exploit Public-Facing Application", ["initial-access"]),
    "T1528": ("Steal Application Access Token", ["credential-access"]),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", ["credential-access"]),
    "T1552.007": ("Unsecured Credentials: Container API", ["credential-access"]),
    "T1609": ("Container Administration Command", ["execution"]),
    "T1610": ("Deploy Container", ["defense-evasion", "execution"]),
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token",
                  ["defense-evasion", "lateral-movement"]),
    "T1078": ("Valid Accounts", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    "T1078.004": ("Valid Accounts: Cloud Accounts",
                  ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    "T1548.005": ("Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access",
                  ["privilege-escalation", "defense-evasion"]),
    "T1530": ("Data from Cloud Storage", ["collection"]),
    "T1210": ("Exploitation of Remote Services", ["lateral-movement"]),
    "T1046": ("Network Service Discovery", ["discovery"]),
    "T1613": ("Container and Resource Discovery", ["discovery"]),
    "T1021": ("Remote Services", ["lateral-movement"]),
}
CAPABILITY_TECHNIQUE = {
    "token": "T1528", "read_secret": "T1552.007", "exec": "T1609", "create_pod_as": "T1610",
    "mint_token": "T1528", "impersonate": "T1550.001", "irsa": "T1078.004", "secret_creds": "T1078.004",
    "assume": "T1548.005", "read_object": "T1530", "connect": "T1210",
}
CAPABILITY_TEXT = {
    "token": "uses the ServiceAccount token mounted in", "read_secret": "reads Secret",
    "exec": "executes commands in pod", "create_pod_as": "creates a pod running as",
    "mint_token": "requests a token for", "impersonate": "impersonates", "irsa": "obtains cloud role",
    "secret_creds": "authenticates to AWS as", "assume": "assumes role", "read_object": "downloads object",
    "connect": "connects to",
}


def _id(kind, key):
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{key}')}"


def _short(node):
    kind, rest = node.split(":", 1)
    return rest.rsplit("/", 1)[-1] if kind == "iam" else rest


def _technique_url(technique):
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def _attack_pattern(technique, timestamp, author):
    name, tactics = TECHNIQUES[technique]
    return {
        "type": "attack-pattern", "spec_version": "2.1", "id": _id("attack-pattern", technique),
        "created": timestamp, "modified": timestamp, "created_by_ref": author, "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": technique,
                                 "url": _technique_url(technique)}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
    }


def _af(obj):
    obj["extensions"] = {AF_EXTENSION: {"extension_type": "new-sdo"}}
    return obj


def _observed_paths(result, edges):
    """Union of the shortest observed paths from the start node to each sensitive target."""
    from .universe import shortest_paths

    observed = {(e["source"], e["capability"], e["target"]) for e in edges["edges"] if e["observed"] == "allow"}
    observed |= {tuple(e) for e in edges["structural"]}
    targets = set(result["metrics"]["v3"]["blastRadius"]["observedSensitive"])
    return shortest_paths(observed, result["startNode"], targets)


def scenario_bundle(result, edges, timestamp, run_id):
    author = _id("identity", "cloud-security-digital-twin")
    scenario_id = result["id"]
    objects = {}

    def add(obj):
        objects[obj["id"]] = obj
        return obj["id"]

    add({"type": "identity", "spec_version": "2.1", "id": author, "created": timestamp, "modified": timestamp,
         "name": "Cloud Security Digital Twin (INFS676 research project)", "identity_class": "organization"})
    ctid = "identity--d673f8cb-c168-42da-8ed4-0cb26725f86c"
    add({"type": "identity", "spec_version": "2.1", "id": ctid, "created_by_ref": ctid,
         "created": "2022-08-02T19:34:35.143Z", "modified": "2022-08-02T19:34:35.143Z",
         "name": "MITRE Center for Threat-Informed Defense", "identity_class": "organization"})
    add({"type": "extension-definition", "id": AF_EXTENSION, "spec_version": "2.1", "name": "Attack Flow",
         "description": "Extends STIX 2.1 with features to create Attack Flows.",
         "created": "2022-08-02T19:34:35.143Z", "modified": "2022-08-02T19:34:35.143Z", "created_by_ref": ctid,
         "schema": "https://center-for-threat-informed-defense.github.io/attack-flow/stix/attack-flow-schema-2.0.0.json",
         "version": "2.0.0", "extension_types": ["new-sdo"],
         "external_references": [{"source_name": "Documentation", "description": "Documentation for Attack Flow",
                                  "url": "https://center-for-threat-informed-defense.github.io/attack-flow"}]})

    techniques = set(result.get("mitre") or []) | {"T1190"}
    paths = _observed_paths(result, edges)
    path_edges = []
    for path in paths.values():
        for edge in path:
            if edge not in path_edges:
                path_edges.append(edge)
    techniques |= {CAPABILITY_TECHNIQUE[e[1].split(":")[0]] for e in path_edges}
    for technique in sorted(techniques):
        add(_attack_pattern(technique, timestamp, author))

    predicted = {(e["source"], e["capability"], e["target"]): [m for m in ("v1", "v2", "v3") if e.get(f"predicted_{m}")]
                 for e in edges["edges"]}
    assets = {}

    def asset(node):
        if node not in assets:
            assets[node] = add(_af({"type": "attack-asset", "spec_version": "2.1", "id": _id("attack-asset", f"{scenario_id}:{node}"),
                                    "created": timestamp, "modified": timestamp, "name": _short(node),
                                    "description": f"{node.split(':', 1)[0]} {node.split(':', 1)[1]}"}))
        return assets[node]

    start = result["startNode"]
    initial = add(_af({
        "type": "attack-action", "spec_version": "2.1", "id": _id("attack-action", f"{scenario_id}:initial"),
        "created": timestamp, "modified": timestamp, "name": TECHNIQUES["T1190"][0], "technique_id": "T1190",
        "technique_ref": _id("attack-pattern", "T1190"), "tactic_id": "TA0001",
        "description": f"Assumed initial compromise of workload {_short(start)} (scenario starting point).",
        "asset_refs": [asset(start)], "effect_refs": []}))
    action_by_edge = {}
    for edge in path_edges:
        source, capability, target = edge
        base = capability.split(":")[0]
        technique = CAPABILITY_TECHNIQUE[base]
        models = predicted.get(edge)
        prediction = ("structural (platform mapping, not scored)" if models is None
                      else f"predicted by {', '.join(models)}" if models else "predicted by no model (missed path)")
        port = f" on port {capability.split(':')[1]}" if base == "connect" else ""
        action = _af({
            "type": "attack-action", "spec_version": "2.1", "id": _id("attack-action", f"{scenario_id}:{'|'.join(edge)}"),
            "created": timestamp, "modified": timestamp, "name": TECHNIQUES[technique][0],
            "technique_id": technique, "technique_ref": _id("attack-pattern", technique),
            "description": f"{_short(source)} {CAPABILITY_TEXT[base]} {_short(target)}{port}. "
                           f"Observed in the lab (run {run_id}); {prediction}.",
            "asset_refs": [asset(target)], "effect_refs": [],
            "x_twin_edge": list(edge), "x_twin_predicted_by": models or []})
        action_by_edge[edge] = add(action)
    for edge in path_edges:
        followers = [action_by_edge[e] for e in path_edges if e[0] == edge[2]]
        objects[action_by_edge[edge]]["effect_refs"] = followers
    objects[initial]["effect_refs"] = [action_by_edge[e] for e in path_edges if e[0] == start]
    for obj in objects.values():
        if obj["type"] == "attack-action" and not obj["effect_refs"]:
            del obj["effect_refs"]

    flow = add(_af({
        "type": "attack-flow", "spec_version": "2.1", "id": _id("attack-flow", scenario_id),
        "created": timestamp, "modified": timestamp, "created_by_ref": author,
        "name": f"{scenario_id}: observed attack paths", "scope": "incident", "start_refs": [initial],
        "description": (f"Attack paths executed by the ground-truth oracle from {_short(start)} to "
                        f"{len(paths)} sensitive target(s)." if paths else
                        f"No path from {_short(start)} to sensitive data was observed.")}))

    coa_ids = []
    for fix in result.get("remediations", []):
        mitigation = fix.get("mitigation") or {}
        coa = add({
            "type": "course-of-action", "spec_version": "2.1", "id": _id("course-of-action", fix["id"]),
            "created": timestamp, "modified": timestamp, "created_by_ref": author, "name": f"{fix['id']}: {fix['title']}",
            "description": (f"{fix.get('rationale', '').strip()} Lab validation: "
                            f"{'effective' if fix['effective'] else 'NOT effective'}; legitimate access "
                            f"{'preserved' if fix['operationallySafe'] else 'broken'}; residual sensitive targets "
                            f"{', '.join(_short(n) for n in fix['residualSensitive']['observed']) or 'none'}; "
                            f"twin pre-deployment prediction {'correct' if fix['twinCorrect'] else 'wrong'}."),
            "external_references": [{"source_name": "mitre-attack", "external_id": mitigation["id"],
                                     "url": f"https://attack.mitre.org/mitigations/{mitigation['id']}/"}] if mitigation.get("id") else [],
            "x_twin_effective": fix["effective"], "x_twin_operationally_safe": fix["operationallySafe"]})
        coa_ids.append(coa)
        blocked = set(fix.get("whatifBlocked", []))
        for technique in sorted({CAPABILITY_TECHNIQUE[c] for c in blocked if c in CAPABILITY_TECHNIQUE}):
            if _id("attack-pattern", technique) not in objects:
                add(_attack_pattern(technique, timestamp, author))
            add({"type": "relationship", "spec_version": "2.1", "id": _id("relationship", f"{fix['id']}:{technique}"),
                 "created": timestamp, "modified": timestamp, "relationship_type": "mitigates",
                 "source_ref": coa, "target_ref": _id("attack-pattern", technique)})

    metrics = result["metrics"]
    report_refs = [i for i in objects if not i.startswith(("extension-definition", "identity"))]
    add({
        "type": "report", "spec_version": "2.1", "id": _id("report", scenario_id), "created": timestamp,
        "modified": timestamp, "created_by_ref": author, "published": timestamp,
        "name": f"{scenario_id}: {result['title']}", "report_types": ["attack-pattern"],
        "description": (f"{result.get('description', '').strip()}\n\nHypothesis: {result.get('hypothesis', '').strip()}\n\n"
                        f"Measured in run {run_id}: " + "; ".join(
                            f"{m} precision {metrics[m]['precision']}, recall {metrics[m]['recall']}, "
                            f"blast-radius Jaccard {metrics[m]['blastRadius']['jaccard']}" for m in ("v1", "v2", "v3"))),
        "object_refs": report_refs,
        "external_references": [{"source_name": "mitre-attack", "external_id": t, "url": _technique_url(t)}
                                for t in result.get("mitre") or []],
        "labels": [result["family"]]})
    return {"type": "bundle", "id": _id("bundle", f"{run_id}:{scenario_id}"), "objects": list(objects.values())}


def validate_bundle(bundle):
    """Raise if the bundle is not valid STIX 2.1 or violates the Attack Flow 2.0 schema."""
    import jsonschema
    import stix2

    stix2.parse(json.dumps(bundle), allow_custom=True)
    schema = json.loads(AF_SCHEMA.read_text())
    for obj in bundle["objects"]:
        if obj["type"] in schema["$defs"]:
            jsonschema.validate(obj, {**schema["$defs"][obj["type"]], "$defs": schema["$defs"]})
            if AF_EXTENSION not in obj.get("extensions", {}):
                raise ValueError(f"{obj['id']} lacks the Attack Flow extension reference")
    ids = {obj["id"] for obj in bundle["objects"]}
    for obj in bundle["objects"]:
        for key, value in obj.items():
            refs = value if key.endswith("_refs") else [value] if key.endswith("_ref") else []
            for ref in refs:
                if isinstance(ref, str) and ref not in ids:
                    raise ValueError(f"{obj['id']}.{key} references missing {ref}")


def export_run(run_id, validate=True):
    run_dir = RESULTS_DIR / run_id
    summary = json.loads((run_dir / "summary.json").read_text())
    timestamp = summary["meta"]["finishedAt"].replace("+00:00", "Z")
    if "." in timestamp:
        head, tail = timestamp.split(".")
        timestamp = f"{head}.{tail[:3]}Z"
    out_dir = run_dir / "stix"
    out_dir.mkdir(exist_ok=True)
    written = []
    for scenario in summary["scenarios"]:
        directory = run_dir / scenario["id"]
        edges = json.loads((directory / "edges.json").read_text())
        result = json.loads((directory / "result.json").read_text())
        remediation = directory / "remediation.json"
        if remediation.exists():
            from .scenario import load_all
            source = {s.id: s for s in load_all([scenario["id"]])}.get(scenario["id"])
            declared = {f["id"]: f for f in (source.remediations if source else [])}
            fixes = json.loads(remediation.read_text())
            for fix in fixes:
                whatif = declared.get(fix["id"], {}).get("whatif", {})
                fix["whatifBlocked"] = list(whatif.get("blockedCapabilities", [])) + [
                    e[1] for e in whatif.get("blockedEdges", [])] + (
                    ["read_secret"] if whatif.get("enforceApprovedSecretReaders") else [])
            result["remediations"] = fixes
        bundle = scenario_bundle(result, edges, timestamp, run_id)
        if validate:
            validate_bundle(bundle)
        path = out_dir / f"{scenario['id']}.json"
        path.write_text(json.dumps(bundle, indent=2))
        written.append(path)
    return written
