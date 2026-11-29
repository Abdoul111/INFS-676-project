let graphData;
let cy;
let selectedSourceId = "workload:web-pod";
let graphHighlight;
let activeEnvironmentId = "snapshot";
let validationData;
let selectedScenarioId;
let policyScenarios;
let policyProfiles;
let policyData;
let policyScenariosLoaded = false;
let selectedApprovedAccounts = ["service-account:cloud-twin:api-sa"];

const validationEnvironmentByScenario = {
  "k8s-vulnerable-rbac": "vulnerable",
  "k8s-restricted-rbac": "restricted",
  "k8s-mixed-rbac": "mixed",
  "k8s-wildcard-secret-rbac": "wildcard",
  "k8s-cross-namespace-secret-binding": "cross-namespace",
  "cloud-twin-cross-cloud-path": "snapshot",
};

const validationScenarioByEnvironment = Object.fromEntries(
  Object.entries(validationEnvironmentByScenario).map(([scenarioId, environmentId]) => [
    environmentId,
    scenarioId,
  ])
);

const typeLabels = {
  workload: "Workload",
  service_account: "Service account",
  iam_role: "IAM role",
  principal: "Trust principal",
  permission: "Permission",
  s3_bucket: "S3 bucket",
  s3_object: "S3 object",
  secret: "Kubernetes Secret",
};

const sourceTypes = new Set(["workload", "service_account", "iam_role"]);
const graphNodeTypes = new Set([
  "workload",
  "service_account",
  "iam_role",
  "principal",
  "s3_bucket",
  "s3_object",
  "secret",
]);
let tooltipHideTimer;
let hoveredNodeId;

const typeColors = {
  workload: "#ff8f70",
  service_account: "#d7a7ff",
  iam_role: "#67b7ff",
  principal: "#aabbd4",
  permission: "#7186a5",
  s3_bucket: "#67d7ae",
  s3_object: "#ffd166",
  secret: "#ff6b8a",
};

const layerDefinitions = [
  { id: "layer-workloads", label: "WORKLOADS", types: ["workload"] },
  { id: "layer-identities", label: "IDENTITIES & TRUST", types: ["service_account", "iam_role", "principal"] },
  { id: "layer-storage", label: "DATA", types: ["s3_bucket", "s3_object", "secret"] },
];

function permissionDetails(data) {
  return `${data.action || "permission"} on ${(data.resource || "resource").replace("arn:aws:s3:::", "")}`;
}

function permissionEdges(data) {
  const permissions = data.nodes.filter((node) => node.type === "permission");
  const integrated = new Map();
  const seen = new Set();
  permissions.forEach((permission) => {
    const source = data.edges.find(
      (edge) => edge.relation === "has_permission" && edge.target === permission.id
    )?.source;
    const accessEdge = data.edges.find(
      (edge) =>
        edge.relation === "can_access" &&
        edge.source === source &&
        edge.action === permission.action &&
        edge.resource === permission.resource
    );
    const target = accessEdge?.target;
    if (!source || !target) return;
    const key = `${source}|${target}|${permission.action}|${permission.resource}`;
    if (seen.has(key)) return;
    seen.add(key);
    const edgeKey = `${source}|${target}`;
    if (!integrated.has(edgeKey)) {
      integrated.set(edgeKey, {
        id: `integrated-permission-${integrated.size}`,
        source,
        target,
        relation: "can_access",
        permissions: [],
      });
    }
    integrated.get(edgeKey).permissions.push({
      action: permission.action,
      resource: permission.resource,
      policy: permission.policy,
    });
  });
  return [...integrated.values()];
}

function graphViewData(data) {
  const workloadNames = new Set();
  const roleArns = new Set(
    data.nodes
      .filter((node) => node.type === "iam_role")
      .map((node) => node.arn)
  );
  const nodes = data.nodes.filter((node) => {
    if (!graphNodeTypes.has(node.type)) return false;
    if (node.type === "principal" && roleArns.has(node.name)) return false;
    if (node.type !== "workload") return true;
    if (workloadNames.has(node.name)) return false;
    workloadNames.add(node.name);
    return true;
  });
  const nodeIds = new Set(nodes.map((node) => node.id));
  const edges = data.edges.filter(
    (edge) =>
      nodeIds.has(edge.source) &&
      nodeIds.has(edge.target) &&
      edge.relation !== "has_permission" &&
      edge.relation !== "can_access" &&
      edge.relation !== "has_kubernetes_permission"
  );
  const viewEdges = [
    ...edges,
    ...permissionEdges(data).filter(
      (edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target)
    ),
    ...(data.blockedEdges || [])
      .filter((edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target))
      .map((edge, index) => ({
        ...edge,
        id: `policy-blocked-${index}`,
        policyBlocked: true,
      })),
  ];
  const connectedNodeIds = new Set();
  viewEdges.forEach((edge) => {
    connectedNodeIds.add(edge.source);
    connectedNodeIds.add(edge.target);
  });
  return {
    nodes: nodes.filter((node) => connectedNodeIds.has(node.id)),
    edges: viewEdges,
  };
}

function permissionRecordsForNode(nodeId) {
  const permissionNodes = graphData.nodes.filter((node) => node.type === "permission");
  const permissionById = new Map(permissionNodes.map((permission) => [permission.id, permission]));
  const resourceIds = new Set([nodeId]);
  const node = graphData.nodes.find((candidate) => candidate.id === nodeId);
  if (node?.type === "s3_object") {
    graphData.edges
      .filter((edge) => edge.relation === "contains" && edge.target === nodeId)
      .forEach((edge) => resourceIds.add(edge.source));
  }

  return graphData.edges
    .filter((edge) => edge.relation === "has_permission" && edge.source === nodeId)
    .map((edge) => permissionById.get(edge.target))
    .concat(
      graphData.edges
        .filter((edge) => edge.relation === "can_access" && resourceIds.has(edge.target))
        .map((accessEdge) =>
          permissionNodes.find(
            (permission) =>
              graphData.edges.some(
                (edge) =>
                  edge.relation === "has_permission" &&
                  edge.source === accessEdge.source &&
                  edge.target === permission.id
              ) &&
              permission.action === accessEdge.action &&
              permission.resource === accessEdge.resource
          )
        )
    )
    .filter(Boolean)
    .filter((permission, index, permissions) =>
      permissions.findIndex((candidate) => candidate.id === permission.id) === index
    );
}

function appendPermissionDetails(details, nodeId) {
  const permissions = permissionRecordsForNode(nodeId);
  if (!permissions.length) return;
  const row = document.createElement("div");
  const label = document.createElement("dt");
  const list = document.createElement("dd");
  label.textContent = "Permissions";
  const items = document.createElement("ul");
  permissions.forEach((permission) => {
    const item = document.createElement("li");
    item.textContent = permissionDetails(permission);
    items.append(item);
  });
  list.append(items);
  row.append(label, list);
  details.append(row);
}

function showDetails(data, nodeId) {
  const details = document.getElementById("details");
  details.replaceChildren();
  Object.entries(data).forEach(([key, value]) => {
    if (key === "parent" || key === "permissions") return;
    const row = document.createElement("div");
    const label = document.createElement("dt");
    const content = document.createElement("dd");
    label.textContent = key;
    content.textContent = typeof value === "object" ? JSON.stringify(value) : String(value);
    row.append(label, content);
    details.append(row);
  });
  if (Array.isArray(data.permissions) && data.permissions.length) {
    const row = document.createElement("div");
    const label = document.createElement("dt");
    const list = document.createElement("dd");
    label.textContent = "Permissions";
    const items = document.createElement("ul");
    data.permissions.forEach((permission) => {
      const item = document.createElement("li");
      item.textContent = permissionDetails(permission);
      items.append(item);
    });
    list.append(items);
    row.append(label, list);
    details.append(row);
  }
  if (nodeId) appendPermissionDetails(details, nodeId);
}

function layerFor(type) {
  return layerDefinitions.find((layer) => layer.types.includes(type))?.id;
}

function displayName(id) {
  return id.split(":").slice(-1)[0].split("/").pop();
}

function wrapText(value, maxLength = 20) {
  return String(value)
    .split("\n")
    .map((line) => {
      const words = line.split(/(?=[/:.*_-])|(\s+)/).filter(Boolean);
      const lines = [];
      let current = "";
      words.forEach((word) => {
        if (current && current.length + word.length > maxLength) {
          lines.push(current);
          current = "";
        }
        current += word;
      });
      if (current) lines.push(current);
      return lines.join("\n");
    })
    .join("\n");
}

function nodeLabel(element) {
  const data = element.data();
  if (data.type === "principal" && data.name.startsWith("arn:")) {
    const label = data.name.includes(":oidc-provider/")
      ? "OIDC provider"
      : data.name.split("/").pop();
    return wrapText(label, 18);
  }
  if (data.type === "permission") {
    const resource = (data.resource || "").replace("arn:aws:s3:::", "");
    return [data.action || "permission", resource]
      .filter(Boolean)
      .map((value) => wrapText(value, 18))
      .join("\n");
  }
  if (data.type === "secret") {
    return `${wrapText(data.name || "", 18)}\n${wrapText(data.namespace || "", 18)}`;
  }
  return wrapText(data.name || "", data.type === "iam_role" ? 18 : 20);
}

function secretAccessLabel(edge) {
  const verbs = edge.verbs?.length ? edge.verbs.join("/") : edge.verb || "read";
  const grant =
    edge.verbs?.includes("*") && edge.resources?.includes("*")
      ? "wildcard Secret access"
      : `${verbs} ${edge.resources?.includes("*") ? "all resources" : "Secret"}`;
  return `${grant}${edge.crossNamespace ? " · cross-namespace" : ""}`;
}

function edgeLabel(element) {
  const data = element.data();
  if (data.policyBlocked) return "blocked by OPA";
  if (data.relation === "can_read_secret") return secretAccessLabel(data);
  const labels = {
    uses_service_account: "runs as",
    maps_to_role: "maps to",
    trusts: "trusts",
    can_assume_role: "assumes",
    contains: "contains",
  };
  return labels[data.relation] || "";
}

function riskForNode(node) {
  if (node.type === "service_account") return "identity";
  if (node.type === "principal") return "takeover";
  if (node.type === "workload" && node.tier === "public") return "normal";
  if (node.type === "s3_bucket" && node.name === "cloud-twin-public") return "normal";
  if (node.type === "s3_object" && node.bucket === "cloud-twin-public") return "normal";
  if (node.type === "iam_role" && node.name === "cloud-twin-api-role") return "takeover";
  if (node.type === "iam_role" || node.type === "permission") return "backend";
  return "backend";
}

function elementsForGraph(data) {
  const layers = layerDefinitions.map((layer) => ({
    data: { id: layer.id, label: layer.label, type: "layer" },
    classes: "layer",
  }));
  const nodes = data.nodes.map((node) => ({
    data: { ...node, parent: layerFor(node.type), risk: riskForNode(node) },
  }));
  const edges = data.edges.map((edge, index) => ({
    data: { ...edge, id: `edge-${index}`, risk: edge.relation === "can_assume_role" || edge.relation === "trusts" ? "takeover" : edge.relation === "maps_to_role" ? "identity" : "backend" },
    classes: edge.policyBlocked ? "policy-blocked" : "",
  }));
  return [...layers, ...nodes, ...edges];
}

function graphPositions(nodes) {
  const graph = document.getElementById("cy");
  const width = Math.max(graph.clientWidth, 700);
  const height = Math.max(graph.clientHeight, 400);
  const positions = {};
  const layerX = {
    "layer-workloads": width * 0.18,
    "layer-identities": width * 0.5,
    "layer-storage": width * 0.82,
  };
  const counts = {};
  nodes.forEach((node) => {
    const layer = layerFor(node.type);
    counts[layer] = (counts[layer] || 0) + 1;
  });
  const maxCount = Math.max(1, ...Object.values(counts));
  const rowGap = maxCount > 1
    ? Math.min(125, Math.max(82, (height - 160) / (maxCount - 1)))
    : 0;
  const indexes = {};
  nodes.forEach((node) => {
    const layer = layerFor(node.type);
    const index = indexes[layer] || 0;
    indexes[layer] = index + 1;
    positions[node.id] = {
      x: layerX[layer],
      y: height / 2 + (index - (counts[layer] - 1) / 2) * rowGap,
    };
  });
  return positions;
}

function graphStyles() {
  return [
    {
      selector: "node.layer",
      style: {
        label: "data(label)",
        shape: "roundrectangle",
        "background-color": "#101827",
        "background-opacity": 0,
        "border-color": "#3b5578",
        "border-width": 2,
        color: "#91a7c5",
        "font-size": 11,
        "font-weight": "bold",
        "text-valign": "top",
        "text-halign": "left",
        "text-margin-x": 12,
        "text-margin-y": 10,
        padding: 28,
        "compound-sizing-wrt-labels": "include",
      },
    },
    {
      selector: "node[type]",
      style: {
        label: nodeLabel,
        "background-color": (element) => typeColors[element.data("type")] || "#8294ad",
        color: "#eef5ff",
        "font-size": 13,
        "font-weight": "bold",
        "text-wrap": "wrap",
        "text-max-width": 135,
        "text-events": "yes",
        "text-outline-color": "#101827",
        "text-outline-width": 2,
        "text-valign": "bottom",
        "text-margin-y": 8,
        width: 34,
        height: 34,
        "border-width": 2,
        "border-color": "#d9e8ff",
      },
    },
    { selector: 'node[type="workload"]', style: { shape: "roundrectangle", width: 48, height: 34 } },
    { selector: 'node[type="service_account"]', style: { shape: "diamond", width: 38, height: 38 } },
    { selector: 'node[type="iam_role"]', style: { shape: "hexagon", width: 44, height: 40 } },
    { selector: 'node[type="principal"]', style: { shape: "ellipse", "border-style": "dashed", width: 30, height: 30 } },
    { selector: 'node[type="permission"]', style: { shape: "rectangle", width: 138, height: 60, "border-style": "dotted", "font-size": 12, "text-max-width": 126, "text-valign": "center", "text-margin-y": 0 } },
    { selector: 'node[type="s3_bucket"]', style: { shape: "barrel", width: 44, height: 42 } },
    { selector: 'node[type="s3_object"]', style: { shape: "roundrectangle", width: 38, height: 30 } },
    { selector: 'node[type="secret"]', style: { shape: "roundrectangle", width: 42, height: 34 } },
    { selector: 'node[risk="normal"]', style: { "border-color": "#67d7ae" } },
    { selector: 'node[risk="backend"]', style: { "border-color": "#67b7ff" } },
    { selector: 'node[risk="identity"]', style: { "border-color": "#d7a7ff" } },
    { selector: 'node[risk="takeover"]', style: { "border-color": "#ff6b8a" } },
    {
      selector: "edge",
      style: {
        width: 1.5,
        "line-color": "#58708f",
        "target-arrow-color": "#58708f",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        label: edgeLabel,
        color: "#f1f6ff",
        "font-size": 11,
        "text-rotation": "autorotate",
        "text-outline-width": 0,
      },
    },
    {
      selector: ".policy-blocked",
      style: {
        "line-color": "#ff6b8a",
        "target-arrow-color": "#ff6b8a",
        "line-style": "dashed",
        width: 2.5,
      },
    },
    { selector: 'edge[risk="takeover"]', style: { "line-color": "#ff6b8a", "target-arrow-color": "#ff6b8a", width: 2.5 } },
    { selector: 'edge[risk="identity"]', style: { "line-color": "#d7a7ff", "target-arrow-color": "#d7a7ff", width: 2 } },
    { selector: ".highlighted", style: { "border-width": 4, "border-color": "#ffffff", "line-color": "#73d0ff", "target-arrow-color": "#73d0ff", width: 4, opacity: 1 } },
    { selector: ".faded", style: { opacity: 0.42 } },
  ];
}

function graphEdgeKey(edge) {
  return `${edge.source}|${edge.relation}|${edge.target}`;
}

function updateHighlightButton() {
  const button = document.getElementById("highlightButton");
  const active = Boolean(graphHighlight);
  button.setAttribute("aria-pressed", String(active));
  button.textContent = active ? "Clear highlight" : "Show reachable";
}

function clearGraphHighlight() {
  graphHighlight = undefined;
  if (cy) cy.elements().removeClass("highlighted faded");
  updateHighlightButton();
  updateStatus();
}

function highlightPath(path) {
  graphHighlight = { mode: "path", nodes: [...path.nodes] };
  applyGraphHighlight();
}

function applyGraphHighlight() {
  if (!cy || !graphData || !graphHighlight) return;
  const sourceData = graphData.reachability?.[selectedSourceId];
  if (!sourceData) {
    clearGraphHighlight();
    updateStatus(`No reachability data for ${displayName(selectedSourceId)}.`);
    return;
  }

  let selectedPath;
  if (graphHighlight.mode === "path") {
    selectedPath = sourceData.paths.find(
      (path) =>
        path.nodes.length === graphHighlight.nodes.length &&
        path.nodes.every((nodeId, index) => nodeId === graphHighlight.nodes[index])
    );
    if (!selectedPath) graphHighlight = { mode: "reachability" };
  }

  const activePaths = selectedPath ? [selectedPath] : sourceData.paths;
  const highlightedNodes = selectedPath
    ? new Set(selectedPath.nodes)
    : new Set([selectedSourceId, ...sourceData.reachableNodes]);
  const pathEdges = new Set(
    activePaths.flatMap((path) => path.edges.map(graphEdgeKey))
  );
  cy.elements().removeClass("highlighted faded");
  cy.elements().forEach((element) => {
    if (element.isNode() && highlightedNodes.has(element.id())) {
      element.addClass("highlighted");
    } else if (
      element.isEdge() &&
      pathEdges.has(
        graphEdgeKey({
          source: element.data("source"),
          relation: element.data("relation"),
          target: element.data("target"),
        })
      )
    ) {
      element.addClass("highlighted");
    } else {
      element.addClass("faded");
    }
  });
  updateHighlightButton();
  const blockedCount = graphData.blockedEdges?.length || 0;
  const policyState = policyData ? "after OPA" : "baseline";
  updateStatus(
    selectedPath
      ? `Selected path · ${selectedPath.edges.length} hops from ${displayName(selectedSourceId)} · ${policyState} · ${blockedCount} blocked.`
      : sourceData.paths.length
        ? `${sourceData.reachableNodes.length} reachable entities from ${displayName(selectedSourceId)} · ${policyState} · ${blockedCount} blocked.`
        : `No modeled paths from ${displayName(selectedSourceId)} · ${policyState} · ${blockedCount} blocked.`
  );
}

function renderPaths() {
  const list = document.getElementById("paths");
  list.replaceChildren();
  const sourceData = graphData.reachability?.[selectedSourceId];
  const paths = sourceData ? sourceData.paths : graphData.predictedPaths;
  if (!paths?.length) {
    const empty = document.createElement("li");
    empty.textContent = "No modeled paths from this identity.";
    list.append(empty);
    return;
  }
  paths.forEach((path) => {
    const item = document.createElement("li");
    item.textContent = path.nodes.map(displayName).join(" → ");
    item.title = path.nodes.join(" → ");
    item.addEventListener("click", () => highlightPath(path));
    list.append(item);
  });
}

function renderSourcePicker() {
  const select = document.getElementById("sourceSelect");
  select.replaceChildren();
  const visibleNodeIds = new Set(graphViewData(graphData).nodes.map((node) => node.id));
  const sourceNodes = [];
  const sourceLabels = new Set();
  graphData.nodes.forEach((node) => {
    if (
      !sourceTypes.has(node.type) ||
      !visibleNodeIds.has(node.id) ||
      !graphData.reachability?.[node.id]
    ) return;
    const label = `${typeLabels[node.type] || node.type}: ${node.name || node.id}`;
    if (sourceLabels.has(label)) return;
    sourceLabels.add(label);
    sourceNodes.push(node);
  });
  sourceNodes.forEach((node) => {
    const option = document.createElement("option");
    option.value = node.id;
    option.textContent = `${typeLabels[node.type] || node.type}: ${node.name || node.id}`;
    option.selected = node.id === selectedSourceId;
    select.append(option);
  });
  if (!sourceNodes.some((node) => node.id === selectedSourceId)) {
    const previousName = displayName(selectedSourceId);
    selectedSourceId =
      sourceNodes.find((node) => displayName(node.id) === previousName)?.id ||
      sourceNodes.find((node) => node.id === "workload:web-pod")?.id ||
      sourceNodes.find((node) => node.id === "workload:cloud-twin:web-pod")?.id ||
      sourceNodes[0]?.id;
    select.value = selectedSourceId;
  }
}

function updatePolicyContext(message, noEffect) {
  const note = document.getElementById("policyContextNote");
  const tryButton = document.getElementById("tryRecommendedScenarioButton");
  const profile = selectedPolicyProfile();
  const environmentId = profile?.recommendedScenario;
  note.textContent = message;
  note.className = `policy-context${noEffect ? " no-effect" : ""}`;
  tryButton.hidden =
    !noEffect ||
    !environmentId ||
    environmentId === document.getElementById("policyScenarioSelect").value ||
    !policyScenarios?.some((scenario) => scenario.scenarioId === environmentId);
  tryButton.textContent = profile?.recommendedAction || "Load recommended case";
  tryButton.dataset.environment = environmentId || "";
}

function highlightReachability(sourceId) {
  if (!cy || !graphData) return;
  selectedSourceId = sourceId;
  graphHighlight = { mode: "reachability" };
  renderPaths();
  applyGraphHighlight();
}

function updateStatus(message) {
  if (!graphData) {
    document.getElementById("status").textContent = message || "Loading graph…";
    return;
  }
  const view = graphViewData(graphData);
  const sourceData = graphData.reachability?.[selectedSourceId];
  const paths = sourceData?.paths || graphData.predictedPaths || [];
  const blockedCount = view.edges.filter((edge) => edge.policyBlocked).length;
  document.getElementById("status").textContent =
    message ||
    `Graph ready · ${view.nodes.length} items · ${view.edges.length - blockedCount} links · ${blockedCount} blocked · ${paths.length} paths`;
}

function createElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function statusClass(status) {
  const value = String(status || "").toLowerCase().replaceAll("_", "-");
  if (["pass", "match", "allow", "reachable"].includes(value)) return "pass";
  if (["fail", "mismatch", "deny", "blocked"].includes(value)) return "fail";
  if (["not-run", "partial"].includes(value)) return value;
  return "neutral";
}

function appendStatus(parent, label, status) {
  const badge = createElement("span", `status-pill ${statusClass(status)}`, label);
  parent.append(badge);
  return badge;
}

function classificationLabel(classification) {
  const labels = {
    "positive-control": "Positive control",
    "negative-control": "Negative control",
    "problematic-edge-case": "Problematic edge case",
    "problematic-model-gap": "Model limitation",
  };
  return labels[classification] || classification || "Unclassified";
}

function reachabilityLabel(value) {
  if (value === null || value === undefined) return "Not run";
  return value ? "Reachable" : "Blocked";
}

function shortScenarioNode(id) {
  const lastPart = String(id).split(":").pop();
  return lastPart.split("/").pop();
}

function scenarioNodeType(id) {
  return String(id).split(":")[0].replaceAll("_", "-");
}

function renderScenarioList() {
  const select = document.getElementById("validationScenarioSelect");
  select.replaceChildren();
  validationData.scenarios.forEach((scenario) => {
    const option = createElement(
      "option",
      "",
      `${scenario.title}${scenario.problematic ? " · flagged" : ""}`
    );
    option.value = scenario.scenarioId;
    select.append(option);
  });
  select.value = selectedScenarioId;
}

function appendOutcome(parent, label, value, status) {
  const card = createElement("div", "outcome-card");
  card.append(
    createElement("span", "", label),
    createElement("strong", `outcome-value ${statusClass(status)}`, value)
  );
  parent.append(card);
}

function renderScenarioPath(parent, scenario) {
  const heading = createElement("div", "detail-section-heading");
  heading.append(
    createElement("span", "", "Representative predicted path"),
    createElement(
      "span",
      "path-count",
      scenario.predictedPathCount > 1
        ? `${scenario.predictedPathCount} predicted routes`
        : scenario.predictedPathCount === 1
          ? "1 predicted route"
          : "No predicted route"
    )
  );
  parent.append(heading);
  const path = scenario.predictedPaths?.[0];
  if (!path || !path.nodes.length) {
    parent.append(
      createElement("p", "empty-path", "The model predicts that the target is not reachable in this scenario.")
    );
    return;
  }

  const flow = createElement("div", "path-flow");
  path.nodes.forEach((nodeId, index) => {
    const node = createElement("span", "path-node");
    node.dataset.type = scenarioNodeType(nodeId);
    node.title = nodeId;
    node.append(
      createElement("small", "", scenarioNodeType(nodeId).replaceAll("-", " ")),
      createElement("strong", "", shortScenarioNode(nodeId))
    );
    flow.append(node);
    if (index < path.nodes.length - 1) {
      const arrow = createElement("span", "path-arrow", "→");
      arrow.setAttribute("aria-label", path.relations[index] || "leads to");
      arrow.title = path.relations[index] || "leads to";
      flow.append(arrow);
    }
  });
  parent.append(flow);
  if (scenario.predictedPathCount > 1) {
    parent.append(createElement("p", "path-note", "One representative route is shown; the count includes alternate graph paths."));
  }
}

function policyProjectedReachability(scenario) {
  const environmentId = document.getElementById("policyScenarioSelect").value;
  if (!policyData || policyData.scenarioId !== environmentId) return null;
  const paths = policyData.graph.after.reachability?.[scenario.startNode]?.paths || [];
  const nodeById = new Map(
    policyData.graph.after.nodes.map((node) => [node.id, node])
  );
  const targetIds = scenario.target.nodeIds || [];
  const targetTypes = scenario.target.types || [];
  return paths.some((path) => {
    const targetId = path.nodes[path.nodes.length - 1];
    return targetIds.includes(targetId) || targetTypes.includes(nodeById.get(targetId)?.type);
  });
}

function renderChecks(parent, checks) {
  parent.append(createElement("div", "detail-section-heading", "Action checks"));
  if (!checks.length) {
    parent.append(createElement("p", "empty-path", "No action-level checks are defined for this scenario."));
    return;
  }
  const header = createElement("div", "check-row check-head");
  ["Action", "Resource", "Expected", "Observed", "Result"].forEach((label) => {
    header.append(createElement("span", "", label));
  });
  const list = createElement("div", "check-list");
  list.append(header);
  checks.forEach((check) => {
    const row = createElement("div", "check-row");
    const cells = [
      ["Action", check.action],
      ["Resource", check.resource],
      ["Expected", check.expectedOutcome],
      ["Observed", check.observedOutcome || "NOT RUN"],
      ["Result", check.status.replaceAll("_", " ")],
    ];
    cells.forEach(([label, value]) => {
      const cell = createElement("span", "check-cell", value);
      cell.dataset.label = label;
      if (label === "Expected" || label === "Observed" || label === "Result") {
        cell.classList.add("check-status");
        cell.classList.add(statusClass(label === "Result" ? check.status : value));
      }
      row.append(cell);
    });
    list.append(row);
  });
  parent.append(list);
}

function renderScenarioDetail(scenario) {
  const detail = document.getElementById("scenarioDetail");
  detail.replaceChildren();

  const heading = createElement("div", "detail-heading");
  const titleGroup = createElement("div");
  titleGroup.append(
    createElement("h3", "", scenario.title),
    createElement("p", "detail-description", scenario.description)
  );
  const badges = createElement("div", "detail-badges");
  badges.append(
    createElement(
      "span",
      `classification-badge ${scenario.classification}`,
      classificationLabel(scenario.classification)
    )
  );
  appendStatus(badges, `Model ${scenario.modelStatus}`, scenario.modelStatus);
  appendStatus(badges, scenario.observedStatus.replaceAll("_", " "), scenario.observedStatus);
  heading.append(titleGroup, badges);
  detail.append(heading);

  const meta = createElement("div", "detail-meta");
  meta.append(
    createElement("span", "", `Environment · ${scenario.environment.replaceAll("-", " ")}`),
    createElement("span", "", `Start · ${shortScenarioNode(scenario.startNode)}`)
  );
  detail.append(meta);

  const outcomes = createElement("section", "detail-section");
  outcomes.append(createElement("div", "detail-section-heading", "Reachability comparison"));
  const outcomeGrid = createElement("div", "outcome-grid");
  appendOutcome(
    outcomeGrid,
    "Scenario expectation",
    reachabilityLabel(scenario.expectedReachable),
    scenario.expectedReachable ? "reachable" : "blocked"
  );
  appendOutcome(
    outcomeGrid,
    "Graph prediction",
    reachabilityLabel(scenario.predictedReachable),
    scenario.predictedReachable ? "reachable" : "blocked"
  );
  appendOutcome(
    outcomeGrid,
    "Observed outcome",
    reachabilityLabel(scenario.observedReachable),
    scenario.observedReachable === null
      ? scenario.observedStatus
      : scenario.observedReachable
        ? "reachable"
        : "blocked"
  );
  const policyReachable = policyProjectedReachability(scenario);
  if (policyReachable !== null) {
    appendOutcome(
      outcomeGrid,
      "After OPA",
      reachabilityLabel(policyReachable),
      policyReachable ? "reachable" : "blocked"
    );
  }
  outcomes.append(outcomeGrid);
  detail.append(outcomes);

  const pathSection = createElement("section", "detail-section");
  renderScenarioPath(pathSection, scenario);
  detail.append(pathSection);

  const checksSection = createElement("section", "detail-section");
  renderChecks(checksSection, scenario.checks || []);
  detail.append(checksSection);

  if (scenario.problematic && scenario.problemNotes.length) {
    const callout = createElement("aside", "problem-callout");
    callout.append(createElement("strong", "", "Why this scenario is flagged"));
    const notes = createElement("ul");
    scenario.problemNotes.forEach((note) => notes.append(createElement("li", "", note)));
    callout.append(notes);
    detail.append(callout);
  }
  if (scenario.observation) {
    detail.append(
      createElement(
        "p",
        "observation-meta",
        `Observed in ${scenario.observation.environment} · ${scenario.observation.executedAt} · ${scenario.observation.method}`
      )
    );
  }
}

function renderValidationSources(sources) {
  const list = document.getElementById("sourceList");
  list.replaceChildren();
  sources.forEach((source) => {
    const item = createElement("article", "source-item");
    item.append(
      createElement("strong", "", source.title),
      createElement("p", "source-kind", source.kind.replaceAll("-", " "))
    );
    const link = createElement("a", "", "Open comparison resource ↗");
    if (source.url.startsWith("https://")) {
      link.href = source.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
    item.append(link);
    const limits = createElement("details", "source-limits");
    limits.append(createElement("summary", "", "Fit and limitations"));
    limits.append(createElement("p", "", `${source.fit} ${source.caveat}`));
    item.append(limits);
    list.append(item);
  });
  document.getElementById("sourceCount").textContent = sources.length;
}

function renderValidation() {
  if (!validationData) return;
  const { summary, metrics } = validationData;
  document.getElementById("metricModel").textContent =
    `${summary.modelPassCount}/${summary.scenarioCount}`;
  document.getElementById("metricObserved").textContent =
    `${summary.fullyObservedScenarioCount}/${summary.scenarioCount}`;
  document.getElementById("metricAccuracy").textContent =
    metrics.accuracy === null ? "NOT SCORED" : `${Math.round(metrics.accuracy * 100)}%`;
  document.getElementById("metricProblems").textContent = summary.problematicScenarioCount;
  document.getElementById("scenarioCount").textContent = summary.scenarioCount;
  const evidence = document.getElementById("validationEvidence");
  evidence.textContent = validationData.evidenceLevel.replaceAll("_", " ");
  evidence.title = validationData.overallModelStatus === "PASS"
    ? "Model checks agree with their scenario expectations; this is not empirical validation."
    : "At least one graph prediction differs from its scenario expectation.";
  const run = document.getElementById("validationRun");
  run.textContent = `Updated ${new Date(validationData.generatedAt).toLocaleString()}`;
  run.title = validationData.runId;

  const snapshot = validationData.baseSnapshot;
  const collected = snapshot.collectedAt ? new Date(snapshot.collectedAt).toLocaleString() : "unknown time";
  document.getElementById("snapshotProvenance").textContent =
    `${collected} · ${snapshot.region || "region unknown"} · ${snapshot.endpoint || "endpoint unknown"}`;

  if (!validationData.scenarios.length) {
    document.getElementById("validationScenarioSelect").replaceChildren();
    document.getElementById("scenarioDetail").replaceChildren(
      createElement("p", "empty-state", "No scenarios are present in the validation catalog.")
    );
  } else {
    if (!validationData.scenarios.some((scenario) => scenario.scenarioId === selectedScenarioId)) {
      selectedScenarioId =
        validationScenarioByEnvironment.snapshot &&
        validationData.scenarios.some(
          (scenario) => scenario.scenarioId === validationScenarioByEnvironment.snapshot
        )
          ? validationScenarioByEnvironment.snapshot
          : validationData.scenarios[0].scenarioId;
    }
    renderScenarioList();
    renderScenarioDetail(
      validationData.scenarios.find((scenario) => scenario.scenarioId === selectedScenarioId)
    );
  }
  renderValidationSources(validationData.dataSources || []);
}

async function loadValidation() {
  const button = document.getElementById("refreshValidationButton");
  const error = document.getElementById("validationError");
  button.disabled = true;
  button.textContent = "Refreshing…";
  error.hidden = true;
  try {
    const response = await fetch("/api/validation", { cache: "no-store" });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `Validation request failed: ${response.status}`);
    validationData = payload;
    renderValidation();
  } catch (requestError) {
    error.textContent = requestError.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Refresh scenarios";
  }
}

function selectedPolicyScenario() {
  return policyScenarios?.find(
    (scenario) => scenario.scenarioId === document.getElementById("policyScenarioSelect").value
  );
}

function selectedPolicyProfile() {
  const profileId = document.getElementById("policyProfileSelect").value;
  return policyProfiles?.find((profile) => profile.profileId === profileId);
}

function renderPolicyProfile() {
  const profile = selectedPolicyProfile();
  if (!profile) return;
  document.getElementById("policyProfileTitle").textContent = profile.title;
  document.getElementById("policyProfileDescription").textContent = profile.description;
  document.getElementById("policyToggleLabel").textContent = profile.toggleLabel;
  document.getElementById("approvedReaderControls").hidden = !profile.usesApprovedReaders;
  document.getElementById("policyHelp").textContent = profile.usesApprovedReaders
    ? "Changing this rule or the allow-list re-evaluates the graph."
    : "This rule filters only matching graph edges; non-matching routes stay visible.";
}

function renderApprovedReaders() {
  const container = document.getElementById("approvedReaders");
  container.replaceChildren();
  const scenario = selectedPolicyScenario();
  selectedApprovedAccounts = selectedApprovedAccounts.filter((account) =>
    scenario?.serviceAccounts.includes(account)
  );
  const accounts = scenario?.serviceAccounts || [];
  updatePolicyContext(
    accounts.length
      ? `${accounts.length} ServiceAccount(s) available for this rule.`
      : "No modeled Secret-reader identities are present in this environment.",
    !accounts.length
  );
  accounts.forEach((account) => {
    const label = createElement("label", "reader-option");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = account;
    checkbox.checked = selectedApprovedAccounts.includes(account);
    label.append(
      checkbox,
      createElement("span", "", account.replace("service-account:", "").replaceAll(":", " / "))
    );
    container.append(label);
  });
  if (!container.childElementCount) {
    container.append(
      createElement("p", "empty-state", "No modeled Secret-reader identities in this environment.")
    );
  }
}

function policyRequestBody() {
  const enabled = document.getElementById("policyEnabled").checked;
  return {
    scenarioId: document.getElementById("policyScenarioSelect").value,
    profileId: document.getElementById("policyProfileSelect").value,
    enabled,
    enforceApprovedSecretReaders: enabled,
    approvedServiceAccounts: Array.from(
      document.querySelectorAll("#approvedReaders input:checked"),
      (checkbox) => checkbox.value
    ),
  };
}

function showPolicyError(message) {
  const error = document.getElementById("policyError");
  error.textContent = message;
  error.hidden = !message;
}

async function updateOpaStatus() {
  const badge = document.getElementById("opaStatus");
  const runButton = document.getElementById("evaluatePolicyButton");
  const startButton = document.getElementById("startOpaButton");
  try {
    const response = await fetch("/api/policy/status", { cache: "no-store" });
    const status = await response.json();
    if (!response.ok) throw new Error(status.error || `OPA status failed: ${response.status}`);
    const ready = status.connected && status.policyLoaded;
    badge.className = `opa-status ${ready ? "ready" : "offline"}`;
    badge.textContent = ready
      ? "OPA ready"
      : status.connected
        ? "Policy module missing"
        : "OPA offline";
    startButton.hidden = ready;
    runButton.disabled = !ready;
    if (!policyData) {
      document.getElementById("policyRunInfo").textContent = ready
        ? "OPA is ready. Changes are evaluated against the selected graph fixture."
        : "Start the local OPA service to evaluate policy changes.";
    }
    return ready;
  } catch (error) {
    badge.className = "opa-status offline";
    badge.textContent = "OPA status unavailable";
    startButton.hidden = false;
    runButton.disabled = true;
    showPolicyError(error.message);
    return false;
  }
}

async function loadPolicyLab() {
  showPolicyError("");
  try {
    if (!policyScenariosLoaded) {
      const [scenarioResponse, profileResponse] = await Promise.all([
        fetch("/api/policy/scenarios", { cache: "no-store" }),
        fetch("/api/policy/profiles", { cache: "no-store" }),
      ]);
      const [scenarioPayload, profilePayload] = await Promise.all([
        scenarioResponse.json(),
        profileResponse.json(),
      ]);
      if (!scenarioResponse.ok) {
        throw new Error(scenarioPayload.error || `Scenario request failed: ${scenarioResponse.status}`);
      }
      if (!profileResponse.ok) {
        throw new Error(profilePayload.error || `Policy profile request failed: ${profileResponse.status}`);
      }
      policyScenarios = scenarioPayload.scenarios;
      policyProfiles = profilePayload.profiles;
      const select = document.getElementById("policyScenarioSelect");
      select.replaceChildren();
      policyScenarios.forEach((scenario) => {
        const option = createElement("option", "", scenario.label);
        option.value = scenario.scenarioId;
        select.append(option);
      });
      select.value = policyScenarios.some((scenario) => scenario.scenarioId === "snapshot")
        ? "snapshot"
        : policyScenarios[0]?.scenarioId;
      const profileSelect = document.getElementById("policyProfileSelect");
      profileSelect.replaceChildren();
      policyProfiles.forEach((profile) => {
        const option = createElement("option", "", profile.label);
        option.value = profile.profileId;
        profileSelect.append(option);
      });
      profileSelect.value = "approved-readers";
      renderPolicyProfile();
      policyScenariosLoaded = true;
      renderApprovedReaders();
    }

    if (await updateOpaStatus() && !policyData) await evaluatePolicy();
  } catch (error) {
    showPolicyError(error.message);
  }
}

function syncValidationScenario(environmentId) {
  const matchingScenarioId = validationScenarioByEnvironment[environmentId];
  if (
    matchingScenarioId &&
    validationData?.scenarios.some((scenario) => scenario.scenarioId === matchingScenarioId)
  ) {
    selectedScenarioId = matchingScenarioId;
    renderValidation();
  }
}

async function loadEnvironmentGraph(environmentId) {
  if (environmentId === "snapshot") {
    await loadGraph();
    return;
  }
  const response = await fetch(
    `/api/policy/graph?scenarioId=${encodeURIComponent(environmentId)}`,
    { cache: "no-store" }
  );
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `Scenario graph request failed: ${response.status}`);
  }
  graphData = payload.graph;
  graphData.blockedEdges = [];
  renderGraph();
}

async function changeEnvironment() {
  const environmentId = document.getElementById("policyScenarioSelect").value;
  const selector = document.getElementById("policyScenarioSelect");
  const validationSelector = document.getElementById("validationScenarioSelect");
  const previousEnvironmentId = activeEnvironmentId;
  selector.disabled = true;
  validationSelector.disabled = true;
  policyData = undefined;
  document.getElementById("policyImpactNote").hidden = true;
  ["policySecretPaths", "policySensitiveTargets", "policyReachableEntities", "policyBlockedEdges"]
    .forEach((id) => {
      document.getElementById(id).textContent = "—";
    });
  document.getElementById("policyRunInfo").textContent = "Loading the selected environment…";
  updateStatus("Loading the selected environment…");
  showPolicyError("");
  syncValidationScenario(environmentId);
  const defaultAccount = "service-account:cloud-twin:api-sa";
  selectedApprovedAccounts = selectedPolicyScenario()?.serviceAccounts.includes(defaultAccount)
    ? [defaultAccount]
    : [];
  renderApprovedReaders();
  try {
    await loadEnvironmentGraph(environmentId);
    activeEnvironmentId = environmentId;
    if (await updateOpaStatus()) await evaluatePolicy();
    else {
      document.getElementById("policyRunInfo").textContent =
        "Showing the unfiltered graph. Start OPA to apply the selected rule.";
    }
  } catch (error) {
    showPolicyError(error.message);
    document.getElementById("policyRunInfo").textContent =
      "The selected environment could not be loaded.";
    selector.value = previousEnvironmentId;
    syncValidationScenario(previousEnvironmentId);
    updateStatus(`Environment load failed: ${error.message}`);
  } finally {
    selector.disabled = false;
    validationSelector.disabled = false;
  }
}

function selectValidationScenario(scenarioId) {
  selectedScenarioId = scenarioId;
  renderValidation();
  const environmentId = validationEnvironmentByScenario[scenarioId];
  const environmentSelect = document.getElementById("policyScenarioSelect");
  if (environmentId && environmentSelect.value !== environmentId) {
    environmentSelect.value = environmentId;
    changeEnvironment();
  }
}

function policyNodeLabel(node) {
  if (!node) return "Unknown node";
  if (node.type === "s3_object") return `${node.name || node.id} · ${node.bucket}`;
  const name = node.name || node.id;
  const namespace = node.namespace ? ` · ${node.namespace}` : "";
  return `${name}${namespace}`;
}

function policyEdgeLabel(edge) {
  if (edge.relation === "can_read_secret") {
    const provenance = [edge.role, edge.roleBinding].filter(Boolean).join(" · ");
    return [secretAccessLabel(edge), provenance].filter(Boolean).join(" · ");
  }
  const labels = {
    uses_service_account: "runs as",
    maps_to_role: "maps to IAM role",
    can_assume_role: "can assume role",
    can_access: edge.action || "can access",
    has_role_binding: "bound by",
    inherits_role: "inherits role",
  };
  return labels[edge.relation] || edge.relation.replaceAll("_", " ");
}

function renderPolicyPaths(containerId, paths, nodeById, emptyMessage) {
  const container = document.getElementById(containerId);
  container.replaceChildren();
  if (!paths.length) {
    container.append(createElement("p", "policy-path-empty", emptyMessage));
    return;
  }

  paths.forEach((path) => {
    const flow = createElement("div", "policy-path");
    path.nodes.forEach((nodeId, index) => {
      const node = nodeById.get(nodeId);
      const chip = createElement("span", "policy-path-node", policyNodeLabel(node));
      chip.dataset.type = node?.type || "unknown";
      chip.title = nodeId;
      flow.append(chip);
      if (index < path.nodes.length - 1) {
        const step = createElement("span", "policy-path-step");
        step.append(
          createElement("span", "", "→"),
          createElement("small", "", policyEdgeLabel(path.edges[index]))
        );
        flow.append(step);
      }
    });
    container.append(flow);
  });
}

function renderPolicyResult(result) {
  const before = result.before;
  const after = result.after;
  const profile = result.profile;
  const profileId = profile.profileId;
  const focusLabel =
    profileId === "stop-role-chaining" || profileId === "sensitive-s3-boundary"
      ? "Sensitive S3 paths"
      : profileId === "defense-in-depth"
        ? "Sensitive paths"
        : "Secret paths";
  const focusBefore =
    profileId === "stop-role-chaining" || profileId === "sensitive-s3-boundary"
      ? before.s3ObjectPathCount
      : profileId === "defense-in-depth"
        ? before.secretPathCount + before.s3ObjectPathCount
        : before.secretPathCount;
  const focusAfter =
    profileId === "stop-role-chaining" || profileId === "sensitive-s3-boundary"
      ? after.s3ObjectPathCount
      : profileId === "defense-in-depth"
        ? after.secretPathCount + after.s3ObjectPathCount
        : after.secretPathCount;
  document.getElementById("beforeSecretHeading").textContent =
    `Kubernetes Secret paths · ${before.secretPathCount}`;
  document.getElementById("afterSecretHeading").textContent =
    `Kubernetes Secret paths · ${after.secretPathCount}`;
  document.getElementById("beforeS3Heading").textContent =
    `Sensitive S3 paths · ${before.s3ObjectPathCount}`;
  document.getElementById("afterS3Heading").textContent =
    `Sensitive S3 paths · ${after.s3ObjectPathCount}`;
  document.getElementById("policyFocusMetricLabel").textContent = focusLabel;
  document.getElementById("policySecretPaths").textContent = `${focusBefore} → ${focusAfter}`;
  document.getElementById("policySensitiveTargets").textContent =
    `${before.sensitiveTargetCount} → ${after.sensitiveTargetCount}`;
  document.getElementById("policyReachableEntities").textContent =
    `${before.reachableNodeCount} → ${after.reachableNodeCount}`;
  document.getElementById("policyBlockedEdges").textContent =
    result.graph.blockedEdges.length;
  const blockedEdges = result.graph.blockedEdges;
  const policyEnabled = result.policy.enabled;
  updatePolicyContext(
    !policyEnabled
      ? "This guardrail is off; the graph shows the unchanged baseline."
      : blockedEdges.length
        ? `${blockedEdges.length} modeled edge(s) were denied by ${profile.label}. The graph shows the remaining routes.`
        : profile.noEffectMessage,
    policyEnabled && blockedEdges.length === 0
  );

  const nodeById = new Map(result.graph.nodes.map((node) => [node.id, node]));
  renderPolicyPaths(
    "beforeSecretPaths",
    before.secretPaths,
    nodeById,
    "No path to a Kubernetes Secret exists in this baseline."
  );
  renderPolicyPaths(
    "afterSecretPaths",
    after.secretPaths,
    nodeById,
    "No modeled path to a Kubernetes Secret remains after this policy."
  );
  renderPolicyPaths(
    "beforeS3Paths",
    before.s3Paths,
    nodeById,
    "No path to a sensitive S3 object exists in this baseline."
  );
  renderPolicyPaths(
    "afterS3Paths",
    after.s3Paths,
    nodeById,
    "No modeled path to a sensitive S3 object remains."
  );

  const impact = document.getElementById("policyImpactNote");
  impact.replaceChildren();
  impact.className = "policy-impact";
  const blockedByRelation = {};
  blockedEdges.forEach((edge) => {
    const relationLabels = {
      can_read_secret: "Secret read",
      can_assume_role: "role assumption",
      can_access: "S3 access",
    };
    const label = relationLabels[edge.relation] || edge.relation.replaceAll("_", " ");
    blockedByRelation[label] = (blockedByRelation[label] || 0) + 1;
  });
  const blockedSummary = Object.entries(blockedByRelation)
    .map(([label, count]) => `${count} ${label} link(s)`)
    .join(", ");
  const removedSecretPaths = before.secretPathCount - after.secretPathCount;
  const removedSensitiveS3Paths = before.s3ObjectPathCount - after.s3ObjectPathCount;
  const impactDetails = [];
  if (removedSecretPaths > 0) {
    impactDetails.push(`${removedSecretPaths} Secret route(s) removed`);
  }
  if (removedSensitiveS3Paths > 0) {
    impactDetails.push(`${removedSensitiveS3Paths} sensitive S3 route(s) removed`);
  }
  if (removedSensitiveS3Paths > 0 && after.publicS3ObjectPathCount > 0) {
    impactDetails.push(`${after.publicS3ObjectPathCount} public S3 route(s) remain`);
  }
  if (before.roleAssumptionPathCount > after.roleAssumptionPathCount) {
    impactDetails.push("the IAM role-chaining route is cut");
  }
  if (blockedEdges.length) {
    impact.append(
      createElement(
        "strong",
        "",
        `${blockedSummary} blocked. `
      ),
      createElement("span", "", impactDetails.length
        ? `${impactDetails.join("; ")}.`
        : "A matching edge was removed, but alternate modeled routes still reach the same target.")
    );
    if (after.secretPathCount || after.s3ObjectPathCount) impact.classList.add("partial");
  } else if (!policyEnabled) {
    impact.append(
      createElement("strong", "", "Guardrail disabled. "),
      createElement("span", "", "The baseline graph and its routes are unchanged.")
    );
    impact.classList.add("partial");
  } else {
    impact.append(
      createElement("strong", "", "No graph edges matched this guardrail. "),
      createElement("span", "", profile.noEffectMessage)
    );
    impact.classList.add("partial");
  }
  impact.hidden = false;

  document.getElementById("policyRunInfo").textContent =
    `${result.scenarioLabel} · ${profile.label} · graph edges ${result.graph.edgeCountBefore} → ${result.graph.edgeCountAfter}.`;
  policyData = result;
  graphData = {
    ...result.graph.after,
    blockedEdges: result.graph.blockedEdges,
  };
  renderGraph();
  renderValidation();
}

function setPolicyControlsDisabled(disabled) {
  document.getElementById("policyScenarioSelect").disabled = disabled;
  document.getElementById("policyProfileSelect").disabled = disabled;
  document.getElementById("validationScenarioSelect").disabled = disabled;
  document.getElementById("policyEnabled").disabled = disabled;
  document.querySelectorAll("#approvedReaders input").forEach((input) => {
    input.disabled = disabled;
  });
}

async function evaluatePolicy() {
  const button = document.getElementById("evaluatePolicyButton");
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = "Evaluating…";
  setPolicyControlsDisabled(true);
  document.getElementById("policyRunInfo").textContent = "Evaluating graph with OPA…";
  showPolicyError("");
  try {
    const response = await fetch("/api/policy/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(policyRequestBody()),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `Policy evaluation failed: ${response.status}`);
    renderPolicyResult(payload);
  } catch (error) {
    showPolicyError(error.message);
  } finally {
    button.textContent = "Apply policy";
    button.disabled = !(await updateOpaStatus());
    setPolicyControlsDisabled(false);
  }
}

async function startOpa() {
  const button = document.getElementById("startOpaButton");
  button.disabled = true;
  button.textContent = "Starting OPA…";
  showPolicyError("");
  try {
    const response = await fetch("/api/policy/start", { method: "POST" });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `OPA startup failed: ${response.status}`);
    await updateOpaStatus();
    await evaluatePolicy();
  } catch (error) {
    showPolicyError(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Start OPA";
  }
}

function renderGraph() {
  if (cy) cy.destroy();
  const view = graphViewData(graphData);
  cy = cytoscape({
    container: document.getElementById("cy"),
    elements: elementsForGraph(view),
    style: graphStyles(),
    layout: { name: "preset", positions: graphPositions(view.nodes), fit: true, padding: 70 },
    userZoomingEnabled: false,
  });
  cy.on("tap", "node[type]", (event) => showDetails(event.target.data(), event.target.id()));
  cy.on("tap", "edge", (event) => showDetails(event.target.data()));
  cy.on("mouseover", "node[type]", (event) => showNodeTooltip(event.target));
  cy.on("mouseout", "node[type]", scheduleTooltipHide);
  updateStatus();
  renderSourcePicker();
  renderPaths();
  applyGraphHighlight();
}

function showNodeTooltip(node) {
  clearTimeout(tooltipHideTimer);
  hoveredNodeId = node.id();
  const tooltip = document.getElementById("graphTooltip");
  const permissions = permissionRecordsForNode(node.id());
  if (!permissions.length) {
    hideGraphTooltip();
    return;
  }
  tooltip.textContent = [node.data("name"), ...permissions.map(permissionDetails)].join("\n");
  positionGraphTooltip(node.renderedPosition());
}

function scheduleTooltipHide() {
  clearTimeout(tooltipHideTimer);
  tooltipHideTimer = setTimeout(() => {
    hoveredNodeId = undefined;
    hideGraphTooltip();
  }, 100);
}

function positionGraphTooltip(position) {
  const tooltip = document.getElementById("graphTooltip");
  tooltip.style.left = `${Math.min(position.x + 14, cy.width() - 280)}px`;
  tooltip.style.top = `${Math.max(position.y + 14, 12)}px`;
  tooltip.classList.add("visible");
}

function hideGraphTooltip() {
  document.getElementById("graphTooltip").classList.remove("visible");
}

async function fetchGraph() {
  const response = await fetch("/api/graph", { cache: "no-store" });
  if (!response.ok) throw new Error(`Graph request failed: ${response.status}`);
  return response.json();
}

async function loadGraph(showLoading = true) {
  if (showLoading) updateStatus("Loading graph…");
  graphData = await fetchGraph();
  renderGraph();
}

async function regenerateGraph() {
  const button = document.getElementById("regenerateButton");
  button.disabled = true;
  button.textContent = "Regenerating…";
  updateStatus("Collecting LocalStack state and rebuilding graph…");
  try {
    const response = await fetch("/api/regenerate", { method: "POST" });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Graph regeneration failed.");
    graphData = payload.graph;
    graphData.blockedEdges = [];
    policyData = undefined;
    const scenarioSelect = document.getElementById("policyScenarioSelect");
    scenarioSelect.value = "snapshot";
    activeEnvironmentId = "snapshot";
    selectedScenarioId = validationScenarioByEnvironment.snapshot;
    const defaultAccount = "service-account:cloud-twin:api-sa";
    selectedApprovedAccounts = selectedPolicyScenario()?.serviceAccounts.includes(defaultAccount)
      ? [defaultAccount]
      : [];
    renderApprovedReaders();
    validationData = undefined;
    renderGraph();
    await loadValidation();
    if (await updateOpaStatus()) await evaluatePolicy();
    else updateStatus("Graph regenerated from LocalStack state.");
  } catch (error) {
    updateStatus(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Rebuild snapshot";
  }
}

document.getElementById("resetButton").addEventListener("click", () => {
  if (!cy || !graphData) return;
  clearGraphHighlight();
  cy.layout({ name: "preset", positions: graphPositions(graphViewData(graphData).nodes), fit: true, padding: 70, animate: true }).run();
  updateStatus();
});
document.getElementById("reloadButton").addEventListener("click", changeEnvironment);
document.getElementById("regenerateButton").addEventListener("click", regenerateGraph);
document.getElementById("sourceSelect").addEventListener("change", (event) => {
  selectedSourceId = event.target.value;
  renderPaths();
  if (graphHighlight) applyGraphHighlight();
  else updateStatus();
});
document.getElementById("zoomInButton").addEventListener("click", () => {
  cy.zoom({ level: cy.zoom() * 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
});
document.getElementById("zoomOutButton").addEventListener("click", () => {
  cy.zoom({ level: cy.zoom() / 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
});
document.getElementById("highlightButton").addEventListener("click", () => {
  if (graphHighlight) clearGraphHighlight();
  else highlightReachability(selectedSourceId);
});
document.getElementById("refreshValidationButton").addEventListener("click", loadValidation);
document.getElementById("startOpaButton").addEventListener("click", startOpa);
document.getElementById("evaluatePolicyButton").addEventListener("click", evaluatePolicy);
document.getElementById("policyScenarioSelect").addEventListener("change", changeEnvironment);
document.getElementById("tryRecommendedScenarioButton").addEventListener("click", (event) => {
  document.getElementById("policyScenarioSelect").value = event.currentTarget.dataset.environment;
  changeEnvironment();
});
document.getElementById("policyProfileSelect").addEventListener("change", () => {
  renderPolicyProfile();
  evaluatePolicy();
});
document.getElementById("validationScenarioSelect").addEventListener("change", (event) => {
  selectValidationScenario(event.target.value);
});
document.getElementById("policyEnabled").addEventListener("change", evaluatePolicy);
document.getElementById("approvedReaders").addEventListener("change", evaluatePolicy);

async function initializeDashboard() {
  try {
    await loadGraph();
  } catch (error) {
    updateStatus(error.message);
  }
  await Promise.all([loadValidation(), loadPolicyLab()]);
}

initializeDashboard();
