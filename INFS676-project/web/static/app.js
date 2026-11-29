"use strict";

const MODELS = ["v1", "v2", "v3"];
const MODEL_NAMES = { v1: "v1 original builder", v2: "v2 RBAC + IAM semantics", v3: "v3 + network layer" };
const FAMILY_NAMES = {
  "k8s-rbac": "Kubernetes RBAC", "k8s-lateral": "Kubernetes lateral movement", network: "Network",
  "cloud-iam": "Cloud IAM", "cross-layer": "Cross-layer", generated: "Generated configurations",
};
const CAPABILITY_LABELS = {
  token: "holds token of", read_secret: "reads Secret", exec: "exec into", create_pod_as: "creates pod as",
  mint_token: "mints token for", impersonate: "impersonates", irsa: "IRSA maps to", secret_creds: "holds keys of",
  assume: "assumes", read_object: "reads object",
};
const BLOCKABLE = ["exec", "create_pod_as", "mint_token", "impersonate", "secret_creds", "assume", "connect"];

const ui = { runs: [], runId: null, summary: null, scenarioId: null, detail: null, model: "v3", cy: null };
const $ = (id) => document.getElementById(id);
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const fmt = (v) => (v === null || v === undefined ? "–" : typeof v === "number" ? v.toFixed(2) : v);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

async function api(path, options) {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || `${response.status} ${path}`);
  return body;
}

function shortNode(id) {
  const [kind, rest] = [id.split(":")[0], id.slice(id.indexOf(":") + 1)];
  if (kind === "iam") return rest.split("/").pop();
  return kind === "s3" ? rest : rest.split("/").slice(1).join("/") || rest;
}

function capabilityLabel(capability) {
  if (capability.startsWith("connect:")) return `connects to :${capability.split(":")[1]}`;
  return CAPABILITY_LABELS[capability] || capability;
}

// ------------------------------------------------------------------ runs
// Runs are grouped into the hand-written corpus and the randomly generated configurations.
const runSet = (run) => (run.runId.includes("generated") ? "generated" : "corpus");

async function loadRuns(selectId) {
  const { runs } = await api("/api/runs");
  ui.allRuns = runs.slice().reverse();
  if (selectId) ui.set = runSet({ runId: selectId });
  renderRunSelect(selectId);
}

function renderRunSelect(selectId) {
  ui.set = ui.set || "corpus";
  document.querySelectorAll("#set-switch button").forEach((b) => b.classList.toggle("active", b.dataset.set === ui.set));
  ui.runs = ui.allRuns.filter((r) => runSet(r) === ui.set);
  const select = $("run-select");
  select.innerHTML = ui.runs.map((r) =>
    `<option value="${esc(r.runId)}">${esc(r.runId)} · ${r.dataplane ? "full lab" : "control plane"} · ${r.scenarios} scenarios</option>`).join("");
  if (!ui.runs.length) {
    $("tiles").innerHTML = `<p>No results for this set yet. Run <code>python -m twin run</code> or use “New run…”.</p>`;
    return;
  }
  const preferred = selectId || (ui.runs.find((r) => r.dataplane) || ui.runs[0]).runId;
  select.value = preferred;
  ui.scenarioId = null;
  loadRun(preferred);
}

async function loadRun(runId) {
  ui.runId = runId;
  ui.summary = await api(`/api/runs/${encodeURIComponent(runId)}`);
  renderSummary();
  const first = ui.scenarioId && ui.summary.scenarios.find((s) => s.id === ui.scenarioId);
  await selectScenario((first || ui.summary.scenarios[0]).id);
}

function renderSummary() {
  const { meta, overall, byLayer, posture } = ui.summary;
  const chips = [
    `backend: ${meta.backend}`,
    meta.dataplane ? "dataplane: yes (network probes executed)" : "dataplane: no (network probes skipped)",
    `Kubernetes ${meta.kubernetesVersion}`, `${meta.repetitions} repetition(s)`, meta.cloudSandbox,
  ];
  if (meta.networkSelftest) chips.push(`NetworkPolicy enforced: ${meta.networkSelftest.networkPolicyEnforced ? "yes" : "NO"}`);
  $("run-meta").innerHTML = chips.map((c) => `<span class="chip${/NO|no \(/.test(c) ? " warn" : ""}">${esc(c)}</span>`).join("");

  $("tiles").innerHTML = MODELS.map((m, i) => {
    const o = overall[m];
    return `<div class="tile"><div class="k"><span class="dot" style="background:var(--series-${i + 1})"></span>${esc(MODEL_NAMES[m])}</div>
      <div class="v">F1 ${fmt(o.f1)}</div>
      <div class="s">precision ${fmt(o.precision)} · recall ${fmt(o.recall)}<br>
      exact sensitive blast radius ${o.scenariosWithExactSensitiveBlastRadius}/${o.scenarioCount} scenarios</div></div>`;
  }).join("");

  drawModelChart();
  const layerRows = Object.entries(byLayer).flatMap(([layer, rows]) => Object.entries(rows).map(([m, r]) =>
    `<tr><td>${esc(layer)}</td><td>${m}</td><td class="num">${r.tp}</td><td class="num">${r.fp}</td><td class="num">${r.fn}</td>
     <td class="num">${fmt(r.precision)}</td><td class="num">${fmt(r.recall)}</td></tr>`));
  $("layer-table").innerHTML = `<table><thead><tr><th>Layer</th><th>Model</th><th class="num">TP</th><th class="num">FP</th>
    <th class="num">FN</th><th class="num">Precision</th><th class="num">Recall</th></tr></thead><tbody>${layerRows.join("")}</tbody></table>`;

  $("scanner-table").innerHTML = posture ? `<table><thead><tr><th>Method</th><th class="num">TP</th><th class="num">FP</th>
    <th class="num">FN</th><th class="num">TN</th><th class="num">Precision</th><th class="num">Recall</th></tr></thead><tbody>
    ${Object.entries(posture.scenarioLevel).map(([name, r]) => `<tr><td>${esc(name)}</td><td class="num">${r.tp}</td>
      <td class="num">${r.fp}</td><td class="num">${r.fn}</td><td class="num">${r.tn}</td><td class="num">${fmt(r.precision)}</td>
      <td class="num">${fmt(r.recall)}</td></tr>`).join("")}</tbody></table>
    <p class="muted">${posture.totalFindings} scanner findings in total, ${posture.findingsOnScenariosWithoutAttack} of them on scenarios with no observed attack path.</p>`
    : `<p class="muted">OPA was not available for this run.</p>`;

  $("fidelity").innerHTML = `<table><thead><tr><th>Check</th><th>Semantic</th><th>AWS documented</th><th>Sandbox observed</th><th>Agrees</th></tr></thead><tbody>
    ${meta.oracleFidelity.map((f) => `<tr><td>${esc(f.id)}</td><td>${esc(f.semantic)}</td><td>${f.aws}</td><td>${f.sandbox}</td>
      <td>${f.agrees ? "✓ yes" : "✗ no"}</td></tr>`).join("")}</tbody></table>`;

  renderRemediationSummary();

  const groups = {};
  ui.summary.scenarios.forEach((s) => (groups[s.family] = groups[s.family] || []).push(s));
  $("scenario-list").innerHTML = Object.entries(groups).map(([family, list]) =>
    `<h4>${esc(FAMILY_NAMES[family] || family)}</h4>` + list.map((s) =>
      `<button class="scenario-item" data-id="${esc(s.id)}"><div class="id">${esc(s.id.split("-")[0])} · ${esc(s.title)}</div>
       <div class="f1">${MODELS.map((m) => `${m} F1 ${fmt(s.metrics[m].f1)}`).join(" · ")}</div></button>`).join("")).join("");
  document.querySelectorAll(".scenario-item").forEach((b) => b.addEventListener("click", () => selectScenario(b.dataset.id)));
}

const names = (items) => (items && items.length ? items.map(shortNode).map(esc).join(", ") : "∅");
const yesNo = (v, good = true) => (v === null || v === undefined ? "–"
  : `<span class="status ${v === good ? "tp" : "fn"}">${v ? "✓ yes" : "✗ no"}</span>`);

function renderRemediationSummary() {
  const r = ui.summary.remediation;
  $("remediation-panel").hidden = !r;
  if (!r) return;
  $("remediation-summary").innerHTML = [
    ["Fixes validated", r.count], ["Effective in the lab", `${r.effective} / ${r.count}`],
    ["Kept legitimate access", `${r.operationallySafe} / ${r.count}`],
    ["Left a surviving path", `${r.withSurvivingPaths} / ${r.count}`],
    ["Twin predicted residual correctly", `${r.twinCorrect} / ${r.count}`],
    ["OPA what-if correct", `${r.whatifCorrect} / ${r.whatifEvaluated}`],
  ].map(([k, v]) => `<div class="tile"><div class="k">${k}</div><div class="v">${v}</div></div>`).join("");
  $("remediation-table").innerHTML = `<table><thead><tr><th>Fix</th><th>Title</th><th>Reachable before</th><th>What-if predicted</th>
    <th>Twin predicted</th><th>Observed after fix</th><th>Effective</th><th>Safe</th><th>Twin right</th></tr></thead><tbody>
    ${r.rows.map((x) => `<tr><td>${esc(x.id)}</td><td>${esc(x.title)}</td><td>${names(x.residualSensitive.baselineObserved)}</td>
      <td>${x.residualSensitive.whatifPredicted ? names(x.residualSensitive.whatifPredicted) : "–"}</td>
      <td>${names(x.residualSensitive.twinPredicted)}</td><td>${names(x.residualSensitive.observed)}</td>
      <td>${yesNo(x.effective)}</td><td>${yesNo(x.operationallySafe)}</td><td>${yesNo(x.twinCorrect)}</td></tr>`).join("")}</tbody></table>`;
}

function renderScenarioRemediations() {
  const fixes = ui.detail.result.remediations || [];
  $("sc-remediations").innerHTML = fixes.length ? fixes.map((f) => {
    const paths = Object.entries(f.survivingPaths || {});
    return `<div class="tile" style="margin-bottom:8px"><div><b>${esc(f.id)} · ${esc(f.title)}</b></div>
      <p class="muted">${esc(f.rationale || "")}</p>
      <div>Effective ${yesNo(f.effective)} · legitimate access kept ${yesNo(f.operationallySafe)} · twin predicted correctly ${yesNo(f.twinCorrect)}</div>
      <div>Observed after fix: ${names(f.residualSensitive.observed)} (twin predicted ${names(f.residualSensitive.twinPredicted)})</div>
      ${paths.length ? `<div><span class="status fn">! surviving path:</span> ${paths.map(([, p]) =>
        p.map((e) => `${esc(shortNode(e[0]))} → ${esc(capabilityLabel(e[1]))} → ${esc(shortNode(e[2]))}`).join(" ⟶ ")).join("<br>")}</div>` : ""}
    </div>`;
  }).join("") : "<p class='muted'>No remediation defined for this scenario.</p>";
}

async function loadScale() {
  const data = await api("/api/scale");
  if (!data.rows) return;
  $("scale-panel").hidden = false;
  $("scale-table").innerHTML = `<table><thead><tr><th class="num">Workloads</th><th class="num">ServiceAccounts</th>
    <th class="num">Candidate edges</th><th class="num">v1 s</th><th class="num">v2 s</th><th class="num">v3 s</th>
    <th class="num">Blast-radius search s</th><th class="num">Est. lab validation</th></tr></thead><tbody>
    ${data.rows.map((r) => `<tr><td class="num">${Math.round(r.workloads)}</td><td class="num">${Math.round(r.serviceAccounts)}</td>
      <td class="num">${Math.round(r.candidateEdges).toLocaleString()}</td><td class="num">${r.predict_v1.toFixed(3)}</td>
      <td class="num">${r.predict_v2.toFixed(3)}</td><td class="num">${r.predict_v3.toFixed(3)}</td>
      <td class="num">${r.blastRadiusSeconds.toFixed(4)}</td>
      <td class="num">${r.estimatedProbeSeconds ? (r.estimatedProbeSeconds / 60).toFixed(1) + " min" : "–"}</td></tr>`).join("")}
    </tbody></table>`;
}

function drawModelChart() {
  const { overall } = ui.summary;
  const metrics = [["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"], ["meanBlastRadiusJaccard", "Blast-radius Jaccard"]];
  const W = 560, H = 250, left = 34, right = 8, top = 10, bottom = 30;
  const plotW = W - left - right, plotH = H - top - bottom;
  const groupW = plotW / metrics.length, barW = Math.min(30, (groupW - 24) / MODELS.length - 2);
  const y = (v) => top + plotH * (1 - v);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Precision, recall, F1 and blast-radius Jaccard per model">`;
  [0, 0.25, 0.5, 0.75, 1].forEach((t) => {
    svg += `<line class="gridline" x1="${left}" x2="${W - right}" y1="${y(t)}" y2="${y(t)}"/>`;
    svg += `<text class="axis" x="${left - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`;
  });
  metrics.forEach(([key, label], g) => {
    const gx = left + g * groupW + (groupW - MODELS.length * (barW + 2)) / 2;
    MODELS.forEach((m, i) => {
      const v = overall[m][key] ?? 0, x = gx + i * (barW + 2), yy = y(v), h = Math.max(top + plotH - yy, 0);
      const r = Math.min(4, h);
      const d = `M${x},${top + plotH} V${yy + r} Q${x},${yy} ${x + r},${yy} H${x + barW - r} Q${x + barW},${yy} ${x + barW},${yy + r} V${top + plotH} Z`;
      svg += `<path d="${d}" fill="var(--series-${i + 1})" data-tip="${esc(MODEL_NAMES[m])} · ${esc(label)}: ${fmt(overall[m][key])}"/>`;
      svg += `<rect x="${x - 1}" y="${top}" width="${barW + 2}" height="${plotH}" fill="transparent" data-tip="${esc(MODEL_NAMES[m])} · ${esc(label)}: ${fmt(overall[m][key])}"/>`;
    });
    svg += `<text class="axis" x="${left + g * groupW + groupW / 2}" y="${H - 10}" text-anchor="middle">${label}</text>`;
  });
  svg += "</svg>";
  const legend = `<div class="chart-legend">${MODELS.map((m, i) =>
    `<span><span class="dot" style="background:var(--series-${i + 1})"></span> ${esc(MODEL_NAMES[m])}</span>`).join("")}</div>`;
  const container = $("model-chart");
  container.innerHTML = svg + legend + `<div class="tooltip" hidden></div>`;
  const tip = container.querySelector(".tooltip");
  container.querySelectorAll("[data-tip]").forEach((el) => {
    el.addEventListener("mousemove", (event) => {
      const box = container.getBoundingClientRect();
      tip.hidden = false; tip.textContent = el.dataset.tip;
      tip.style.left = `${event.clientX - box.left + 12}px`; tip.style.top = `${event.clientY - box.top - 30}px`;
    });
    el.addEventListener("mouseleave", () => (tip.hidden = true));
  });
}

// -------------------------------------------------------------- scenario
async function selectScenario(id) {
  ui.scenarioId = id;
  document.querySelectorAll(".scenario-item").forEach((b) => b.classList.toggle("active", b.dataset.id === id));
  ui.detail = await api(`/api/runs/${encodeURIComponent(ui.runId)}/scenarios/${encodeURIComponent(id)}`);
  renderScenario();
}

function edgeStatus(edge, model) {
  const predicted = edge[`predicted_${model}`];
  if (edge.observed === "skipped") return predicted ? "un" : null;
  if (edge.observed === "error") return predicted ? "un" : null;
  if (predicted && edge.observed === "allow") return "tp";
  if (predicted) return "fp";
  if (edge.observed === "allow") return "fn";
  return null;
}

function renderScenario() {
  const { result } = ui.detail;
  $("sc-title").textContent = `${result.id.split("-")[0]} · ${result.title}`;
  $("sc-tags").innerHTML = [FAMILY_NAMES[result.family] || result.family, ...(result.mitre || []).map((t) => `ATT&CK ${t}`),
    `start: ${result.start}`].map((t) => `<span class="chip">${esc(t)}</span>`).join("");
  $("sc-description").textContent = result.description || "";
  $("sc-hypothesis").textContent = result.hypothesis ? `Hypothesis: ${result.hypothesis}` : "";
  $("model-switch").innerHTML = MODELS.map((m) => `<button data-m="${m}" class="${m === ui.model ? "active" : ""}">${m}</button>`).join("");
  document.querySelectorAll("#model-switch button").forEach((b) => b.addEventListener("click", () => { ui.model = b.dataset.m; renderScenario(); }));
  renderScenarioModel();
  renderWhatifControls();
  renderScenarioRemediations();
}

function renderScenarioModel() {
  const { result, edges, nodes, structural } = ui.detail;
  const m = result.metrics[ui.model];
  const br = m.blastRadius;
  $("sc-metrics").innerHTML = [
    ["Precision", fmt(m.precision)], ["Recall", fmt(m.recall)], ["F1", fmt(m.f1)],
    ["False paths", m.fp], ["Missed paths", m.fn], ["Blast-radius Jaccard", fmt(br.jaccard)],
    ["Observed edges", `${result.observedEdges} / ${result.candidateEdges}`], ["Stability", fmt(result.stability)],
  ].map(([k, v]) => `<div class="tile"><div class="k">${k}</div><div class="v">${v}</div></div>`).join("");

  const list = (items) => (items.length ? `<ul class="list">${items.map((n) => `<li>${esc(shortNode(n))}</li>`).join("")}</ul>` : "<p class='muted'>none</p>");
  $("sc-blast").innerHTML = `<div class="grid-2"><div><b>Predicted sensitive (${ui.model})</b>${list(br.predictedSensitive)}</div>
    <div><b>Observed sensitive</b>${list(br.observedSensitive)}</div></div>
    ${br.missedSensitive.length ? `<p><span class="status fn">! missed:</span> ${br.missedSensitive.map(shortNode).map(esc).join(", ")}</p>` : ""}
    ${br.falseSensitive.length ? `<p><span class="status fp">✗ false:</span> ${br.falseSensitive.map(shortNode).map(esc).join(", ")}</p>` : ""}`;

  const posture = result.posture;
  $("sc-findings").innerHTML = posture ? (posture.findings.length ? `<table><thead><tr><th>Rule</th><th>Control</th><th>Object</th></tr></thead><tbody>
    ${posture.findings.map((f) => `<tr><td>${esc(f.rule)}</td><td>${esc(f.control)}</td><td>${esc(f.object)}</td></tr>`).join("")}</tbody></table>`
    : "<p class='muted'>No findings.</p>") + `<p class="muted">Attack path to sensitive data observed: ${posture.attackObserved ? "yes" : "no"}.</p>`
    : "<p class='muted'>OPA unavailable for this run.</p>";

  const errorsOnly = $("errors-only").checked;
  const rows = edges.map((e) => ({ ...e, status: edgeStatus(e, ui.model) }))
    .filter((e) => !errorsOnly || e.status === "fp" || e.status === "fn" || e.observed === "allow" || e.observed === "error");
  const statusText = { tp: "✓ correct", fp: "✗ false path", fn: "! missed", un: "– not measured" };
  $("sc-edges").innerHTML = `<table><thead><tr><th>Source</th><th>Capability</th><th>Target</th><th>Observed</th><th>Evidence</th>
    ${MODELS.map((x) => `<th>${x}</th>`).join("")}<th>${ui.model} verdict</th><th>Detail</th></tr></thead><tbody>
    ${rows.map((e) => `<tr><td>${esc(shortNode(e.source))}</td><td>${esc(capabilityLabel(e.capability))}</td><td>${esc(shortNode(e.target))}</td>
      <td>${esc(e.observed)}</td><td>${esc(e.evidence || "")}</td>${MODELS.map((x) => `<td>${e[`predicted_${x}`] ? "●" : ""}</td>`).join("")}
      <td>${e.status ? `<span class="status ${e.status}">${statusText[e.status]}</span>` : "correct (no edge)"}</td>
      <td class="muted">${esc(e.detail || "")}</td></tr>`).join("")}</tbody></table>`;

  drawGraph(nodes, edges, structural);
}

// Breadth-first reach from the start node over the given graph elements.
function reachFrom(start, edgeList) {
  const next = {};
  edgeList.forEach((e) => (next[e.source] = next[e.source] || []).push(e.target));
  const seen = new Set([start]), queue = [start];
  while (queue.length) for (const t of next[queue.shift()] || []) if (!seen.has(t)) { seen.add(t); queue.push(t); }
  return seen;
}

function drawGraph(nodes, edges, structural) {
  const shapes = { workload: "round-rectangle", sa: "ellipse", secret: "diamond", iam: "hexagon", s3: "barrel" };
  const start = ui.detail.result.startNode;
  $("whatif-result").innerHTML = "";
  let links = [];
  edges.forEach((e, i) => {
    const status = edgeStatus(e, ui.model);
    if (!status || (status === "un" && !$("show-unmeasured").checked)) return;
    links.push({ id: `e${i}`, source: e.source, target: e.target, key: `${e.source}|${e.capability}|${e.target}`,
      label: capabilityLabel(e.capability), status });
  });
  structural.forEach(([s, c, t], i) => links.push({ id: `s${i}`, source: s, target: t, key: `${s}|${c}|${t}`, label: "IRSA", status: "st" }));
  if ($("focus-blast").checked) {  // keep only what is reachable from the compromised workload
    const reach = reachFrom(start, links);
    links = links.filter((l) => reach.has(l.source));
  }
  const used = new Set(links.flatMap((l) => [l.source, l.target]).concat([start]));
  const elements = nodes.filter((n) => used.has(n.id)).map((n) => ({
    data: { id: n.id, label: `${n.label}\n${n.type}`, shape: shapes[n.kind] || "ellipse" },
    classes: [n.sensitive ? "sensitive" : "", n.start ? "start" : ""].join(" ") }))
    .concat(links.map((l) => ({ data: { id: l.id, source: l.source, target: l.target, label: l.label, key: l.key }, classes: l.status })));

  if (ui.cy) ui.cy.destroy();
  ui.cy = cytoscape({
    container: $("graph"),
    elements,
    wheelSensitivity: 0.2,
    style: [
      { selector: "node", style: { shape: "data(shape)", label: "data(label)", "text-wrap": "wrap", "font-size": 10,
        color: css("--text"), "text-valign": "bottom", "text-margin-y": 4, "background-color": css("--node"),
        "border-width": 1, "border-color": css("--node-border"), width: 34, height: 28 } },
      { selector: "node.sensitive", style: { "border-width": 3, "border-color": css("--text") } },
      { selector: "node.start", style: { "border-width": 4, "border-style": "double", "border-color": css("--accent") } },
      { selector: "edge", style: { width: 2, "curve-style": "bezier", "target-arrow-shape": "triangle", "arrow-scale": 0.9,
        label: "data(label)", "font-size": 9, color: css("--text-2"), "text-rotation": "autorotate",
        "text-background-color": css("--surface"), "text-background-opacity": 1, "text-background-padding": 1 } },
      { selector: "edge.tp", style: { "line-color": css("--good"), "target-arrow-color": css("--good") } },
      { selector: "edge.fp", style: { "line-color": css("--serious"), "target-arrow-color": css("--serious"), "line-style": "dashed" } },
      { selector: "edge.fn", style: { "line-color": css("--critical"), "target-arrow-color": css("--critical"), "line-style": "dotted", width: 3 } },
      { selector: "edge.st", style: { "line-color": css("--neutral"), "target-arrow-color": css("--neutral") } },
      { selector: "edge.un", style: { "line-color": css("--neutral"), "target-arrow-color": css("--neutral"), "line-style": "dashed", opacity: 0.7 } },
      { selector: "edge.blocked", style: { "line-color": css("--neutral"), "target-arrow-color": css("--neutral"),
        "line-style": "dashed", opacity: 0.6, label: (e) => `✕ blocked: ${e.data("label")}` } },
      { selector: ".cut", style: { opacity: 0.18 } },
    ],
    layout: { name: "breadthfirst", directed: true, roots: [start], spacingFactor: 1.15, padding: 20 },
  });
}

// --------------------------------------------------------------- what-if
const CONTROL_TEXT = {
  exec: ["Exec into other pods", "Deny pods/exec: no identity may run commands inside another pod."],
  create_pod_as: ["Start pods as another identity", "Deny creating pods that run as a different ServiceAccount."],
  mint_token: ["Issue tokens for other identities", "Deny the TokenRequest API (serviceaccounts/token) for other ServiceAccounts."],
  impersonate: ["Impersonate other identities", "Deny Kubernetes impersonation of other ServiceAccounts."],
  secret_creds: ["Use cloud keys stored in Secrets", "Treat AWS access keys found in Kubernetes Secrets as revoked."],
  assume: ["Switch to other cloud roles", "Deny sts:AssumeRole between cloud identities (role chaining)."],
  connect: ["Pod-to-pod network traffic", "Deny all pod-to-pod connections (as a default-deny NetworkPolicy would)."],
};

function renderWhatifControls() {
  const { edges } = ui.detail;
  const present = new Set(edges.filter((e) => e[`predicted_${ui.model}`]).map((e) => e.capability.split(":")[0]));
  const techniques = BLOCKABLE.filter((c) => present.has(c)).map((c) =>
    `<label title="${esc(CONTROL_TEXT[c][1])}"><input type="checkbox" class="wf-cap" value="${c}"> ${esc(CONTROL_TEXT[c][0])}</label>`);
  const readers = [...new Set(edges.filter((e) => e.capability === "read_secret").map((e) => e.source))].sort();
  const byNamespace = {};
  readers.forEach((r) => { const [ns, name] = r.slice(3).split("/"); (byNamespace[ns] = byNamespace[ns] || []).push([r, name]); });
  const readerList = Object.entries(byNamespace).map(([ns, list]) =>
    `<div class="wf-ns"><span class="muted">${esc(ns)} /</span> ${list.map(([id, name]) =>
      `<label><input type="checkbox" class="wf-reader" value="${esc(id)}"> ${esc(name)}</label>`).join("")}</div>`).join("");
  $("whatif").innerHTML = `
    <div class="wf-group"><span class="wf-title">Block an attack technique:</span>
      ${techniques.join("") || "<span class='muted'>none in this scenario</span>"}</div>
    ${readers.length ? `<div class="wf-group"><span class="wf-title">Restrict Secret access:</span>
      <label title="Every ServiceAccount not ticked below loses its Secret read permissions.">
        <input type="checkbox" id="wf-readers"> only allow the selected ServiceAccounts to read Secrets</label>
      <details class="wf-details"><summary>choose allowed readers (${readers.length})</summary>${readerList}</details></div>` : ""}
    <div class="wf-group"><button id="wf-run">Apply</button><button id="wf-reset" class="secondary">Reset</button></div>`;
  $("whatif-result").innerHTML = "";
  $("wf-run").addEventListener("click", runWhatif);
  $("wf-reset").addEventListener("click", () => {
    document.querySelectorAll(".wf-cap, .wf-reader, #wf-readers").forEach((b) => (b.checked = false));
    clearWhatif();
  });
}

function clearWhatif() {
  if (ui.cy) ui.cy.elements().removeClass("blocked cut");
  $("whatif-result").innerHTML = "";
}

async function runWhatif() {
  const policy = {
    blockedCapabilities: [...document.querySelectorAll(".wf-cap:checked")].map((b) => b.value),
    enforceApprovedSecretReaders: !!($("wf-readers") && $("wf-readers").checked),
    approvedServiceAccounts: [...document.querySelectorAll(".wf-reader:checked")].map((b) => b.value),
  };
  $("whatif-result").innerHTML = "<span class='muted'>Evaluating with OPA…</span>";
  try {
    const r = await api("/api/whatif", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ run: ui.runId, scenario: ui.scenarioId, model: ui.model, policy }) });
    // Paint OPA's decision onto the graph: blocked edges, then fade whatever the attacker can no longer reach.
    clearWhatif();
    const blocked = new Set(r.blockedEdges.map((e) => `${e.source}|${e.capability}|${e.target}`));
    ui.cy.edges().forEach((edge) => { if (blocked.has(edge.data("key"))) edge.addClass("blocked"); });
    const predicted = ui.cy.edges().filter((e) => !e.hasClass("blocked") && !e.hasClass("fn"))
      .map((e) => ({ source: e.data("source"), target: e.data("target") }));
    const reach = reachFrom(ui.detail.result.startNode, predicted);
    ui.cy.nodes().forEach((n) => { if (!reach.has(n.id())) n.addClass("cut"); });
    ui.cy.edges().forEach((e) => { if (!reach.has(e.data("source"))) e.addClass("cut"); });
    const removed = r.before.filter((n) => !r.after.includes(n));
    $("whatif-result").innerHTML = `${r.blockedEdges.length} predicted edge(s) blocked by OPA ·
      sensitive targets reachable (${ui.model}): <b>${r.before.length} → ${r.after.length}</b>
      ${removed.length ? ` · now protected: ${removed.map(shortNode).map(esc).join(", ")}` : ""}
      ${r.after.length ? ` · still reachable: ${r.after.map(shortNode).map(esc).join(", ")}` : ""}
      <span class="muted">(prediction only; see "Remediations validated in the lab" for what really happened)</span>`;
  } catch (error) {
    $("whatif-result").innerHTML = `<span class="status fp">${esc(error.message)}</span>`;
  }
}

// ---------------------------------------------------------------- runner
async function pollRunner() {
  const status = await api("/api/experiment");
  $("runner-log").textContent = status.log.join("\n");
  if (status.running) setTimeout(pollRunner, 2000);
  else if (status.exitCode === 0) loadRuns();
}

async function startRunner() {
  const scenarios = $("runner-scenarios").value.trim().split(/[\s,]+/).filter(Boolean);
  try {
    await api("/api/experiment", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenarios, repetitions: Number($("runner-reps").value) || 1, backend: $("runner-backend").value }) });
    pollRunner();
  } catch (error) {
    $("runner-log").textContent = error.message;
  }
}

$("run-select").addEventListener("change", (e) => loadRun(e.target.value));
document.querySelectorAll("#set-switch button").forEach((b) => b.addEventListener("click", () => {
  if (ui.set !== b.dataset.set) { ui.set = b.dataset.set; renderRunSelect(); }
}));
$("show-unmeasured").addEventListener("change", () => ui.detail && renderScenarioModel());
$("focus-blast").addEventListener("change", () => ui.detail && renderScenarioModel());
$("errors-only").addEventListener("change", () => ui.detail && renderScenarioModel());
$("toggle-runner").addEventListener("click", () => ($("runner").hidden = !$("runner").hidden));
$("runner-start").addEventListener("click", startRunner);
loadScale().catch(() => {});
loadRuns().catch((error) => ($("tiles").innerHTML = `<p class="status fp">${esc(error.message)}</p>`));
