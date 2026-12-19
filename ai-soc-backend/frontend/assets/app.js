const state = { alerts: [], priorities: [], filtered: [], filter: "all", selected: null };

function csrfToken() {
  return decodeURIComponent(document.cookie.split("; ").find((item) => item.startsWith("sentinel_csrf="))?.slice("sentinel_csrf=".length) || "");
}

async function loadCurrentUser() {
  const response = await fetch("/api/auth/me", { credentials:"same-origin" });
  if (response.status === 401) {
    location.href = "/login";
    return;
  }
  if (response.ok) {
    const data = await response.json();
    const profile = document.querySelector(".profile");
    if (profile) profile.querySelector("strong").textContent = data.username;
  }
}

const els = {
  table: document.querySelector("#alertTable"),
  loading: document.querySelector("#loadingState"),
  empty: document.querySelector("#emptyState"),
  drawer: document.querySelector("#detailDrawer"),
  backdrop: document.querySelector("#drawerBackdrop"),
  drawerContent: document.querySelector("#drawerContent"),
  drawerTitle: document.querySelector("#drawerTitle"),
};

async function loadData() {
  els.loading.hidden = false;
  document.querySelector("#refreshButton").classList.add("loading");
  try {
    const [alertsRes, prioritiesRes] = await Promise.all([
      fetch("/api/alerts"),
      fetch("/api/alerts/priorities"),
    ]);
    if (!alertsRes.ok || !prioritiesRes.ok) throw new Error("Impossible de charger les données SOC");
    state.alerts = await alertsRes.json();
    state.priorities = await prioritiesRes.json();
    state.filtered = state.alerts;
    updateDashboard();
    applyFilters();
    drawChart();
  } catch (error) {
    els.loading.hidden = true;
    els.empty.hidden = false;
    els.empty.textContent = error.message;
    document.querySelector("#healthScore").textContent = "0";
    document.querySelector(".score-ring").style.background = "conic-gradient(var(--coral) 0 100%, #edf1f6 100%)";
    document.querySelector("#healthLabel").textContent = "API indisponible";
    document.querySelector("#healthDescription").textContent = error.message;
    document.querySelector("#sourceList").innerHTML = '<div class="source-row"><span class="source-logo wazuh">W</span><div><strong>API SOC</strong><small>Backend FastAPI</small></div><span class="source-health">Indisponible</span></div>';
    document.querySelector("#architectureTarget").textContent = "Indisponible";
    document.querySelector("#architectureAgent").textContent = "Impossible de lire les alertes";
    document.querySelector("#architectureTargetIp").textContent = "Adresse IP indisponible";
    document.querySelector("#architectureManager").textContent = "Indisponible";
    document.querySelector("#architectureFlowNote").textContent = "La topologie ne peut pas être alimentée tant que l'API SOC ne répond pas.";
  } finally {
    document.querySelector("#refreshButton").classList.remove("loading");
  }
}

function priorityFor(alert) {
  return state.priorities.find((item) =>
    item.manager === alert?.manager?.name && item.alert_id === alert?.id
  ) || { priority: "unrated", score: null, route: "human_review", reasons: [] };
}

function updateDashboard() {
  const priorities = state.alerts.map(priorityFor);
  const critical = priorities.filter((item) => item.priority === "critical").length;
  document.querySelector("#totalAlerts").textContent = state.alerts.length;
  document.querySelector("#totalAlertsMeta").textContent = `${state.alerts.length} événement(s) chargé(s) depuis SQLite`;
  document.querySelector("#criticalAlerts").textContent = critical;
  document.querySelector("#criticalAlertsMeta").textContent = critical ? "priorité critique calculée" : "aucune priorité critique";
  document.querySelector("#resolvedAlerts").textContent = "N/D";
  document.querySelector("#resolvedAlertsMeta").textContent = "Aucun champ de résolution dans les données";
  document.querySelector("#meanTime").textContent = "N/D";
  document.querySelector("#meanTimeMeta").textContent = "Aucun horodatage de prise en charge";
  document.querySelector("#navAlertCount").textContent = state.alerts.length;
  document.querySelector("#chartTotal").textContent = state.alerts.length;
  document.querySelector("#syncTime").textContent = "à l'instant";

  const agents = new Set(state.alerts.map((a) => a.agent?.name).filter(Boolean));
  const health = 100;
  document.querySelector("#healthScore").textContent = health;
  document.querySelector(".score-ring").style.background = `conic-gradient(var(--green) 0 ${health}%, #edf1f6 ${health}%`;
  document.querySelector("#healthLabel").textContent = "API disponible";
  document.querySelector("#healthDescription").textContent = `${agents.size} agent(s) observé(s) dans les événements chargés.`;
  document.querySelector("#sourceList").innerHTML = `
    <div class="source-row"><span class="source-logo wazuh">W</span><div><strong>API SOC</strong><small>Backend FastAPI</small></div><span class="source-health">Disponible</span></div>
    <div class="source-row"><span class="source-logo agents">A</span><div><strong>Agents observés</strong><small>${agents.size} dans les données</small></div><span class="source-health">${agents.size ? "Présents" : "Aucun"}</span></div>`;
  const target = state.alerts.find((alert) => alert.agent?.name)?.agent;
  const manager = state.alerts.find((alert) => alert.manager?.name)?.manager?.name;
  document.querySelector("#architectureTarget").textContent = target?.name || "Aucun agent dans les données";
  document.querySelector("#architectureAgent").textContent = target?.id ? `Agent Wazuh · ID ${target.id}` : "Agent Wazuh non identifié";
  document.querySelector("#architectureTargetIp").textContent = target?.ip ? `IP ${target.ip}` : "Adresse IP non disponible";
  document.querySelector("#architectureManager").textContent = manager || "Manager non identifié";
  document.querySelector("#architectureFlowNote").textContent = target
    ? `${target.name || "Machine cible"}${target.ip ? ` (${target.ip})` : ""} envoie ses événements au serveur Wazuh ${manager || "non identifié"}. Les données importées sont stockées dans SQLite et exposées par FastAPI à l’interface Sentinel. L’adresse IP du serveur Wazuh et les ports réseau ne sont pas présents dans les données disponibles.`
    : "Aucune machine cible n'est identifiable dans les alertes actuellement chargées. L'adresse IP du serveur Wazuh et les ports réseau ne sont pas présents dans les données disponibles.";
  renderInventories();
}

function renderInventories() {
  const agents = new Map();
  state.alerts.forEach((alert) => {
    const name = alert.agent?.name || alert.manager?.name || "Inconnu";
    const key = name;
    const entry = agents.get(key) || { name, ip: alert.agent?.ip || "—", id: alert.agent?.id || "—", count: 0 };
    entry.count += 1;
    agents.set(key, entry);
  });
  document.querySelector("#agentGrid").innerHTML = [...agents.values()].map((agent) => `
    <article class="agent-card">
      <div class="agent-card-head"><span class="agent-avatar">${escapeHtml(agent.name.slice(0,2).toUpperCase())}</span><div><h3>${escapeHtml(agent.name)}</h3><p>ID ${escapeHtml(agent.id)} · ${escapeHtml(agent.ip)}</p></div></div>
      <div class="agent-meta"><span>${agent.count} événement(s)</span><strong>Actif</strong></div>
    </article>`).join("") || '<div class="empty">Aucun agent disponible dans les événements chargés.</div>';

  const rules = new Map();
  const mitre = new Map();
  state.alerts.forEach((alert) => {
    const ruleId = alert.rule?.id || "Sans ID";
    rules.set(ruleId, (rules.get(ruleId) || 0) + 1);
    const techniques = alert.rule?.mitre?.technique || [];
    const ids = alert.rule?.mitre?.id || [];
    techniques.forEach((technique, index) => mitre.set(technique, ids[index] || mitre.get(technique) || "—"));
  });
  document.querySelector("#rulesList").innerHTML = [...rules].map(([id,count]) => `<div class="rule-row"><strong>Règle ${escapeHtml(id)}</strong><span>${count} occurrence(s)</span></div>`).join("") || '<div class="rule-row"><strong>Aucune règle</strong></div>';
  document.querySelector("#mitreList").innerHTML = [...mitre].map(([name,id]) => `<div class="mitre-row"><strong>${escapeHtml(name)}</strong><span>${escapeHtml(id)}</span></div>`).join("") || '<div class="mitre-row"><strong>Aucune technique MITRE</strong></div>';
  renderInvestigations();
}

function renderInvestigations() {
  document.querySelector("#investigationGrid").innerHTML = state.alerts.map((alert) => {
    const priority = priorityFor(alert);
    return `<article class="investigation-card">
      <div class="investigation-card-head"><h3>${escapeHtml(alert.rule?.description || "Alerte sans description")}</h3><span class="investigation-status">${escapeHtml(priority.priority || "unrated")}</span></div>
      <p><strong>Actif :</strong> ${escapeHtml(alert.agent?.name || "—")}<br><strong>Règle :</strong> ${escapeHtml(alert.rule?.id || "—")}<br><strong>Route :</strong> ${escapeHtml(priority.route || "human_review")}</p>
      <button class="open-investigation primary-action" data-investigation="${escapeHtml(alert.id)}" style="height:34px">Ouvrir le dossier</button>
    </article>`;
  }).join("") || '<div class="empty">Aucune alerte disponible pour créer une investigation.</div>';
  document.querySelectorAll("[data-investigation]").forEach((button) => button.addEventListener("click", () => {
    const alert = state.alerts.find((item) => String(item.id) === button.dataset.investigation);
    if (alert) openDrawer(alert);
  }));
}

function runHunt() {
  const query = document.querySelector("#huntingSearch").value.trim().toLowerCase();
  const field = document.querySelector("#huntingField").value;
  const matches = state.alerts.filter((alert) => {
    const values = field === "agent" ? [alert.agent?.name, alert.agent?.ip, alert.agent?.id]
      : field === "rule" ? [alert.rule?.id, alert.rule?.description, alert.rule?.groups]
      : field === "mitre" ? [alert.rule?.mitre?.technique, alert.rule?.mitre?.id]
      : [alert.agent?.name, alert.agent?.ip, alert.rule?.id, alert.rule?.description, alert.rule?.groups, alert.rule?.mitre?.technique];
    return !query || values.flat().filter(Boolean).join(" ").toLowerCase().includes(query.replace(/^[^:]+:/,""));
  });
  document.querySelector("#huntingResults").innerHTML = matches.map((alert) => `
    <article class="hunt-result"><div><strong>${escapeHtml(alert.rule?.description || "Alerte")}</strong><p>${escapeHtml(alert.agent?.name || "—")} · Règle ${escapeHtml(alert.rule?.id || "—")} · ${escapeHtml(formatTime(alert))}</p></div><span>Niveau ${escapeHtml(alert.rule?.level ?? "—")}</span></article>`).join("") || '<div class="hunt-result"><div><strong>Aucun résultat</strong><p>Modifiez les termes de recherche.</p></div></div>';
}

function formatTime(alert) {
  const stamp = alert?.["@timestamp"] || alert?.timestamp;
  if (!stamp) return "Inconnu";
  const date = new Date(stamp);
  if (Number.isNaN(date.getTime())) return String(stamp).slice(0, 16);
  return new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit", day: "2-digit", month: "short" }).format(date);
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#039;" }[char]));
}

function applyFilters() {
  const query = document.querySelector("#globalSearch").value.trim().toLowerCase();
  state.filtered = state.alerts.filter((alert) => {
    const priority = priorityFor(alert);
    const matchesFilter = state.filter === "all" ||
      (state.filter === "critical" && priority.priority === "critical") ||
      (state.filter === "high" && priority.priority === "high");
    const haystack = [
      alert.rule?.description,
      alert.rule?.id,
      alert.agent?.name,
      alert.manager?.name,
      alert.agent?.ip,
    ].join(" ").toLowerCase();
    return matchesFilter && (!query || haystack.includes(query));
  });
  renderAlerts();
}

function renderAlerts() {
  els.loading.hidden = true;
  els.empty.hidden = state.filtered.length !== 0;
  els.table.innerHTML = state.filtered.map((alert) => {
    const priority = priorityFor(alert);
    const level = alert.rule?.level ?? "—";
    const priorityName = priority.priority || "unrated";
    const barColor = priorityName === "critical" ? "#f17867" : priorityName === "high" ? "#e6a75a" : priorityName === "medium" ? "#5686e8" : "#36b37e";
    return `<tr>
      <td><div class="alert-name"><span class="severity-bar" style="background:${barColor}"></span><div>
        <strong title="${escapeHtml(alert.rule?.description)}">${escapeHtml(alert.rule?.description || "Alerte non identifiée")}</strong>
        <small>ID ${escapeHtml(alert.id || "—")}</small>
      </div></div></td>
      <td class="source-cell">${escapeHtml(alert.agent?.name || alert.manager?.name || "—")}<br><small>${escapeHtml(alert.agent?.ip || "")}</small></td>
      <td><span class="severity-badge">Niveau ${escapeHtml(level)}</span></td>
      <td><span class="priority-badge ${priorityName}">${priorityName === "unrated" ? "À examiner" : priorityName}</span></td>
      <td class="time-cell">${escapeHtml(formatTime(alert))}</td>
      <td><button class="open-alert" data-alert="${escapeHtml(alert.id)}" aria-label="Ouvrir l'alerte">›</button></td>
    </tr>`;
  }).join("");
}

function openDrawer(alert) {
  state.selected = alert;
  const priority = priorityFor(alert);
  els.drawerTitle.textContent = alert.rule?.description || "Alerte";
  els.drawerContent.innerHTML = `
    <div class="detail-grid">
      <div class="detail-item"><span>Manager</span><strong>${escapeHtml(alert.manager?.name || "—")}</strong></div>
      <div class="detail-item"><span>Alerte ID</span><strong>${escapeHtml(alert.id || "—")}</strong></div>
      <div class="detail-item"><span>Actif</span><strong>${escapeHtml(alert.agent?.name || "—")}</strong></div>
      <div class="detail-item"><span>Adresse IP</span><strong>${escapeHtml(alert.agent?.ip || "—")}</strong></div>
      <div class="detail-item"><span>Priorité</span><strong>${escapeHtml(priority.priority)}</strong></div>
      <div class="detail-item"><span>Route</span><strong>${escapeHtml(priority.route)}</strong></div>
    </div>
    <div class="detail-section"><h3>Justification automatique</h3>
      <ul class="reason-list">${(priority.reasons || []).map((reason) => `<li>${escapeHtml(reason)}</li>`).join("") || "<li>Aucune raison disponible.</li>"}</ul>
    </div>
    <div class="action-row">
      <button id="explainButton">Générer l’explication</button>
      <button id="investigateButton" class="primary">Lancer l’investigation</button>
    </div>
    <div class="action-output" id="actionOutput" hidden></div>`;
  els.drawer.classList.add("open");
  els.backdrop.classList.add("open");
  els.drawer.setAttribute("aria-hidden", "false");
  document.querySelector("#explainButton").addEventListener("click", () => runAction("explanation"));
  document.querySelector("#investigateButton").addEventListener("click", () => runAction("investigation"));
}

function closeDrawer() {
  els.drawer.classList.remove("open");
  els.backdrop.classList.remove("open");
  els.drawer.setAttribute("aria-hidden", "true");
}

async function runAction(action) {
  if (!state.selected) return;
  const output = document.querySelector("#actionOutput");
  output.hidden = false;
  output.textContent = "Analyse en cours…";
  try {
    const response = await fetch(`/api/alerts/${encodeURIComponent(state.selected.manager.name)}/${encodeURIComponent(state.selected.id)}${action === "explanation" ? "/explanation" : "/investigation"}`, {
      method:"POST",
      credentials:"same-origin",
      headers:{ "X-CSRF-Token": csrfToken() },
    });
    if (!response.ok) throw new Error(`Action indisponible (${response.status})`);
    const data = await response.json();
    output.textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    output.textContent = error.message;
  }
}

function drawChart() {
  const canvas = document.querySelector("#activityChart");
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height;
  const now = Date.now();
  const rangeLabel = document.querySelector("#chartRange").value;
  const rangeHours = rangeLabel === "7 jours" ? 24 * 7 : rangeLabel === "30 jours" ? 24 * 30 : 24;
  const bucketCount = 12;
  const buckets = Array(bucketCount).fill(0);
  let rangedCount = 0;
  state.alerts.forEach((alert) => {
    const stamp = alert?.["@timestamp"] || alert?.timestamp;
    const time = new Date(stamp).getTime();
    if (!Number.isNaN(time) && now - time >= 0 && now - time <= rangeHours * 60 * 60 * 1000) {
      const age = now - time;
      const bucket = Math.min(bucketCount - 1, Math.max(0, Math.floor(age / (rangeHours * 60 * 60 * 1000 / bucketCount))));
      buckets[bucketCount - 1 - bucket] += 1;
      rangedCount += 1;
    }
  });
  const values = buckets;
  document.querySelector(".chart-summary span").textContent = rangedCount
    ? `événements horodatés sur ${rangeLabel.toLowerCase()}`
    : `aucun événement horodaté sur ${rangeLabel.toLowerCase()}`;
  ctx.clearRect(0,0,w,h);
  ctx.strokeStyle = "#edf0f5"; ctx.lineWidth = 1;
  for (let i=0;i<5;i++) { const y=8+i*(h-18)/4; ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(w,y); ctx.stroke(); }
  const pad=8, chartH=h-24, max=Math.max(...values,1)*1.15;
  const points=values.map((v,i)=>({x:pad+i*(w-pad*2)/(values.length-1),y:h-12-(v/max)*chartH}));
  const gradient=ctx.createLinearGradient(0,20,0,h);
  gradient.addColorStop(0,"rgba(108,92,231,.24)");
  gradient.addColorStop(1,"rgba(108,92,231,0)");
  ctx.beginPath(); ctx.moveTo(points[0].x,h-12); points.forEach((p,i)=>i ? ctx.lineTo(p.x,p.y) : ctx.lineTo(p.x,p.y)); ctx.lineTo(points.at(-1).x,h-12); ctx.closePath(); ctx.fillStyle=gradient; ctx.fill();
  ctx.beginPath(); points.forEach((p,i)=>i ? ctx.lineTo(p.x,p.y) : ctx.moveTo(p.x,p.y)); ctx.strokeStyle="#6c5ce7"; ctx.lineWidth=2.2; ctx.lineJoin="round"; ctx.stroke();
  points.forEach((p,i)=>{ if(i%3===0){ctx.beginPath();ctx.arc(p.x,p.y,3,0,Math.PI*2);ctx.fillStyle="white";ctx.fill();ctx.strokeStyle="#6c5ce7";ctx.lineWidth=1.5;ctx.stroke();}});
  ctx.fillStyle="#a8afbd"; ctx.font="8px DM Sans";
  const labels = rangeLabel === "24 heures" ? ["24h","20h","16h","12h","8h","4h","0h"] : rangeLabel === "7 jours" ? ["J-7","J-5","J-3","Aujourd’hui"] : ["J-30","J-20","J-10","Aujourd’hui"];
  labels.forEach((label,i)=>ctx.fillText(label,i*(w-20)/Math.max(1,labels.length-1),h+1));
}

document.querySelector("#chartRange").addEventListener("change", () => {
  document.querySelector(".activity-panel .panel-kicker").textContent = `Flux des ${document.querySelector("#chartRange").value}`;
  drawChart();
});

document.querySelectorAll(".filter").forEach((button) => button.addEventListener("click", () => {
  document.querySelectorAll(".filter").forEach((item) => item.classList.remove("active"));
  button.classList.add("active");
  state.filter = button.dataset.filter;
  applyFilters();
}));

els.table.addEventListener("click", (event) => {
  const button = event.target.closest("[data-alert]");
  if (!button) return;
  const alert = state.alerts.find((item) => String(item.id) === button.dataset.alert);
  if (alert) openDrawer(alert);
});
document.querySelector("#closeDrawer").addEventListener("click", closeDrawer);
els.backdrop.addEventListener("click", closeDrawer);
document.querySelector("#globalSearch").addEventListener("input", applyFilters);
document.querySelector("#refreshButton").addEventListener("click", () => { loadData(); showToast("Données actualisées"); });
document.querySelector("#logoutButton").addEventListener("click", async () => {
  await fetch("/api/auth/logout", {
    method:"POST",
    credentials:"same-origin",
    headers:{ "X-CSRF-Token": csrfToken() },
  });
  location.href = "/login";
});
document.querySelector("#menuToggle").addEventListener("click", () => document.querySelector(".sidebar").classList.toggle("open"));
document.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", () => {
  document.querySelector(".sidebar").classList.remove("open");
  const section = item.dataset.section || "overview";
  const route = routes[section] || routes.overview;
  showSection(section);
  if (window.location.hash !== `#${route}`) {
    window.history.pushState({ section }, "", `#${route}`);
  }
}));

const workspaceSections = {
  assets: "agentsSection",
  hunting: "huntingSection",
  modules: "modulesSection",
  rules: "rulesSection",
  investigations: "investigationsSection",
  architecture: "architectureSection",
};

const routes = {
  overview: "/overview",
  alerts: "/events",
  hunting: "/threat-hunting",
  assets: "/agents",
  modules: "/modules",
  rules: "/rules",
  investigations: "/investigations",
  architecture: "/architecture",
};

const sectionsByRoute = Object.fromEntries(
  Object.entries(routes).map(([section, route]) => [route, section])
);

function setActiveRoute(section) {
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.classList.toggle("active", item.dataset.section === section);
  });
}

function showSection(section) {
  setActiveRoute(section);
  Object.values(workspaceSections).forEach((id) => document.getElementById(id).hidden = true);
  const core = [document.querySelector(".hero"), document.querySelector(".metrics"), document.querySelector(".dashboard-grid"), document.querySelector(".alerts-panel")];
  core.forEach((element) => { if (element) element.hidden = false; });

  if (section === "overview") {
    window.scrollTo({ top: 0, behavior: "smooth" });
  } else if (section === "alerts") {
    core[0].hidden = true; core[1].hidden = true; core[2].hidden = true;
    document.querySelector(".alerts-panel").hidden = false;
  } else if (workspaceSections[section]) {
    core.forEach((element) => { if (element) element.hidden = true; });
    document.getElementById(workspaceSections[section]).hidden = false;
    if (section === "hunting") runHunt();
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function navigateFromHash() {
  const route = window.location.hash.slice(1) || routes.overview;
  const section = sectionsByRoute[route] || "overview";
  if (!window.location.hash) history.replaceState(null, "", `#${routes.overview}`);
  showSection(section);
}

window.addEventListener("hashchange", navigateFromHash);
window.addEventListener("popstate", navigateFromHash);
navigateFromHash();

document.querySelector("#runHunt").addEventListener("click", runHunt);
document.querySelector("#huntingSearch").addEventListener("keydown", (event) => {
  if (event.key === "Enter") runHunt();
});

document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault(); document.querySelector("#globalSearch").focus();
  }
  if (event.key === "Escape") closeDrawer();
});

let resizeTimer;
window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer=setTimeout(drawChart,120); });

function showToast(message) {
  const toast=document.querySelector("#toast");
  toast.textContent=message; toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer=setTimeout(()=>toast.classList.remove("show"),2200);
}

loadCurrentUser();
loadData().finally(navigateFromHash);
