"use strict";

const state = {
  activeTab: "overview",
  hideExcluded: true,
  overview: null,
  overviewEvidence: null,
  overviewEvidenceLoading: false,
  overviewAlertGroups: null,
  overviewAlertQuery: "",
  metadata: null,
  metrics: [],
  configuration: null,
  archiveSource: "",
  archivesCheckedAt: 0,
  configurationSection: "detection",
  configurationFilter: "all",
  whitelists: null,
  arpPoisoning: null,
  p2p: null,
  p2pGraph: { payload: null, groups: [], selected: null, message: null, signature: "", detailSignature: "", zoom: 1 },
  p2pSelectedPeer: null,
  p2pSelectedMessage: null,
  p2pVisibleMessages: 12,
  logs: null,
  firewall: null,
  configurationSort: { key: null, order: "asc" },
  host: null,
  hostHistory: [],
  hostOpenedInRun: false,
  hostOpenGeneration: 0,
  hostActivity: "alerts",
  hostActivityPreferred: false,
  hostActivityGroups: { alerts: "", evidence: "", flows: "" },
  hostActivityThreats: { alerts: "", evidence: "", flows: "" },
  hostEvidence: buildEmptyHostEvidenceState(),
  alertsWorkspace: {
    severity: "", grouping: "host", host: null, alert: null, items: [], next: null,
    total: 0, listGeneration: 0, detailGeneration: 0,
    listLoadedAt: 0, listSignature: "", fullTotal: 0,
    rangeTouched: false, autoRange: "",
    itemSort: "time", itemOrder: "desc",
  },
  evidenceWorkspace: {
    group: null, record: null, records: [], next: null, total: 0, typeFilter: "",
    generation: 0, listLoadedAt: 0, listSignature: "",
    recordSearch: "", recordOrigin: "", recordThreat: "", recordSort: "time", recordOrder: "desc", recordsLoaded: false,
    recordGrouping: "", recordType: null, recordTypes: [], recordTypesNext: null,
    recordTypesTotal: 0, recordTypesMatching: 0, recordTypesSignature: "", recordTypesLoadedAt: 0,
  },
  hostNames: new Map(),
  pendingHostNames: new Set(),
  hostNamesLoading: false,
  hostNamesScheduled: false,
  networkNameDrafts: new Map(),
  networkNameEditorOpen: new Set(),
  hostAnnotationDrafts: new Map(),
  hostAnnotationEditorOpen: new Set(),
  ownAddresses: new Set(),
  computerName: "",
  failures: 0,
  connected: false,
  lastSuccessfulRequest: null,
  runUptimeSeconds: null,
  runUptimeObservedAt: 0,
  runUptimeRunning: false,
  timer: null,
  statusTimer: null,
  requests: new Map(),
  drawerHistory: [],
  drawerGeneration: 0,
  evidenceDetail: { record: null, records: [], generation: 0, history: [], inAlertPane: false, inHostPane: false },
  runIdentity: null,
  viewPreferencesKey: null,
  reviewAvailable: false,
  titleAlertCount: null, titleAlertRequest: 0, titleAlertApplied: 0,
  evidenceReviewPending: new Set(),
  networkOnly: true,
  deviceView: true,
  deviceViewSupported: false,
  networkFilterSupported: false,
  connectionRangeSupported: null,
  currentNetworkStart: null,
  headerNetwork: null,
  networkScopeVersion: 2,
  networks: [],
  networkSelection: "current",
  interfaceSelection: "",
  networkInventoryInitialized: false,
  networkSignature: "",
  rangesInitialized: false,
  defaultHistoryRange: null,
  rangeChoices: new Set(),
  localSorts: {
    "regex-table": { key: "created_at", order: "desc" },
    "t-cell-cells": { key: null, order: "desc" },
    "t-cell-transitions": { key: "created_at", order: "desc" },
    "arp-poisoning-hosts-table": { key: "ip", order: "asc" },
    "arp-poisoning-events-table": { key: "timestamp", order: "desc" },
    "arp-poisoning-evidence-table": { key: "timestamp", order: "desc" },
    "p2p-catchup-table": { key: "last_seen", order: "desc" },
    "p2p-catchup-exchanges": { key: "timestamp", order: "desc" },
    "p2p-catchup-transfers-table": { key: "peer", order: "asc" },
    "p2p-activity-table": { key: "timestamp", order: "desc" },
    "p2p-peers-table": { key: "connected", order: "desc" },
    "logs-table": { key: "event_time", order: "desc" },
    "ti-sources-table": { key: "source", order: "asc" },
    "firewall-table": { key: null, order: "asc" },
    "firewall-history-table": { key: "timestamp", order: "desc" },
    "whitelists-table": { key: null, order: "asc" },
    "host-flows-table": { key: "event_time", order: "desc" },
  },
  pages: {
    alerts: { items: [], total: 0, next: null, cursors: [null], index: 0, sort: "time", order: "desc" },
    evidence: { items: [], total: 0, next: null, cursors: [null], index: 0, sort: "time", order: "desc" },
    hosts: { items: [], total: 0, next: null, cursors: [null], index: 0, sort: "peak_score", order: "desc", revision: 0, loadingMore: false },
    modules: { items: [], total: 0, next: null, cursors: [null], index: 0, sort: "cpu_percent", order: "desc" },
    firewall: { items: [], total: 0, next: null, cursors: [null], index: 0 },
    hostAlerts: { items: [], total: 0, next: null, cursors: [null], index: 0 },
    hostFlows: { items: [], total: 0, next: null, cursors: [null], index: 0 },
    "host-evidence": { items: [], total: 0, next: null, cursors: [null], index: 0, sort: "time", order: "desc" },
  },
};

const byId = (id) => document.getElementById(id);
const MACHINE_LEARNING_EVIDENCE = {
  ML_LINEAR_MALICIOUS_FLOW: {
    name: "ML suspicious flow (linear)",
    explanation: "Machine learning (ML) flagged this flow using the linear model, which trains on batches of labeled flows.",
  },
  ML_ONLINE_MALICIOUS_FLOW: {
    name: "ML suspicious flow (online)",
    explanation: "Machine learning (ML) flagged this flow using the online model, which trains on labeled flows one at a time.",
  },
  FEDERATED_NN_MALICIOUS_FLOW: {
    name: "ML suspicious flow (federated)",
    explanation: "Machine learning (ML) flagged this flow using the federated model, which trains on flows labeled from alerts and merges with the P2P peers' models.",
  },
};
const VIEW_PREFERENCES_KEY = "slips-view-preferences-v1";
const HISTORY_RANGE_IDS = ["alerts", "evidence", "hosts", "host", "p2p", "p2p-graph"].map((name) => `${name}-range`);
const VIEW_CONTROL_IDS = [
  "metrics-range", "module-search", "alerts-group", "alerts-search", "alerts-review",
  "alerts-range", "alerts-from", "alerts-to", "alerts-host-sort", "alerts-item-sort",
  "evidence-search", "evidence-review", "evidence-threat", "evidence-view",
  "evidence-scored-only", "evidence-link", "evidence-range", "evidence-from",
  "evidence-to", "hosts-search", "hosts-threat", "hosts-scope", "hosts-review",
  "hosts-alerts-only", "hosts-range", "hosts-from", "hosts-to",
  "host-range", "host-from", "host-to", "host-flow-limit",
  "p2p-range", "p2p-graph-range", "p2p-message-filter", "configuration-search",
  "whitelists-search", "whitelists-type", "firewall-search", "arp-poisoning-search",
];
const VIEW_CONTROL_DEFAULTS = Object.fromEntries(VIEW_CONTROL_IDS.map((id) => {
  const element = byId(id);
  return [id, element?.type === "checkbox" ? element.checked : element?.value];
}));

/** Update the "Show/Hide Whitelisted Evidence" buttons to match the current setting. */
function updateWhitelistedEvidenceButtons() {
  document.querySelectorAll(".excluded-visibility-toggle").forEach((button) => {
    const label = state.hideExcluded ? "Show Whitelisted Evidence" : "Hide Whitelisted Evidence";
    button.textContent = label;
    button.setAttribute("aria-label", label);
    button.dataset.hidden = String(state.hideExcluded);
    button.title = state.hideExcluded ? "Show whitelisted evidence excluded from scoring" : "Hide whitelisted evidence excluded from scoring";
  });
  syncFilterPopups();
}

/** Place an open filter popup under its button and keep it inside the window.
 * @param {HTMLElement} popup Filter popup of one tab.
 */
function positionFilterPopup(popup) {
  if (!popup.matches(":popover-open")) return;
  const anchor = byId(`${popup.dataset.filterTab}-filter-button`).getBoundingClientRect();
  const bounds = popup.getBoundingClientRect();
  popup.style.left = `${Math.max(12, Math.min(anchor.left, innerWidth - bounds.width - 12))}px`;
  const below = anchor.bottom + 8;
  popup.style.top = `${Math.max(12, Math.min(below, innerHeight - bounds.height - 12))}px`;
}

/** Show on each filter button how many filters are active. Next to it, one labelled chip per choice that
 * limits what the page shows: the time range, the network, the interface and the threat level.
 */
function syncFilterPopups() {
  moveNetworkFiltersToActiveTab();
  document.querySelectorAll(".filter-popup").forEach((popup) => {
    if (popup.dataset.recordFilters) { positionFilterPopup(popup); return; }
    const tab = popup.dataset.filterTab;
    const criteria = popup.dataset.filterControls.split(" ").filter(Boolean);
    let count = criteria.filter((id) => {
      const control = byId(id);
      const value = control.type === "checkbox" ? control.checked : control.value;
      return value !== VIEW_CONTROL_DEFAULTS[id];
    }).length;
    if (tab === "alerts" && state.alertsWorkspace.severity) count += 1;
    if (popup.querySelector(".excluded-visibility-toggle") && !state.hideExcluded) count += 1;
    const range = byId(`${tab}-range`);
    if (range && !["live", "all"].includes(range.value)) count += 1;
    const selected = tab === "alerts" ? state.alertsWorkspace.severity
      : byId(`${tab}-threat`)?.value;
    // a range select that sits next to the button already shows the range, do not write it twice.
    const scopeChoices = range && popup.contains(range)
      ? [["Time", range.selectedOptions[0]?.textContent || "Live"]] : [];
    if (state.networkFilterSupported) {
      if (state.networkOnly && !state.archiveSource) count += 1;
      if (state.interfaceSelection && !state.archiveSource) count += 1;
      const network = byId("network-selection").selectedOptions[0]?.textContent;
      scopeChoices.push(["Network", state.networkOnly && !state.archiveSource
        ? state.networks.length > 1 ? network?.split(" · ")[0] || "Current networks" : "Current network" : "All networks"]);
      if (state.interfaceSelection && !state.archiveSource) scopeChoices.push(["Interface", state.interfaceSelection]);
    }
    if (selected) scopeChoices.push(["Threat", selected[0].toUpperCase() + selected.slice(1).replace("_or_more", "+")]);
    const labels = scopeChoices.map(([caption, choice]) => `${caption}: ${choice}`);
    const button = byId(`${tab}-filter-button`);
    const scopeOnly = popup.dataset.scopeOnly === "true";
    button.hidden = scopeOnly && !state.networkFilterSupported;
    byId(`${tab}-filter-summary`).hidden = scopeOnly && !state.networkFilterSupported;
    button.dataset.active = String(count > 0);
    const badge = button.querySelector(".filter-count");
    badge.textContent = String(count);
    badge.hidden = count === 0;
    button.title = `Filters · ${count} active · ${labels.join(" · ")}`;
    button.setAttribute("aria-description", button.title);
    byId(`${tab}-filter-summary`).replaceChildren(...scopeChoices.map(([caption, choice]) => {
      const chip = text("span", "", "filter-chip");
      chip.append(text("span", caption, "filter-chip-label"), text("span", choice));
      return chip;
    }));
    positionFilterPopup(popup);
  });
}

/** Move the network filter controls into the filter popup of the tab that is open now. */
function moveNetworkFiltersToActiveTab() {
  const tab = state.activeTab === "hosts" && !byId("host-detail-view").hidden
    ? "host" : state.activeTab;
  const fields = byId(`${tab}-filter-popup`)?.querySelector(".filter-popup-fields");
  const scope = byId("network-scope-controls");
  if (!scope) return;
  scope.hidden = !fields || !state.networkFilterSupported;
  if (fields && scope.parentElement !== fields) fields.append(scope);
}

/** Create the filter popup of each tab and move the tab's filter controls into it. */
function initFilterPopups() {
  const definitions = [
    ["evidence", "Evidence", ".evidence-toolbar", "evidence-review evidence-threat evidence-scored-only evidence-link", [
      ["#evidence-review"], ["#evidence-threat"], ["#evidence-group-controls", "Group by"],
      ["#evidence-scored-only"], [".excluded-visibility-toggle"], ["#evidence-link"],
      ["#evidence-range"], ["#evidence-from", "From"], ["#evidence-to", "To"],
    ]],
    ["alerts", "Alerts", ".alerts-host-controls", "alerts-review", [
      [".alerts-group-options", "Group by"], ["#alerts-review"],
      ["#alerts-severity-filters", "Severity"], [".alerts-time-controls"],
      ["#alerts-from", "From"], ["#alerts-to", "To"], ["#alerts-range-note"],
    ]],
    ["hosts", "Hosts", ".hosts-toolbar", "hosts-threat hosts-scope hosts-alerts-only hosts-review", [
      ["#hosts-threat-chips", "Severity"], ["#hosts-scope-chips", "Scope"],
      ["#hosts-alerts-only"], ["#hosts-review", "Review"], ["#hosts-range", "Range"],
      ["#hosts-from", "From"], ["#hosts-to", "To"],
    ]],
  ];
  definitions.push(
    ["overview", "Overview", "#overview-status .overview-status-actions", "", []],
    ["host", "Host", "#host-detail-view .compact-toolbar", "", [
      [".excluded-visibility-toggle"], ["#host-range", "Range"],
      ["#host-from", "From"], ["#host-to", "To"],
    ]],
    ["firewall", "Firewall", "#firewall .toolbar", "", []],
    ["arp-poisoning", "ARP poisoning", "#arp-poisoning .toolbar", "", []],
    ["p2p", "P2P", ".p2p-network-actions", "", []],
    ["p2p-graph", "P2P graph", ".p2p-graph-filters", "", []],
  );
  definitions.forEach(([tab, title, selector, criteria, fields]) => {
    const toolbar = document.querySelector(selector);
    const button = document.createElement("button");
    button.id = `${tab}-filter-button`;
    button.className = "filter-popup-trigger secondary";
    button.type = "button";
    button.setAttribute("aria-label", `${title} filters`);
    button.setAttribute("aria-expanded", "false");
    button.setAttribute("popovertarget", `${tab}-filter-popup`);
    button.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 5h18l-7 8v6l-4 2v-8z"/></svg><span class="filter-count" aria-hidden="true" hidden></span>';
    const summary = text("span", "", "filter-context");
    summary.id = `${tab}-filter-summary`;
    const popup = document.createElement("div");
    popup.id = `${tab}-filter-popup`;
    popup.className = "filter-popup";
    popup.setAttribute("popover", "auto");
    popup.setAttribute("role", "dialog");
    popup.setAttribute("aria-label", `${title} filters`);
    popup.dataset.filterTab = tab;
    popup.dataset.filterControls = criteria;
    popup.dataset.scopeOnly = String(fields.length === 0);
    const heading = document.createElement("div");
    heading.className = "filter-popup-heading";
    const close = text("button", "×", "text-button");
    close.type = "button";
    close.setAttribute("aria-label", `Close ${title.toLowerCase()} filters`);
    close.setAttribute("popovertarget", popup.id);
    close.setAttribute("popovertargetaction", "hide");
    heading.append(text("h3", `${title} filters`), close);
    const body = document.createElement("div");
    body.className = "filter-popup-fields";
    fields.forEach(([fieldSelector, caption]) => {
      let node = toolbar.querySelector(fieldSelector);
      if (node.matches("input, select") && node.closest("label")) node = node.closest("label");
      if (caption) {
        const field = document.createElement(node.matches("input, select") ? "label" : "div");
        field.className = "filter-popup-field";
        field.append(text("span", caption, "filter-popup-label"), node);
        body.append(field);
      } else body.append(node);
    });
    if (tab === "alerts") toolbar.querySelector(".alerts-custom-time").remove();
    popup.append(heading, body);
    const search = byId(`${tab}-search`);
    if (search && toolbar.contains(search)) search.after(button, summary, popup);
    else toolbar.append(button, summary, popup);
    popup.addEventListener("toggle", (event) => {
      button.setAttribute("aria-expanded", String(event.newState === "open"));
      if (event.newState !== "open") return;
      positionFilterPopup(popup);
      body.querySelector('select:not([hidden]):not(:disabled), input:not([hidden]):not(:disabled), button:not([hidden]):not(:disabled)')?.focus();
    });
    popup.addEventListener("change", syncFilterPopups);
    popup.addEventListener("click", () => queueMicrotask(syncFilterPopups));
  });
  byId("evidence-range-badge").hidden = true;
  window.addEventListener("resize", syncFilterPopups);
  syncFilterPopups();
}

/** Save the filters, sorting, visible columns and pane widths in the browser's localStorage. */
function saveViewPreferences() {
  const controls = {};
  VIEW_CONTROL_IDS.forEach((id) => {
    const element = byId(id);
    if (element) controls[id] = element.type === "checkbox" ? element.checked : element.value;
  });
  const columns = {};
  document.querySelectorAll(".hosts-columns input[data-host-column]").forEach((input) => {
    columns[input.dataset.hostColumn] = input.checked;
  });
  const paneWidths = {};
  [["evidence-workspace", ["--evidence-left-width", "--evidence-detail-group-width", "--evidence-detail-record-width", "--evidence-individual-list-width"]],
    ["host-workspace", ["--host-evidence-list-width"]]]
    .forEach(([id, names]) => {
      const element = byId(id);
      paneWidths[id] = Object.fromEntries(names.map((name) => [name, element.style.getPropertyValue(name)]));
    });
  const preferences = {
    rangeChoices: [...state.rangeChoices],
    controls, columns, paneWidths,
    hideExcluded: state.hideExcluded,
    alertSeverity: state.alertsWorkspace.severity,
    alertItemSort: state.alertsWorkspace.itemSort,
    alertItemOrder: state.alertsWorkspace.itemOrder,
    evidenceType: state.evidenceWorkspace.typeFilter,
    evidenceRecordSort: state.evidenceWorkspace.recordSort,
    evidenceRecordOrder: state.evidenceWorkspace.recordOrder,
    evidenceRecordGrouping: state.evidenceWorkspace.recordGrouping,
    evidenceRecordSearch: state.evidenceWorkspace.recordSearch,
    evidenceRecordOrigin: state.evidenceWorkspace.recordOrigin,
    evidenceRecordThreat: state.evidenceWorkspace.recordThreat,
    networkOnly: state.networkOnly,
    networkSelection: state.networkSelection,
    interfaceSelection: state.interfaceSelection,
    hostActivity: state.hostActivity,
    hostActivityPreferred: state.hostActivityPreferred,
    hostActivityGroups: state.hostActivityGroups,
    p2pSelectedPeer: state.p2pSelectedPeer,
    configurationSection: state.configurationSection,
    configurationFilter: state.configurationFilter,
    configurationSort: state.configurationSort,
    pageSorts: Object.fromEntries(Object.entries(state.pages)
      .filter(([, page]) => page.sort).map(([name, page]) => [name, { sort: page.sort, order: page.order }])),
    localSorts: state.localSorts,
  };
  try {
    window.localStorage.setItem(VIEW_PREFERENCES_KEY, JSON.stringify(preferences));
    if (state.viewPreferencesKey) {
      window.localStorage.setItem(state.viewPreferencesKey, JSON.stringify(preferences));
    }
  } catch (_) {
    // the filters still work when localStorage can't be used, they are just not saved.
  }
}

/** Returns a value saved in localStorage if it is one of the choices the page offers.
 * @param {*} savedChoice The value read from localStorage, it can be anything.
 * @param {string[]} allowedChoices The values the filter accepts.
 * @returns {string} The saved value, or "" (filter off) when it is not an allowed one.
 */
function getAllowedSavedChoice(savedChoice, allowedChoices) {
  return allowedChoices.includes(savedChoice) ? savedChoice : "";
}

/** Load the saved view settings from localStorage and apply them to the page.
 * The shared key has the latest filters used in this browser, the key of a run has the view saved for that run.
 * @param {string} key localStorage key, the shared one or the one of a run.
 */
function restoreViewPreferences(key = VIEW_PREFERENCES_KEY) {
  let saved;
  try {
    saved = JSON.parse(window.localStorage.getItem(key) || "null");
  } catch (_) {
    return;
  }
  if (!saved || typeof saved !== "object") return;
  const choices = Array.isArray(saved.rangeChoices) ? new Set(saved.rangeChoices) : null;
  Object.entries(saved.controls || {}).forEach(([id, value]) => {
    if (!VIEW_CONTROL_IDS.includes(id)) return;
    if (["evidence-threat", "hosts-threat"].includes(id)
        && /^(critical|high|medium|low|info)$/.test(value)) value = `${value}_or_more`;
    const element = byId(id);
    if (!element) return;
    if (HISTORY_RANGE_IDS.includes(id)
        && !(choices ? choices.has(id) : String(value) !== String(VIEW_CONTROL_DEFAULTS[id]))) return;
    if (element.type === "checkbox") element.checked = value === true;
    else if (element.tagName !== "SELECT" || [...element.options].some((option) => option.value === value)) {
      element.value = String(value);
      if (HISTORY_RANGE_IDS.includes(id)) state.rangeChoices.add(id);
    }
  });
  document.querySelectorAll(".hosts-columns input[data-host-column]").forEach((input) => {
    if (typeof saved.columns?.[input.dataset.hostColumn] === "boolean") {
      input.checked = saved.columns[input.dataset.hostColumn];
    }
  });
  Object.entries(saved.paneWidths || {}).forEach(([id, widths]) => {
    if (!["evidence-workspace", "host-workspace"].includes(id) || !byId(id)) return;
    Object.entries(widths || {}).forEach(([name, width]) => {
      if (/^--(?:alerts|evidence|host)-[a-z-]+-width$/.test(name) && /^\d+(?:\.\d+)?(?:px|%)$/.test(width)) {
        if (id === "evidence-workspace" && name === "--evidence-left-width"
            && width.endsWith("%") && Number.parseFloat(width) < 20) return;
        byId(id).style.setProperty(name, width);
      }
    });
  });
  if (typeof saved.networkOnly === "boolean") state.networkOnly = saved.networkOnly;
  byId("network-filter").checked = state.networkOnly;
  state.hideExcluded = saved.hideExcluded !== false;
  updateWhitelistedEvidenceButtons();
  state.alertsWorkspace.severity = String(saved.alertSeverity || "");
  state.alertsWorkspace.severity = state.alertsWorkspace.severity.replace(/^(critical|high|medium|low|info)$/, "$1_or_more");
  state.alertsWorkspace.grouping = byId("alerts-group").value;
  state.alertsWorkspace.itemSort = saved.alertItemSort === "tw" ? "time" : String(saved.alertItemSort || "time");
  state.alertsWorkspace.itemOrder = saved.alertItemOrder === "asc" ? "asc" : "desc";
  ["alerts-host-sort", "alerts-item-sort"].forEach((id) => { if (!byId(id).value) byId(id).value = "time"; });
  state.evidenceWorkspace.typeFilter = String(saved.evidenceType || "");
  state.evidenceWorkspace.recordGrouping = getAllowedSavedChoice(
    saved.evidenceRecordGrouping, ["type", "threat", "module", "handling"]);
  state.evidenceWorkspace.recordSearch = String(saved.evidenceRecordSearch || "");
  state.evidenceWorkspace.recordOrigin = getAllowedSavedChoice(saved.evidenceRecordOrigin, ["local", "p2p"]);
  state.evidenceWorkspace.recordThreat = getAllowedSavedChoice(saved.evidenceRecordThreat, [
    "critical", "high", "medium", "low", "info",
    "critical_or_more", "high_or_more", "medium_or_more", "low_or_more", "info_or_more"]);
  if (typeof saved.networkSelection === "string") state.networkSelection = saved.networkSelection;
  if (typeof saved.interfaceSelection === "string") state.interfaceSelection = saved.interfaceSelection;
  if (["time", "type", "threat", "score", "confidence", "flows", "alert", "description"].includes(saved.evidenceRecordSort)) {
    state.evidenceWorkspace.recordSort = saved.evidenceRecordSort;
    state.evidenceWorkspace.recordOrder = saved.evidenceRecordOrder === "asc" ? "asc" : "desc";
  }
  state.hostActivityGroups = { ...state.hostActivityGroups, ...saved.hostActivityGroups };
  if (["alerts", "evidence", "flows"].includes(saved.hostActivity)) state.hostActivity = saved.hostActivity;
  state.hostActivityPreferred = saved.hostActivityPreferred === true;
  state.configurationSection = String(saved.configurationSection || "detection");
  state.configurationFilter = String(saved.configurationFilter || "all");
  if (typeof saved.p2pSelectedPeer === "string") state.p2pSelectedPeer = saved.p2pSelectedPeer;
  if (saved.configurationSort && typeof saved.configurationSort.key === "string") {
    state.configurationSort = {
      key: saved.configurationSort.key,
      order: saved.configurationSort.order === "desc" ? "desc" : "asc",
    };
  }
  Object.entries(saved.pageSorts || {}).forEach(([name, sort]) => {
    if (state.pages[name] && sort && typeof sort.sort === "string") {
      state.pages[name].sort = sort.sort;
      state.pages[name].order = sort.order === "asc" ? "asc" : "desc";
    }
  });
  Object.entries(saved.localSorts || {}).forEach(([name, sort]) => {
    if (state.localSorts[name] && sort && typeof sort.key === "string") {
      state.localSorts[name] = { key: sort.key, order: sort.order === "asc" ? "asc" : "desc" };
    }
  });
  if (state.rangeChoices.has("alerts-range")) {
    state.alertsWorkspace.rangeTouched = true;
  }
  byId("alerts-host-order").textContent = state.pages.alerts.order === "asc" ? "↑" : "↓";
  byId("alerts-item-order").textContent = state.alertsWorkspace.itemOrder === "asc" ? "↑" : "↓";
  document.querySelectorAll("[data-alert-group]").forEach((button) => {
    const active = button.dataset.alertGroup === state.alertsWorkspace.grouping;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  document.querySelectorAll("[data-config-filter]").forEach((button) => {
    const active = button.dataset.configFilter === state.configurationFilter;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  ["alerts", "evidence", "hosts", "host"].forEach((name) => {
    const custom = byId(`${name}-range`)?.value === "custom";
    if (byId(`${name}-from`)) byId(`${name}-from`).hidden = !custom;
    if (byId(`${name}-to`)) byId(`${name}-to`).hidden = !custom;
  });
}

// read the old network filter key first, the saved view settings replace it when they have the filter.
try {
  state.networkOnly = window.localStorage.getItem("slips-network-only") !== "0";
} catch (_) {
  state.networkOnly = true;
}
restoreViewPreferences();
/**
 * Switch the page to the light or dark theme.
 * @param {string} theme "light" or "dark".
 * @param {boolean} persist True to remember the choice in this browser.
 */
function setTheme(theme, persist = false) {
  const selected = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = selected;
  const toggle = byId("theme-toggle");
  toggle.querySelector(".theme-icon").textContent = selected === "light" ? "☾" : "☀";
  toggle.querySelector(".theme-label").textContent = selected === "light" ? "Dark theme" : "Light theme";
  toggle.setAttribute("aria-label", `Switch to ${selected === "light" ? "dark" : "light"} theme`);
  if (persist) {
    try {
      window.localStorage.setItem("slips-theme", selected);
    } catch (_) {
      // the theme still changes when localStorage can't be used, it is just not remembered.
    }
  }
}
let storedTheme = "light";
try {
  storedTheme = window.localStorage.getItem("slips-theme");
} catch (_) {
  // private browsing may block localStorage, stay on the light theme then.
}
setTheme(storedTheme);
byId("network-filter").checked = state.networkOnly;
byId("theme-toggle").addEventListener("click", () => {
  setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light", true);
});
const numeric = (value) => Number.isFinite(Number(value)) ? Number(value) : 0;
const compact = (value) => new Intl.NumberFormat(undefined, {
  notation: "compact", maximumFractionDigits: 1,
}).format(numeric(value));
const formatBytes = (value) => {
  const amount = numeric(value);
  if (amount < 1024) return `${amount.toFixed(0)} B`;
  if (amount < 1048576) return `${(amount / 1024).toFixed(1)} KiB`;
  if (amount < 1073741824) return `${(amount / 1048576).toFixed(1)} MiB`;
  return `${(amount / 1073741824).toFixed(1)} GiB`;
};
const formatDuration = (value) => {
  const amount = Number(value);
  if (!Number.isFinite(amount) || amount < 0) return "—";
  const elapsed = Math.floor(amount);
  const days = Math.floor(elapsed / 86400);
  const hours = String(Math.floor((elapsed % 86400) / 3600)).padStart(2, "0");
  const minutes = String(Math.floor((elapsed % 3600) / 60)).padStart(2, "0");
  const seconds = String(elapsed % 60).padStart(2, "0");
  const clock = `${hours}:${minutes}:${seconds}`;
  return days ? `${days}d ${clock}` : clock;
};
const formatTime = (value) => {
  const amount = numeric(value);
  if (!amount) return "—";
  if (amount < 946684800) {
    const elapsed = Math.max(0, Math.floor(amount));
    const hours = String(Math.floor(elapsed / 3600)).padStart(2, "0");
    const minutes = String(Math.floor((elapsed % 3600) / 60)).padStart(2, "0");
    const seconds = String(elapsed % 60).padStart(2, "0");
    return `T+${hours}:${minutes}:${seconds}`;
  }
  return formatClockOrDay(amount);
};
const clockFormat = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const dayAndMinuteFormat = new Intl.DateTimeFormat(undefined, {
  day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});
/**
 * Write a date the one way the whole interface uses: the clock for today,
 * like 06:12:51, and the day with the minute for older dates, like 26 Oct 19:28.
 * @param {number} seconds Unix seconds.
 * @returns {string} The short time.
 */
function formatClockOrDay(seconds) {
  const date = new Date(seconds * 1000);
  if (!Number.isFinite(date.getTime())) return "—";
  return date.toDateString() === new Date().toDateString()
    ? clockFormat.format(date) : dayAndMinuteFormat.format(date).replace(",", "");
}
/** Convert a timestamp to unix seconds.
 * Small numbers are returned as they are, they can be durations and not dates.
 * @param {number|string|Date|null} value Unix seconds, milliseconds or an ISO date.
 * @returns {number} Timestamp in seconds, or NaN when there is no usable value.
 */
function convertToSeconds(value) {
  if (value === null || value === undefined || value === "") return NaN;
  if (value instanceof Date) return value.getTime() / 1000;
  let seconds = Number(value);
  if (!Number.isFinite(seconds) && typeof value === "string" && /^\d{4}-\d{2}-\d{2}(?:[T ]|$)/.test(value)) {
    seconds = Date.parse(value) / 1000;
  }
  return seconds >= 1e12 ? seconds / 1000 : seconds;
}

const fullTimeFormat = new Intl.DateTimeFormat(undefined, {
  weekday: "long", year: "numeric", month: "long", day: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "longOffset",
});

/** Build the hover text of a timestamp: the full local date, time and timezone.
 * @param {number|string|Date|null} value Timestamp to describe.
 * @returns {string} Full date, or a note that only the time relative to the capture is known.
 */
function buildTimeTooltip(value) {
  const seconds = convertToSeconds(value);
  if (!Number.isFinite(seconds) || seconds <= 0) return "";
  if (seconds < 946684800) return `${formatTime(seconds)} · Relative capture time; original calendar date unavailable`;
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.getTime()) ? fullTimeFormat.format(date) : "";
}

/** Create a <time> element that shows a short time and the full date on hover.
 * @param {number|string|Date|null} value Timestamp to show.
 * @param {Function} formatter Function that formats the visible text.
 * @param {string} className Optional CSS class.
 * @returns {HTMLTimeElement} The <time> element.
 */
function buildTimeElement(value, formatter = formatTime, className = "") {
  const seconds = convertToSeconds(value);
  const element = document.createElement("time");
  element.textContent = Number.isFinite(seconds) ? formatter(seconds) : "—";
  const title = buildTimeTooltip(value);
  if (title) element.title = title;
  if (seconds >= 946684800 && title) element.dateTime = new Date(seconds * 1000).toISOString();
  if (className) element.className = className;
  return element;
}

/** Format how long ago something happened, like "5m ago", for the Overview alert list. */
function formatAge(value) {
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - numeric(value)));
  if (!numeric(value)) return "—";
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
/** Convert standalone Unix timestamps to localized, human-readable text. */
function displayValue(value) {
  const candidate = typeof value === "string" ? value.trim() : value;
  const numericTimestamp = typeof candidate === "number"
    || (typeof candidate === "string" && /^\d{10}(?:\.\d+)?$/.test(candidate));
  if (numericTimestamp) {
    const amount = Number(candidate);
    if (Number.isFinite(amount) && amount >= 946684800 && amount <= 4102444800) {
      return formatTime(amount);
    }
  }
  const millisecondTimestamp = typeof candidate === "number"
    || (typeof candidate === "string" && /^\d{13}$/.test(candidate));
  if (millisecondTimestamp) {
    const amount = Number(candidate);
    if (Number.isFinite(amount) && amount >= 946684800000 && amount <= 4102444800000) {
      return formatTime(amount / 1000);
    }
  }
  return value ?? "—";
}
/** Recursively humanize timestamps inside arrays and structured detail data. */
function displayData(value) {
  if (Array.isArray(value)) return value.map((item) => displayData(item));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, displayData(item)]),
    );
  }
  return displayValue(value);
}
const text = (tag, value, className = "") => {
  const element = document.createElement(tag);
  if (value instanceof Node) element.append(value);
  else if (Array.isArray(value) && value.some(item => item instanceof Node)) element.append(...value);
  else {
    element.textContent = displayValue(value);
    if ((element.textContent !== String(value) || typeof value === "string" && /^\d{4}-\d{2}-\d{2}[T ]/.test(value))
      && convertToSeconds(value) >= 946684800) element.title = buildTimeTooltip(value);
  }
  if (className) element.className = className;
  return element;
};
/** The line drawings of the icon set, as SVG shapes on a 24 by 24 grid.
 * Icons mark actions that repeat across pages (refresh, export, copy, review, whitelist) and one state (locked).
 * They always sit next to a text label, never alone, so the page stays readable without them.
 */
const ICON_SHAPES = {
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  review: '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/>',
  whitelist: '<path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><path d="m9 12 2 2 4-4"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  download: '<path d="M12 4v11"/><path d="m7 11 5 5 5-5"/><path d="M5 20h14"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h6"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="m6 7 1 13h10l1-13"/>',
};

/** Build one icon of the icon set.
 * @param {string} name A key of ICON_SHAPES, for example "refresh".
 * @returns {SVGElement} The icon, hidden from screen readers because the label next to it says the same.
 */
function buildIcon(name) {
  const holder = document.createElement("span");
  holder.innerHTML = `<svg class="ui-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON_SHAPES[name] || ""}</svg>`;
  return holder.firstChild;
}

/** Put an icon before the label of a button or link. The label stays as it is.
 * @param {HTMLElement} control The button or link.
 * @param {string} name A key of ICON_SHAPES.
 * @returns {HTMLElement} The same button or link.
 */
function addIconToControl(control, name) {
  control.querySelector(":scope > .ui-icon")?.remove();
  control.prepend(buildIcon(name));
  control.classList.add("has-icon");
  return control;
}
const cell = (value, className = "") => {
  const td = document.createElement("td");
  if (value instanceof Node) td.append(value);
  else {
    td.textContent = displayValue(value);
    if ((td.textContent !== String(value) || typeof value === "string" && /^\d{4}-\d{2}-\d{2}[T ]/.test(value))
      && convertToSeconds(value) >= 946684800) td.title = buildTimeTooltip(value);
  }
  if (className) td.className = className;
  return td;
};

/** Fill in the name shown next to one IP address on the page. */
function updateHostLabel(element) {
  const ip = element.dataset.hostIp;
  const own = state.ownAddresses.has(ip);
  element.classList.toggle("own-host", own);
  const identity = state.hostNames.get(ip);
  const name = own
    ? `This device${identity?.source === "User name"
      ? ` · ${identity.name}`
      : state.computerName ? ` · ${state.computerName}` : ""}`
    : identity?.name || "Name unknown";
  const source = own && identity?.source !== "User name"
    ? "Monitored computer" : identity?.source || "No stored hostname";
  element.querySelector(".host-name").textContent = name;
  element.title = `${ip} · ${source}: ${name}`;
}

/** Update every host name shown on the page after the known names change. */
function refreshHostLabels() {
  if (state.activeTab === "p2p-graph") renderP2PGraph();
  document.querySelectorAll("[data-host-ip]").forEach(updateHostLabel);
  const displayedName = byId("host-displayed-name");
  if (displayedName && state.host?.ip) {
    const identity = state.hostNames.get(state.host.ip);
    const source = identity?.source === "rDNS" ? "reverse DNS" : identity?.source;
    displayedName.textContent = identity?.name
      ? `${identity.name} · ${source || "stored name"}` : "—";
  }
}

/** Remember a name for an IP, unless we already have one from a better source. */
function rememberHostName(ip, name, source) {
  if (!ip || !name) return;
  const existing = state.hostNames.get(ip);
  if (existing?.name && getHostNamePriority(existing.source) > getHostNamePriority(source)) return;
  state.hostNames.set(ip, { name, source, checkedAt: Date.now() });
}

/** Returns how much we trust a name source: names set by the user first, MAC vendor last. */
function getHostNamePriority(source) {
  return { "User name": 4, Hostname: 3, mDNS: 2, DNS: 2, rDNS: 2, "MAC vendor": 1 }[source] || 0;
}

/** Remember the best name found in a host record: user name, hostname, DNS name or MAC vendor. */
function rememberHostRecord(record) {
  if (!record?.ip) return;
  if (Object.hasOwn(record, "user_name") && !record.user_name
      && state.hostNames.get(record.ip)?.source === "User name") state.hostNames.delete(record.ip);
  if (record.user_name) rememberHostName(record.ip, record.user_name, "User name");
  else if (record.hostname) rememberHostName(record.ip, record.hostname, record.hostname_source || "Hostname");
  else if (record.dns_name) rememberHostName(record.ip, record.dns_name, record.dns_name_source || "DNS");
  else if (record.mac_vendor) rememberHostName(record.ip, `${record.mac_vendor} device`, "MAC vendor");
  // the page shows a device with its IPv4 address, so that address gets the same name.
  const preferredIp = getPreferredHostIp(record);
  if (preferredIp !== record.ip) {
    const recordIpName = state.hostNames.get(record.ip);
    if (recordIpName?.name) rememberHostName(preferredIp, recordIpName.name, recordIpName.source);
  }
}

/** Fetch the names of the IPs shown on the page, 100 IPs per request. */
async function loadHostNames() {
  if (state.hostNamesLoading) return;
  state.hostNamesLoading = true;
  try {
    while (state.pendingHostNames.size) {
      const ips = Array.from(state.pendingHostNames).slice(0, 100);
      ips.forEach((ip) => state.pendingHostNames.delete(ip));
      const params = new URLSearchParams();
      const networkOnly = state.networkOnly && state.networkFilterSupported;
      const networkStart = state.currentNetworkStart;
      if (networkOnly) params.set("network", "current");
      applyNetworkSelection(params);
      const selection = state.networkSignature + state.networkSelection + state.interfaceSelection;
      ips.forEach((ip) => params.append("ip", ip));
      const response = await fetch(`/api/host-names?${params}`, { cache: "no-store" });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const payload = await response.json();
      if (networkOnly !== (state.networkOnly && state.networkFilterSupported)
          || networkStart !== state.currentNetworkStart
          || selection !== state.networkSignature + state.networkSelection + state.interfaceSelection) continue;
      applyRunIdentity(payload.run_identity);
      ips.forEach((ip) => {
        if (!Object.hasOwn(payload.names || {}, ip)) return;
        const fetched = payload.names[ip];
        state.hostNames.set(ip, { ...fetched, checkedAt: Date.now() });
      });
      refreshHostLabels();
    }
  } catch (_) {
    // names are optional, the IPs are still shown without them.
  } finally {
    state.hostNamesLoading = false;
    if (state.pendingHostNames.size) {
      window.setTimeout(loadHostNames, 1000);
    }
  }
}

/** Build a label with an IP and its name, and ask the server for the name if we don't have a recent one. */
function buildHostIdentityNode(ip) {
  const element = document.createElement("span");
  element.className = "host-label";
  if (!ip) {
    element.append(text("code", "Unknown"));
    return element;
  }
  element.dataset.hostIp = String(ip);
  element.append(text("code", ip), text("span", "Name unknown", "host-name"));
  updateHostLabel(element);
  const cached = state.hostNames.get(String(ip));
  if ((!cached || Date.now() - cached.checkedAt > 60000)
      && !state.ownAddresses.has(String(ip))) {
    state.pendingHostNames.add(String(ip));
    if (!state.hostNamesScheduled) {
      state.hostNamesScheduled = true;
      window.setTimeout(() => {
        state.hostNamesScheduled = false;
        loadHostNames();
      }, 0);
    }
  }
  return element;
}

/** Returns true if the given address is written as an IPv4 address (it has dots and no colons).
 * @param {*} address One of the addresses of a device, normally a string.
 * @returns {boolean} False for IPv6 addresses and for values that are not strings.
 */
function isIpv4Address(address) {
  return typeof address === "string" && address.includes(".") && !address.includes(":");
}

/** Get the IP that the page shows and opens for a host.
 * When hosts are grouped by device and the record has an IPv6 address, an IPv4 address of the same device is used if it has one.
 * @param {object} row Host or device record, with its ip and optionally the device_ips of its device.
 * @returns {string} The IP to show, "" when the record has no IP.
 */
function getPreferredHostIp(row) {
  const ip = String(row?.ip || "");
  if (!state.deviceView || (ip && !ip.includes(":"))) return ip;
  return row?.device_ips?.find(isIpv4Address) || ip;
}

/** Build a host label that also lists the other IPs of the same device (same MAC). */
function buildDeviceIdentityNode(row, field = "ip") {
  const element = document.createElement("span");
  element.className = "device-identity";
  element.append(buildHostIdentityNode(row[field]));
  if (state.deviceView && Array.isArray(row.device_ips) && row.device_ips.length > 1) {
    const addresses = text("small", `${row.device_ips.length} addresses · ${row.device_ips.join(" · ")}`, "device-addresses");
    addresses.title = "Addresses grouped by their recorded MAC identity. Each record keeps its original IP address.";
    element.append(addresses);
  }
  return element;
}

/** Rewrite the description of an old "New Server" HTTPS anomaly evidence into a readable sentence.
 * The saved evidence is not changed.
 * @param {object} record Evidence, or a copy of it used for display.
 * @returns {string} Readable description, or the original one when the format is not recognized.
 */
function getReadableEvidenceDescription(record) {
  const description = String(record.description || "");
  if (record.evidence_type !== "ANOMALOUS_FLOW") return description;
  const match = description.match(/^HTTPS anomaly: type=flow; confidence=(?:low|medium|high) \([\d.]+\); reason=New Server; value=([^;\r\n]+); why=not seen before in this host baseline\.?$/);
  if (!match) return description;
  const source = record.profile_ip || record.profile?.ip || record.attacker?.value;
  const server = match[1].trim();
  if (!source || !server) return description;
  return `Unusual HTTPS connection from ${source} to ${server}. Server ${server} was not previously seen for this host.`;
}

/** Build the evidence description with host names next to the IPs and a type badge next to the MACs.
 * @param {object} record Evidence whose description is shown.
 * @param {string} className Optional CSS class of the description.
 * @param {boolean} linkHosts True to make each IP a button that opens its host page.
 * @returns {HTMLElement} The description element.
 */
function buildEvidenceDescriptionNode(record, className = "", linkHosts = false) {
  const description = getReadableEvidenceDescription(record) || "—";
  const addresses = new Set(description.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []);
  const macs = new Set(description.match(/(?<![\w:])(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}(?![\w:])/gi) || []);
  [record.attacker, record.victim].forEach((entity) => {
    if (String(entity?.ioc_type || "").toUpperCase() === "IP"
        && description.includes(entity.value)) addresses.add(entity.value);
  });
  const element = document.createElement("span");
  if (className) element.className = className;
  if (!addresses.size && !macs.size) {
    element.textContent = description;
    return element;
  }
  const escaped = Array.from(new Set([...addresses, ...macs])).sort((left, right) => right.length - left.length)
    .map((ip) => ip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const matcher = new RegExp(`(${escaped.join("|")})`, "g");
  description.split(matcher).forEach((part) => {
    if (macs.has(part)) element.append(buildMacIdentityNode(part));
    else if (addresses.has(part)) element.append(linkHosts ? hostLink(part) : buildHostIdentityNode(part));
    else element.append(part);
  });
  return element;
}

/** Show a value as a host label when it is an IP, a MAC label when it is a MAC, and plain text otherwise. */
function buildHostOrTextNode(value) {
  const candidate = String(value || "");
  if (normalizeMac(candidate)) return buildMacIdentityNode(candidate);
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(candidate);
  const ipv6 = /^[0-9a-fA-F:.]+$/.test(candidate)
    && (candidate.includes("::") || candidate.split(":").length === 8);
  return ipv4 || ipv6 ? buildHostIdentityNode(candidate) : text("code", value || "—");
}
const threat = (value) => {
  const level = String(value || "info").toLowerCase();
  return text("span", level, `status threat-${level}`);
};

const MAC_ADDRESS_TYPES = {
  locally_administered: ["Locally administered", "U/L bit = 1. May be private/randomized, manually assigned, or virtual. Randomization cannot be determined from the MAC address alone."],
  universally_administered: ["Universally administered", "U/L bit = 0. Uses the IEEE universally administered address format; this does not prove that the address is unchanged or authentic."],
  multicast: ["Multicast", "I/G bit = 1. A group address, not an individual device identity."],
  broadcast: ["Broadcast", "All stations on the local link; not an individual device identity."],
  unspecified: ["Unspecified", "All-zero hardware address; no individual device MAC is specified."],
  invalid: ["Invalid MAC", "This value is not a valid 48-bit MAC address."],
  unknown: ["Unknown", "No MAC address is available."],
};

/** Convert a MAC written in any of the common formats to lowercase aa:bb:cc:dd:ee:ff.
 * @param {string|null} value MAC as seen in packets or as printed by the operating system.
 * @returns {string} Colon-separated MAC, or "" when the value is not a valid MAC.
 */
function normalizeMac(value) {
  if (typeof value !== "string") return "";
  value = value.trim().toLowerCase();
  if (/^[0-9a-f]{12}$/.test(value)) return value.match(/../g).join(":");
  if (/^[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}$/.test(value)) return normalizeMac(value.replaceAll(".", ""));
  for (const separator of [":", "-"]) {
    const parts = value.split(separator);
    if (parts.length === 6 && parts.every((part) => /^[0-9a-f]{1,2}$/.test(part))) {
      return parts.map((part) => part.padStart(2, "0")).join(":");
    }
  }
  return "";
}

/** Classify a MAC by its I/G and U/L bits.
 * A locally administered MAC is not always a random one.
 * @param {string|null} value MAC address to classify.
 * @returns {string} One of the MAC_ADDRESS_TYPES keys, the same names the slips API uses.
 */
function classifyMac(value) {
  if (value == null || value === "") return "unknown";
  const mac = normalizeMac(value);
  if (!mac) return "invalid";
  if (mac === "00:00:00:00:00:00") return "unspecified";
  if (mac === "ff:ff:ff:ff:ff:ff") return "broadcast";
  const octet = parseInt(mac.slice(0, 2), 16);
  if (octet & 0x01) return "multicast";
  return octet & 0x02 ? "locally_administered" : "universally_administered";
}

/** Build a MAC label with a one-letter type badge (U, L, M, B) and the explanation on hover.
 * @param {string|null} value MAC address to show.
 * @returns {HTMLElement} The MAC and its badge.
 */
function buildMacIdentityNode(value) {
  const kind = classifyMac(value);
  const [label, description] = MAC_ADDRESS_TYPES[kind];
  const marker = { locally_administered: "L", universally_administered: "U",
    multicast: "M", broadcast: "B", unspecified: "0", invalid: "?" }[kind];
  const explanation = `${label}. ${description}`;
  const node = text("span", "", "mac-identity");
  node.title = explanation;
  node.append(text("code", value || "—"));
  if (marker) {
    const badge = text("span", marker, `mac-badge mac-${kind}`);
    badge.title = explanation;
    badge.setAttribute("role", "img");
    badge.setAttribute("aria-label", explanation);
    node.append(badge);
  }
  return node;
}
const slipsScore = (record) => {
  if (record.whitelisted) {
    const excluded = text("span", "Excluded", "slips-score whitelisted");
    excluded.title = "Slips matched a whitelist rule and deliberately excluded this evidence from scoring.";
    return excluded;
  }
  const score = Number(record.alert_score);
  const threshold = Number(record.alert_threshold);
  if (record.alert_score === null || record.alert_score === undefined || record.alert_score === ""
      || record.alert_threshold === null || record.alert_threshold === undefined || record.alert_threshold === ""
      || !Number.isFinite(score) || !Number.isFinite(threshold)) {
    const unavailable = text("span", "Unavailable", "slips-score unavailable");
    unavailable.title = "No saved detector score is available for this record. Missing does not mean zero.";
    return unavailable;
  }
  const ratio = threshold > 0 ? score / threshold : 0;
  const tone = ratio >= 1 ? "reached" : ratio >= 0.75 ? "near" : "below";
  const element = text("span", score.toFixed(2), `slips-score ${tone}`);
  const thresholdText = new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 }).format(threshold);
  element.title = `${record.alert_score_mode || "Slips"} · ${String(record.alert_score_basis || "detector accumulator").replace(/current host time window/gi, "current host score")} · alert at ${thresholdText}`;
  return element;
};

/** Render the highest persisted real Slips score for one host. */
function pastPeakSlipsScore(record) {
  if (record.peak_alert_score === null || record.peak_alert_score === undefined) {
    const unavailable = text("span", "No samples", "slips-score unavailable");
    unavailable.title = "No persisted Slips score sample exists in the selected scope.";
    return unavailable;
  }
  return slipsScore({
    ...record,
    alert_score: record.peak_alert_score,
    alert_score_basis: "highest persisted score in the selected time and network scope",
  });
}
const whitelistHandling = (record) => {
  if (!record.whitelisted) return text("span", "Scored", "status neutral");
  const count = numeric(record.whitelisted_count);
  const label = count ? `${compact(count)} excluded` : "Whitelisted";
  const marker = text("span", label, "status whitelisted");
  marker.title = "Slips excluded this evidence from score accumulation because a whitelist rule matched.";
  return marker;
};
/**
 * Show which peers reported an IP in a P2P evidence.
 *
 * @param {Object} record Evidence or grouped evidence row.
 * @returns {Node|string} The reporting peers, or a placeholder when there are none.
 */
function buildReportingPeersLabel(record) {
  if (isPeerReport(record)) {
    const label = text("span", getEvidenceReporter(record));
    label.title = record.peer_report?.peer_id || "";
    return label;
  }
  if (record.evidence_type !== "MALICIOUS_IP_FROM_P2P_NETWORK") return "—";
  const peers = record.reporting_peers || [];
  if (!peers.length) return "Unavailable";
  const label = text("code", peers.map(shortenPeerId).join(", "));
  label.title = peers.join(", ");
  return label;
}

/** Returns true if the record is a report sent by a peer and not a local detection.
 * @param {object} record Evidence, P2P message, or evidence group.
 * @returns {boolean} True for peer reports.
 */
function isPeerReport(record) {
  return record.record_type === "P2P_REPORT" || record.evidence_type === "P2P_REPORT"
    || Boolean(record.peer_report?.peer_id)
    || ["report", "blame"].includes(record.message_type);
}

/** Returns true if the protocol is ICMP. Zeek puts the ICMP type and code in the port fields.
 * @param {string|number} protocol Protocol name or IP protocol number.
 * @returns {boolean} True if the port fields should be shown as type/code.
 */
function isIcmpProtocol(protocol) {
  return ["icmp", "icmp6", "icmpv6", "1", "58"].includes(String(protocol).toLowerCase());
}

/** Format the ports of a flow, or the ICMP type and code when the flow is ICMP.
 * @param {object} row Flow or evidence record.
 * @returns {string} "sport → dport" for TCP/UDP, or "type X · code Y" for ICMP.
 */
function formatTransportFields(row) {
  return isIcmpProtocol(row.proto)
    ? `type ${row.icmp_type ?? row.src_port ?? "—"} · code ${row.icmp_code ?? row.dst_port ?? "—"}`
    : `${row.src_port ?? "—"} → ${row.dst_port ?? "—"}`;
}

/** Get the detections that a peer sent inside one report, cleaned up for display.
 * Peer data is not trusted, so strings are cut to a max length and bad ports are dropped.
 * @param {object} record Evidence or P2P activity record.
 * @returns {object[]} The reported detections, 16 at most.
 */
function getPeerDetections(record) {
  const values = record.reported_detections || record.peer_report?.provenance
    || record.message?.evaluation?.provenance || record.evaluation?.provenance || [];
  return Array.isArray(values) ? values.slice(0, 16).filter((item) =>
    item && typeof item === "object" && typeof item.evidence_type === "string")
    .map((item) => ({ ...item,
      evidence_type: item.evidence_type.slice(0, 160),
      description: typeof item.description === "string" ? item.description.slice(0, 1024) : "",
      module: typeof item.module === "string" ? item.module.slice(0, 160) : "",
      proto: typeof item.proto === "string" ? item.proto.slice(0, 16) : "",
      observed_at: typeof item.observed_at === "number" && Number.isFinite(item.observed_at) ? item.observed_at : null,
      src_port: Number.isInteger(item.src_port) && item.src_port >= 0 && item.src_port <= 65535 ? item.src_port : undefined,
      dst_port: Number.isInteger(item.dst_port) && item.dst_port >= 0 && item.dst_port <= 65535 ? item.dst_port : undefined,
      icmp_type: Number.isInteger(item.icmp_type) && item.icmp_type >= 0 && item.icmp_type <= 255 ? item.icmp_type : undefined,
      icmp_code: Number.isInteger(item.icmp_code) && item.icmp_code >= 0 && item.icmp_code <= 255 ? item.icmp_code : undefined,
    })) : [];
}

/** Check that an address sent by a peer is a real IP before we use it in a host link.
 * @param {unknown} value Address to check.
 * @returns {string} The IP address, or "" when it is not a valid IP.
 */
function validatePeerAddress(value) {
  if (typeof value !== "string" || value.length > 45 || !/^[\da-f:.]+$/i.test(value)) return "";
  try {
    const host = new URL(`http://${value.includes(":") ? `[${value}]` : value}`).hostname.replace(/^\[|\]$/g, "");
    return host.toLowerCase() === value.toLowerCase() ? value : "";
  } catch (_) { return ""; }
}

/** Get the source and destination of the connection that a peer reported.
 * Old unknown-port reports don't have them, so we read them from the description text.
 * @param {object} detection Evidence reported by a peer.
 * @param {object} record Evidence or P2P activity that has this reported evidence.
 * @returns {object} IPs, ports and protocol, with reconstructed=true when they came from the text.
 */
function getPeerConnection(detection, record) {
  const connection = { ...detection, src_ip: validatePeerAddress(detection.src_ip), dst_ip: validatePeerAddress(detection.dst_ip), reconstructed: false };
  if (connection.src_ip || connection.dst_ip) return connection;
  if (detection.evidence_type !== "UNKNOWN_PORT" || detection.module !== "conn_analyzer") return connection;
  const match = detection.description.match(/^Connection to unknown destination port (\d+)\/(TCP|UDP) destination IP ([\da-f:.]+)\.$/i);
  if (!match) return connection;
  const source = validatePeerAddress(record.profile_ip || record.target || record.message?.key);
  const destination = validatePeerAddress(match[3]);
  if (!source || !destination || Number(match[1]) < 1 || Number(match[1]) > 65535) return connection;
  return { ...connection, src_ip: source, dst_ip: destination, proto: match[2].toLowerCase(),
    dst_port: Number(match[1]), reconstructed: true };
}

/** Build the description of an evidence we received from a peer.
 * Shows the source and destination of the reported connection, then which peer reported it.
 * @param {object} record P2P evidence received from a peer.
 * @returns {HTMLElement} The description element.
 */
function buildPeerEvidenceDescription(record) {
  const detections = getPeerDetections(record);
  const connection = getPeerConnection(detections[0] || {}, record);
  const summary = text("div", "", "evidence-detail-description peer-evidence-summary");
  const endpoints = text("p", "");
  if (connection.src_ip || connection.dst_ip) {
    endpoints.className = "peer-evidence-endpoints";
    [["Source", connection.src_ip, connection.src_port],
      ["Destination", connection.dst_ip, connection.dst_port]].forEach(([role, ip, port]) => {
      const endpoint = text("span", "");
      endpoint.append(text("strong", `${role}: `), ip ? hostLink(ip) : text("span", "Not supplied"));
      if (Number.isInteger(port) && !isIcmpProtocol(connection.proto)) endpoint.append(text("span", ` · port ${port}`));
      endpoints.append(endpoint);
    });
  } else {
    const subject = validatePeerAddress(record.profile_ip || record.attacker?.value);
    endpoints.append(text("strong", "Reported host: "), subject ? hostLink(subject) : text("span", "Not supplied"),
      text("span", ". The peer did not supply connection endpoints."));
  }
  const reporter = text("p", "Reported by ");
  const peer = record.peer_report || {};
  const peerIp = validatePeerAddress(peer.peer_ip);
  reporter.append(peerIp ? hostLink(peerIp) : text("span", peer.peer_id ? shortenPeerId(peer.peer_id) : "an unidentified peer"),
    text("span", " via P2P to this Slips."));
  summary.append(endpoints, reporter);
  if (detections.length > 1) summary.append(text("p", `First of ${detections.length} reported evidence; all of them are shown below.`));
  return summary;
}

/** Build one box of a peer diagram, for example the "Source" or the "Reporting Slips" box.
 * @param {string} role Title of the box.
 * @param {string} ip IP of this host, when we know it.
 * @param {string} fallback Text to show when there is no IP.
 * @param {string} detail Optional port or peer ID.
 * @returns {HTMLElement} The box.
 */
function buildPeerRoleNode(role, ip, fallback, detail = "") {
  const node = document.createElement("div");
  node.className = "peer-role-node";
  node.append(text("small", role), ip ? hostLink(ip) : text("strong", fallback));
  if (detail) node.append(text("span", detail, "muted"));
  return node;
}

/** Draw the connection that a peer reported: source → destination.
 * This is the reported traffic, not the P2P message that brought the report.
 * @param {object} detection Evidence reported by a peer.
 * @param {object} record Evidence or P2P activity that has this reported evidence.
 * @returns {HTMLElement} The diagram. Missing parts are labeled as not supplied.
 */
function buildPeerConnectionDiagram(detection, record) {
  const connection = getPeerConnection(detection, record);
  const figure = document.createElement("figure");
  figure.className = "peer-relationship peer-connection";
  figure.append(text("figcaption", "Network activity reported"));
  const row = document.createElement("div");
  row.className = "peer-role-row";
  const arrow = document.createElement("div");
  arrow.className = "peer-role-arrow";
  arrow.append(text("span", "→"), text("small", connection.proto ? connection.proto.toUpperCase() : "Protocol not supplied"));
  /** Format a port as "Port N", or "" for ICMP and missing ports. */
  const port = (value) => Number.isInteger(value) && !isIcmpProtocol(connection.proto) ? `Port ${value}` : "";
  row.append(buildPeerRoleNode("Source", connection.src_ip, "Source not supplied", port(connection.src_port)), arrow,
    buildPeerRoleNode("Destination", connection.dst_ip, "Destination not supplied", port(connection.dst_port)));
  figure.append(row);
  if (connection.reconstructed) figure.append(text("p", "Older report: this detector flags the connecting host. Its saved description identifies the destination and protocol; the peer did not send flow records.", "muted peer-context-note"));
  return figure;
}

/** Draw which slips sent a P2P report, which one received it, and the host the report is about.
 * @param {object} record Evidence, or a sent/received P2P message.
 * @returns {HTMLElement} The diagram.
 */
function buildPeerDeliveryDiagram(record) {
  const peerId = record.peer_report?.peer_id || record.peer || "";
  const peerIp = validatePeerAddress(record.peer_report?.peer_ip || record.peer_ip
    || state.p2p?.peers?.find((peer) => peer.peer_id === peerId)?.ip);
  const sent = record.direction === "sent";
  const local = state.computerName ? `This Slips · ${state.computerName}` : "This Slips";
  const figure = document.createElement("figure");
  figure.className = "surface peer-relationship peer-delivery";
  figure.append(text("figcaption", "Report delivery"));
  const row = document.createElement("div");
  row.className = "peer-role-row";
  const sender = sent ? buildPeerRoleNode("Reporting Slips", "", local) : buildPeerRoleNode("Reporting Slips", peerIp, "Peer IP not supplied", shortenPeerId(peerId));
  const receiver = sent ? buildPeerRoleNode("Report receiver", peerIp, peerId === "*" ? "All peers" : "Peer IP not supplied", shortenPeerId(peerId)) : buildPeerRoleNode("Report receiver", "", local);
  const arrow = document.createElement("div");
  arrow.className = "peer-role-arrow";
  arrow.append(text("span", "⇢"), text("small", "P2P report"));
  row.append(sender, arrow, receiver);
  figure.append(row);
  const subject = record.profile_ip || record.target || record.message?.key;
  if (validatePeerAddress(subject)) {
    const about = text("p", "Report about ", "peer-context-note");
    about.append(hostLink(subject));
    figure.append(about);
  }
  figure.append(text("p", "The reporting Slips sent this report. The receiver may not have observed the reported activity.", "muted peer-context-note"));
  if (record.timestamp) figure.append(text("p", [`${sent ? "Sent" : "Received"}: `, buildTimeElement(record.timestamp)], "muted peer-context-note"));
  return figure;
}

/** Get the evidence type to show for a record.
 * For P2P reports this is the type of the reported evidence, not "P2P report".
 * @param {object} record Evidence, evidence group, or P2P message.
 * @returns {string} Readable type names, or a label saying the type is missing.
 */
function getEvidenceTypeLabel(record) {
  const types = [...new Set(getPeerDetections(record).map((item) => item.evidence_type))];
  if (types.length) return types.map(formatEvidenceTypeName).join(" + ");
  if (record.archived_report || record.evidence_type === "P2P_REPORT") return "Type unavailable";
  if (["report", "blame"].includes(record.message_type)) return "Type not supplied";
  return record.evidence_type ? formatEvidenceTypeName(record.evidence_type) : record.message_type || "All types";
}

/** Build the evidence type label, with a "From P2P" badge when it came from a peer.
 * @param {object} record Evidence, evidence group, or P2P message.
 * @returns {HTMLElement} The type label and the badge, used in tables and cards.
 */
function buildEvidenceTypeCell(record) {
  const cell = document.createElement("span");
  const chip = text("span", getEvidenceTypeLabel(record), "type-chip");
  const explanations = [...new Set([record.evidence_type,
    ...getPeerDetections(record).map((item) => item.evidence_type)])]
    .map((type) => MACHINE_LEARNING_EVIDENCE[type]?.explanation).filter(Boolean);
  if (explanations.length) {
    chip.title = explanations.join("\n");
    chip.setAttribute("aria-label", `${chip.textContent}. ${chip.title}`);
  }
  cell.append(chip);
  const modules = String(record.module || "").split(",");
  if (isPeerReport(record) || modules.includes("p2p_trust")) {
    const badge = text("small", modules.length > 1 ? "Includes P2P" : "From P2P", "info-pill p2p-origin");
    badge.title = "Reported by another Slips. This label does not mean it was detected locally.";
    cell.append(badge);
  }
  return cell;
}

/** Build the panel that shows what a peer reported: one card per reported evidence, then who sent it.
 * @param {object} record Evidence or P2P activity record.
 * @returns {HTMLElement} The panel. Fields the peer did not send are left out.
 */
function buildPeerDetectionPanel(record) {
  const panel = document.createElement("div");
  panel.className = "peer-detection-details";
  const detections = getPeerDetections(record);
  if (!detections.length) {
    const missing = record.archived_report || record.evidence_type === "P2P_REPORT"
      ? "The original detection type and description are not available in this saved report."
      : "This report did not supply an evidence type or detection description.";
    panel.append(text("p", missing, "muted"));
    panel.append(buildPeerDeliveryDiagram(record));
    return panel;
  }
  detections.forEach((item) => {
    const card = document.createElement("section");
    card.className = "surface p2p-reported-detection";
    card.append(text("h3", formatEvidenceTypeName(item.evidence_type)),
      text("p", item.description || "The peer supplied the type but no detection description."));
    card.append(buildPeerConnectionDiagram(item, record));
    const facts = document.createElement("dl");
    facts.className = "p2p-message-facts";
    const values = [["Reported type", formatEvidenceTypeName(item.evidence_type)], ["Reported detector", item.module]];
    if (item.observed_at) values.push([record.direction === "sent" ? "Detected locally at" : "Detected by peer at", buildTimeElement(item.observed_at)]);
    if (item.proto) values.push(["Reported protocol", item.proto.toUpperCase()]);
    if (isIcmpProtocol(item.proto)) {
      if (item.icmp_type !== undefined || item.src_port !== undefined) values.push(["Reported ICMP type", String(item.icmp_type ?? item.src_port)]);
      if (item.icmp_code !== undefined || item.dst_port !== undefined) values.push(["Reported ICMP code", String(item.icmp_code ?? item.dst_port)]);
    } else {
      if (item.src_port !== undefined) values.push(["Reported source port", String(item.src_port)]);
      if (item.dst_port !== undefined) values.push(["Reported destination port", String(item.dst_port)]);
    }
    values.filter(([, value]) => value).forEach(([key, value]) => facts.append(text("dt", key), text("dd", value)));
    card.append(facts);
    panel.append(card);
  });
  panel.append(buildPeerDeliveryDiagram(record));
  return panel;
}
/** Shorten a peer ID so it fits in tables and plots.
 * @param {string} value Full peer ID.
 * @returns {string} The first 8 and the last 6 characters of the ID.
 */
function shortenPeerId(value) {
  const id = String(value || "");
  if (/\s/.test(id)) return id;
  return id.length > 20 ? `${id.slice(0, 8)}…${id.slice(-6)}` : id || "—";
}

/** Shorten the peer ID inside a P2P multiaddress (the part after /p2p/).
 * @param {string} value Multiaddress, or any other text.
 * @returns {string} The same text with a short peer ID.
 */
function shortenP2PAddress(value) {
  return String(value || "").replace(/(\/p2p\/)([^\s/]+)/g,
    (_match, prefix, peerId) => `${prefix}${shortenPeerId(peerId)}`);
}
const escapePath = (value) => encodeURIComponent(String(value));

function showError(message) {
  const banner = byId("error-banner");
  banner.textContent = message;
  banner.hidden = false;
}

function clearError() {
  byId("error-banner").hidden = true;
}

/**
 * Show whether the retained page is connected to the Slips backend.
 *
 * @param {boolean} connected True while the backend heartbeat is fresh.
 * @param {boolean} savedView True when the server only shows saved results.
 */
function renderConnectionState(connected, savedView = false) {
  if (!connected && state.connected && state.runUptimeRunning
      && state.runUptimeSeconds !== null) {
    state.runUptimeSeconds += Math.max(
      0, (Date.now() - state.runUptimeObservedAt) / 1000,
    );
    state.runUptimeObservedAt = Date.now();
  }
  state.connected = connected;
  const dot = byId("state-dot");
  const label = byId("run-state");
  const updated = byId("updated-at");
  updated.title = buildTimeTooltip(state.lastSuccessfulRequest);
  if (savedView) {
    state.runUptimeRunning = false;
    dot.className = "state-dot";
    label.textContent = "Viewing saved results";
    updated.textContent = "Analysis is not running";
    renderHeaderUptime();
    return;
  }
  if (!connected) {
    state.runUptimeRunning = false;
    dot.className = "state-dot error";
    label.textContent = "Disconnected from backend";
    updated.textContent = state.lastSuccessfulRequest
      ? `Last update ${clockFormat.format(state.lastSuccessfulRequest)}`
      : "No connection";
    renderHeaderUptime();
    return;
  }
  const runState = state.overview?.run?.state;
  dot.className = `state-dot ${runState || "running"}`;
  label.textContent = runState
    ? (runState === "running" ? "Analysis running" : "Analysis complete")
    : "Web connected";
  updated.textContent = state.lastSuccessfulRequest
    ? `Updated ${clockFormat.format(state.lastSuccessfulRequest)}`
    : "Connected";
  renderHeaderUptime();
}

/** Update the top-right uptime from the latest server-provided baseline. */
function renderHeaderUptime() {
  const element = byId("run-uptime");
  const disconnected = !state.connected;
  const prefix = disconnected ? "Last uptime" : "Uptime";
  element.classList.toggle("error", disconnected);
  if (state.runUptimeSeconds === null) {
    element.textContent = `${prefix} —`;
    return;
  }
  const elapsed = state.runUptimeRunning && state.connected
    ? Math.max(0, (Date.now() - state.runUptimeObservedAt) / 1000)
    : 0;
  element.textContent = `${prefix} ${formatDuration(
    state.runUptimeSeconds + elapsed
  )}`;
}

function toast(message) {
  const element = byId("toast");
  element.textContent = message;
  element.classList.add("show");
  window.setTimeout(() => element.classList.remove("show"), 3000);
}

/** Clear run-specific browser state when the local web server is replaced. */
function applyRunIdentity(identity) {
  if (!identity || !identity.output_dir || !identity.server_pid) return;
  const token = `${identity.output_dir}:${identity.server_pid}`;
  if (state.runIdentity && state.runIdentity !== token) {
    // save the filters in use now, the new run starts with them (they are restored below).
    saveViewPreferences();
    closeEvidenceDetail(false, true);
    closeDrawer();
    closeHost();
    resetHostActivityFilters();
    // the first host opened in the new run starts without host filters.
    state.hostOpenedInRun = false;
    Object.keys(state.pages).forEach((name) => resetPage(name));
    Object.assign(state.evidenceWorkspace, {
      group: null, record: null, records: [], next: null, total: 0,
      typeFilter: "", listLoadedAt: 0, listSignature: "",
      generation: state.evidenceWorkspace.generation + 1,
    });
    renderEvidenceEmptyState();
    state.overview = null;
    state.overviewEvidence = null;
    state.overviewEvidenceLoading = false;
    state.overviewAlertGroups = null;
    state.overviewAlertQuery = "";
    state.titleAlertCount = null;updatePageTitle();setSectionCount("detections", "");
    state.metadata = null;
    state.p2pGraph = { payload: null, groups: [], selected: null, message: null, signature: "", detailSignature: "", zoom: 1 };
    byId("p2p-report-graph").replaceChildren();
    byId("p2p-graph-detail").replaceChildren(text("p", "Loading reports for the new run…", "muted"));
    byId("logs-history-source").value = "current";
    state.metrics = [];
    state.configuration = null;
    state.alertsWorkspace.rangeTouched = false;
    state.alertsWorkspace.autoRange = "";
    byId("alerts-range-note").hidden = true;
    state.rangesInitialized = false;
    state.hostNames.clear();
    state.pendingHostNames.clear();
    state.networkNameDrafts.clear();
    state.networkNameEditorOpen.clear();
    state.ownAddresses.clear();
    state.computerName = "";
    state.headerNetwork = null;
    state.networks = [];
    state.networkSelection = "current";
    state.interfaceSelection = "";
    state.networkInventoryInitialized = false;
    state.networkSignature = "";
    toast("A new Slips run is active. Saved filters will be restored.");
  }
  const preferencesKey = `slips-run-view-v2:${JSON.stringify([identity.output_dir, identity.analysis_start || ""])}`;
  if (state.viewPreferencesKey !== preferencesKey) {
    VIEW_CONTROL_IDS.forEach((id) => {
      const element = byId(id);
      if (!element) return;
      if (element.type === "checkbox") element.checked = VIEW_CONTROL_DEFAULTS[id];
      else element.value = VIEW_CONTROL_DEFAULTS[id];
    });
    state.rangesInitialized = false;
    state.alertsWorkspace.rangeTouched = false;
    state.defaultHistoryRange = null;
    state.rangeChoices.clear();
    state.viewPreferencesKey = preferencesKey;
    restoreViewPreferences();
    restoreViewPreferences(preferencesKey);
    if (!state.hostOpenedInRun) resetHostActivityFilters();
  }
  state.runIdentity = token;
}

/** Show the "Loading…" or "Searching…" indicator while any request is still running. */
function renderRequestActivity() {
  const labels = [...state.requests.values()]
    .filter((controller) => !controller.signal.aborted && controller.activityLabel)
    .map((controller) => controller.activityLabel);
  const busy = labels.length > 0;
  const indicator = byId("request-status");
  indicator.hidden = !busy;
  const label = labels.includes("Searching…") ? "Searching…" : "Loading…";
  if (byId("request-status-label").textContent !== label) byId("request-status-label").textContent = label;
  document.querySelector("main").setAttribute("aria-busy", String(busy));
}

/** Add the selected network and interface to the query of a request.
 * @param {URLSearchParams} params Query parameters of the request.
 * @returns {URLSearchParams} The same params object, with the network and interface added.
 */
function applyNetworkSelection(params) {
  if (!state.networkFilterSupported || state.archiveSource) return params;
  if (state.networkOnly && !params.has("network")) params.set("network", "current");
  if (state.networkOnly && !["all", "current"].includes(state.networkSelection)) params.set("network_id", state.networkSelection);
  if (state.interfaceSelection) params.set("interface", state.interfaceSelection);
  return params;
}

/** Add the network and interface filters to the API paths that return traffic data.
 * Other paths, like the settings ones, are returned as they are.
 */
function addNetworkSelectionToPath(path) {
  if (!/^\/api\/(?:overview|alerts|evidence|hosts|host-names|flows|p2p|p2p-graph)(?:[/?]|$)/.test(path)) return path;
  const url = new URL(path, window.location.origin);
  applyNetworkSelection(url.searchParams);
  return `${url.pathname}${url.search}`;
}

/** Call an API endpoint of the web interface and return its JSON.
 * A new call with the same key cancels the older call that is still running.
 * @param {string} key Name of this request, used to cancel the older one with the same name.
 * @param {string} path API path with its query string.
 * @param {boolean} trackFailures False to not count or show a failure of this request.
 * @param {boolean} allowNotFound True to return { not_found: true } on a 404 instead of throwing.
 * @param {number} timeoutMs Cancel the request after this many milliseconds, 0 means no timeout.
 * @returns {Promise<object|null>} The response, or null when the request was cancelled.
 */
async function api(key, path, trackFailures = true, allowNotFound = false, timeoutMs = 0) {
  path = addNetworkSelectionToPath(path);
  state.requests.get(key)?.abort();
  const controller = new AbortController();
  controller.activityLabel = ["backendStatus", "archiveCatalog"].includes(key)
    ? "" : new URL(path, window.location.origin).searchParams.get("search") ? "Searching…" : "Loading…";
  state.requests.set(key, controller);
  const timeout = timeoutMs ? window.setTimeout(() => controller.abort(), timeoutMs) : null;
  renderRequestActivity();
  try {
    if (state.archiveSource && /^\/api\/(?:alerts|evidence|hosts|flows)(?:[/?]|$)/.test(path)) {
      const url = new URL(path, window.location.origin);
      url.searchParams.set("archive", state.archiveSource);
      ["network", "network_id", "interface"].forEach((name) => url.searchParams.delete(name));
      path = `${url.pathname}${url.search}`;
    }
    const response = await fetch(path, {
      cache: "no-store", signal: controller.signal,
    });
    const payload = await response.json().catch(() => ({}));
    if (allowNotFound && response.status === 404) return { not_found: true };
    if (!response.ok) {
      const error = new Error(payload.detail || payload.error || `HTTP ${response.status}`);
      error.status = response.status;
      throw error;
    }
    applyRunIdentity(payload.run_identity);
    if (trackFailures) state.failures = 0;
    state.lastSuccessfulRequest = new Date();
    renderConnectionState(
      payload.backend_status?.connected === true,
      payload.run_identity?.saved_view === true,
    );
    if (trackFailures) clearError();
    return payload;
  } catch (error) {
    if (error.name === "AbortError") return null;
    if (trackFailures) state.failures += 1;
    renderConnectionState(false);
    showError(error.status === 409
      ? `Run mismatch: ${error.message}. Reload after the current web-enabled Slips run has started.`
      : `Web data unavailable: ${error.message}`);
    throw error;
  } finally {
    if (timeout !== null) window.clearTimeout(timeout);
    if (state.requests.get(key) === controller) state.requests.delete(key);
    renderRequestActivity();
  }
}

function renderTable(id, rows, columns, onClick = null) {
  const body = document.querySelector(`#${id} tbody`);
  body.replaceChildren();
  if (!rows.length) {
    const row = document.createElement("tr");
    const empty = cell("No matching records.", "empty");
    empty.colSpan = columns.length;
    row.append(empty);
    body.append(row);
    return;
  }
  for (const record of rows) {
    const row = document.createElement("tr");
    if (onClick) {
      row.dataset.clickable = "true";
      row.tabIndex = 0;
      row.addEventListener("click", () => onClick(record));
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter") onClick(record);
      });
    }
    columns.forEach((column) => row.append(cell(column(record))));
    body.append(row);
  }
}

/** Sort one bounded client-side table and update its accessible indicators. */
function sortLocalRows(id, rows) {
  const sort = state.localSorts[id];
  if (!sort || !sort.key) return [...rows];
  document.querySelectorAll(`#${id} th[data-sort]`).forEach((header) => {
    const active = header.dataset.sort === sort.key;
    header.classList.toggle("sorted", active);
    header.dataset.order = active ? sort.order : "";
    header.setAttribute("aria-sort", active
      ? (sort.order === "asc" ? "ascending" : "descending") : "none");
  });
  const direction = sort.order === "asc" ? 1 : -1;
  return [...rows].sort((left, right) => {
    const first = left[sort.key];
    const second = right[sort.key];
    if (first === null || first === undefined) {
      return second === null || second === undefined ? 0 : 1;
    }
    if (second === null || second === undefined) return -1;
    const firstNumber = Number(first);
    const secondNumber = Number(second);
    if (Number.isFinite(firstNumber) && Number.isFinite(secondNumber)) {
      return (firstNumber - secondNumber) * direction;
    }
    return String(first).localeCompare(String(second), undefined, {
      numeric: true, sensitivity: "base",
    }) * direction;
  });
}

/** Bind keyboard and pointer sorting to one bounded client-side table. */
function bindLocalTableSort(id, rerender) {
  document.querySelectorAll(`#${id} th[data-sort]`).forEach((header) => {
    header.tabIndex = 0;
    const changeSort = () => {
      const sort = state.localSorts[id];
      const key = header.dataset.sort;
      if (sort.key === key) sort.order = sort.order === "asc" ? "desc" : "asc";
      else {
        sort.key = key;
        sort.order = ["ip", "status", "mac", "action", "profile_ip", "threat_level", "evidence_type", "description"].includes(key)
          ? "asc" : "desc";
      }
      rerender();
    };
    header.addEventListener("click", changeSort);
    header.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        changeSort();
      }
    });
  });
}

function pager(name, targetId, load) {
  const page = state.pages[name];
  const container = byId(targetId);
  container.replaceChildren();
  const previous = text("button", "Previous", "secondary");
  previous.disabled = page.index === 0;
  previous.addEventListener("click", () => {
    if (page.index === 0) return;
    page.index -= 1;
    load();
  });
  const label = text("span", `Page ${page.index + 1} · ${page.items.length} shown`);
  const next = text("button", "Next", "secondary");
  next.disabled = !page.next;
  next.addEventListener("click", () => {
    if (!page.next) return;
    page.cursors[page.index + 1] = page.next;
    page.index += 1;
    load();
  });
  container.append(previous, label, next);
}

function resetPage(name) {
  Object.assign(state.pages[name], {
    items: [], total: 0, next: null, cursors: [null], index: 0,
  });
  if (name === "hosts") {
    state.pages.hosts.revision += 1;
    state.pages.hosts.loadingMore = false;
    state.requests.get("hostsMore")?.abort();
  }
}

/** Returns true if a tab only shows the activity of the current network.
 * @param {string} prefix Tab name, the prefix of the id of its range selector.
 * @returns {boolean} True when the network filter is on or the "connection" range is selected.
 */
function usesNetworkScope(prefix) {
  return state.networkFilterSupported && (state.networkOnly || byId(`${prefix}-range`)?.value === "connection");
}

function rangeQuery(prefix) {
  const range = byId(`${prefix}-range`).value;
  const params = new URLSearchParams({ range });
  if (usesNetworkScope(prefix)) params.set("network", "current");
  if (state.deviceView && state.deviceViewSupported) params.set("device", "1");
  if (range === "connection") {
    params.set("network", "connection");
    if (state.networkScopeVersion < 3) {
      params.set("range", "custom");
      params.set("from", String(state.currentNetworkStart ?? Number.MAX_VALUE));
    }
  }
  if (prefix === "alerts" && ["5m", "15m"].includes(range)) {
    const seconds = range === "5m" ? 300 : 900;
    const now = Date.now() / 1000;
    params.set("range", "custom");
    params.set("from", String(now - seconds));
    params.set("to", String(now));
  }
  if (range === "custom") {
    const from = byId(`${prefix}-from`).value;
    const to = byId(`${prefix}-to`).value;
    if (from) params.set("from", String(new Date(from).getTime() / 1000));
    if (to) params.set("to", String(new Date(to).getTime() / 1000));
  }
  return applyNetworkSelection(params);
}

/** Build a string of the Alerts filters, used to tell if the open alert details need a reload.
 * The 5m and 15m ranges give the same string while their time window moves.
 */
function buildAlertRangeSignature() {
  const range = byId("alerts-range").value;
  const custom = range === "custom"
    ? `${byId("alerts-from").value}|${byId("alerts-to").value}` : "";
  return `${range}|${custom}|${state.hideExcluded}|${state.alertsWorkspace.severity}|${state.networkOnly && state.networkFilterSupported}|${state.deviceView && state.deviceViewSupported}|${state.networkSelection}|${state.interfaceSelection}|${state.networkSignature}`;
}

function rangeIsLive(prefix) {
  return ["5m", "15m", "live", "1h", "24h", "7d", "all"]
    .includes(byId(`${prefix}-range`).value);
}

/** Format a chart-axis numeric value without adding an unnecessary unit. */
function formatChartValue(value, maximum) {
  const amount = numeric(value);
  if (maximum < 10) return amount.toFixed(1);
  if (maximum < 100) return amount.toFixed(0);
  return compact(amount);
}

/** Format a memory-chart axis value using binary units. */
function formatMemoryChartValue(value) {
  const mib = numeric(value);
  if (mib < 1024) return `${formatChartValue(mib, mib)} MiB`;
  const gib = mib / 1024;
  return `${formatChartValue(gib, gib)} GiB`;
}

/** Format a CPU-chart axis value as a percentage of total host capacity. */
function formatCpuChartValue(value, maximum) {
  return `${formatChartValue(value, maximum)}%`;
}

/** Format a compact, readable timestamp for a performance-chart x-axis. */
function formatChartTime(value, span) {
  const timestamp = numeric(value);
  if (timestamp < 946684800) return formatTime(timestamp).replace("T+", "");
  const options = span >= 86400
    ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
    : { hour: "2-digit", minute: "2-digit", second: "2-digit" };
  return new Date(timestamp * 1000).toLocaleString([], options);
}

/** Find the chart sample closest to a given time. The samples must be sorted by time.
 * @param {Array<object>} points - Samples with unix timestamps in seconds.
 * @param {number} timestamp - Time under the mouse, in unix seconds.
 * @returns {object} The closest sample.
 */
function findNearestChartPoint(points, timestamp) {
  let low = 0;
  let high = points.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (numeric(points[middle].ts) < timestamp) low = middle + 1;
    else high = middle;
  }
  if (low === 0) return points[0];
  if (low === points.length) return points.at(-1);
  return timestamp - numeric(points[low - 1].ts) <= numeric(points[low].ts) - timestamp
    ? points[low - 1] : points[low];
}

/** Get the hover label of a chart, and create it the first time.
 * The label is an HTML element next to the SVG, not inside it.
 * @param {SVGElement} svg - The chart. The label is added to its parent.
 * @returns {HTMLElement} The chart's hover label.
 */
function getChartTooltip(svg) {
  const container = svg.parentElement;
  let tooltip = container.querySelector(".chart-tooltip");
  if (!tooltip) {
    tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip";
    tooltip.hidden = true;
    container.append(tooltip);
  }
  return tooltip;
}

/** Show the time and values of the closest sample while the mouse is over the chart.
 * @param {SVGElement} svg - The chart.
 * @param {SVGElement} target - Invisible area over the plot that gets the mouse events.
 * @param {Array<object>} points - Chart samples sorted by time.
 * @param {Array<object>} series - The plotted lines and their labels.
 * @param {Function} formatValue - Function that formats a value of this chart.
 * @param {number} maximum - Highest value on the chart.
 * @param {number} left - X of the left edge of the plot.
 * @param {number} plotWidth - Width of the plot in SVG units.
 * @param {number} minimumTime - First timestamp on the chart.
 * @param {number} span - Seconds between the first and the last timestamp.
 */
function bindChartHover(svg, target, points, series, formatValue, maximum, left, plotWidth, minimumTime, span) {
  const tooltip = getChartTooltip(svg);
  target.addEventListener("pointermove", (event) => {
    const bounds = svg.getBoundingClientRect();
    if (!bounds.width) return;
    const x = (event.clientX - bounds.left) * svg.viewBox.baseVal.width / bounds.width;
    const timestamp = minimumTime + Math.max(0, Math.min(1, (x - left) / plotWidth)) * span;
    const point = findNearestChartPoint(points, timestamp);
    const values = series.filter((item) => point[item.key] !== null
      && point[item.key] !== undefined && Number.isFinite(Number(point[item.key])))
      .map((item) => `${item.label || item.key.replaceAll("_", " ")}: ${formatValue(point[item.key], maximum)}`);
    tooltip.textContent = `${buildTimeTooltip(point.ts) || formatTime(point.ts)}\n${values.join("\n")}`;
    tooltip.hidden = false;
    const containerBounds = svg.parentElement.getBoundingClientRect();
    tooltip.style.left = `${Math.max(4, Math.min(event.clientX - containerBounds.left + 12,
      containerBounds.width - tooltip.offsetWidth - 4))}px`;
    tooltip.style.top = `${Math.max(4, Math.min(event.clientY - containerBounds.top + 12,
      containerBounds.height - tooltip.offsetHeight - 4))}px`;
  });
  target.addEventListener("pointerleave", () => { tooltip.hidden = true; });
}

/** Draw a line chart with a value axis and a time axis.
 * @param {string} id - Id of the SVG to draw in.
 * @param {Array<object>} points - Samples, each with a timestamp and one value per line.
 * @param {Array<object>} series - Key, color and label of each line, and optionally maxGapSeconds: the line is not drawn across a longer gap between two samples.
 * @param {Function} formatValue - Function that formats values on the axis and in the hover label.
 * @param {number} minimumValue - Lowest value of the value axis.
 * @param {number} maximumValue - The value axis goes up to at least this value.
 * @param {Array<number>|null} timeBounds - First and last timestamp, given when two charts must use the same time axis.
 */
function renderLineChart(id, points, series, formatValue = formatChartValue, minimumValue = 0, maximumValue = 1, timeBounds = null) {
  const svg = byId(id);
  svg.replaceChildren();
  getChartTooltip(svg).hidden = true;
  const height = numeric(svg.viewBox?.baseVal?.height) || 180;
  const renderedWidth = numeric(svg.clientWidth);
  const renderedHeight = numeric(svg.clientHeight);
  const width = renderedWidth > 0 && renderedHeight > 0
    ? height * renderedWidth / renderedHeight
    : numeric(svg.viewBox?.baseVal?.width) || 600;
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  const overviewChart = Boolean(svg.closest(".overview-performance, .overview-throughput"));
  const left = overviewChart ? 145 : 42;
  const right = 10;
  const top = overviewChart ? 28 : 12;
  const bottom = overviewChart ? 20 : 30;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  if (!points.length) {
    const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
    label.setAttribute("x", String(width / 2));
    label.setAttribute("y", String(height / 2 + 2));
    label.setAttribute("text-anchor", "middle");
    label.textContent = "No samples in this range";
    svg.append(label);
    if (!timeBounds) return;
  }
  const hasValue = (point, key) => point[key] !== null
    && point[key] !== undefined
    && Number.isFinite(Number(point[key]));
  const values = points.flatMap((point) => series
    .filter((item) => hasValue(point, item.key))
    .map((item) => numeric(point[item.key])));
  const maximum = Math.max(...values, maximumValue);
  const valueSpan = Math.max(maximum - minimumValue, 0.001);
  const minimumTime = timeBounds ? timeBounds[0] : numeric(points[0].ts);
  const maximumTime = timeBounds ? timeBounds[1] : numeric(points.at(-1).ts);
  const span = Math.max(maximumTime - minimumTime, 1);
  const definitions = document.createElementNS("http://www.w3.org/2000/svg", "defs");
  const clip = document.createElementNS("http://www.w3.org/2000/svg", "clipPath");
  clip.id = `${id}-plot-clip`;
  const clipArea = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  for (const [key, value] of Object.entries({ x: left, y: top, width: plotWidth, height: plotHeight })) {
    clipArea.setAttribute(key, String(value));
  }
  clip.append(clipArea);
  definitions.append(clip);
  svg.append(definitions);
  const grid = document.createElementNS("http://www.w3.org/2000/svg", "path");
  grid.setAttribute("d", `M${left} ${height - bottom}H${width - right}M${left} ${top}V${height - bottom}`);
  grid.setAttribute("class", "grid-line");
  svg.append(grid);
  [0, 0.5, 1].forEach((ratio) => {
    const y = height - bottom - ratio * plotHeight;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", String(left));
    line.setAttribute("x2", String(width - right));
    line.setAttribute("y1", String(y));
    line.setAttribute("y2", String(y));
    line.setAttribute("class", "grid-line chart-grid-line");
    svg.append(line);
    const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
    label.setAttribute("x", String(left - 6));
    label.setAttribute("y", String(y + 3));
    label.setAttribute("text-anchor", "end");
    label.setAttribute("class", "chart-label chart-y-label");
    label.textContent = formatValue(minimumValue + valueSpan * ratio, maximum);
    svg.append(label);
  });
  // a narrow chart has no room for a time in the middle, the three labels would run into each other.
  (plotWidth < 300 ? [0, 1] : [0, 0.5, 1]).forEach((ratio) => {
    const x = left + ratio * plotWidth;
    const timestamp = minimumTime + ratio * span;
    const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
    label.setAttribute("x", String(x));
    label.setAttribute("y", String(height - 8));
    label.setAttribute("text-anchor", ratio === 0 ? "start" : ratio === 1 ? "end" : "middle");
    label.setAttribute("class", "chart-label chart-time-label");
    label.textContent = formatChartTime(timestamp, span);
    const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
    title.textContent = buildTimeTooltip(timestamp);
    label.append(title);
    svg.append(label);
  });
  for (const item of series) {
    const seriesPoints = points.filter((point) => hasValue(point, item.key));
    if (!seriesPoints.length) continue;
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    const maxGapSeconds = numeric(item.maxGapSeconds);
    const d = seriesPoints.map((point, index) => {
      const x = left + ((numeric(point.ts) - minimumTime) / span) * plotWidth;
      const y = height - bottom - ((numeric(point[item.key]) - minimumValue) / valueSpan) * plotHeight;
      const secondsSincePreviousPoint = index ? numeric(point.ts) - numeric(seriesPoints[index - 1].ts) : 0;
      // "L" draws a line from the previous sample, "M" starts a new piece of the line after a long gap.
      const joinsPreviousPoint = index && (!maxGapSeconds || secondsSincePreviousPoint <= maxGapSeconds);
      return `${joinsPreviousPoint ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`;
    }).join(" ");
    path.setAttribute("d", d);
    path.setAttribute("class", `chart-line ${item.className || ""}`);
    path.setAttribute("clip-path", `url(#${clip.id})`);
    svg.append(path);
    if (seriesPoints.length === 1) {
      const point = seriesPoints[0];
      const marker = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      marker.setAttribute("cx", String(left + ((numeric(point.ts) - minimumTime) / span) * plotWidth));
      marker.setAttribute("cy", String(height - bottom - ((numeric(point[item.key]) - minimumValue) / valueSpan) * plotHeight));
      marker.setAttribute("r", "3");
      marker.setAttribute("class", `chart-point ${item.className || ""}`);
      marker.setAttribute("clip-path", `url(#${clip.id})`);
      svg.append(marker);
    }
  }
  const hitArea = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  hitArea.setAttribute("x", String(left));
  hitArea.setAttribute("y", String(top));
  hitArea.setAttribute("width", String(plotWidth));
  hitArea.setAttribute("height", String(plotHeight));
  hitArea.setAttribute("class", "chart-hit-area");
  svg.append(hitArea);
  if (points.length) bindChartHover(svg, hitArea, points, series, formatValue, maximum,
    left, plotWidth, minimumTime, span);
  points.filter((point) => point.reset_reason).forEach((point) => {
    const x = left + ((numeric(point.ts) - minimumTime) / span) * plotWidth;
    const marker = document.createElementNS("http://www.w3.org/2000/svg", "line");
    marker.setAttribute("x1", String(x));
    marker.setAttribute("x2", String(x));
    marker.setAttribute("y1", String(top));
    marker.setAttribute("y2", String(height - bottom));
    marker.setAttribute("class", "chart-reset-line");
    const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
    title.textContent = `${buildTimeTooltip(point.ts) || formatTime(point.ts)} · ${point.reset_reason === "time window changed" ? "Score reset" : point.reset_reason}`;
    marker.append(title);
    svg.append(marker);
  });
}

function renderBars(id, rows) {
  const container = byId(id);
  container.replaceChildren();
  const maximum = Math.max(...rows.map((row) => numeric(row.value)), 1);
  if (!rows.length) {
    container.append(text("p", "No traffic in this range.", "muted"));
    return;
  }
  rows.slice(0, 12).forEach((row) => {
    const item = document.createElement("div");
    item.className = "bar-row";
    const meter = document.createElement("span");
    meter.className = "bar-meter";
    meter.style.width = `${numeric(row.value) / maximum * 100}%`;
    item.append(id === "host-peers" ? buildHostIdentityNode(row.name) : text("code", row.name || "unknown"),
      meter, text("strong", compact(row.value)));
    container.append(item);
  });
}

function setSummaryCards(items, target = "summary-cards") {
  const container = byId(target);
  container.replaceChildren();
  items.forEach(([label, value]) => {
    const card = document.createElement("article");
    const valueElement = document.createElement("strong");
    card.className = "summary-card";
    if (value instanceof Node) valueElement.append(value);
    else valueElement.textContent = displayValue(value);
    card.append(text("span", label), valueElement);
    container.append(card);
  });
}

/** Set the browser tab title to "Slips (N alerts) · run name". */
function updatePageTitle() {
  const name = byId("run-name").textContent.trim();
  const count = state.titleAlertCount;
  const alerts = Number.isInteger(count) && count >= 0
    ? ` (${count.toLocaleString()} ${count === 1 ? "alert" : "alerts"})` : "";
  document.title = `Slips${alerts}${name && name !== "Current run" ? ` · ${name}` : ""}`;
}

/** Build a string of the run and the Alerts filters that change the number of alerts.
 * Grouping, sorting and paging are not part of it.
 * @returns {string} String used to drop alert counts that were requested with older filters.
 */
function buildTitleAlertScope() {
  const range = byId("alerts-range").value;
  return JSON.stringify([state.runIdentity, state.archiveSource, range,
    range === "custom" ? [byId("alerts-from").value, byId("alerts-to").value] : null,
    byId("alerts-review").value, byId("alerts-search").value.trim(),
    state.alertsWorkspace.severity, state.hideExcluded,
    state.networkOnly && state.networkFilterSupported, state.deviceView && state.deviceViewSupported,
    state.networkSelection, state.interfaceSelection,
    range === "connection" ? state.currentNetworkStart : null,
    state.networks.map((item) => [item.interface, item.network_id, item.connected, item.connection_start, item.changed_at])]);
}

/** Use an alert count in the tab title, unless the filters changed or a newer request already set it.
 * @param {number} count - Number of alerts that match the filters.
 * @param {string} scope - Value of buildTitleAlertScope() when the request started.
 * @param {number} request - Number of the count request, a higher number is a newer request.
 */
function acceptTitleAlertCount(count, scope, request) {
  if (!Number.isInteger(count) || count < 0 || scope !== buildTitleAlertScope()
      || request < state.titleAlertApplied) return;
  state.titleAlertApplied = request;
  state.titleAlertCount = count;
  updatePageTitle();
  setSectionCount("detections", `${compact(count)} ${count === 1 ? "alert" : "alerts"}`);
}

/** Update the interface, network name and slips version shown in the page header.
 * Uses the newest of the network state in the overview and the one from the status poll.
 * @param {Object} data Overview API response.
 */
function renderHeaderNetwork(data) {
  const run = data.run;
  const metadata = data.run_metadata || {};
  const overviewNetwork = (data.network_states || []).find((network) =>
    network.connected && network.interface === run.interface)
    || (data.network_states || []).find((network) => network.connected);
  const liveNetwork = (String(run.interface || "") === state.headerNetwork?.interface
    || String(run.interface || "").split(/[,\s]+/).includes(state.headerNetwork?.interface))
    ? state.headerNetwork : null;
  const overviewTime = Number(overviewNetwork?.changed_at) || 0;
  const liveTime = Number(liveNetwork?.changed_at) || 0;
  const network = overviewNetwork?.interface === liveNetwork?.interface
    && overviewTime && liveTime && overviewTime > liveTime
    ? overviewNetwork : liveNetwork || overviewNetwork;
  const detailsLink = text("button", "run details", "overview-link");
  detailsLink.type = "button";
  detailsLink.addEventListener("click", () => switchTab("metadata"));
  byId("run-meta").replaceChildren(
    text("span", [
      network?.networks?.length > 1 ? "" : run.interface || metadata.File || run.input_type || "input",
      network?.networks?.length > 1
        ? network.networks.map((item) => `${item.interface}: ${item.connected ? item.name || item.local_network || "connected" : "disconnected"}`).join(" · ")
        : network?.connected ? network.name || "" : "",
      metadata["Slips version"] ? `Slips ${metadata["Slips version"]}` : "",
    ].filter(Boolean).join(" · ")),
    text("span", " · "), detailsLink,
  );
  renderHeaderAddresses(data, network);
}

/** Show the IPs of the monitored device in the header and refresh the "This device" labels.
 * @param {Object} data Overview API response. Its addresses are used when the server is old and sends no network state.
 * @param {Object|null} network Latest network state from the status poll.
 */
function renderHeaderAddresses(data, network) {
  const addresses = network?.host_addresses || (network?.connected === false
    ? {} : data.host_addresses || {});
  const ipv4 = [...new Set(addresses.ipv4 || [])];
  const ipv6 = [...new Set(addresses.ipv6 || [])];
  if (!network?.host_addresses && !ipv4.length && !ipv6.length && network?.host_ip) {
    (network.host_ip.includes(":") ? ipv6 : ipv4).push(network.host_ip);
  }
  const previous = data.host_addresses || {};
  const previousMonitored = new Set([...(previous.ipv4 || []), ...(previous.ipv6 || [])]);
  const computer = data.computer_addresses || {};
  const ownAddresses = new Set([
    ...(computer.ipv4 || []), ...(computer.ipv6 || []),
  ].filter((ip) => !previousMonitored.has(ip)));
  [...ipv4, ...ipv6, "127.0.0.1", "::1"].forEach((ip) => ownAddresses.add(ip));
  const changed = ownAddresses.size !== state.ownAddresses.size
    || [...ownAddresses].some((ip) => !state.ownAddresses.has(ip));
  state.ownAddresses = ownAddresses;
  const addressLine = byId("run-addresses");
  const key = JSON.stringify([ipv4, ipv6, state.computerName]);
  if (addressLine.dataset.addresses === key) {
    if (changed) refreshHostLabels();
    return;
  }
  addressLine.dataset.addresses = key;
  addressLine.replaceChildren();
  [["IPv4", ipv4], ["IPv6", ipv6]].forEach(([kind, ips]) => {
    if (!ips.length) return;
    const group = text("span", "", "run-address-family");
    group.append(text("span", `${kind}: `, "run-address-kind"));
    ips.forEach((ip, index) => {
      if (index) group.append(", ");
      group.append(buildHostIdentityNode(ip));
    });
    addressLine.append(group);
  });
  addressLine.hidden = !addressLine.childNodes.length;
  refreshHostLabels();
}

/**
 * Render run identity shared by every top-level tab.
 *
 * @param {Object} data Current overview API payload.
 */
function renderRunContext(data) {
  const run = data.run;
  const backendConnected = data.backend_status?.connected === true;
  state.runUptimeSeconds = Number.isFinite(Number(run.uptime_seconds))
    ? Number(run.uptime_seconds) : null;
  state.runUptimeObservedAt = Date.now();
  state.runUptimeRunning = run.state === "running" && backendConnected;
  renderHeaderUptime();
  const outputName = String(run.output_dir || "").split("/").filter(Boolean).at(-1);
  byId("run-name").textContent = outputName || "Current run";
  updatePageTitle();
  const addresses = data.host_addresses || {};
  state.computerName = data.computer_name || "";
  byId("run-device").textContent = state.computerName
    || addresses.ipv4?.[0] || addresses.ipv6?.[0] || "Name unavailable";
  renderHeaderNetwork(data);
  renderConnectionState(backendConnected, data.run_identity?.saved_view === true);
}

/** Render the operational overview without supporting metadata or logs. */
function renderOverview() {
  const data = state.overview;
  if (!data) return;
  renderRunContext(data);
  renderNetworkStates(data.network_states || []);
  renderOverviewStatus(data);
  renderOverviewSystem(data);
  const firewall = data.firewall || {};
  const selectedAlerts = state.overviewAlertGroups?.matching_total;
  setSummaryCards([
    ["Alerts", selectedAlerts === undefined ? "…" : compact(selectedAlerts)],
    [data.evidence_scope === "run" ? "Evidence retained · full run" : "Evidence", compact(data.counts.evidence)],
    [state.networks.length > 1 ? "Hosts retained · full run" : "Hosts seen", compact(data.counts.hosts)],
    [state.networks.length > 1 ? "Flows processed · full run" : "Flows processed", compact(data.counts.processed_flows)],
    ["Firewall blocks", firewall.current ? compact(firewall.current)
      : (data.modules || []).some((module) => module.name === "blocking") ? "0" : "off"],
  ]);
  byId("summary-cards").classList.toggle("has-alerts", numeric(selectedAlerts) > 0);
  const firewallImpact = data.firewall_impact || {};
  setSummaryCards([
    ["Packets stopped (estimated)", compact(firewallImpact.packets)],
    ["Flows stopped (estimated)", compact(firewallImpact.flows)],
    ["Evidence while blocked", compact(firewallImpact.evidence)],
  ], "overview-firewall-impact");
  const system = data.system;
  const resources = system.run_resources;
  /** Get one resource usage number of this slips run, or null when it is not known. */
  const getRunResourceValue = (key) => resources ? numeric(resources[key]) : null;
  /** Format one resource usage of this slips run as a percentage, with "≥" when not all processes were counted. */
  const formatRunResourcePercent = (key) => resources
    ? `${resources.complete === false ? "≥ " : ""}${numeric(resources[key]).toFixed(1)}%` : "—";
  const cpuHelp = "CPU usage for the whole machine, averaged across all logical CPU cores.";
  const memoryHelp = "Physical RAM usage for the whole machine. Swap is excluded.";
  const partialHelp = resources?.complete === false
    ? " Some processes could not be read; ≥ shows the measured lower bound." : "";
  const runCpuHelp = "CPU used by this run's Slips, Redis, Zeek and child processes, as a percentage of total machine CPU capacity across all logical cores." + partialHelp;
  const runMemoryHelp = "Resident physical RAM (RSS) used by this run's Slips, Redis, Zeek and child processes, as a percentage of total physical RAM. Swap is excluded." + partialHelp;
  const metrics = [
    ["Host CPU", numeric(system.cpu_percent), `${numeric(system.cpu_percent).toFixed(1)}%`, cpuHelp],
    ["Slips CPU", getRunResourceValue("cpu_percent"), formatRunResourcePercent("cpu_percent"), runCpuHelp],
    ["Host memory", numeric(system.memory_percent), `${numeric(system.memory_percent).toFixed(1)}%`, memoryHelp],
    ["Slips memory", getRunResourceValue("memory_percent"), resources
      ? `${formatRunResourcePercent("memory_percent")} · ${formatBytes(resources.memory_bytes)}` : "—", runMemoryHelp],
    ["Output disk", numeric(system.output_disk_percent),
      `${numeric(system.output_disk_percent).toFixed(1)}% · ${formatBytes(system.output_disk_free)} free`, ""],
  ];
  const load = byId("system-load");
  load.replaceChildren();
  metrics.forEach(([label, percent, value, description]) => {
    const row = document.createElement("div");
    row.className = `metric ${percent >= 90 ? "danger" : percent >= 75 ? "warning" : ""}`;
    row.dataset.metric = label.toLowerCase().replaceAll(" ", "-");
    const heading = document.createElement("div");
    heading.className = "metric-heading";
    const name = text("span", label);
    if (description) {
      const info = text("button", "ⓘ", "resource-info");
      info.type = "button";
      info.setAttribute("aria-label", `About ${label.toLowerCase()}`);
      info.dataset.tooltip = description;
      name.append(" ", info);
    }
    heading.append(name, text("strong", value));
    const track = text("span", "", "metric-track");
    track.setAttribute("role", "meter");
    track.setAttribute("aria-label", label);
    track.setAttribute("aria-valuemin", "0");
    track.setAttribute("aria-valuemax", "100");
    if (percent !== null) track.setAttribute("aria-valuenow", String(Math.min(percent, 100)));
    track.setAttribute("aria-valuetext", percent === null ? "Current run sample unavailable" : value);
    const fill = text("span", "", "metric-fill");
    fill.style.width = `${Math.min(Math.max(percent || 0, 0), 100)}%`;
    track.append(fill);
    row.append(heading, track);
    load.append(row);
  });
  load.append(text("p", `load ${(system.load_average || []).map((value) => numeric(value).toFixed(2)).join(" / ")} · flows.sqlite ${formatBytes(system.flows_db_size)}`, "overview-load-foot"));
  const evidenceButton = byId("load-module-evidence");
  evidenceButton.disabled = state.overviewEvidenceLoading;
  evidenceButton.textContent = state.overviewEvidenceLoading
    ? "Loading evidence counts…"
    : (data.evidence_details_loaded
      ? "Refresh evidence counts" : "Load evidence counts");
  renderModules(data.modules);
}

/** Show the hosts with alerts on the Overview, using the same filters as the Alerts tab. */
function renderOverviewStatus(data) {
  const summary = state.overviewAlertGroups;
  const hasAlerts = numeric(summary?.matching_total) > 0;
  const panel = byId("overview-status");
  panel.classList.toggle("has-alerts", hasAlerts);
  byId("overview-alerts-link").hidden = !numeric(summary?.full_total) && !numeric(data.counts.alerts);
  byId("overview-status-description").hidden = false;
  const list = byId("overview-alert-hosts");
  list.replaceChildren();
  if (!summary) {
    byId("overview-status-title").textContent = "Alerts grouped by host";
    byId("overview-status-description").textContent = "Loading the Alerts selection…";
    return;
  }
  if (summary.error) {
    byId("overview-status-title").textContent = "Alerts grouped by host";
    byId("overview-status-description").textContent = "Could not load the selected alerts. Open Alerts to retry.";
    return;
  }
  const selectedFilters = [
    state.networkOnly && state.networkFilterSupported
      ? state.networks.length > 1 ? byId("network-selection").selectedOptions[0]?.textContent : "Current network" : null,
    state.interfaceSelection || null,
    byId("alerts-review").selectedOptions[0]?.textContent,
    byId("alerts-range").selectedOptions[0]?.textContent,
    state.alertsWorkspace.severity
      ? state.alertsWorkspace.severity.replace("_or_more", "+") : null,
    byId("alerts-search").value.trim()
      ? `Search: ${byId("alerts-search").value.trim()}` : null,
  ].filter(Boolean).join(" · ");
  if (!hasAlerts) {
    const selectedCapture = state.networks.length > 1 && (state.networkOnly || state.interfaceSelection);
    byId("overview-status-title").textContent = numeric(summary.full_total)
      ? "No alerts match the selected filters" : selectedCapture ? "No alerts in this selection" : "No alerts in this run";
    const top = data.highest_score;
    const threshold = numeric(data.alert_threshold) || 5;
    byId("overview-status-description").textContent =
      data.evidence_scope === "run" && state.networkOnly && state.networkFilterSupported ? selectedFilters
        : selectedCapture ? `${selectedFilters} · ${compact(data.counts.evidence)} evidence records.`
        : numeric(summary.full_total) ? selectedFilters
        : `${compact(data.counts.evidence)} evidence records from ${compact(data.counts.hosts)} hosts. `
          + `No host crossed the alert threshold (${threshold}).`
          + (top?.ip && top.score !== null ? ` Highest current score: ${numeric(top.score).toFixed(2)} on ${top.ip}.` : "");
    return;
  }
  byId("overview-status-title").textContent = "Alerts grouped by host";
  byId("overview-status-description").textContent =
    `${compact(summary.matching_total)} ${summary.matching_total === 1 ? "alert" : "alerts"} across ${compact(summary.total)} `
    + `${numeric(summary.total) === 1 ? "host" : "hosts"} · ${selectedFilters}`;
  (summary.items || []).slice(0, 4).forEach((host) => {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "overview-alert-row";
    const level = host.threat_level || "info";
    row.append(text("span", level, `status overview-alert-severity threat-${level}`),
      buildHostIdentityNode(host.ip_alerted),
      text("span", `${compact(host.alert_count)} alerts`, "overview-alert-count"),
      text("span", host.alert_score == null ? "—" : numeric(host.alert_score).toFixed(2), "overview-alert-score"),
      text("span", buildTimeElement(host.alert_time, formatAge), "overview-alert-time"));
    row.title = `Last alert ${buildTimeTooltip(host.alert_time)}`;
    row.addEventListener("click", () => inspectHost(host.ip_alerted).catch(() => {}));
    list.append(row);
  });
}

/** List the problems that need attention on the Overview, like a full disk or very high CPU usage. */
function renderOverviewSystem(data) {
  const system = data.system || {};
  const items = byId("overview-system-items");
  items.replaceChildren();
  const warnings = [];
  if (system.disk_warning) warnings.push({
    text: `Output disk ${numeric(system.output_disk_percent).toFixed(1)}% full · ${formatBytes(system.output_disk_free)} free`,
    tone: system.disk_warning === "critical" ? "danger" : "warning",
  });
  if (numeric(system.cpu_percent) >= 90) warnings.push({
    text: `Host CPU ${numeric(system.cpu_percent).toFixed(1)}% · load ${numeric(system.load_average?.[0]).toFixed(2)}`,
    tone: "danger", action: "Modules", open: () => {
      switchTab("metadata");
      byId("modules-table").scrollIntoView({ block: "nearest" });
    },
  });
  if (numeric(system.memory_percent) >= 90) warnings.push({
    text: `Host memory ${numeric(system.memory_percent).toFixed(1)}%`, tone: "warning",
  });
  if (numeric(data.counts.module_errors)) warnings.push({
    text: `${compact(data.counts.module_errors)} errors in logs`, tone: "warning",
    action: "Logs", open: () => switchTab("logs"),
  });
  byId("overview-system-label").textContent = warnings.length
    ? `System needs attention · ${warnings.length}` : "System";
  setSectionCount("system", warnings.length
    ? `${warnings.length} ${warnings.length === 1 ? "issue" : "issues"}` : "", "warn");
  byId("overview-system").classList.toggle("needs-attention", warnings.length > 0);
  if (!warnings.length) {
    const running = (data.modules || []).filter((module) => module.running).length;
    warnings.push({ text: data.run.state === "complete"
      ? "Analysis complete · resources normal"
      : `${running} modules running · resources normal`, tone: "ok" });
    if (!(data.modules || []).some((module) => module.name === "blocking")) warnings.push({
      text: "Firewall blocking is off", tone: "muted",
      action: "How to enable", open: () => switchTab("configuration"),
    });
  }
  warnings.slice(0, 4).forEach((warning) => {
    const row = text("div", "", `overview-system-row ${warning.tone}`);
    row.append(text("span", warning.text));
    if (warning.action) {
      const action = text("button", warning.action, "overview-link");
      action.type = "button";
      action.addEventListener("click", warning.open);
      row.append(action);
    }
    items.append(row);
  });
}

/** Show a card for each monitored network, with a name that the user can edit. */
function renderNetworkStates(networkStates) {
  const runNetwork = byId("run-network");
  runNetwork.hidden = true;
  const container = byId("network-states");
  if (container.contains(document.activeElement)
      && document.activeElement.closest(".network-name-form")) return;
  container.replaceChildren();
  if (!networkStates.length) {
    container.append(text("p", "Live network settings are available when Slips monitors an interface.", "muted"));
    return;
  }
  networkStates.forEach((network) => {
    const card = document.createElement("div");
    card.className = "network-state";
    const head = text("div", "", "overview-card-head");
    head.append(text("h3", `${network.name || network.local_network || network.interface} · ${network.interface} · ${network.connected ? "connected" : "disconnected"}`));
    const rename = text("button", "Rename", "overview-link");
    rename.type = "button";
    rename.disabled = !network.connected || !network.network_id;
    rename.addEventListener("click", () => {
      if (form.hidden) state.networkNameEditorOpen.add(network.network_id);
      else state.networkNameEditorOpen.delete(network.network_id);
      form.hidden = !form.hidden;
      if (!form.hidden) input.focus();
    });
    head.append(rename);
    card.append(head);
    const form = document.createElement("form");
    form.className = "network-name-form";
    form.hidden = !state.networkNameEditorOpen.has(network.network_id);
    const label = text("label", "Network name");
    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 80;
    input.placeholder = "e.g. Home Wi-Fi";
    input.autocomplete = "off";
    input.value = state.networkNameDrafts.get(network.network_id)
      ?? network.name ?? "";
    input.disabled = !network.connected || !network.network_id;
    input.addEventListener("input", () => {
      state.networkNameDrafts.set(network.network_id, input.value);
    });
    label.append(input);
    const save = text("button", "Save name", "secondary");
    save.type = "submit";
    save.disabled = input.disabled;
    form.append(label, save);
    if (!network.network_id) {
      form.append(text("small", "Restart Slips to enable network naming.", "muted"));
    } else if (!network.connected) {
      form.append(text("small", "Connect to this network to edit its name.", "muted"));
    } else if (network.name_scope === "run") {
      form.append(text("small", "Router identity unavailable; this name applies to the current run.", "muted"));
    }
    const feedback = text("small", "", "network-name-feedback");
    form.append(feedback);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = true;
      feedback.textContent = "Saving…";
      try {
        const response = await fetch("/api/network-name", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            interface: network.interface,
            network_id: network.network_id,
            name: input.value,
          }),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
        network.name = payload.name;
        if (state.headerNetwork?.network_id === network.network_id) {
          state.headerNetwork.name = payload.name;
        }
        state.networkNameDrafts.delete(network.network_id);
        state.networkNameEditorOpen.delete(network.network_id);
        document.activeElement?.blur();
        if (state.overview) renderRunContext(state.overview);
        renderNetworkStates(networkStates);
        toast(payload.name ? "Network name saved." : "Network name removed.");
      } catch (error) {
        feedback.textContent = error.message;
        save.disabled = false;
      }
    });
    card.append(form);
    const facts = text("div", "", "network-facts");
    const computer = text("div", "", "network-fact");
    computer.append(text("span", "This computer"), buildHostIdentityNode(network.host_ip));
    facts.append(computer);
    const local = text("div", "", "network-fact");
    local.append(text("span", "Local network"), text("code", network.local_network || "Unknown"));
    facts.append(local);
    const router = text("div", "", "network-fact");
    router.append(text("span", "Router"), buildHostIdentityNode(network.gateway_ip));
    facts.append(router);
    const mac = text("div", "", "network-fact");
    mac.append(text("span", "Router MAC"), buildMacIdentityNode(network.gateway_mac));
    facts.append(mac);
    const dns = text("div", "", "network-fact");
    dns.append(text("span", "DNS"));
    const servers = text("span", "");
    (network.dns_servers || []).forEach((ip, index) => {
      if (index) servers.append(", ");
      servers.append(buildHostIdentityNode(ip));
    });
    if (!(network.dns_servers || []).length) servers.append("Unknown");
    dns.append(servers);
    facts.append(dns);
    card.append(facts);
    container.append(card);
  });
}

/**
 * Render the metadata captured for this run.
 *
 * @param {Object} metadata Parsed metadata labels and values.
 * @param {Object|null} overview Overview API response, used for the interface and IPs of this device.
 */
function renderMetadata(metadata, overview = null) {
  const version = metadata["Slips version"] || overview?.run_metadata?.["Slips version"] || "";
  /** Get a saved fact of the run, or "Not recorded" when slips did not save it. */
  const getSavedFact = (label) => {
    const fact = metadata[label];
    if (fact === undefined || fact === null || fact === "" || fact === "None") return "Not recorded";
    return String(fact).replace(/(\d{2}:\d{2}:\d{2})\.\d+$/, "$1");
  };
  const runFacts = [["Started", getSavedFact("Slips start date")]];
  if (metadata["Slips end date"]) runFacts.push(["Ended", getSavedFact("Slips end date")]);
  runFacts.push(["Input", getSavedFact("File")], ["Command", getSavedFact("Command")]);
  const softwareFacts = [
    ["Version", version ? (/^slips\b/i.test(version) ? version : `Slips ${version}`) : "Unavailable"],
    ["Branch", metadata.Branch || overview?.run_metadata?.Branch || "Unavailable"],
    ["Commit", metadata.Commit || overview?.run_metadata?.Commit || "Unavailable"],
    ["Zeek version", getSavedFact("Zeek version")],
  ];
  // every saved fact is shown at once, in two named groups, so nothing has to be unfolded to be read.
  byId("run-metadata").replaceChildren(...[["This run", runFacts], ["Software", softwareFacts]].map(([title, facts]) => {
    const group = document.createElement("div");
    group.className = "metadata-group";
    group.append(text("h4", title), ...facts.map(([label, fact]) => buildMetadataRow(label, fact)));
    return group;
  }));
  const device = byId("metadata-device");
  device.replaceChildren();
  const addresses = overview?.host_addresses || {};
  const name = overview?.computer_name || "This device";
  byId("metadata-device-title").textContent = `This device · ${name}`;
  device.append(buildMetadataRow("Interface", overview?.run?.interface || "Unavailable"));
  [["IPv4", addresses.ipv4 || []], ["IPv6", addresses.ipv6 || []]].forEach(([label, values]) => {
    device.append(buildMetadataRow(label, values.length ? values.join("\n") : "None"));
  });
}

/**
 * Build one row of the Metadata tab: a label and its value.
 *
 * @param {string} label Label shown on the left of the row.
 * @param {string} value Value to show.
 * @returns {HTMLElement} The row.
 */
function buildMetadataRow(label, value) {
  const row = document.createElement("div");
  row.className = "metadata-row";
  row.append(text("span", label), text("code", value));
  return row;
}

/** Infer a display severity without changing the retained raw log line. */
function logSeverity(record) {
  const content = `${record.message || ""} ${record.line || ""}`.toLowerCase();
  if (/\b(critical|fatal|panic|traceback|exception)\b/.test(content)) return "critical";
  if (/\b(warning|warn)\b/.test(content)) return "warning";
  if (/\b(error|failed|failure)\b/.test(content)) return "error";
  if (/\b(debug)\b/.test(content)) return "debug";
  if (/\b(info|notice)\b/.test(content)) return "info";
  return record.source === "slips.log" ? "info" : "error";
}

/** Build the time cell of a log line.
 * Lines without a timestamp show the time the log collector read them, marked with "≈".
 * @param {Object} record Log line, with time_source saying where its time came from.
 * @returns {HTMLElement} The time, or "Time not recorded".
 */
function buildLogTimeElement(record) {
  if (record.time_source === "unknown") return text("span", "Time not recorded", "muted");
  const element = buildTimeElement(record.event_time);
  if (record.time_source === "observed") {
    element.textContent = `≈ ${element.textContent}`;
    element.title += " · Observed by the log collector; source has no timestamp.";
  }
  return element;
}

/** Append safe, lightly highlighted log text to a console line. */
function appendHighlightedLogText(container, value) {
  const content = String(value || "");
  const tokenPattern = /((?<![\w:])(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}(?![\w:])|\b(?:critical|fatal|panic|traceback|exception|error|failed|failure|warning|warn)\b|(?:\/[\w.@-]+)+(?:\.py)?(?::\d+)?|\b(?:\d{1,3}\.){3}\d{1,3}\b)/gi;
  let offset = 0;
  for (const match of content.matchAll(tokenPattern)) {
    if (match.index > offset) {
      container.append(document.createTextNode(content.slice(offset, match.index)));
    }
    const token = match[0];
    const className = token.startsWith("/") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)
      ? "log-token-reference" : "log-token-alert";
    container.append(normalizeMac(token) ? buildMacIdentityNode(token) : text("span", token, className));
    offset = match.index + token.length;
  }
  if (offset < content.length) {
    container.append(document.createTextNode(content.slice(offset)));
  }
}

/** Open one retained runtime event in a console-style investigation drawer. */
function openLog(record) {
  const severity = logSeverity(record);
  openDrawer("RUNTIME LOG", record.module || "Slips");
  const body = byId("drawer-body");
  body.append(investigationStats([
    ["Time", buildLogTimeElement(record)],
    ["Module", record.module || "unknown"],
    ["Level", text("span", severity, `log-level ${severity}`)],
  ]));
  const terminal = document.createElement("section");
  terminal.className = `log-console ${severity}`;
  const titlebar = document.createElement("div");
  titlebar.className = "log-console-titlebar";
  const lights = document.createElement("span");
  lights.className = "log-console-lights";
  lights.setAttribute("aria-hidden", "true");
  lights.append(text("i", ""), text("i", ""), text("i", ""));
  titlebar.append(lights, text("code", `${record.module || "Slips"} · ${record.source || "errors.log"}`));
  const output = document.createElement("div");
  output.className = "log-console-output";
  const line = document.createElement("div");
  line.className = "log-console-line";
  line.append(
    text("span", buildLogTimeElement(record), "log-console-time"),
    text("span", `[${record.module || "unknown"}]`, "log-console-module"),
    text("strong", severity, `log-console-level ${severity}`),
  );
  const message = document.createElement("span");
  message.className = "log-console-message";
  appendHighlightedLogText(message, record.message);
  line.append(message);
  const raw = document.createElement("div");
  raw.className = "log-console-raw";
  raw.append(
    text("small", "RAW SOURCE"),
    text("pre", record.line || record.message || "No source line retained."),
  );
  output.append(line, raw);
  terminal.append(titlebar, output);
  body.append(terminal);
}

/**
 * Render the latest parsed runtime log messages.
 *
 * @param {Object} payload Bounded log records and their total count.
 */
function renderLogs(payload) {
  const errors = sortLocalRows("logs-table", (payload.items || []).map((row) => ({
    ...row, level: logSeverity(row),
  })));
  byId("logs-count").textContent = `${errors.length} shown · ${compact(payload.total)} total`;
  byId("logs-scope-note").textContent = payload.scope === "history"
    ? "All retained runs in this output directory"
    : payload.run_started_at ? `This run started ${formatClockOrDay(payload.run_started_at)}`
      : "Run start unavailable; select All retained runs to browse saved logs.";
  byId("logs-scope-note").title = payload.scope === "history" ? "" : buildTimeTooltip(payload.run_started_at);
  renderTable("logs-table", errors, [
    (row) => buildLogTimeElement(row),
    (row) => text("span", logSeverity(row), `log-level ${logSeverity(row)}`),
    (row) => text("code", row.source || "errors.log", "log-module"),
    (row) => text("code", row.module, "log-module"),
    (row) => {
      const message = text("span", "", `log-message ${logSeverity(row)}`);
      appendHighlightedLogText(message, row.message);
      return message;
    },
  ], openLog);
}

/**
 * Build a bar that shows how much CPU a module uses, with the percentage next to it.
 *
 * @param {number} percentage CPU usage, 100 means one full core.
 * @returns {HTMLElement} The percentage bar.
 */
function buildModuleCpuBar(percentage) {
  const actual = Math.max(0, numeric(percentage));
  const element = document.createElement("span");
  element.className = `module-cpu ${actual >= 50 ? "hot" : ""}`;
  const track = text("span", "", "module-cpu-track");
  const fill = text("span", "", "module-cpu-fill");
  fill.style.width = `${Math.min(actual, 100)}%`;
  track.append(fill);
  element.append(track, text("strong", `${actual.toFixed(1)}%`));
  element.title = `${actual.toFixed(1)}% of one CPU core`;
  return element;
}

function renderModules(modules) {
  const query = byId("module-search").value.trim().toLowerCase();
  const sort = state.pages.modules;
  const numericColumns = new Set([
    "pid", "cpu_percent", "memory_mb", "flows_per_minute", "evidence_count", "error_count",
  ]);
  const rows = modules.filter((item) => item.name.toLowerCase().includes(query));
  rows.sort((left, right) => {
    const key = sort.sort;
    const comparison = numericColumns.has(key)
      ? numeric(left[key]) - numeric(right[key])
      : String(left[key] || "").localeCompare(String(right[key] || ""));
    if (comparison) return sort.order === "asc" ? comparison : -comparison;
    return left.name.localeCompare(right.name);
  });
  renderTable("modules-table", rows, [
    (row) => text("code", row.name),
    (row) => text("span", row.state, `status ${row.running ? "ok" : "warn"}`),
    (row) => row.pid,
    (row) => buildModuleCpuBar(row.cpu_percent),
    (row) => {
      const value = text("span", `${numeric(row.memory_mb).toFixed(1)} MiB`, "module-memory");
      value.title = `${numeric(row.memory_percent).toFixed(1)}% of host memory`;
      return value;
    },
    (row) => compact(row.flows_per_minute),
    (row) => row.evidence_count === null || row.evidence_count === undefined
      ? text("span", "Not loaded", "muted") : compact(row.evidence_count),
    (row) => row.error_count,
  ]);
  byId("modules-table").classList.toggle("show-evidence", Boolean(state.overview?.evidence_details_loaded));
  applySortIndicators("modules");
}

/** Returns true if at least one loaded performance sample has a number for the given key.
 * @param {string} key Name of the value in a sample, for example "run_redis_memory".
 * @returns {boolean} False when no sample has it, for example when that Redis server was not measured.
 */
function hasMetricSamples(key) {
  return state.metrics.some((point) => point[key] !== null
    && point[key] !== undefined && Number.isFinite(Number(point[key])));
}

/** Get the labels of the Redis lines of the performance charts.
 * @param {object} metricsResponse Reply of /api/metrics, with redis_shared, redis_run_port and redis_cache_port.
 * @returns {{shared: boolean, run: string, cache: string}} shared is true when the run and the cache
 * use the same Redis server; the run label then names both.
 */
function getRedisChartLabels(metricsResponse) {
  const shared = Boolean(metricsResponse.redis_shared);
  let runLabel = `Run Redis :${metricsResponse.redis_run_port}`;
  if (shared) runLabel = `Run + cache Redis :${metricsResponse.redis_run_port}`;
  return { shared, run: runLabel, cache: `Cache Redis :${metricsResponse.redis_cache_port}` };
}

/** Show the Redis servers in the legend above the performance charts. A server without samples stays hidden.
 * @param {{shared: boolean, run: string, cache: string}} redisLabels Labels from getRedisChartLabels().
 */
function renderRedisChartLegend(redisLabels) {
  const runLegend = byId("redis-run-legend");
  const cacheLegend = byId("redis-cache-legend");
  runLegend.hidden = !hasMetricSamples("run_redis_memory");
  runLegend.textContent = redisLabels.run;
  cacheLegend.hidden = redisLabels.shared || !hasMetricSamples("cache_redis_memory");
  cacheLegend.textContent = redisLabels.cache;
}

/** Build the Redis lines of the CPU chart and of the memory chart.
 * The cache Redis gets its own line only when it is another server than the Redis of the run.
 * @param {{shared: boolean, run: string, cache: string}} redisLabels Labels from getRedisChartLabels().
 * @returns {{cpu: object[], memory: object[]}} Lines to add to the series of each chart.
 */
function buildRedisChartSeries(redisLabels) {
  const cpu = [{ key: "run_redis_cpu", className: "redis-run-line", label: redisLabels.run }];
  const memory = [{ key: "run_redis_memory", className: "redis-run-line", label: redisLabels.run }];
  if (!redisLabels.shared) {
    cpu.push({ key: "cache_redis_cpu", className: "redis-cache-line", label: redisLabels.cache });
    memory.push({ key: "cache_redis_memory", className: "redis-cache-line", label: redisLabels.cache });
  }
  return { cpu, memory };
}

async function loadMetrics() {
  const range = byId("metrics-range").value;
  const payload = await api("metrics", `/api/metrics?range=${range}&max_points=1200`);
  if (!payload) return;
  state.metrics = payload.items;
  byId("throughput-range").textContent = byId("metrics-range").selectedOptions[0].textContent;
  byId("throughput-range").title = "Time range follows Slips performance";
  const redisLabels = getRedisChartLabels(payload);
  renderRedisChartLegend(redisLabels);
  const redisSeries = buildRedisChartSeries(redisLabels);
  renderLineChart(
    "cpu-chart", state.metrics,
    [{ key: "cpu", label: "Slips total" }, { key: "cpu_max", className: "secondary-line" }, ...redisSeries.cpu],
    formatCpuChartValue,
  );
  renderLineChart(
    "memory-chart", state.metrics,
    [{ key: "memory", label: "Slips total" }, { key: "memory_max", className: "secondary-line" }, ...redisSeries.memory],
    formatMemoryChartValue,
  );
  renderLineChart("fps-chart", state.metrics, [{ key: "fps" }, { key: "fps_max", className: "secondary-line" }]);
}

/** Pick the default time range of the tabs from the input type.
 * A live interface starts on the current connection, other live inputs on "live", the rest on "all".
 * @param {Object} run Run info from the overview.
 * @param {boolean} savedView True when this server only shows saved results.
 */
function initializeRanges(run, savedView = false) {
  const inputType = String(run.input_type || "").toLowerCase();
  const live = !savedView && !run.analysis_end && ["interface", "stdin", "cyst"].includes(inputType);
  const liveInterface = live && inputType === "interface" && state.networkFilterSupported;
  const range = liveInterface ? "connection" : live ? "live" : "all";
  state.defaultHistoryRange = range;
  if (state.rangesInitialized) return;
  const preserveAlerts = state.alertsWorkspace.rangeTouched
    || Boolean(state.alertsWorkspace.autoRange);
  const activePrefix = state.activeTab === "hosts" && state.host ? "host" : state.activeTab;
  const activeRange = HISTORY_RANGE_IDS.includes(`${activePrefix}-range`) ? byId(`${activePrefix}-range`) : null;
  const previousRange = activeRange?.value;
  HISTORY_RANGE_IDS.forEach((id) => {
    if (state.rangeChoices.has(id) || (id === "alerts-range" && preserveAlerts)) return;
    const control = byId(id);
    control.value = [...control.options].some((option) => option.value === range) ? range : "all";
  });
  state.rangesInitialized = true;
  if (activeRange && previousRange !== activeRange.value) {
    if (state.pages[activePrefix]) resetPage(activePrefix);
    currentLoader()().catch(() => {}).finally(schedulePoll);
  }
}

/** Apply explicitly requested evidence details to a fast Overview payload. */
function applyOverviewEvidence(payload) {
  if (!state.overviewEvidence || !payload) return;
  payload.counts.evidence = state.overviewEvidence.evidence;
  const moduleCounts = state.overviewEvidence.modules || {};
  payload.modules.forEach((module) => {
    module.evidence_count = numeric(moduleCounts[module.name]);
  });
  payload.evidence_details_loaded = true;
  payload.evidence_scope = "selection";
}

/** Load the operational overview and its bounded history charts. */
async function loadOverview() {
  const scope = state.networkOnly && state.networkFilterSupported ? "?network=current" : "";
  const payload = await api("overview", `/api/overview${scope}`);
  if (!payload) return;
  applyOverviewEvidence(payload);
  state.overview = payload;
  initializeRanges(payload.run, payload.run_identity?.saved_view === true);
  const alertPath = buildOverviewAlertGroupsPath();
  if (state.overviewAlertQuery !== alertPath) {
    state.overviewAlertQuery = alertPath;
    state.overviewAlertGroups = null;
  }
  renderOverview();
  await Promise.allSettled([loadMetrics(), loadOverviewAlertGroups(alertPath)]);
}

/** Build the API path of the first 4 hosts with alerts, using the filters of the Alerts tab. */
function buildOverviewAlertGroupsPath() {
  const params = new URLSearchParams(listPath("alerts").split("?", 2)[1]);
  params.set("group", "host");
  params.set("limit", "4");
  params.delete("cursor");
  params.delete("summary");
  return `/api/alerts?${params}`;
}

/** Load the hosts with alerts shown on the Overview. The Alerts tab is not changed. */
async function loadOverviewAlertGroups(path) {
  const scope = buildTitleAlertScope();const request = ++state.titleAlertRequest;
  try {
    const payload = await api("overviewAlertGroups", path);
    if (state.overviewAlertQuery !== path) return;
    state.overviewAlertGroups = payload || { error: true };
    if (payload) acceptTitleAlertCount(payload.matching_total, scope, request);
  } catch (_) {
    if (state.overviewAlertQuery !== path) return;
    state.overviewAlertGroups = { error: true };
  }
  if (state.overview) renderOverview();
}

/** Load exact retained evidence attribution only after a user asks for it. */
async function loadOverviewEvidenceCounts() {
  if (state.overviewEvidenceLoading) return;
  state.overviewEvidenceLoading = true;
  renderOverview();
  try {
    const scope = state.networkOnly && state.networkFilterSupported ? "?network=current" : "";
    const payload = await api(
      "overviewEvidence", `/api/overview/evidence-counts${scope}`,
    );
    if (!payload) return;
    state.overviewEvidence = payload;
    applyOverviewEvidence(state.overview);
    renderOverview();
    toast(`Loaded exact evidence counts from ${payload.source}.`);
  } finally {
    state.overviewEvidenceLoading = false;
    renderOverview();
  }
}

/** Load and render run metadata in its dedicated tab. */
async function loadMetadata() {
  if (state.overview) {
    renderMetadata(state.metadata?.items || {}, state.overview);
  }
  const [metadata, overview] = await Promise.all([
    state.metadata || api("metadata", "/api/metadata"),
    api("metadataOverview", `/api/overview${state.networkOnly && state.networkFilterSupported ? "?network=current" : ""}`),
  ]);
  if (!metadata) return;
  state.metadata = metadata;
  if (overview) {
    applyOverviewEvidence(overview);
    state.overview = overview;
    renderOverview();
  }
  renderMetadata(metadata.items || {}, overview || state.overview);
}

/** Load and render parsed runtime messages in their dedicated tab. */
async function loadLogs() {
  const sort = state.localSorts["logs-table"];
  const params = new URLSearchParams({ sort: sort.key, order: sort.order,
    scope: byId("logs-history-source").value });
  const payload = await api("logs", `/api/logs?${params}`);
  if (!payload) return;
  state.logs = payload;
  renderLogs(payload);
}

function listPath(name) {
  const page = state.pages[name];
  const params = rangeQuery(name);
  params.set("limit", "100");
  params.set("sort", page.sort);
  params.set("order", page.order);
  if (state.hideExcluded && ["alerts", "evidence", "hosts"].includes(name)) {
    params.set("hide_excluded", "1");
  }
  if (page.cursors[page.index]) params.set("cursor", page.cursors[page.index]);
  const search = byId(`${name}-search`).value.trim();
  if (search) params.set("search", search);
  if (name === "alerts") {
    if (state.alertsWorkspace.grouping === "host") params.set("group", "host");
    else params.set("summary", "1");
    params.set("details", "false");
    params.set("review", byId("alerts-review").value);
    if (state.alertsWorkspace.severity && state.alertsWorkspace.severity !== "info_or_more") {
      params.set("threat", state.alertsWorkspace.severity);
    }
  } else if (name === "evidence") {
    params.set("review", byId("evidence-review").value);
    const mode = byId("evidence-view").value;
    if (mode !== "individual") {
      params.set("group", mode === "grouped" ? "host_type" : mode);
      params.set("compact", "1");
    }
    const level = byId("evidence-threat").value;
    const association = byId("evidence-link").value;
    if (level) params.set("threat", level);
    if (association) params.set("association", association);
    if (byId("evidence-scored-only").checked) params.set("scored_only", "1");
    if (state.evidenceWorkspace.typeFilter) params.set("type", state.evidenceWorkspace.typeFilter);
  } else {
    const scope = byId("hosts-scope").value;
    const level = byId("hosts-threat").value;
    if (scope) params.set("scope", scope);
    if (level) params.set("threat", level);
    if (byId("hosts-alerts-only").checked) params.set("alerts_only", "1");
    if (byId("hosts-review").value) params.set("review", byId("hosts-review").value);
  }
  return `/api/${name}?${params}`;
}

function applyPage(name, payload) {
  const page = state.pages[name];
  page.items = payload.items;
  page.total = payload.total;
  page.next = payload.next_cursor;
  byId(`${name}-count`).textContent = `${payload.page_size} shown · ${compact(payload.total)} match`;
  applySortIndicators(name);
}

function applySortIndicators(name) {
  const page = state.pages[name];
  document.querySelectorAll(`#${name}-table th[data-sort]`).forEach((header) => {
    const active = header.dataset.sort === page.sort;
    header.classList.toggle("sorted", active);
    header.dataset.order = active ? page.order : "";
    header.setAttribute("aria-sort", active
      ? (page.order === "asc" ? "ascending" : "descending")
      : "none");
  });
}

function bindTableSort(name, loader) {
  document.querySelectorAll(`#${name}-table th[data-sort]`).forEach((header) => {
    header.tabIndex = 0;
    const changeSort = () => {
      const page = state.pages[name];
      const key = header.dataset.sort;
      if (page.sort === key) page.order = page.order === "desc" ? "asc" : "desc";
      else {
        page.sort = key;
        page.order = ["host", "type", "module", "label", "id", "ip", "scope", "hostname", "mac"]
          .includes(key) ? "asc" : "desc";
      }
      resetPage(name);
      applySortIndicators(name);
      loader().catch(() => {});
    };
    header.addEventListener("click", changeSort);
    header.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        changeSort();
      }
    });
  });
  applySortIndicators(name);
}

/**
 * Rebuild a table header when its display mode changes.
 *
 * @param {string} name Table state and element prefix.
 * @param {string} layout Stable name for the selected layout.
 * @param {Array<Array<string|null>>} headers Label and optional sort key pairs.
 * @param {Function} loader Function used after a sort change.
 */
function configureTable(name, layout, headers, loader) {
  const table = byId(`${name}-table`);
  if (table.dataset.layout === layout) return;
  table.dataset.layout = layout;
  const row = table.querySelector("thead tr");
  row.replaceChildren();
  headers.forEach(([label, sortKey]) => {
    const header = text("th", label);
    if (sortKey) header.dataset.sort = sortKey;
    row.append(header);
  });
  bindTableSort(name, loader);
}

/** Make the Alerts tab fill the window height that is left under the tab bar. */
function updateAlertViewportHeight() {
  const bottom = document.querySelector(".tabs").getBoundingClientRect().bottom;
  byId("alerts").style.setProperty("--alerts-panel-height", `${Math.max(380, window.innerHeight - bottom)}px`);
}

/** Set the Alerts panes back to their default widths. */
function resetAlertPaneWidths() {
  ["--alerts-host-width", "--alerts-list-width", "--alerts-detail-width"]
    .forEach((name) => byId("alerts-workspace").style.removeProperty(name));
}

/** Show the first `count` panes of the Alerts tab (hosts, alerts, alert details, evidence) and hide the rest. */
function setAlertPaneCount(count) {
  const workspace = byId("alerts-workspace");
  const individual = state.alertsWorkspace.grouping === "individual";
  if (workspace.dataset.panes !== String(count)
      || workspace.classList.contains("individual") !== individual) resetAlertPaneWidths();
  workspace.classList.toggle("individual", individual);
  workspace.dataset.panes = String(count);
  byId("alerts-host-divider").hidden = false;
  byId("alerts-empty-pane").hidden = count !== 1;
  byId("alerts-list-pane").hidden = individual || count < 2;
  byId("alerts-detail-divider").hidden = individual || count < 3;
  byId("alerts-detail-pane").hidden = individual ? count < 2 : count < 3;
  const evidenceVisible = individual ? count >= 3 : count >= 4;
  byId("alerts-evidence-divider").hidden = !evidenceVisible;
  byId("alerts-evidence-pane").hidden = !evidenceVisible;
}

/** Draw the severity filter buttons of the Alerts tab. Each one means "this level or higher". */
function renderAlertSeverityFilters() {
  const page = state.pages.alerts;
  const selected = state.alertsWorkspace.severity;
  const container = byId("alerts-severity-filters");
  container.replaceChildren();
  [["", "All"], ...["critical", "high", "medium", "low", "info"]
    .map((level) => [`${level}_or_more`, `${level[0].toUpperCase() + level.slice(1)}+`])]
    .forEach(([level, label]) => {
      const button = text("button", `${label}${selected === level ? ` ${compact(page.total)}` : ""}`, "alerts-filter");
      button.type = "button";
      button.dataset.level = level;
      button.classList.toggle("active", selected === level);
      button.setAttribute("aria-pressed", String(selected === level));
      button.addEventListener("click", () => {
        if (selected === level) return;
        state.alertsWorkspace.severity = level;
        if (state.alertsWorkspace.host) closeAlertHostPane();
        resetPage("alerts");
        byId("alerts-host-list").replaceChildren(text("p", "Loading alert hosts…", "empty-state"));
        renderAlertSeverityFilters();
        loadAlerts().catch(() => {});
      });
      container.append(button);
    });
}

/** Count how many evidence of each type an alert has, most common type first. */
function countAlertEvidenceTypes(record) {
  if (Array.isArray(record.evidence_types)) return record.evidence_types;
  const counts = new Map();
  (record.evidence || []).forEach((item) => {
    const type = item.evidence_type || "UNKNOWN";
    counts.set(type, (counts.get(type) || 0) + 1);
  });
  return [...counts].map(([type, count]) => ({ type, count }))
    .sort((left, right) => right.count - left.count || left.type.localeCompare(right.type));
}

/** Convert an evidence type like "ARP_SCAN" to a readable name like "ARP scan".
 * @param {string} type Evidence type as slips saves it, or a name that is already readable.
 * @returns {string} Sentence case name. Acronyms like ARP, DNS and SMB stay in capitals.
 */
function formatEvidenceTypeName(type) {
  const key = String(type || "").trim().replace(/\s+/g, "_").toUpperCase();
  const names = {
    CONNECTION_TO_PRIVATE_IP: "Private IP connection",
    UNKNOWN_PORT: "Unknown port",
    VERTICAL_PORT_SCAN: "Vertical port scan",
    HORIZONTAL_PORT_SCAN: "Horizontal port scan",
    HTTP_TRAFFIC: "HTTP traffic",
    SMB_SCAN: "SMB scan", SMB_SHARE_SWEEP: "SMB share sweep",
    SMB_SHARE_PATH_MISMATCH: "Repeated mismatched SMB share paths",
    SMB_SHARE_IP_MISMATCH: "SMB share IP mismatch",
    PERIODIC_PACKETS: "Periodic packets within a connection",
    SUSPICIOUS_PACKET_HEARTBEAT: "Suspicious application heartbeat",
    SMB_SUSPECTED_PROPAGATION: "Suspected SMB propagation",
    SMB_EXTERNAL_CONNECTION: "External SMB communication",
    SMB_LARGE_CONNECTION: "Large SMB connection", SMB_LARGE_FILE: "Large file accessed over SMB",
    SMB_SUSPICIOUS_UPLOAD: "Suspicious SMB upload",
    SMB_REMOTE_EXECUTION: "SMB executable write followed by remote service request",
    SMB_PASSWORD_GUESSING: "SMB authentication failures", // pragma: allowlist secret
    SMB_PASSWORD_SPRAYING: "Possible SMB password spraying", // pragma: allowlist secret
    SMB_RAPID_FILE_CHANGES: "Rapid SMB file changes",
    SMB_RANSOMWARE_BEHAVIOR: "Possible ransomware activity over SMB",
    HTTP_IP_HOST: "HTTP Host header is an IP address",
    HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE: "Binary HTTP POST without Content-Type",
    HTTP_BINARY_RESPONSE_AS_HTML: "Binary HTTP response declared as HTML",
    ARP_SCAN: "ARP scan",
    TLS_PROVIDER_IMPERSONATION: "Suspected TLS provider impersonation",
    INCOMPATIBLE_CN: "TLS provider mismatch",
    P2P_REPORT: "P2P report",
  };
  const name = MACHINE_LEARNING_EVIDENCE[key]?.name || names[key] || String(type || "Unknown Detection").replaceAll("_", " ");
  let isFirstWord = true;
  return name.replace(/\b[a-z][a-z0-9]*\b/gi, (word) => {
    const upper = word.toUpperCase();
    const capitalize = isFirstWord;
    isFirstWord = false;
    if (/^(?:ARP|ARPA|ASN|C2|CN|DGA|DHCP|DNS|FTP|GPS|GRE|HTTP|HTTPS|ICMP|IP|JA3|JA3S|JA4|JARM|MAC|MIME|MITM|ML|NXDOMAINS|P2P|POST|SMB|SMTP|SSH|SSL|TCP|TI|TLS|UDP|URI|URL)$/.test(upper)) return upper;
    return capitalize ? word[0].toUpperCase() + word.slice(1).toLowerCase() : word.toLowerCase();
  }).replace(/\bcontent-type\b/gi, "Content-Type");
}

/** Build the one-line text of the evidence types in an alert, like "ARP Scan (3) · Unknown Port (1)". */
function summarizeAlertEvidenceTypes(record) {
  const types = countAlertEvidenceTypes(record);
  if (!types.length) return record.summary || (record.evidence_type ? formatEvidenceTypeName(record.evidence_type) : record.label || "Alert");
  const leading = types.slice(0, 3).map(({ type, count }) =>
    `${formatEvidenceTypeName(type)} (${compact(count)})`).join(" · ");
  return types.length > 3 ? `${leading} · +${types.length - 3} more types` : leading;
}

/** Builds the "Includes P2P" badge of an alert that has evidence reported by other peers.
 * Connections and pings with peers are not evidence, so they don't add the badge.
 * @param {object} alertRecord Alert summary or detail with its evidence.
 * @returns {HTMLElement|null} The badge, or null when no peer evidence is linked.
 */
function createAlertPeerBadge(alertRecord) {
  const peerEvidenceTypes = new Set(["P2P_REPORT", "MALICIOUS_IP_FROM_P2P_NETWORK"]);
  const linkedEvidenceTypes = countAlertEvidenceTypes(alertRecord);
  const hasPeerEvidence = linkedEvidenceTypes.some(({type}) => peerEvidenceTypes.has(type))
    || (alertRecord.evidence || []).some(isPeerReport)
    || String(alertRecord.modules || "").split(",").includes("p2p_trust");
  if (!hasPeerEvidence) return null;
  const badge = text("small", "Includes P2P", "info-pill p2p-origin");
  badge.title = "This alert includes evidence reported by another Slips.";
  return badge;
}

/** Draw the first pane of the Alerts tab: the hosts with alerts, or the alerts themselves when they are not grouped. */
function renderAlertHostList() {
  const container = byId("alerts-host-list");
  const scrollTop = container.scrollTop;
  const selected = state.alertsWorkspace.host?.ip_alerted;
  const level = state.alertsWorkspace.severity;
  const rows = state.pages.alerts.items || [];
  container.replaceChildren();
  if (!rows.length) {
    const label = byId("alerts-range").selectedOptions[0]?.textContent || "this range";
    const searched = byId("alerts-search").value.trim();
    const noun = state.alertsWorkspace.grouping === "host" ? "host groups" : "alerts";
    container.append(text("p", searched || level
      ? `No ${noun} match these filters.`
      : `No alerts in ${label}.`, "empty-state"));
    if (state.alertsWorkspace.fullTotal && byId("alerts-range").value !== "all") {
      const showHistory = text("button", "Show full run alerts", "secondary alerts-show-history");
      showHistory.type = "button";
      showHistory.addEventListener("click", () => {
        byId("alerts-range").value = "all";
        byId("alerts-range").dispatchEvent(new Event("change"));
      });
      container.append(showHistory);
    }
    return;
  }
  if (state.alertsWorkspace.grouping === "individual") {
    rows.forEach((record) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "alerts-alert-row";
      row.dataset.alertId = record.alert_id;
      row.classList.toggle("selected", record.alert_id === state.alertsWorkspace.alert?.alert_id);
      const top = document.createElement("div");
      top.className = "alerts-alert-row-top";
      const score = text("span", numeric(record.alert_score).toFixed(2), `alerts-row-score threat-${record.threat_level}`);
      score.title = `Score: ${numeric(record.alert_score).toFixed(2)}`;
      top.append(buildDeviceIdentityNode(record, "ip_alerted"), score);
      const peerBadge = createAlertPeerBadge(record);
      if (peerBadge) top.append(peerBadge);
      const summary = summarizeAlertEvidenceTypes(record);
      row.title = summary;
      row.append(top,
        text("span", summary, "alerts-alert-row-title"),
        text("span", [buildTimeElement(record.alert_time, formatTime), ` · ${compact(record.evidence_count)} evidence · ${(record.review_status || "active").replaceAll("_", " ")}`], "alerts-alert-row-meta"));
      row.addEventListener("click", () => selectAlertDetailPane(record).catch(() => {}));
      container.append(row);
    });
    container.scrollTop = scrollTop;
    return;
  }
  rows.forEach((host) => {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "alerts-host-row";
    row.classList.toggle("selected", (host.device_id || host.ip_alerted)
      === (state.alertsWorkspace.host?.device_id || selected));
    const score = text("span", host.alert_score == null ? "—" : numeric(host.alert_score).toFixed(2),
      `alerts-host-score alerts-row-score threat-${host.threat_level || "info"}`);
    score.title = `Score: ${host.alert_score == null ? "unavailable" : numeric(host.alert_score).toFixed(2)}`;
    row.append(
      buildDeviceIdentityNode(host, "ip_alerted"),
      score,
      text("span", [`${compact(host.alert_count)} ${host.alert_count === 1 ? "alert" : "alerts"} · `, buildTimeElement(host.alert_time, formatAge)], "alerts-host-meta"),
    );
    row.title = `${host.alert_count} alerts · ${host.evidence_count} evidence links`;
    row.addEventListener("click", () => selectAlertHostPane(host));
    container.append(row);
  });
  container.scrollTop = scrollTop;
}

/** Open a host in the middle pane and load its alerts. */
function selectAlertHostPane(host) {
  const workspace = state.alertsWorkspace;
  const changed = (workspace.host?.device_id || workspace.host?.ip_alerted)
    !== (host.device_id || host.ip_alerted);
  if (changed && state.evidenceDetail.inAlertPane) closeEvidenceDetail(false, true);
  workspace.host = host;
  if (changed) {
    workspace.alert = null;
    workspace.items = [];
    workspace.next = null;
    workspace.detailGeneration += 1;
    byId("alerts-detail").replaceChildren();
    byId("alerts-list").scrollTop = 0;
  }
  setAlertPaneCount(workspace.alert ? state.evidenceDetail.inAlertPane ? 4 : 3 : 2);
  renderAlertHostList();
  renderAlertSelectedHost();
  if (changed || !workspace.items.length) loadAlertHostAlerts(true).catch(() => {});
}

/** Close the open host and go back to the hosts list. */
function closeAlertHostPane() {
  const workspace = state.alertsWorkspace;
  if (state.evidenceDetail.inAlertPane) closeEvidenceDetail(false, true);
  workspace.host = null;
  workspace.alert = null;
  workspace.items = [];
  workspace.next = null;
  workspace.listGeneration += 1;
  workspace.detailGeneration += 1;
  setAlertPaneCount(1);
  renderAlertHostList();
}

/** Draw the heading of the open host above its list of alerts. */
function renderAlertSelectedHost() {
  const host = state.alertsWorkspace.host;
  const container = byId("alerts-selected-host");
  container.replaceChildren();
  if (!host) return;
  const close = text("button", "×", "alerts-pane-close");
  close.type = "button";
  close.title = "Close this host";
  close.setAttribute("aria-label", "Close host alerts pane");
  close.addEventListener("click", closeAlertHostPane);
  container.append(close, text("h3", host.device_id ? "Alerts for this device" : "Alerts for this host", "alerts-selected-title"),
    text("strong", host.ip_alerted));
  container.append(buildDeviceIdentityNode(host, "ip_alerted"));
  const meta = document.createElement("div");
  meta.className = "alerts-selected-meta";
  meta.append(threat(host.threat_level), text("span", `${compact(host.alert_count)} alerts`),
    text("span", `${compact(host.evidence_count)} evidence`));
  container.append(meta);
}

/** Load one page (50 alerts) of the alerts of the open host. */
async function loadAlertHostAlerts(reset = true, quiet = false) {
  const workspace = state.alertsWorkspace;
  const host = workspace.host?.ip_alerted;
  if (!host) return;
  const generation = ++workspace.listGeneration;
  const params = rangeQuery("alerts");
  if (state.deviceView && workspace.host?.device_id) params.set("device_id", workspace.host.device_id);
  else params.set("profile", host);
  params.set("limit", "50");
  params.set("sort", workspace.itemSort);
  params.set("order", workspace.itemOrder);
  params.set("details", "false");
  params.set("summary", "1");
  params.set("review", byId("alerts-review").value);
  if (workspace.severity && workspace.severity !== "info_or_more") {
    params.set("threat", workspace.severity);
  }
  if (state.hideExcluded) params.set("hide_excluded", "1");
  if (!reset && workspace.next) params.set("cursor", workspace.next);
  if (reset && !quiet) {
    workspace.items = [];
    workspace.next = null;
    byId("alerts-list").replaceChildren(text("p", "Loading alerts…", "empty-state"));
  }
  const payload = await api("alertPaneList", `/api/alerts?${params}`);
  if (!payload || generation !== workspace.listGeneration || workspace.host?.ip_alerted !== host) return;
  workspace.items = reset ? payload.items : [...workspace.items, ...payload.items];
  workspace.next = payload.next_cursor;
  workspace.total = payload.total;
  workspace.listLoadedAt = Date.now();
  workspace.listSignature = buildAlertRangeSignature();
  renderAlertTimeline();
}

/** Draw the alerts of the open host in the middle pane, with a button to load the next page. */
function renderAlertTimeline() {
  const workspace = state.alertsWorkspace;
  const container = byId("alerts-list");
  const scrollTop = container.scrollTop;
  container.replaceChildren();
  if (!workspace.items.length) {
    container.append(text("p", "No alerts in this range for this host.", "empty-state"));
  }
  workspace.items.forEach((record) => {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "alerts-alert-row";
    row.dataset.alertId = record.alert_id;
    row.classList.toggle("selected", record.alert_id === workspace.alert?.alert_id);
    const top = document.createElement("div");
    top.className = "alerts-alert-row-top";
    top.append(text("span", buildTimeElement(record.alert_time, formatTime)),
      text("span", numeric(record.alert_score).toFixed(2), `threat-${record.threat_level}`));
    const peerBadge = createAlertPeerBadge(record);
    if (peerBadge) top.append(peerBadge);
    const title = summarizeAlertEvidenceTypes(record);
    row.title = title;
    row.append(top, text("span", title, "alerts-alert-row-title"),
      text("span", `${compact(record.evidence_count)} evidence · ${(record.review_status || "active").replaceAll("_", " ")}`, "alerts-alert-row-meta"));
    row.addEventListener("click", () => selectAlertDetailPane(record).catch(() => {}));
    container.append(row);
  });
  container.scrollTop = scrollTop;
  const more = byId("alerts-list-more");
  more.replaceChildren();
  if (workspace.next) {
    const button = text("button", `Load more · ${compact(workspace.items.length)} of ${compact(workspace.total)}`, "secondary");
    button.type = "button";
    button.addEventListener("click", () => loadAlertHostAlerts(false).catch(() => {}));
    more.append(button);
  }
}

/** Close the open alert and put the focus back on its row in the list. */
function closeAlertDetailPane() {
  const workspace = state.alertsWorkspace;
  if (state.evidenceDetail.inAlertPane) closeEvidenceDetail(false, true);
  const alertId = workspace.alert?.alert_id;
  workspace.alert = null;
  workspace.detailGeneration += 1;
  setAlertPaneCount(workspace.grouping === "individual" ? 1 : workspace.host ? 2 : 1);
  byId("alerts-detail").replaceChildren();
  let selectedRow = null;
  document.querySelectorAll("#alerts-list .alerts-alert-row, #alerts-host-list .alerts-alert-row").forEach((row) => {
    if (row.dataset.alertId === alertId) selectedRow = row;
    row.classList.remove("selected");
  });
  selectedRow?.focus({ preventScroll: true });
}

/** Draw one alert and its evidence in the right pane. */
function renderAlertDetailPane(record) {
  const container = byId("alerts-detail");
  container.replaceChildren();
  const firstEvidence = record.evidence?.[0] || {};
  const header = document.createElement("div");
  header.className = "alerts-detail-head";
  const context = document.createElement("div");
  context.append(threat(record.threat_level),
    text("small", ["alert · ", buildTimeElement(record.alert_time), ` · ${record.label || "unclassified"}`]));
  const peerBadge = createAlertPeerBadge(record);
  if (peerBadge) context.append(peerBadge);
  const actions = document.createElement("div");
  actions.className = "alerts-detail-actions";
  const back = text("button", "← Back to alerts", "secondary");
  back.type = "button";
  back.addEventListener("click", closeAlertDetailPane);
  const reviewEditor = buildReviewEditor("alert", record);
  const editor = buildWhitelistEditor("alert-pane", firstEvidence.profile_ip
    ? firstEvidence : { profile_ip: record.ip_alerted });
  const panelClosers = [];
  const close = text("button", "×", "secondary");
  close.type = "button";
  close.title = "Close alert details";
  close.setAttribute("aria-label", "Close alert details pane");
  close.addEventListener("click", closeAlertDetailPane);
  actions.append(back, buildReviewToggle(reviewEditor, panelClosers),
    buildPanelToggle("Whitelist", "whitelist", editor, panelClosers), close);
  header.append(context, actions);
  const types = countAlertEvidenceTypes(record);
  const count = numeric(record.evidence_count || record.evidence?.length);
  const title = types.length > 1
    ? `${compact(count)} evidence records across ${types.length} detection types`
    : types.length === 1
      ? `${formatEvidenceTypeName(types[0].type)} · ${compact(count)} evidence record${count === 1 ? "" : "s"}`
      : "Alert details";
  container.append(header, text("h3", title));
  if (types.length) {
    const composition = document.createElement("div");
    composition.className = "alerts-type-summary";
    types.forEach(({ type, count: typeCount }) => composition.append(
      text("span", `${formatEvidenceTypeName(type)} · ${compact(typeCount)}`)));
    container.append(composition);
  }
  if (types.length <= 1 && firstEvidence.description) {
    container.append(text("p", firstEvidence.description, "alerts-detail-summary"));
  }
  container.append(investigationStats([
    ["Score", slipsScore(record), "danger"],
    ["Network", buildNetworkLabel(record)],
    ["Evidence", compact(record.evidence_count)],
  ]));
  container.append(reviewEditor, editor, investigationHeading("Related evidence", "Select evidence to inspect its triggering flows"));
  const evidence = document.createElement("div");
  evidence.className = "investigation-list";
  (record.evidence || []).forEach((item) => evidence.append(buildEvidenceCard(item, record.evidence, true)));
  if (!record.evidence?.length) evidence.append(text("p", "No related evidence is available.", "muted"));
  container.append(evidence, investigationHeading("Identifiers"),
    text("p", record.alert_id, "mono"), rawBlock(record, "alert"));
}

/** Show an automatic alert explanation when the module completes it.
 * @param {string} alertId Alert identifier.
 * @returns {Promise<void>} Completes after the summary lookup.
 */
async function showAlertExplanation(alertId) {
  const settings = await api("alertSummarySettings", "/api/explanations/status",
    false, false, 10000);
  if (!settings?.explain_alerts || state.alertsWorkspace.alert?.alert_id !== alertId) return;
  const card = document.createElement("section");
  card.className = "surface ai-explanation";
  const message = text("p", "Waiting for the alert summary…", "muted");
  const refresh = text("button", "Refresh summary", "secondary");
  refresh.type = "button";
  card.append(text("h3", "AI alert summary"), message, refresh);
  byId("alerts-detail").querySelector(".alerts-type-summary")?.after(card);
  if (!card.isConnected) byId("alerts-detail").querySelector("h3")?.after(card);
  const deadline = Date.now() + 300000;
  /** Check the saved summary while the selected alert remains visible. */
  const check = async () => {
    if (!card.isConnected || state.alertsWorkspace.alert?.alert_id !== alertId) return;
    const payload = await api("alertSummary", `/api/alert-summary/${encodeURIComponent(alertId)}`,
      false, false, 10000);
    if (!payload || !card.isConnected) return;
    if (payload.available) {
      message.classList.remove("muted");
      message.textContent = payload.text;
      refresh.hidden = true;
    } else if (payload.error) {
      message.textContent = `Summary unavailable: ${payload.error}`;
    } else if (Date.now() < deadline) {
      window.setTimeout(check, 10000);
    } else {
      message.textContent = "No summary was completed for this alert. You can refresh later.";
    }
  };
  refresh.addEventListener("click", check);
  check().catch(() => {});
}

const explanationMemory = new Map();

/** Identify an explanation within the active Slips run.
 * @param {string} kind Evidence or group.
 * @param {Object} request Selected evidence or group query.
 * @returns {string} Stable browser-session cache key.
 */
function explanationCacheKey(kind, request) {
  return JSON.stringify([state.runIdentity, kind, request]);
}

/** Create an analyst-triggered explanation card for one evidence or group.
 * @param {string} kind Evidence or group.
 * @param {Function} requestData Returns the current request body.
 * @returns {HTMLElement} An explanation card with its own request status.
 */
function explanationCard(kind, requestData) {
  const request = requestData();
  const cacheKey = explanationCacheKey(kind, request);
  const card = document.createElement("section");
  card.className = "surface ai-explanation";
  card.dataset.explanationKey = cacheKey;
  const heading = text("h3", kind === "group" ? "Explain this group" : "Explain this evidence");
  const button = text("button", "Explain", "secondary");
  button.type = "button";
  const message = text("p", "Generated only when requested. The explanation describes observed behavior and detection reasons.", "muted");
  card.append(heading, button, message);
  let generation = 0;
  /** Display a completed explanation and retain a bounded browser copy.
   * @param {Object} result Completed explanation response.
   */
  function showReady(result) {
    message.classList.remove("muted");
    message.textContent = result.text || "The model returned an empty explanation.";
    button.textContent = "Show explanation";
    if (result.text) {
      explanationMemory.delete(cacheKey);
      explanationMemory.set(cacheKey, result.text);
      if (explanationMemory.size > 100) explanationMemory.delete(explanationMemory.keys().next().value);
    }
  }
  /** Read a saved result, or generate one only after an explicit click.
   * @param {boolean} cacheOnly Whether this is a read-only restore.
   * @returns {Promise<void>} Completes after the result or cache miss.
   */
  async function loadExplanation(cacheOnly) {
    const currentGeneration = ++generation;
    if (!cacheOnly) {
      button.disabled = true;
      message.textContent = "Preparing explanation…";
    }
    try {
      if (!cacheOnly) {
        const options = await fetch("/api/explanations/status", { cache: "no-store" }).then((response) => response.json());
        if (!options.enabled) throw new Error("Alert summaries are disabled in the run configuration.");
        if (!options.ready) throw new Error("The LLM backend is not ready.");
      }
      const response = await fetch("/api/explanations", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, ...request, cache_only: cacheOnly }),
      });
      const started = await response.json();
      if (!response.ok) throw new Error(started.detail || started.error || "Could not start explanation");
      let result = started;
      const deadline = Date.now() + 600000;
      if (result.status === "expired") return;
      while (card.isConnected && result.status === "pending" && Date.now() < deadline) {
        if (currentGeneration !== generation) return;
        message.textContent = "Generating explanation…";
        await new Promise((resolve) => window.setTimeout(resolve, 2500));
        if (!card.isConnected) return;
        const poll = await fetch(`/api/explanations/${started.id}`, { cache: "no-store" });
        result = await poll.json();
        if (!poll.ok) throw new Error(result.detail || "Could not read explanation");
      }
      if (!card.isConnected || currentGeneration !== generation) return;
      if (result.status === "ready") {
        showReady(result);
      } else if (!cacheOnly) {
        throw new Error(result.error || "The explanation did not complete. Try again.");
      }
    } catch (error) {
      if (!cacheOnly && card.isConnected && currentGeneration === generation) message.textContent = error.message;
    } finally {
      if (currentGeneration === generation) button.disabled = false;
    }
  }
  button.addEventListener("click", () => { void loadExplanation(false); });
  const remembered = explanationMemory.get(cacheKey);
  if (remembered) showReady({ text: remembered });
  else void loadExplanation(true);
  return card;
}

/** Open one alert in the right pane and load its evidence. */
async function selectAlertDetailPane(record) {
  const workspace = state.alertsWorkspace;
  if (workspace.alert?.alert_id !== record.alert_id && state.evidenceDetail.inAlertPane) {
    closeEvidenceDetail(false, true);
  }
  workspace.alert = record;
  const generation = ++workspace.detailGeneration;
  setAlertPaneCount(workspace.grouping === "individual"
    ? state.evidenceDetail.inAlertPane ? 3 : 2
    : state.evidenceDetail.inAlertPane ? 4 : 3);
  document.querySelectorAll("#alerts-list .alerts-alert-row, #alerts-host-list .alerts-alert-row").forEach((row) => {
    row.classList.toggle("selected", row.dataset.alertId === record.alert_id);
  });
  const back = text("button", "← Back to alerts", "secondary");
  back.type = "button";
  back.addEventListener("click", closeAlertDetailPane);
  byId("alerts-detail").replaceChildren(back,
    text("p", "Loading alert evidence…", "empty-state"));
  const params = new URLSearchParams({ range: "all", review: "all", limit: "1", search: record.alert_id });
  const payload = await api("alertPaneDetail", `/api/alerts?${params}`);
  if (!payload || generation !== workspace.detailGeneration
      || workspace.alert?.alert_id !== record.alert_id) return;
  const detailed = payload.items.find((item) => item.alert_id === record.alert_id);
  if (!detailed) {
    byId("alerts-detail").replaceChildren(back,
      text("p", "This alert is no longer available.", "empty-state"));
    return;
  }
  workspace.alert = { ...detailed, summary: record.summary,
    evidence_types: record.evidence_types };
  renderAlertDetailPane(workspace.alert);
  showAlertExplanation(record.alert_id).catch(() => {});
}

/** Set the width of the Alerts pane on the left of the divider that is being dragged. */
function resizeAlertPane(kind, desiredWidth, initialWidths = null) {
  const workspace = byId("alerts-workspace");
  const total = workspace.getBoundingClientRect().width;
  const host = document.querySelector(".alerts-host-pane").getBoundingClientRect().width;
  const middle = byId("alerts-list-pane").getBoundingClientRect().width;
  const detail = byId("alerts-detail-pane").getBoundingClientRect().width;
  const panes = Number(workspace.dataset.panes);
  const individual = workspace.classList.contains("individual");
  if (kind === "host") {
    const remaining = individual
      ? panes === 3 ? detail + 420 + 16 : 320 + 8
      : panes === 4 ? middle + detail + 420 + 24
        : panes === 3 ? middle + 320 + 16 : 240 + 8;
    const width = Math.max(panes === 4 ? 210 : 240,
      Math.min(desiredWidth, total - remaining));
    workspace.style.setProperty("--alerts-host-width", `${Math.round(width)}px`);
  } else if (kind === "detail" && !individual && panes >= 3) {
    const remaining = panes === 4 ? detail + 420 + 24 : 320 + 16;
    const width = Math.max(panes === 4 ? 210 : 240,
      Math.min(desiredWidth, total - host - remaining));
    workspace.style.setProperty("--alerts-list-width", `${Math.round(width)}px`);
  } else if (kind === "evidence" && (panes === 4 || individual && panes === 3)) {
    const initial = initialWidths || { host, middle, detail };
    const widths = individual
      ? [initial.host, initial.detail]
      : [initial.host, initial.middle, initial.detail];
    const beforeEvidence = widths.reduce((sum, width) => sum + width, 0);
    const target = Math.max(widths.length * 44,
      Math.min(beforeEvidence - initial.detail + desiredWidth,
        total - 420 - (widths.length + 1) * 8));
    let reduction = beforeEvidence - target;
    if (reduction > 0) {
      for (let index = widths.length - 1; index >= 0; index -= 1) {
        const amount = Math.min(Math.max(widths[index] - 44, 0), reduction);
        widths[index] -= amount;
        reduction -= amount;
      }
    } else {
      widths[widths.length - 1] -= reduction;
    }
    workspace.style.setProperty("--alerts-host-width", `${Math.round(widths[0])}px`);
    if (!individual) workspace.style.setProperty("--alerts-list-width", `${Math.round(widths[1])}px`);
    workspace.style.setProperty("--alerts-detail-width", `${Math.round(widths.at(-1))}px`);
  }
}

/** Let the user resize the Alerts panes by dragging the dividers or with the keyboard. */
function initAlertPaneResize() {
  [["alerts-host-divider", "host", ".alerts-host-pane"],
    ["alerts-detail-divider", "detail", "#alerts-list-pane"],
    ["alerts-evidence-divider", "evidence", "#alerts-detail-pane"]]
    .forEach(([id, kind, paneSelector]) => {
      const divider = byId(id);
      divider.addEventListener("pointerdown", (event) => {
        if (divider.hidden) return;
        event.preventDefault();
        const startX = event.clientX;
        const startWidth = document.querySelector(paneSelector).getBoundingClientRect().width;
        const initialWidths = kind === "evidence" ? {
          host: document.querySelector(".alerts-host-pane").getBoundingClientRect().width,
          middle: byId("alerts-list-pane").getBoundingClientRect().width,
          detail: byId("alerts-detail-pane").getBoundingClientRect().width,
        } : null;
        divider.setPointerCapture(event.pointerId);
        document.body.classList.add("alerts-resizing");
        /** Resize the pane while the mouse moves. */
        const move = (next) => resizeAlertPane(kind, startWidth + next.clientX - startX, initialWidths);
        /** Stop resizing when the mouse button is released. */
        const finish = () => {
          divider.removeEventListener("pointermove", move);
          divider.removeEventListener("pointerup", finish);
          divider.removeEventListener("pointercancel", finish);
          document.body.classList.remove("alerts-resizing");
        };
        divider.addEventListener("pointermove", move);
        divider.addEventListener("pointerup", finish);
        divider.addEventListener("pointercancel", finish);
      });
      divider.addEventListener("keydown", (event) => {
        if (divider.hidden || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
        event.preventDefault();
        const width = document.querySelector(paneSelector).getBoundingClientRect().width;
        resizeAlertPane(kind, width + (event.key === "ArrowRight" ? 24 : -24));
      });
    });
  window.addEventListener("resize", updateAlertViewportHeight);
}

/** Reload the Alerts tab and keep the open host and alert open. */
async function loadAlerts() {
  const scope = buildTitleAlertScope();const request = ++state.titleAlertRequest;
  const payload = await api("alerts", listPath("alerts"));
  if (!payload) return;
  acceptTitleAlertCount(payload.matching_total ?? payload.total, scope, request);
  const workspace = state.alertsWorkspace;
  workspace.fullTotal = byId("alerts-review").value === "open"
    ? payload.open_total || 0 : payload.full_total || 0;
  applyPage("alerts", payload);
  byId("alerts-count").textContent = compact(payload.total);
  renderAlertSeverityFilters();
  syncFilterPopups();
  renderAlertHostList();
  pager("alerts", "alerts-pager", loadAlerts);
  if (workspace.host && workspace.grouping === "host") {
    const current = payload.items.find((item) =>
      (item.device_id || item.ip_alerted) === (workspace.host.device_id || workspace.host.ip_alerted));
    if (current) {
      workspace.host = current;
      renderAlertSelectedHost();
    }
    const signature = buildAlertRangeSignature();
    if (workspace.listSignature !== signature || Date.now() - workspace.listLoadedAt > 15000) {
      loadAlertHostAlerts(true, true).catch(() => {});
    }
  }
}

/** Make the Evidence tab fill the window height that is left under the tab bar. */
function updateEvidenceViewportHeight() {
  const bottom = document.querySelector(".tabs").getBoundingClientRect().bottom;
  byId("evidence").style.setProperty("--evidence-panel-height", `${Math.max(380, window.innerHeight - bottom)}px`);
}

/** Hide the middle pane of the Evidence tab when the evidence is not grouped. */
function updateEvidencePaneLayout() {
  const workspace = byId("evidence-workspace");
  const individual = byId("evidence-view").value === "individual";
  const hasDetail = workspace.classList.contains("has-detail");
  workspace.classList.toggle("individual", individual);
  byId("evidence-right").hidden = individual;
  byId("evidence-group-divider").hidden = individual && !hasDetail;
  byId("evidence-group-divider").setAttribute("aria-label", individual
    ? "Resize evidence table and details" : "Resize evidence table and records");
  byId("evidence-detail-divider").hidden = individual || !hasDetail;
}

/** Set the width of the evidence table or the middle pane, and leave enough room for the details pane.
 * @param {string} kind Which pane is on the left of the dragged divider.
 * @param {number} desiredWidth Wanted width of that pane in pixels.
 */
function resizeEvidencePane(kind, desiredWidth) {
  if (kind === "host") {
    const listWidth = document.querySelector(".host-center-column").getBoundingClientRect().width;
    const detailWidth = byId("host-evidence-pane").getBoundingClientRect().width;
    byId("host-workspace").style.setProperty("--host-evidence-list-width",
      `${Math.round(Math.max(240, Math.min(desiredWidth, listWidth + detailWidth - 320)))}px`);
    return;
  }
  const workspace = byId("evidence-workspace");
  const width = workspace.getBoundingClientRect().width;
  const hasDetail = workspace.classList.contains("has-detail");
  const left = workspace.querySelector(".evidence-left").getBoundingClientRect().width;
  if (workspace.classList.contains("individual")) {
    if (hasDetail) workspace.style.setProperty("--evidence-individual-list-width",
      `${Math.round(Math.max(240, Math.min(desiredWidth, width - 320 - 8)))}px`);
  } else if (kind === "group") {
    const records = byId("evidence-right").getBoundingClientRect().width;
    const remaining = hasDetail ? records + 320 + 16 : 240 + 8;
    workspace.style.setProperty(hasDetail ? "--evidence-detail-group-width" : "--evidence-left-width", `${Math.round(Math.max(240, Math.min(desiredWidth, width - remaining)))}px`);
  } else if (hasDetail) {
    workspace.style.setProperty("--evidence-detail-record-width", `${Math.round(Math.max(280, Math.min(desiredWidth, width - left - 320 - 16)))}px`);
  }
}

/** Let the user resize the Evidence panes by dragging the dividers or with the keyboard. */
function initEvidencePaneResize() {
  [["evidence-group-divider", "group", ".evidence-left"],
    ["evidence-detail-divider", "records", "#evidence-right"],
    ["host-evidence-divider", "host", ".host-center-column"]]
    .forEach(([id, kind, selector]) => {
      const divider = byId(id);
      divider.addEventListener("pointerdown", (event) => {
        if (divider.hidden) return;
        event.preventDefault();
        const startX = event.clientX;
        const startWidth = document.querySelector(selector).getBoundingClientRect().width;
        divider.setPointerCapture(event.pointerId);
        /** Resize the pane while the mouse moves. */
        const move = (next) => resizeEvidencePane(kind, startWidth + next.clientX - startX);
        /** Stop resizing when the mouse button is released. */
        const finish = () => {
          divider.removeEventListener("pointermove", move);
          divider.removeEventListener("pointerup", finish);
          divider.removeEventListener("pointercancel", finish);
        };
        divider.addEventListener("pointermove", move);
        divider.addEventListener("pointerup", finish);
        divider.addEventListener("pointercancel", finish);
      });
      divider.addEventListener("keydown", (event) => {
        if (divider.hidden || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
        event.preventDefault();
        const current = document.querySelector(selector).getBoundingClientRect().width;
        resizeEvidencePane(kind, current + (event.key === "ArrowRight" ? 24 : -24));
      });
    });
}

/** Close the open evidence group. Used when the filters change. */
function clearEvidenceSelection() {
  if (state.evidenceDetail.record && state.evidenceDetail.inPane) closeEvidenceDetail(false, true);
  const workspace = state.evidenceWorkspace;
  workspace.group = null;
  workspace.record = null;
  workspace.records = [];
  workspace.next = null;
  workspace.generation += 1;
  highlightEvidenceSelection();
  renderEvidenceEmptyState();
}

/** Highlight the table row of the open group or evidence. */
function highlightEvidenceSelection() {
  const mode = byId("evidence-view").value;
  document.querySelectorAll("#evidence-table tbody tr").forEach((row, index) => {
    const item = state.pages.evidence.items[index];
    row.classList.toggle("selected", Boolean(item && (mode === "individual"
      ? item.id === state.evidenceWorkspace.record?.id
      : item.id === state.evidenceWorkspace.group?.id)));
  });
}

/** Draw the "Group by" buttons of the Evidence tab. */
function renderEvidenceGroupControls() {
  updateEvidencePaneLayout();
  const mode = byId("evidence-view").value;
  const container = byId("evidence-group-controls");
  container.replaceChildren();
  [["grouped", state.deviceView ? "Device + type" : "Host + type"],
    ["type", "Type"], ["host", state.deviceView ? "Device" : "Host"],
    ["individual", "None"]]
    .forEach(([value, label]) => {
      const button = text("button", label, "evidence-group-button");
      button.type = "button";
      button.classList.toggle("active", value === mode);
      button.setAttribute("aria-pressed", String(value === mode));
      button.addEventListener("click", () => {
        if (mode === value) return;
        byId("evidence-view").value = value;
        clearEvidenceSelection();
        renderEvidenceGroupControls();
        byId("evidence-view").dispatchEvent(new Event("change"));
      });
      container.append(button);
    });
}

/** Draw one page of the Evidence table.
 * @param {object} payload API response with one page of evidence groups or of single evidence.
 */
function renderEvidenceTable(payload) {
  const mode = byId("evidence-view").value;
  const threshold = (payload.items || []).map((row) => Number(row.alert_threshold))
    .find((value) => Number.isFinite(value) && value > 0);
  // a column heading names the column and nothing else. the alert threshold is the same for every row,
  // so it is written once under the table, and in the hover text of the heading and of each score.
  state.evidenceWorkspace.thresholdNote = threshold
    ? `Slips raises an alert at a score of ${new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 }).format(threshold)}` : "";
  configureTable("evidence", mode, [
    ["Latest", "time"], ["Host", "host"], ["Type · module", "type"],
    ["Threat", "threat"], ["Score", "score"],
    [mode === "individual" ? "Flows" : "Records", mode === "individual" ? "flows" : "evidence"],
    ["Alerts", "alert"],
  ], loadEvidence);
  renderTable("evidence-table", payload.items, [
    (row) => buildTimeElement(row.timestamp, formatEvidenceTime),
    (row) => row.profile_ip ? buildDeviceIdentityNode(row, "profile_ip") : "All hosts",
    (row) => {
      const cell = document.createElement("span");
      cell.append(buildEvidenceTypeCell(row));
      if (row.module) cell.append(text("small", ` ${row.module}`, "muted"));
      if (mode === "individual" && row.review_status
          && !["unreviewed", "false_positive", "true_positive"].includes(row.review_status)) {
        cell.append(text("small", ` · ${row.review_status.replaceAll("_", " ")}`, "review-state"));
      }
      if (mode === "individual") cell.append(buildEvidenceQuickActions(row));
      return cell;
    },
    (row) => threat(row.threat_level),
    (row) => slipsScore(row),
    (row) => compact(mode === "individual" ? row.flow_count : row.evidence_count),
    (row) => compact(mode === "individual" ? row.alert_ids?.length : row.alert_count),
  ], (row) => {
    if (mode === "individual") selectEvidenceRecord(row).catch(() => {});
    else selectEvidenceGroup(row);
  });
  document.querySelectorAll("#evidence-table tbody tr").forEach((row, index) => {
    const record = payload.items[index];
    if (!record) return;
    row.addEventListener("keydown", (event) => {
      if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
      event.preventDefault();
      const rows = [...row.parentElement.querySelectorAll('tr[data-clickable="true"]')];
      rows[Math.max(0, Math.min(rows.length - 1,
        index + (event.key === "ArrowDown" ? 1 : -1)))]?.focus();
    });
  });
  highlightEvidenceSelection();
}

/** Format the timestamp of an evidence as a local time without the date.
 * @param {number} timestamp Evidence time in seconds.
 * @returns {string} Local time, or the time relative to the start of the capture when the date is not known.
 */
function formatEvidenceTime(timestamp) {
  const value = numeric(timestamp);
  return value >= 946684800 ? formatClockOrDay(value) : formatTime(value);
}

/** Draw what the right side of the Evidence tab shows before a group is opened. */
function renderEvidenceEmptyState() {
  updateEvidencePaneLayout();
  const right = byId("evidence-right");
  right.replaceChildren();
  const payload = state.pages.evidence;
  const mode = byId("evidence-view").value;
  if (mode === "individual") return;
  const prompt = document.createElement("div");
  prompt.className = "evidence-right-panel";
  prompt.append(text("h3", mode === "individual" ? "Select a record to inspect it" : "Select a group to see its records"),
    text("p", "Use ↑↓ and Enter in the table. Selecting a record opens its full details and triggering flows. The summary below covers the groups loaded on this page."));
  right.append(prompt);
  if (!payload.items.length) return;
  const typeCounts = new Map();
  const hostScores = new Map();
  payload.items.forEach((item) => {
    if (item.evidence_type) typeCounts.set(item.evidence_type,
      (typeCounts.get(item.evidence_type) || 0) + numeric(item.evidence_count));
    if (item.profile_ip && !item.whitelisted) {
      const previous = hostScores.get(item.profile_ip);
      if (!previous || numeric(item.alert_score) > numeric(previous.alert_score)) {
        hostScores.set(item.profile_ip, item);
      }
    }
  });
  if (typeCounts.size) {
    const panel = document.createElement("div");
    panel.className = "evidence-right-panel";
    panel.append(text("h3", "By type"));
    const bars = document.createElement("div");
    bars.className = "evidence-bars";
    const allTypes = [...typeCounts].sort((a, b) => b[1] - a[1]);
    const sorted = allTypes.slice(0, 7);
    if (allTypes.length > 7) {
      sorted.push([`Other (${allTypes.length - 7} types)`,
        allTypes.slice(7).reduce((sum, [, count]) => sum + count, 0)]);
    }
    const max = sorted[0]?.[1] || 1;
    sorted.forEach(([type, count]) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "evidence-bar-row";
      const track = text("span", "", "evidence-bar-track");
      const fill = document.createElement("span");
      fill.style.width = `${Math.max(1, 100 * count / max)}%`;
      track.append(fill);
      row.append(text("span", formatEvidenceTypeName(type), "evidence-bar-label"), track,
        text("span", compact(count), "evidence-bar-count"));
      if (typeCounts.has(type)) row.addEventListener("click", () => {
        state.evidenceWorkspace.typeFilter = type;
        clearEvidenceSelection();
        resetPage("evidence");
        loadEvidence().catch(() => {});
      });
      bars.append(row);
    });
    panel.append(bars);
    right.append(panel);
  }
  if (hostScores.size) {
    const panel = document.createElement("div");
    panel.className = "evidence-right-panel";
    panel.append(text("h3", "Hosts closest to the alert threshold"));
    const bars = document.createElement("div");
    bars.className = "evidence-bars";
    [...hostScores.values()].sort((a, b) => numeric(b.alert_score) - numeric(a.alert_score))
      .slice(0, 5).forEach((host) => {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "evidence-bar-row";
        const track = text("span", "", "evidence-bar-track evidence-score-track");
        const fill = document.createElement("span");
        fill.style.width = `${Math.min(100, numeric(host.alert_score) * 10)}%`;
        fill.style.background = numeric(host.alert_score) >= 5 ? "#f36575" : "#e6b543";
        track.append(fill);
        row.append(text("span", host.profile_ip, "evidence-bar-label"), track,
          text("span", numeric(host.alert_score).toFixed(2), "evidence-bar-count"));
        row.addEventListener("click", () => {
          byId("evidence-search").value = host.profile_ip;
          clearEvidenceSelection();
          resetPage("evidence");
          loadEvidence().catch(() => {});
        });
        bars.append(row);
      });
    panel.append(bars, text("p", "The marker is the alert threshold: 5.0 on a scale to 10."));
    right.append(panel);
  }
}

/** Open an evidence group and load the first page of its evidence.
 * @param {object} group One row of the grouped evidence API response.
 */
function selectEvidenceGroup(group) {
  const workspace = state.evidenceWorkspace;
  if (workspace.group?.id === group.id) return;
  if (state.evidenceDetail.record && state.evidenceDetail.inPane) closeEvidenceDetail(false, true);
  workspace.group = group;
  workspace.record = null;
  workspace.records = [];
  workspace.next = null;
  workspace.total = 0;
  workspace.recordType = null;
  workspace.recordTypes = [];
  workspace.recordTypesSignature = "";
  workspace.recordTypesNext = null;
  workspace.recordTypesTotal = 0;workspace.recordTypesMatching = 0;workspace.recordTypesLoadedAt = 0;
  workspace.recordsLoaded = false;
  byId("evidence-right").replaceChildren();
  highlightEvidenceSelection();
  renderEvidenceGroup();
  loadEvidenceGroupRecords(true).catch(() => {});
}

/** Build the query parameters used to load the evidence of the open group.
 * @returns {URLSearchParams} The time range, the group, and the other filters that are on.
 */
function buildEvidenceGroupQuery() {
  const workspace = state.evidenceWorkspace;
  const params = rangeQuery("evidence");
  params.set("include_full_total", "0");
  if (state.deviceView && workspace.group?.device_id) params.set("device_id", workspace.group.device_id);
  else if (workspace.group?.profile_ip) params.set("profile", workspace.group.profile_ip);
  if (workspace.group?.evidence_type || workspace.typeFilter) {
    params.set("type", workspace.group?.evidence_type || workspace.typeFilter);
  }
  params.set("limit", "50");
  params.set("sort", workspace.recordSort);
  params.set("order", workspace.recordOrder);
  if (workspace.recordSearch) params.set("record_search", workspace.recordSearch);
  if (workspace.recordOrigin) params.set("origin", workspace.recordOrigin);
  if (workspace.recordThreat) params.set("record_threat", workspace.recordThreat);
  if (workspace.recordGrouping === "type" && workspace.recordType) params.set("record_type", workspace.recordType);
  const level = byId("evidence-threat").value;
  const association = byId("evidence-link").value;
  const search = byId("evidence-search").value.trim();
  if (level) params.set("threat", level);
  params.set("review", byId("evidence-review").value);
  if (association) params.set("association", association);
  if (search) params.set("search", search);
  if (state.hideExcluded) params.set("hide_excluded", "1");
  if (byId("evidence-scored-only").checked) params.set("scored_only", "1");
  return params;
}

/** Load how many evidence of each type the open group has.
 * @param {boolean} reset - True to replace the loaded types, false to add their next page.
 * @returns {Promise<boolean>} True if the loaded counts belong to the open group.
 */
async function loadEvidenceRecordTypes(reset = true) {
  const workspace = state.evidenceWorkspace;
  const groupId = workspace.group?.id;
  if (!groupId) return false;
  const params = buildEvidenceGroupQuery();
  params.delete("record_type");
  params.set("record_group", "type");
  params.set("sort", "type"); params.set("order", "asc"); params.set("limit", "100");
  const signature = params.toString();
  if (signature !== workspace.recordTypesSignature) reset = true;
  if (reset && signature === workspace.recordTypesSignature
      && Date.now() - workspace.recordTypesLoadedAt < 15000) return true;
  if (!reset && workspace.recordTypesNext) params.set("cursor", workspace.recordTypesNext);
  const payload = await api("evidenceRecordTypes", `/api/evidence?${params}`);
  const current = buildEvidenceGroupQuery();current.delete("record_type");
  current.set("record_group", "type");current.set("sort", "type");current.set("order", "asc");current.set("limit", "100");
  if (!payload || workspace.group?.id !== groupId || workspace.recordGrouping !== "type"
      || current.toString() !== signature) return false;
  workspace.recordTypes = reset ? payload.items : [...workspace.recordTypes, ...payload.items];
  workspace.recordTypesNext = payload.next_cursor;
  workspace.recordTypesTotal = payload.total;
  workspace.recordTypesMatching = payload.matching_total;
  workspace.recordTypesSignature = signature;
  workspace.recordTypesLoadedAt = Date.now();
  if (workspace.recordType === null || (workspace.recordType
      && !workspace.recordTypes.some((item) => item.evidence_type === workspace.recordType))) {
    workspace.recordType = workspace.recordTypes[0]?.evidence_type || "";
  }
  return true;
}

/** Load one page of the evidence of the open group.
 * @param {boolean} reset True to replace the loaded evidence, false to add the next page.
 * @returns {Promise<void>} Resolves when the page is drawn.
 */
async function loadEvidenceGroupRecords(reset = true) {
  const workspace = state.evidenceWorkspace;
  if (!workspace.group) return;
  if (workspace.listSignature !== buildEvidenceGroupQuery().toString()) reset = true;
  const groupId = workspace.group.id;
  const generation = ++workspace.generation;
  if (workspace.recordGrouping === "type") {
    if (!await loadEvidenceRecordTypes(true) || generation !== workspace.generation) return;
    if (!workspace.recordType) {
      workspace.records = [];workspace.next = null;workspace.total = 0;workspace.recordsLoaded = true;
      workspace.listLoadedAt = Date.now();workspace.listSignature = buildEvidenceGroupQuery().toString();
      renderEvidenceGroup();return;
    }
  }
  const params = buildEvidenceGroupQuery();
  const signature = params.toString();
  if (!reset && workspace.next) params.set("cursor", workspace.next);
  const payload = await api("evidenceGroupPane", `/api/evidence?${params}`);
  if (!payload || generation !== workspace.generation || workspace.group?.id !== groupId
      || signature !== buildEvidenceGroupQuery().toString()) return;
  workspace.records = reset ? payload.items : [...workspace.records, ...payload.items];
  workspace.next = payload.next_cursor;
  workspace.total = payload.total;
  workspace.recordsLoaded = true;
  workspace.listLoadedAt = Date.now();
  workspace.listSignature = signature;
  if (workspace.record) {
    workspace.record = workspace.records.find((item) => item.id === workspace.record.id)
      || (state.evidenceDetail.inPane && state.evidenceDetail.record?.id === workspace.record.id
        ? state.evidenceDetail.record : null);
  }
  renderEvidenceGroup();
}

/** Get the peer that reported a P2P evidence.
 * Old evidence has no peer info, so we read the peer from the description text.
 * @param {object} record One P2P evidence.
 * @returns {string} The peer's IP and short ID, or "Peer not recorded".
 */
function getEvidenceReporter(record) {
  const peer = record.peer_report;
  if (peer?.peer_id) return formatP2PPeerLabel(peer.peer_id, peer.peer_ip);
  const description = String(record.description || "");
  const received = description.match(/Received from P2P peer (.+?): reputation report/i);
  if (received) return received[1];
  const legacy = description.match(/attacking another peer:\s*(.+?)\. confidence:/i);
  return legacy ? legacy[1] : "Peer not recorded";
}

/** Put the loaded evidence of the same group next to each other, so that each group can get a heading row.
 * Inside a group the evidence keeps the order it was loaded in.
 * @param {object[]} records The loaded evidence.
 * @param {string} grouping The "group by" choice: "threat", "module" or "handling".
 * @returns {object[]} A new list ordered by group name, the given list is not changed.
 */
function sortEvidenceRecordsByGroup(records, grouping) {
  return records
    .map((record, loadedIndex) => ({ record, loadedIndex }))
    .sort((left, right) =>
      getHostActivityGroupValue("evidence", left.record, grouping)
        .localeCompare(getHostActivityGroupValue("evidence", right.record, grouping))
      || left.loadedIndex - right.loadedIndex)
    .map(({ record }) => record);
}

/** Add a heading row above each group of the evidence table, with the name of the group and how many of its evidence are loaded.
 * @param {HTMLTableElement} table The evidence table, already filled with one row per evidence.
 * @param {object[]} sortedRecords The evidence in the order of the table rows, see sortEvidenceRecordsByGroup().
 * @param {string} grouping The "group by" choice: "threat", "module" or "handling".
 * @param {number} columnCount Number of columns of the table, the heading spans all of them.
 */
function addEvidenceRecordGroupRows(table, sortedRecords, grouping, columnCount) {
  const recordRows = [...table.querySelectorAll("tbody tr[data-clickable]")];
  const groupNames = sortedRecords.map((record) => getHostActivityGroupValue("evidence", record, grouping));
  const loadedPerGroup = new Map();
  groupNames.forEach((groupName) => {
    loadedPerGroup.set(groupName, (loadedPerGroup.get(groupName) || 0) + 1);
  });
  let previousGroupName = null;
  groupNames.forEach((groupName, index) => {
    if (groupName === previousGroupName) return;
    previousGroupName = groupName;
    const headingRow = document.createElement("tr");
    headingRow.className = "evidence-record-group-row";
    const headingCell = text("th", `${groupName} · ${compact(loadedPerGroup.get(groupName))} loaded`);
    headingCell.colSpan = columnCount;
    headingCell.scope = "rowgroup";
    headingRow.append(headingCell);
    recordRows[index].before(headingRow);
  });
}

/** Draw the evidence of the open group in the middle pane. */
function renderEvidenceGroup() {
  updateEvidencePaneLayout();
  const workspace = state.evidenceWorkspace;
  const group = workspace.group;
  const individual = byId("evidence-view").value === "individual";
  if (individual) {
    byId("evidence-right").replaceChildren();
    return;
  }
  if (!group && !individual) return renderEvidenceEmptyState();
  const records = individual ? state.pages.evidence.items : workspace.records;
  const total = individual ? state.pages.evidence.total : workspace.total;
  const loaded = individual || workspace.recordsLoaded;
  // the server makes the "type" groups, the other choices only group the evidence that is already loaded.
  let loadedRecordsGrouping = "";
  let displayedRecords = records;
  if (["threat", "module", "handling"].includes(workspace.recordGrouping)) {
    loadedRecordsGrouping = workspace.recordGrouping;
    displayedRecords = sortEvidenceRecordsByGroup(records, loadedRecordsGrouping);
  }
  let filtersNote = "Filters and sorting cover this group";
  if (individual) filtersNote = "Current page · use the filters above";
  else if (loadedRecordsGrouping) filtersNote = "Groups cover loaded records · filters and sorting cover this group";
  const right = byId("evidence-right");
  const priorExplanation = right.querySelector(".ai-explanation");
  const listScroll = right.querySelector(".evidence-record-list")?.scrollTop || 0;
  const tableScroll = right.querySelector(".evidence-record-table-scroll");
  const tablePosition = [tableScroll?.scrollLeft || 0, tableScroll?.scrollTop || 0];
  const typeScroll = right.querySelector(".evidence-record-type-sections")?.scrollTop || 0;
  const focused = right.contains(document.activeElement) ? document.activeElement : null;
  const focusId = focused?.id;
  const selection = focused?.type === "search" ? [focused.selectionStart, focused.selectionEnd] : null;
  const filterOpen = right.querySelector("#evidence-record-filter-popup")?.matches(":popover-open");
  right.replaceChildren();
  if (group) {
    const summary = document.createElement("div");
    summary.className = "evidence-right-panel evidence-group-summary";
    const head = document.createElement("div");
    head.className = "evidence-right-head";
    const label = document.createElement("div");
    label.append(buildEvidenceTypeCell(group),
      text("small", [`${group.module || "Module unknown"} · ${compact(group.evidence_count)} records · `, buildTimeElement(group.timestamp)], "muted"));
    const close = text("button", "×");
    close.type = "button";
    close.title = "Close evidence group";
    close.setAttribute("aria-label", "Close evidence group");
    close.addEventListener("click", clearEvidenceSelection);
    head.append(label, close);
    summary.append(head);
    const p2pReports = isPeerReport(group) || group.module === "p2p_trust";
    const host = text("h3", "", "evidence-group-host");
    host.append(group.profile_ip ? hostLink(group.profile_ip, buildDeviceIdentityNode(group, "profile_ip")) : text("span", "All hosts"));
    summary.append(host);
    if (p2pReports) summary.append(text("p", "These detections were reported by other Slips. Select a record to see what the peer detected and who sent it. Received reports do not increase the local host score."));
    else if (workspace.records[0]?.description) summary.append(buildEvidenceDescriptionNode(workspace.records[0], "evidence-group-description", true));
    summary.append(investigationStats([
      ["Threat", threat(group.threat_level)],
      ["Local score", slipsScore(group)],
      ["Network", group.profile_ip ? buildNetworkLabel(group) : "Multiple networks"],
    ]));
    if (!state.archiveSource) {
      const params = buildEvidenceGroupQuery();
      applyNetworkSelection(params);
      const request = { query: Object.fromEntries(params) };
      const cacheKey = explanationCacheKey("group", request);
      const explanation = priorExplanation?.dataset.groupId === String(group.id)
        && priorExplanation.dataset.explanationKey === cacheKey
        ? priorExplanation : explanationCard("group", () => request);
      explanation.dataset.groupId = String(group.id);
      summary.append(explanation);
    }
    right.append(summary);
  }
  const list = document.createElement("div");
  list.className = "evidence-right-panel evidence-record-list";
  const listHead = document.createElement("div");
  listHead.className = "evidence-right-head";
  listHead.append(text("h3", workspace.recordGrouping === "type"
    ? `Records in this group · ${compact(workspace.recordTypesSignature ? workspace.recordTypesMatching : group.evidence_count)}`
    : `Records · ${compact(loaded ? total : group.evidence_count)}`),
    text("small", filtersNote, "muted"));
  list.append(listHead);
  if (!individual) list.append(buildEvidenceRecordFilters());
  let typeSections = null;
  let selectedTypeSection = null;
  if (workspace.recordGrouping === "type") {
    typeSections = document.createElement("div");
    typeSections.className = "evidence-record-type-sections";
    workspace.recordTypes.forEach((type) => {
      const section = document.createElement("section");
      section.className = "evidence-record-type-section";
      const header = text("button", "", "evidence-record-type-toggle");
      header.type = "button";
      header.dataset.evidenceType = type.evidence_type;
      const expanded = workspace.recordType === type.evidence_type;
      section.classList.toggle("expanded", expanded);
      header.setAttribute("aria-expanded", String(expanded));
      header.append(text("span", expanded ? "▾" : "▸", "muted"), buildEvidenceTypeCell(type),
        text("span", `${compact(type.evidence_count)} records`, "count-chip"));
      header.addEventListener("click", () => {
        workspace.recordType = expanded ? "" : type.evidence_type;
        if (state.evidenceDetail.inPane) closeEvidenceDetail(false, true);
        workspace.records = [];workspace.recordsLoaded = false;
        renderEvidenceGroup();
        if (workspace.recordType) {
          const sections = right.querySelector(".evidence-record-type-sections");
          const selected = sections.querySelector(".expanded");
          sections.scrollTop += selected.getBoundingClientRect().top - sections.getBoundingClientRect().top;
        }
        loadEvidenceGroupRecords(true).catch(() => {});
      });
      section.append(header);typeSections.append(section);
      if (expanded) selectedTypeSection = section;
    });
    if (!workspace.recordTypes.length) typeSections.append(text("p", loaded ? "No matching records in this group." : "Loading types in this group…", "muted"));
    list.append(text("small", `${compact(workspace.recordTypesTotal)} types · ${compact(workspace.recordTypesMatching)} matching records in this group`, "muted"), typeSections);
  }
  const tableWrap = document.createElement("div");
  tableWrap.className = "evidence-record-table-scroll";
  const table = document.createElement("table");
  table.id = "evidence-records-table";
  table.setAttribute("aria-label", individual ? "Evidence records on current page" : "Evidence records in selected group");
  const headRow = document.createElement("tr");
  [["Time", "time"], ["Type · module", "type"], ["Threat", "threat"],
    ["Host score then", "score"], ["Confidence", "confidence"], ["Flows", "flows"],
    ["Alerts", "alert"], ["Description", "description"]].forEach(([label, key]) => {
    const header = text("th", label);
    header.id = `evidence-record-sort-${key}`;
    header.dataset.sort = key;
    header.tabIndex = 0;
    const sortKey = individual ? state.pages.evidence.sort : workspace.recordSort;
    const sortOrder = individual ? state.pages.evidence.order : workspace.recordOrder;
    const active = sortKey === key;
    header.classList.toggle("sorted", active);
    header.dataset.order = active ? sortOrder : "";
    header.setAttribute("aria-sort", active ? (sortOrder === "asc" ? "ascending" : "descending") : "none");
    if (key === "score") header.title = "Saved host score when this evidence was processed, divided by the alert threshold. Missing scores are unavailable, not zero.";
    /** Sort the evidence by this column, or flip the order when it is already sorted by it. */
    const sort = () => {
      if (individual) {
        const page = state.pages.evidence;
        page.order = sortKey === key ? (sortOrder === "desc" ? "asc" : "desc")
          : (["type", "description"].includes(key) ? "asc" : "desc");
        page.sort = key;
        resetPage("evidence");
        loadEvidence().catch(() => {});
        return;
      }
      workspace.recordOrder = workspace.recordSort === key
        ? (workspace.recordOrder === "desc" ? "asc" : "desc")
        : (["type", "description"].includes(key) ? "asc" : "desc");
      workspace.recordSort = key;
      saveViewPreferences();
      loadEvidenceGroupRecords(true).catch(() => {});
    };
    header.addEventListener("click", sort);
    header.addEventListener("keydown", (event) => {
      if (!["Enter", " "].includes(event.key)) return;
      event.preventDefault();
      sort();
    });
    headRow.append(header);
  });
  const tableHead = document.createElement("thead");
  tableHead.append(headRow);
  table.append(tableHead, document.createElement("tbody"));
  tableWrap.append(table);
  if (typeSections) {
    if (selectedTypeSection) selectedTypeSection.append(tableWrap);
    else { tableWrap.hidden = true;list.append(tableWrap); }
  } else list.append(tableWrap);
  right.append(list);
  renderTable(table.id, displayedRecords, [
    (record) => { return buildTimeElement(record.timestamp, formatEvidenceTime); },
    (record) => {
      const label = document.createElement("div");
      label.append(buildEvidenceTypeCell(record), text("small", record.module || "Module unknown", "muted"));
      if (isPeerReport(record)) { const peer = text("small", getEvidenceReporter(record), "muted"); peer.title = record.peer_report?.peer_id || peer.textContent; label.append(peer); }
      if (record.review_status && !["unreviewed", "false_positive", "true_positive"].includes(record.review_status)) label.append(text("small", record.review_status.replaceAll("_", " "), "review-state"));
      label.append(buildEvidenceQuickActions(record));
      return label;
    },
    (record) => threat(record.threat_level),
    (record) => slipsScore(record),
    (record) => `${Math.round(numeric(record.confidence) * 100)}%`,
    (record) => compact(record.flow_count),
    (record) => compact(record.alert_ids?.length),
    (record) => getPeerDetections(record)[0]?.description || record.description || "Description not supplied",
  ], (record) => selectEvidenceRecord(record, displayedRecords).catch(() => {}));
  table.querySelectorAll("tbody tr[data-clickable]").forEach((row, index) => {
    row.classList.add("evidence-record-row");
    row.id = `evidence-record-${displayedRecords[index].id}`;
    row.dataset.evidenceId = displayedRecords[index].id;
    row.classList.toggle("selected", displayedRecords[index].id === workspace.record?.id);
    row.addEventListener("keydown", (event) => {
      if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
      event.preventDefault();
      const rows = [...table.querySelectorAll("tbody tr[data-clickable]")];
      rows[Math.max(0, Math.min(rows.length - 1, index + (event.key === "ArrowDown" ? 1 : -1)))]?.focus();
    });
  });
  if (loadedRecordsGrouping) {
    addEvidenceRecordGroupRows(table, displayedRecords, loadedRecordsGrouping, headRow.children.length);
  }
  if (!records.length && !loaded) table.querySelector(".empty").textContent = "Loading records…";
  if (!individual && workspace.next) {
    const actions = document.createElement("div");
    actions.className = "evidence-record-actions";
    const more = text("button", `Load more · ${compact(workspace.records.length)} of ${compact(workspace.total)}`, "secondary");
    more.type = "button";
    more.addEventListener("click", () => loadEvidenceGroupRecords(false).catch(() => {}));
    actions.append(more);
    (selectedTypeSection || list).append(actions);
  }
  if (workspace.recordGrouping === "type" && workspace.recordTypesNext) {
    const moreTypes = text("button", `Load more types · ${workspace.recordTypes.length} of ${workspace.recordTypesTotal}`, "secondary");
    moreTypes.type = "button";
    moreTypes.addEventListener("click", async () => {
      if (await loadEvidenceRecordTypes(false)) renderEvidenceGroup();
    });
    list.append(moreTypes);
  }
  if (!typeSections || selectedTypeSection) (selectedTypeSection || list).append(text("small", `${compact(records.length)} loaded · ${compact(total)} matching records`, "muted evidence-record-count"));
  list.scrollTop = listScroll;
  if (typeSections) typeSections.scrollTop = typeScroll;
  [tableWrap.scrollLeft, tableWrap.scrollTop] = tablePosition;
  if (filterOpen) {
    const popup = byId("evidence-record-filter-popup");
    popup.showPopover();positionFilterPopup(popup);
  }
  if (focusId) {
    const control = byId(focusId);
    control?.focus({ preventScroll: true });
    if (selection && control?.setSelectionRange) control.setSelectionRange(...selection);
  }
}

/** Build the choices of a threat filter: all threats, each threat level alone, and each level "or more".
 * @param {string} allThreatsLabel Label of the first choice, the one that turns the filter off.
 * @returns {Array<string[]>} Pairs of label and value, for example ["High", "high"] and ["High+", "high_or_more"].
 */
function buildThreatFilterChoices(allThreatsLabel) {
  const threatLevels = ["critical", "high", "medium", "low", "info"];
  const capitalize = (threatLevel) => threatLevel[0].toUpperCase() + threatLevel.slice(1);
  return [
    [allThreatsLabel, ""],
    ...threatLevels.map((threatLevel) => [capitalize(threatLevel), threatLevel]),
    ...threatLevels.map((threatLevel) => [`${capitalize(threatLevel)}+`, `${threatLevel}_or_more`]),
  ];
}

/** Build the search box and the local/P2P filter for the evidence inside the open group.
 * @returns {HTMLElement} The filter controls. The filters of the Evidence tab still apply on top of them.
 */
function buildEvidenceRecordFilters() {
  const workspace = state.evidenceWorkspace;
  const controls = document.createElement("div");
  controls.className = "evidence-record-filters";
  const search = document.createElement("input");
  search.id = "evidence-record-search";
  search.type = "search";
  search.placeholder = "Search all records in this group…";
  search.setAttribute("aria-label", "Search records in selected evidence group");
  search.value = workspace.recordSearch;
  let timer;
  /** Save the filters, reload the evidence of the group now and cancel the reload that waits for the user to stop typing. */
  const run = () => {
    window.clearTimeout(timer);
    saveViewPreferences();
    loadEvidenceGroupRecords(true).catch(() => {});
  };
  search.addEventListener("input", () => {
    workspace.recordSearch = search.value.trim();
    window.clearTimeout(timer);
    timer = window.setTimeout(run, 300);
  });
  search.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault(); run();
  });
  const origin = document.createElement("select");
  origin.id = "evidence-record-origin";
  origin.setAttribute("aria-label", "Evidence record source");
  [["All sources", ""], ["Detected locally", "local"], ["From P2P", "p2p"]].forEach(([label, value]) => {
    const option = text("option", label); option.value = value; origin.append(option);
  });
  origin.value = workspace.recordOrigin;
  origin.addEventListener("change", () => {
    workspace.recordOrigin = origin.value;
    run();
  });
  const level = document.createElement("select");
  level.id = "evidence-record-threat";
  level.setAttribute("aria-label", "Evidence record threat");
  buildThreatFilterChoices("All threats in group").forEach(([label, value]) => {
    const option = text("option", label); option.value = value; level.append(option);
  });
  level.value = workspace.recordThreat;
  level.addEventListener("change", () => {
    workspace.recordThreat = level.value;
    run();
  });
  const grouping = document.createElement("select");
  grouping.id = "evidence-record-grouping";
  grouping.setAttribute("aria-label", "Group records within this evidence group");
  [["None", ""], ["Type · all matching records", "type"],
    ["Threat · loaded records", "threat"], ["Module · loaded records", "module"],
    ["Score handling · loaded records", "handling"]]
    .forEach(([label, value]) => grouping.append(new Option(label, value)));
  grouping.value = workspace.recordGrouping;
  grouping.addEventListener("change", () => {
    workspace.recordGrouping = grouping.value;workspace.recordType = null;
    workspace.recordsLoaded = false;saveViewPreferences();run();
  });
  const button = text("button", "", "filter-popup-trigger secondary evidence-record-filter-trigger");
  button.id = "evidence-record-filter-button";button.type = "button";
  button.setAttribute("aria-label", "Filters for records in this evidence group");
  button.setAttribute("popovertarget", "evidence-record-filter-popup");
  button.setAttribute("aria-expanded", "false");
  button.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 5h18l-7 8v6l-4 2v-8z"/></svg>';
  button.append(text("span", "Filters for this group"));
  const active = [workspace.recordSearch, workspace.recordOrigin, workspace.recordThreat, workspace.recordGrouping].filter(Boolean).length;
  button.dataset.active = String(active > 0);
  if (active) button.append(text("span", String(active), "filter-count"));
  const popup = document.createElement("div");
  popup.id = "evidence-record-filter-popup";popup.className = "filter-popup evidence-record-filter-popup";
  popup.dataset.recordFilters = "true";popup.dataset.filterTab = "evidence-record";
  popup.setAttribute("popover", "auto");popup.setAttribute("role", "dialog");
  popup.setAttribute("aria-label", "Filters for records in this evidence group");
  const heading = text("div", "", "filter-popup-heading");
  const close = text("button", "×", "text-button");close.type = "button";
  close.setAttribute("aria-label", "Close group record filters");
  close.addEventListener("click", () => popup.hidePopover());
  heading.append(text("h3", "Records in this group"), close);
  popup.append(heading, text("p", "These controls affect only records inside the selected evidence group.", "muted"));
  const fields = text("div", "", "filter-popup-fields");
  [["Group by", grouping], ["Source", origin], ["Threat", level]].forEach(([label, control]) => {
    const field = text("label", label);
    field.append(control);
    fields.append(field);
  });
  const reset = text("button", "Reset group filters", "secondary");reset.type = "button";
  reset.id = "evidence-record-reset";
  reset.addEventListener("click", () => {
    workspace.recordSearch = "";workspace.recordOrigin = "";workspace.recordThreat = "";
    workspace.recordGrouping = "";workspace.recordType = null;saveViewPreferences();run();
  });
  popup.append(fields, reset);
  popup.addEventListener("toggle", () => {
    const open = popup.matches(":popover-open");button.setAttribute("aria-expanded", String(open));
    if (open) positionFilterPopup(popup);
  });
  controls.append(search, button, popup);
  return controls;
}

/** Open one evidence in the right pane.
 * @param {object} record The evidence to open.
 * @param {object[]|null} contextRecords The evidence of the list in the order they are shown,
 * used by the previous/next buttons. With null, openEvidence() uses the loaded evidence of the group or of the page.
 * @returns {Promise<void>} Resolves after the flows that caused the evidence are loaded.
 */
async function selectEvidenceRecord(record, contextRecords = null) {
  state.evidenceWorkspace.record = record;
  await openEvidence(record, contextRecords);
}

/** Copy the ID of an evidence to the clipboard. Also works when the page is opened over plain HTTP.
 * @param {string} identifier Evidence ID.
 * @returns {Promise<void>} Resolves after the user is told if the copy worked.
 */
async function copyEvidenceId(identifier) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(identifier);
  } else {
    const input = document.createElement("textarea");
    input.value = identifier;
    input.style.position = "fixed";
    input.style.opacity = "0";
    document.body.append(input);
    input.select();
    const copied = document.execCommand("copy");
    input.remove();
    if (!copied) throw new Error("Browser denied clipboard access");
  }
  toast("Evidence ID copied.");
}

/** Reload the Evidence table and keep the open group and evidence open if they are still there. */
async function loadEvidence() {
  renderEvidenceGroupControls();
  syncFilterPopups();
  const payload = await api("evidence", listPath("evidence"));
  if (!payload) return;
  applyPage("evidence", payload);
  const mode = byId("evidence-view").value;
  renderEvidenceTable(payload);
  const loadedRecords = mode === "individual"
    ? payload.items.length
    : payload.items.reduce((sum, item) => sum + numeric(item.evidence_count), 0);
  const recordsLabel = `${compact(payload.matching_total ?? loadedRecords)} records`;
  const activeType = byId("evidence-active-type");
  activeType.hidden = !state.evidenceWorkspace.typeFilter;
  activeType.textContent = state.evidenceWorkspace.typeFilter
    ? `${formatEvidenceTypeName(state.evidenceWorkspace.typeFilter)} ×` : "";
  byId("evidence-count").textContent = mode === "individual"
    ? `${compact(payload.total)} records`
    : recordsLabel;
  const selectedRange = byId("evidence-range");
  byId("evidence-range-badge").textContent = selectedRange.selectedOptions[0]?.textContent || "Full run";
  const evidenceSummary = byId("evidence-summary");
  evidenceSummary.textContent = `${payload.page_size} of ${compact(payload.total)} ${mode === "individual" ? "records" : "groups"}${state.evidenceWorkspace.typeFilter ? ` · ${state.evidenceWorkspace.typeFilter}` : ""}${state.evidenceWorkspace.thresholdNote ? ` · ${state.evidenceWorkspace.thresholdNote}` : ""}`;
  // the line is cut when the table is narrow, the hover text keeps it readable
  evidenceSummary.title = evidenceSummary.textContent;
  const scoreHeading = document.querySelector('#evidence-table th[data-sort="score"]');
  if (scoreHeading) {
    scoreHeading.title = `Score of the host when the evidence was seen${state.evidenceWorkspace.thresholdNote ? `. ${state.evidenceWorkspace.thresholdNote}.` : "."}`;
  }
  pager("evidence", "evidence-pager", loadEvidence);
  const workspace = state.evidenceWorkspace;
  if (workspace.group) {
    workspace.group = payload.items.find((item) => item.id === workspace.group.id) || workspace.group;
    const signature = buildEvidenceGroupQuery().toString();
    if (workspace.listSignature !== signature || Date.now() - workspace.listLoadedAt > 15000) {
      loadEvidenceGroupRecords(true).catch(() => {});
    }
  } else if (mode === "individual") renderEvidenceGroup();
  else renderEvidenceEmptyState();
}

/** Format a config value as text: on/off for booleans, a comma list for arrays, and secrets are hidden. */
function formatConfigValue(value, sensitive = false) {
  if (sensitive) return "Configured — hidden";
  if (value === true) return "on";
  if (value === false) return "off";
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.join(", ") || "none";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** Replace the "time window" and "TW" names in a config text with plain words.
 * @param {string} value Label or explanation of a config setting.
 * @returns {string} The same text saying "analysis periods" instead.
 */
function formatConfigurationText(value) {
  return String(value || "").replace(/time_window_width/g, "interval_seconds")
    .replace(/time[-_ ]?windows?/gi, "analysis periods")
    .replace(/\bTWs?\b/g, "periods");
}

/** Write a number of seconds as hours or minutes when it is a whole number of them.
 * @param {number} seconds A duration in seconds.
 * @returns {string} For example "1 hour", "30 minutes" or "45 seconds".
 */
function formatSettingDuration(seconds) {
  const units = [[3600, "hour"], [60, "minute"], [1, "second"]];
  const [size, name] = units.find(([unitSeconds]) => seconds % unitSeconds === 0);
  const amount = seconds / size;
  return `${amount} ${name}${amount === 1 ? "" : "s"}`;
}

/** Fill the strip of main settings at the top of the Configuration tab from the config this run started with.
 * Each setting is one name and one value in plain words, with nothing else under it.
 */
function renderConfigurationSummary(sections) {
  /** Get the value of a setting from its "section.key" path. */
  const setting = (path) => {
    const [sectionKey, ...keys] = path.split(".");
    return sections.find((section) => section.key === sectionKey)
      ?.settings?.find((item) => item.key === keys.join("."))?.value;
  };
  const intervalSeconds = Number(setting("parameters.time_window_width"));
  const disabled = setting("modules.disable");
  const disabledNames = Array.isArray(disabled)
    ? disabled.filter((name) => name !== "template") : [];
  const feedCheckSeconds = Number(setting("threatintelligence.TI_files_update_period"));
  const direction = setting("parameters.analysis_direction");
  let feeds = "Not set";
  if (setting("threatintelligence.ti_files")) {
    feeds = Number.isFinite(feedCheckSeconds) && feedCheckSeconds > 0
      ? `Checked every ${formatSettingDuration(feedCheckSeconds)}` : "On";
  }
  let modulesOff = "None";
  if (disabledNames.length) {
    modulesOff = disabledNames.length <= 2 ? disabledNames.join(", ") : `${disabledNames.length} modules`;
  }
  const mainSettings = [
    ["Alert threshold", formatConfigValue(setting("detection.risk_accumulated_threat_level")),
      "The score a host must reach before Slips raises an alert in a live capture."],
    ["Analysis interval", Number.isFinite(intervalSeconds) && intervalSeconds > 0
      ? formatSettingDuration(intervalSeconds) : formatConfigValue(setting("parameters.time_window_width")),
    "How long Slips adds up the evidence of a host before it starts again."],
    ["Traffic analyzed", direction === "out" ? "Outgoing only" : direction === "all" ? "Incoming and outgoing" : formatConfigValue(direction),
      "Which traffic of the local network Slips looks at."],
    ["Modules turned off", modulesOff, disabledNames.join(", ") || "Every detection module can run."],
    ["Threat intelligence feeds", feeds, "How often Slips checks its feeds for a newer copy."],
    ["Local P2P", setting("local_p2p.use_p2p") ? "On" : "Off", "Sharing detections with other Slips peers on the local network."],
  ];
  byId("configuration-summary").replaceChildren(...mainSettings.map(([label, value, explanation]) => {
    const item = document.createElement("div");
    item.className = "config-fact";
    item.title = explanation;
    item.append(text("dt", label), text("dd", value));
    return item;
  }));
}

/** Build a small horizontal bar chart: one row per value, all drawn on the same scale.
 * @param {Array<object>} rows Each row has a label, a number, the text of the number, and optionally a color and a hover text.
 * @returns {HTMLElement} The chart.
 */
function buildScoreBars(rows) {
  const chart = document.createElement("div");
  chart.className = "config-score-bars";
  const largest = Math.max(...rows.map((row) => row.amount), 0);
  rows.forEach((row) => {
    const line = document.createElement("div");
    line.className = "config-score-bar";
    if (row.hint) line.title = row.hint;
    const track = text("span", "", "bar-track");
    const fill = text("span", "", "bar-fill");
    fill.style.display = "block";
    fill.style.width = `${largest > 0 ? Math.max(0, row.amount / largest * 100) : 0}%`;
    if (row.color) fill.style.background = row.color;
    track.append(fill);
    line.append(text("span", row.label), track, text("strong", row.amountText));
    chart.append(line);
  });
  return chart;
}

/** Build the picture that explains how evidence adds up to an alert, using the config values of this run.
 * Three numbered steps with small charts come first. The exact rules and setting names are folded under them.
 * @param {Array<object>} sections Config sections of this run.
 * @returns {HTMLElement} The explanation.
 */
function buildDetectionScoreExplanation(sections) {
  /** Get the value of one setting of a section. */
  const setting = (section, key) => sections.find((item) => item.key === section)
    ?.settings?.find((item) => item.key === key)?.value;
  /** Get a setting as text, or "not captured" when it is missing. */
  const captured = (section, key) => {
    const value = setting(section, key);
    return value === null || value === undefined || value === "" ? "not captured" : String(value);
  };
  /** Get a setting as a number, or null when it is missing or not a number. */
  const getSavedNumber = (section, key) => {
    const value = setting(section, key);
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  };
  /** Write a number with at most 2 decimals. */
  const formatPoints = (value) => String(Number(value.toFixed(2)));
  /** Build one numbered step: a short title and what belongs to it. */
  const buildStep = (number, title, ...parts) => {
    const step = document.createElement("article");
    step.className = "config-score-step";
    const heading = text("h5", "");
    heading.append(text("span", String(number), "config-score-number"), text("span", title));
    step.append(heading, ...parts);
    return step;
  };
  const threshold = getSavedNumber("detection", "risk_accumulated_threat_level");
  const rate = getSavedNumber("detection", "evidence_detection_threshold");
  const intervalSeconds = getSavedNumber("parameters", "time_window_width");
  const note = document.createElement("section");
  note.className = "config-score-explanation";
  note.setAttribute("aria-label", "How evidence becomes an alert");
  const steps = document.createElement("div");
  steps.className = "config-score-steps";

  const threatPoints = [["Info", 0, "var(--info)"], ["Low", 0.2, "var(--low)"], ["Medium", 0.5, "var(--med)"],
    ["High", 0.8, "var(--high)"], ["Critical", 1, "var(--crit)"]];
  steps.append(buildStep(1, "Each evidence adds points",
    text("code", "points = threat level × confidence", "config-score-formula"),
    buildScoreBars(threatPoints.map(([label, amount, color]) => ({ label, amount, amountText: String(amount), color }))),
    text("p", "Example: a high threat at 80% confidence adds 0.8 × 0.8 = 0.64 points.")));

  const interval = intervalSeconds && intervalSeconds > 0 ? ` (${formatSettingDuration(intervalSeconds)})` : "";
  const notCounted = document.createElement("ul");
  ["Whitelisted evidence", "Reports received from P2P peers", "Evidence already used in an alert"]
    .forEach((exception) => notCounted.append(text("li", exception)));
  steps.append(buildStep(2, "The points of a host add up",
    text("code", "host total = sum of its points", "config-score-formula"),
    text("p", `Slips adds up the points of one host during one analysis interval${interval}. After an alert the total starts again from zero.`),
    text("p", "Not counted:"), notCounted));

  const alertStep = buildStep(3, "An alert is raised at the threshold");
  alertStep.append(text("h6", "Live capture"));
  if (threshold === null) {
    alertStep.append(text("p", "The alert threshold was not saved with this run."));
  } else {
    alertStep.append(text("code", `host total × risk weight ≥ ${threshold}`, "config-score-formula"));
    const neededTotals = [["Low risk", "low_risk_weight"], ["Medium risk", "medium_risk_weight"], ["High risk", "high_risk_weight"]]
      .map(([label, key]) => [label, getSavedNumber("detection", key)])
      .filter(([, weight]) => weight !== null && weight > 0)
      .map(([label, weight]) => ({
        label: `${label} · weight ${weight}`, amount: threshold / weight,
        amountText: formatPoints(threshold / weight),
        hint: `${threshold} / ${weight} = ${Number((threshold / weight).toFixed(6))}`,
      }));
    if (neededTotals.length) {
      const chart = buildScoreBars(neededTotals);
      chart.classList.add("config-score-example");
      alertStep.append(text("p", "Host total needed for an alert:"), chart,
        text("p", "Risk starts low and goes up after alerts, so the next alert needs fewer points."));
    }
  }
  alertStep.append(text("h6", "PCAP and log files"));
  if (rate !== null && intervalSeconds !== null && intervalSeconds > 0) {
    alertStep.append(
      text("code", `host total ≥ ${rate} × ${intervalSeconds} / 60 = ${Number((rate * intervalSeconds / 60).toFixed(6))}`, "config-score-formula config-score-example"),
      text("p", "The risk weight is not used for files."));
  } else {
    alertStep.append(text("p", "The values needed for this were not saved with this run."));
  }
  steps.append(alertStep);

  const rules = document.createElement("details");
  rules.className = "config-score-rules";
  const ruleList = document.createElement("ul");
  [
    "Evidence contribution = threat value × confidence. Threat values: info = 0, low = 0.2, medium = 0.5, high = 0.8, critical = 1. Confidence goes from 0 to 1, so 80% is 0.8.",
    "Host total (ATL) = sum of eligible evidence contributions of one host in the current analysis period, since its previous alert.",
    "After an alert, the host total resets to zero. The alert keeps the score that triggered it.",
    "Live capture: Live score (RATL) = ATL × active risk weight. Alert when RATL ≥ risk_accumulated_threat_level.",
    `Captured risk weights: low_risk_weight = ${captured("detection", "low_risk_weight")}, medium_risk_weight = ${captured("detection", "medium_risk_weight")}, high_risk_weight = ${captured("detection", "high_risk_weight")}. Captured live alert threshold: ${captured("detection", "risk_accumulated_threat_level")}.`,
    "Slips shares the highest reached risk weight across hosts, so an alert on one host can increase sensitivity for others. These risk levels are separate from evidence threat levels.",
    `PCAP and log analysis: Alert when ATL ≥ evidence_detection_threshold × interval_seconds / 60. interval_seconds is the analysis interval in seconds. Captured evidence_detection_threshold = ${captured("detection", "evidence_detection_threshold")}; interval_seconds = ${captured("parameters", "time_window_width")}.`,
    "popup_alerts only turns desktop notifications on or off. It does not change the score or the threshold.",
    "The values come from the YAML saved with the run. A value that was not saved is marked “not captured”; Slips may have used a built-in default or a command-line option.",
  ].forEach((rule) => ruleList.append(text("li", rule)));
  rules.append(text("summary", "Exact rules and setting names"), ruleList);
  note.append(text("h4", "How evidence becomes an alert"), steps, rules);
  return note;
}

/** Draw the settings of the selected config section, each with its explanation and default value. */
function renderConfiguration() {
  const payload = state.configuration;
  if (!payload) return;
  const query = byId("configuration-search").value.trim().toLowerCase();
  const container = byId("configuration-sections");
  container.replaceChildren();
  const preferred = ["detection", "parameters", "modules", "update", "output", "Debug",
    "threatintelligence", "global_p2p", "local_p2p", "alert_summary", "llm_proxy",
    "exporting_alerts", "ml_linear_model", "virustotal", "web_interface", "whitelists"];
  const sections = [...(payload.sections || [])].sort((left, right) => {
    const leftOrder = preferred.indexOf(left.key);
    const rightOrder = preferred.indexOf(right.key);
    return (leftOrder < 0 ? 100 : leftOrder) - (rightOrder < 0 ? 100 : rightOrder);
  });
  /** Get the settings of a section that match the search box and the selected filter. */
  const matches = (section) => (section.settings || []).filter((setting) => {
    if (state.configurationFilter === "changed" && !setting.changed) return false;
    if (state.configurationFilter === "secrets" && !setting.sensitive) return false;
    return !query || [section.title, section.description, setting.key, setting.label,
      setting.explanation, formatConfigValue(setting.value, setting.sensitive)].join(" ").toLowerCase().includes(query);
  });
  const visible = sections.filter((section) => matches(section).length);
  if (!visible.some((section) => section.key === state.configurationSection)) {
    state.configurationSection = visible[0]?.key || "";
  }
  const navigation = byId("configuration-navigation");
  navigation.replaceChildren(text("strong", `SECTIONS · ${sections.length}`, "config-nav-title"));
  sections.forEach((section) => {
    const count = matches(section).length;
    const button = document.createElement("button");
    button.type = "button";
    button.className = `config-nav-item${section.key === state.configurationSection ? " active" : ""}`;
    button.disabled = !count;
    button.setAttribute("aria-current", section.key === state.configurationSection ? "true" : "false");
    const label = section.key === "threatintelligence" ? "Threat intelligence"
      : section.key === "global_p2p" ? "Global P2P"
        : section.key === "local_p2p" ? "Local P2P" : section.title;
    button.append(text("span", label), text("small", String(count), section.changed_count ? "changed" : ""));
    button.addEventListener("click", () => {
      state.configurationSection = section.key;
      renderConfiguration();
    });
    navigation.append(button);
  });
  const selected = visible.find((section) => section.key === state.configurationSection);
  if (!selected) {
    container.append(text("p", "No settings match this search or filter.", "surface empty-state"));
    byId("configuration-count").textContent = "Secrets are hidden; settings absent from the snapshot may use built-in defaults.";
    return;
  }
  const settings = matches(selected);
  if (selected.key === "detection") {
    const order = ["risk_accumulated_threat_level", "evidence_detection_threshold",
      "popup_alerts", "low_risk_weight", "medium_risk_weight", "high_risk_weight"];
    settings.sort((left, right) => order.indexOf(left.key) - order.indexOf(right.key));
  }
  if (state.configurationSort.key) {
    const key = state.configurationSort.key;
    const direction = state.configurationSort.order === "asc" ? 1 : -1;
    /** Get the text of a setting in the column that the table is sorted by. */
    const getSortValue = (item) => key === "label" ? item.label
      : key === "value" ? formatConfigValue(item.value, item.sensitive)
        : key === "explanation" ? item.explanation
          : item.changed ? `was ${formatConfigValue(item.default, item.sensitive)}`
            : item.has_default ? "default" : "—";
    settings.sort((left, right) => String(getSortValue(left) ?? "").localeCompare(
      String(getSortValue(right) ?? ""), undefined, { numeric: true, sensitivity: "base" },
    ) * direction);
  }
  const panel = document.createElement("article");
  panel.className = "surface config-table-panel";
  const heading = document.createElement("div");
  heading.className = "config-table-heading";
  const label = text("h3", selected.key === "threatintelligence" ? "Threat intelligence" : selected.title);
  const title = document.createElement("div");
  title.append(label, text("span", formatConfigurationText(selected.description)));
  heading.append(title, text("small", `${settings.length} settings · ${settings.filter((item) => item.changed).length} changed`));
  const wrap = document.createElement("div");
  wrap.className = "config-table-wrap";
  const table = document.createElement("table");
  table.className = "config-table";
  const headers = document.createElement("tr");
  [["Setting", "label"], ["Value", "value"], ["What it does", "explanation"],
    ["Default", "default"]].forEach(([label, key]) => {
    const header = text("th", label);
    header.dataset.sort = key;
    header.tabIndex = 0;
    const active = state.configurationSort.key === key;
    header.classList.toggle("sorted", active);
    header.dataset.order = active ? state.configurationSort.order : "";
    header.setAttribute("aria-sort", active
      ? state.configurationSort.order === "asc" ? "ascending" : "descending" : "none");
    /** Sort the settings by this column, or flip the order when they are already sorted by it. */
    const changeSort = () => {
      state.configurationSort.order = active && state.configurationSort.order === "asc" ? "desc" : "asc";
      state.configurationSort.key = key;
      renderConfiguration();
    };
    header.addEventListener("click", changeSort);
    header.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        changeSort();
      }
    });
    headers.append(header);
  });
  const head = document.createElement("thead");
  head.append(headers);
  table.append(head);
  const body = document.createElement("tbody");
  settings.forEach((setting) => {
    const row = document.createElement("tr");
    if (setting.changed) row.className = "changed";
    const name = document.createElement("td");
    name.append(text("strong", setting.key === "time_window_width" ? "Analysis interval" : formatConfigurationText(setting.label)));
    if (!/time[_-]?window/i.test(setting.key)) name.append(text("small", `${selected.key}.${setting.key}`));
    const value = document.createElement("td");
    value.append(text("code", formatConfigValue(setting.value, setting.sensitive),
      setting.sensitive ? "config-secret" : "config-current"));
    const explanation = text("td", formatConfigurationText(setting.explanation));
    const defaultCell = document.createElement("td");
    defaultCell.append(text("span", setting.changed
      ? `was ${formatConfigValue(setting.default, setting.sensitive)}`
      : setting.has_default ? "default" : "—",
    setting.changed ? "config-was" : "config-default"));
    row.append(name, value, explanation, defaultCell);
    body.append(row);
  });
  table.append(body);
  wrap.append(table);
  panel.append(heading);
  if (selected.key === "detection") panel.append(buildDetectionScoreExplanation(payload.sections || []));
  panel.append(wrap);
  container.append(panel);
  byId("configuration-count").textContent =
    `Showing ${settings.length} of ${payload.total} captured settings · Secrets show as “configured” and are never displayed. Settings absent from the snapshot may use built-in defaults.`;
}

/** Draw the list of threat intelligence feeds, filtered by the search box. */
function renderThreatIntelligence() {
  const payload = state.threatIntelligence;
  if (!payload) return;
  byId("ti-scope").textContent = `${payload.scope || "Connected TI cache"} · Status belongs to this cache, not the selected detection-history dates. Refresh reads cached status; it does not download feeds.`;
  const names = {ips: "IPs", domains: "Domains", ip_ranges: "IP ranges", asns: "ASNs",
    ja3: "JA3 fingerprints", jarm: "JARM fingerprints", ssl_sha1: "TLS certificates",
    tor_nodes: "Tor exit IPs", allowlisted_domains: "Allowlisted domains",
    fp_hashes: "Known benign hashes", port_mappings: "Port mappings", services: "Services"};
  // slips saves "ready" once a source was read into its cache without errors, so the source is in use from then on.
  const statusNames = {ready: "In use", error: "Update failed", overdue: "In use, check is late",
    pending: "Not loaded yet", unrecorded: "Status not saved"};
  /** Say in one sentence what the status of a source means for detection. */
  const explainStatus = (row) => {
    if (row.status === "ready") return "Slips loaded this source and checks traffic against it.";
    if (row.status === "overdue") return "Slips checks traffic against the copy it loaded, but it has not looked for a newer copy for longer than the update interval.";
    if (row.status === "pending") return "Slips knows this source but has not loaded it yet, so it is not used.";
    if (row.status === "unrecorded") return "An older Slips loaded this source without saving its status. It shows here again after the next load.";
    const kept = row.loaded_at ? "Slips keeps using the copy it loaded before." : "Nothing from this source is in use.";
    return `The last update failed${row.error ? `: ${row.error}` : "."} ${kept}`;
  };
  const search = byId("ti-search").value.trim().toLowerCase();
  const status = byId("ti-status").value;
  const items = payload.items || [];
  const rows = items.filter((row) => (!status || row.status === status)
    && (!search || [row.source, row.kind, row.threat_level, row.tags, statusNames[row.status]]
      .join(" ").toLowerCase().includes(search)));
  const summary = byId("ti-summary");
  summary.replaceChildren();
  Object.entries(payload.totals || {}).forEach(([kind, count]) => {
    const card = document.createElement("article");
    card.className = "surface";
    card.append(text("small", names[kind] || kind), text("strong", compact(count)));
    summary.append(card);
  });
  byId("ti-count").textContent = payload.available
    ? `${rows.length} of ${items.length} sources · status read ${formatTime(payload.checked_at)}`
    : "Shared TI cache is unavailable.";
  byId("ti-count").title = buildTimeTooltip(payload.checked_at);
  /** Format a date, or "Not recorded" when there is none. */
  const date = (value) => value ? buildTimeElement(value) : "Not recorded";
  renderTable("ti-sources-table", sortLocalRows("ti-sources-table", rows), [
    (row) => {
      const cell = document.createElement("div");
      const label = text(row.url ? "a" : "span", row.source, "ti-source");
      if (row.url) { label.href = row.url; label.target = "_blank"; label.rel = "noopener noreferrer"; }
      cell.append(label);
      const tags = Array.isArray(row.tags) ? row.tags.join(", ") : row.tags;
      if (row.threat_level || tags) cell.append(text("small", [row.threat_level, tags].filter(Boolean).join(" · "), "muted"));
      return cell;
    },
    (row) => row.kind,
    (row) => {
      const tone = {error: "bad", ready: "ok", overdue: "warn"}[row.status] || "";
      const value = text("span", statusNames[row.status] || row.status, `status ${tone}`);
      value.title = explainStatus(row);
      return value;
    },
    (row) => {
      const value = document.createElement("div");
      value.append(text("strong", row.entries === null ? "Not recorded" : compact(row.entries)));
      if (row.counts) value.append(text("small", Object.entries(row.counts)
        .map(([kind, count]) => `${compact(count)} ${names[kind] || kind}`).join(" · "), "muted"));
      return value;
    },
    (row) => date(row.downloaded_at), (row) => date(row.loaded_at), (row) => date(row.checked_at),
    (row) => row.download_bytes === null ? "Not recorded" : formatBytes(row.download_bytes),
    (row) => row.update_period === null ? "Not recorded"
      : row.update_period <= 0 ? "Automatic updates off" : formatDuration(row.update_period),
  ]);
}

/** Load the status of the threat intelligence feeds from the server.
 * @returns {Promise<void>} Resolves after the list of feeds is drawn.
 */
async function loadThreatIntelligence() {
  const payload = await api("threat-intelligence", "/api/threat-intelligence");
  if (!payload) return;
  state.threatIntelligence = payload;
  renderThreatIntelligence();
}

/** Render compact totals for a read-only immune module view.
 * @param {string} target Summary element ID.
 * @param {Array} values Label and displayed value pairs.
 * @returns {void}
 */
function renderImmuneTotals(target, values) {
  const container = byId(target);
  container.replaceChildren();
  values.forEach(([label, value]) => {
    const card = document.createElement("article");
    card.className = "surface immune-total";
    card.append(text("small", label), text("strong", value));
    container.append(card);
  });
}

/** Load generated pattern counts, storage size, and recent records.
 * @returns {Promise<void>} Completes after rendering the Regex Generator tab.
 */
async function loadRegexGenerator() {
  const payload = await api("regex-generator", "/api/immune/regex-generator", false);
  if (!payload) return;
  byId("regex-status").textContent = payload.available
    ? `${payload.at_capacity ? "Store at its configured limit; generation pauses while the module runs. Existing patterns are retained. " : ""}Read-only pattern store; a configured persistent store may include previous runs. Rejected patterns appear only when storing rejected results is enabled.`
    : "No generated pattern store is available for this run.";
  const counts = Object.fromEntries((payload.statuses || []).map((item) => [item.status, item.count]));
  const totalStored = (payload.statuses || []).reduce((sum, item) => sum + numeric(item.count), 0);
  renderImmuneTotals("regex-summary", [
    ["Stored results", compact(totalStored)],
    ["Accepted patterns", compact(counts.accepted || 0)],
    ["Stored rejected", compact(counts.rejected || 0)],
    ["Pattern database", formatBytes(payload.store_bytes || 0)],
    ["Pattern limit", payload.limit_bytes ? formatBytes(payload.limit_bytes) : "Unlimited"],
    ["Benign corpus", formatBytes(payload.corpus_bytes || 0)],
  ]);
  const types = byId("regex-types");
  types.replaceChildren();
  (payload.types || []).forEach((item) => {
    const row = text("span", `${item.regex_type} · ${compact(item.count)}`, "immune-type-pill");
    types.append(row);
  });
  if (!payload.types?.length) types.append(text("p", "No accepted patterns stored yet.", "muted"));
  renderTable("regex-table", sortLocalRows("regex-table", payload.recent || []), [
    (item) => buildTimeElement(item.created_at),
    (item) => item.regex_type,
    (item) => text("code", item.regex, "immune-regex"),
    (item) => item.status === "rejected" && item.rejection_reason
      ? `${item.status}: ${item.rejection_reason}` : item.status,
    (item) => [item.backend_alias, item.model].filter(Boolean).join(" · ") || "—",
  ]);
}

const tCellReasonNames = {
  no_regex_match: "No regex match",
  antigen_recognized: "Recognized",
  co_stimulation_threshold_met: "Activated",
  co_stimulation_timeout: "Support timed out",
  context_timeout: "Context timed out",
  context_effector: "Effector",
  context_memory: "Memory",
  anergy_expired: "Anergy expired",
};

const tCellReasonLabels = {
  no_regex_match: "No accepted regex matched this extracted value.",
  antigen_recognized: "An accepted regex matched this extracted value; the cell is waiting for later evidence from the same IP.",
  co_stimulation_threshold_met: "Later evidence raised the co-stimulation score above this cell's threshold; it activated and is waiting for a context decision.",
  co_stimulation_timeout: "Later evidence did not raise co-stimulation above its threshold before the wait expired; the cell became anergic.",
  context_timeout: "Neither the effector nor memory gate passed before the context wait expired; the cell returned to mature.",
  context_effector: "Novelty, related PAMP count, and effector score passed the containment gate; the cell requested an effector response.",
  context_memory: "Familiarity, falling danger, related PAMP count, and memory score passed the memory gate; the cell stored memory.",
  anergy_expired: "The anergy period ended, so the antigen can be evaluated again.",
};

/** Explain how cells reach each state on hover and in the help panel.
 * @param {Object} rules Effective thresholds and windows from the backend.
 * @returns {void}
 */
function renderTCellStateHelp(rules) {
  const guide = byId("t-cell-state-guide");
  guide.replaceChildren();
  const stateMeanings = [
    [0, "Mature", "The cell began tracking a value, or returned here after a wait ended."],
    [1, "Recognized", "Evidence contained a value that matched an accepted pattern. The cell recorded the match."],
    [2, "Anergic", "The recognized cell did not get enough support before its wait expired. Slips paused it temporarily."],
    [3, "Activated", "A recognized cell received later matching evidence that raised its support score to the required level."],
    [4, "Effector", "An activated cell received later matching evidence that met the new-pattern, related-evidence, and score requirements. Slips requested containment."],
    [5, "Memory", "An activated or effector cell received later matching evidence that met the familiar-pattern, falling-danger, and score requirements. Slips stored the pattern."],
  ];
  stateMeanings.forEach(([stateNumber, name, meaning]) => {
    const stateNode = document.querySelector(`#t-cell-cycle [data-t-cell-state="${stateNumber}"]`);
    if (!stateNode) return;
    const tooltip = document.createElementNS("http://www.w3.org/2000/svg", "title");
    tooltip.textContent = `${name}: ${meaning}`;
    stateNode.querySelector("title")?.remove();
    stateNode.prepend(tooltip);
  });
  const pamp = rules?.profiles?.PAMP;
  const damp = rules?.profiles?.DAMP;
  if (!pamp || !damp) {
    guide.append(text("p", "Run thresholds are unavailable."));
    return;
  }
  const rows = [
    [0, "Mature", "Slips began tracking this value, or returned the cell here after anergy expired or a context decision timed out."],
    [1, "Recognized", "Evidence contained a value matched by an accepted pattern. Slips recorded the match for this IP; no score was needed."],
    [2, "Anergic", `After recognition, matching evidence arrived after the wait (${formatDuration(pamp.wait_seconds)} for PAMP-started; ${formatDuration(damp.wait_seconds)} for DAMP-started). Support was still below ${numeric(pamp.co_stimulation).toFixed(2)} or ${numeric(damp.co_stimulation).toFixed(2)}, so Slips paused the cell for ${formatDuration(rules.anergy_ttl_seconds)}.`],
    [3, "Activated", `Later matching evidence raised the recognized cell's support score to at least ${numeric(pamp.co_stimulation).toFixed(2)} for a PAMP-started cell or ${numeric(damp.co_stimulation).toFixed(2)} for a DAMP-started cell.`],
    [4, "Effector", `After activation, later evidence matched a new pattern absent from memory and recent matches. It had at least ${pamp.effector_related} related PAMP observations and an effector score of at least ${numeric(pamp.effector).toFixed(2)} if PAMP-started, or ${damp.effector_related} and ${numeric(damp.effector).toFixed(2)} if DAMP-started. Slips requested containment.`],
    [5, "Memory", `After activation or effector, later evidence matched a familiar pattern and danger fell to at most ${Math.round(numeric(rules.memory_trend_ratio_max) * 100)}% of the previous period. It had at least ${pamp.memory_related} related PAMP observations and a memory score of at least ${numeric(pamp.memory).toFixed(2)} if PAMP-started, or ${damp.memory_related} and ${numeric(damp.memory).toFixed(2)} if DAMP-started. Slips stored the pattern.`],
  ];
  rows.forEach(([, name, requirement]) => {
    guide.append(text("p", [text("strong", name), text("span", requirement)]));
  });
}

/** Explain the current state of one stored T Cell.
 * @param {Object} item Cell state returned by the backend.
 * @returns {HTMLElement} State label with expandable decision details.
 */
function tCellStateDetail(item) {
  const container = document.createElement("div");
  const stage = item.waiting_for === "co_stimulation" ? "Waiting for later matching evidence from this IP"
    : item.waiting_for === "context" ? "Waiting for effector or memory context"
    : item.state === 2 ? "Temporarily anergic"
    : item.state === 4 ? "Effector response requested"
    : item.state === 5 ? "Memory stored" : "Awaiting new evidence";
  container.append(text("strong", item.state_name), text("small", stage, "muted"));
  const details = document.createElement("details");
  details.className = "t-cell-detail";
  details.append(text("summary", "Details"));
  if (item.matched_regex) details.append(text("p", [text("strong", "Matched regex: "), text("code", item.matched_regex)]));
  if (item.matched_value) details.append(text("p", `Matched value: ${item.matched_value}`));
  for (const [label, value] of [["Last co-stimulation score", item.last_co_stimulation],
    ["Last effector score", item.last_effector_score], ["Last memory score", item.last_memory_score]]) {
    if (value !== null && value !== undefined) details.append(text("p", `${label}: ${numeric(value).toFixed(3)}`));
  }
  if (item.wait_deadline) details.append(text("p", ["Wait deadline: ", buildTimeElement(item.wait_deadline)]));
  if (item.anergic_until) details.append(text("p", ["Anergy expiry: ", buildTimeElement(item.anergic_until)]));
  if (item.last_evidence_id) details.append(text("p", `Last evidence ID: ${item.last_evidence_id}`));
  container.append(details);
  return container;
}

/** Explain why one T Cell changed state, including saved threshold values.
 * @param {Object} item Stored transition and score snapshot.
 * @returns {HTMLElement} Human-readable decision with expandable details.
 */
function tCellTransitionDetail(item) {
  const container = document.createElement("div");
  container.append(text("span", tCellReasonLabels[item.reason] || String(item.reason || "State changed").replaceAll("_", " ")));
  const details = document.createElement("details");
  details.className = "t-cell-detail";
  details.append(text("summary", "Why and saved scores"));
  if (item.matched_regex) details.append(text("p", [text("strong", "Accepted regex: "), text("code", item.matched_regex)]));
  if (item.matched_value) details.append(text("p", `Matched value: ${item.matched_value}`));
  if (item.priming_signal) details.append(text("p", `Cell primed by: ${item.priming_signal} evidence`));
  if (item.confidence !== null && item.confidence !== undefined) {
    details.append(text("p", `Current evidence confidence: ${numeric(item.confidence).toFixed(3)}`));
  }
  if (item.related_pamp_count !== null && item.related_pamp_count !== undefined) {
    details.append(text("p", `Recent related PAMP observations: ${item.related_pamp_count}`));
  }
  if (item.profile_danger_score !== null && item.profile_danger_score !== undefined) {
    details.append(text("p", `Recent PAMP + weighted DAMP danger: ${numeric(item.profile_danger_score).toFixed(3)}`));
  }
  if (item.value !== null && item.value !== undefined) {
    details.append(text("p", `Co-stimulation score: ${numeric(item.value).toFixed(3)}${item.threshold !== null && item.threshold !== undefined ? ` / threshold ${numeric(item.threshold).toFixed(3)}` : ""}`));
  }
  if (item.novelty_score !== null && item.novelty_score !== undefined) {
    details.append(text("p", `Regex at this decision: ${numeric(item.novelty_score) > 0 ? "novel" : "familiar"}`));
  }
  if (item.recent_related_count !== null && item.recent_related_count !== undefined) {
    const required = item.reason === "context_effector" ? item.effector_min_related_count
      : item.reason === "context_memory" ? item.memory_min_related_count : null;
    details.append(text("p", `Recent related PAMP observations: ${item.recent_related_count}${required !== null && required !== undefined ? ` / required ${required}` : ""}`));
  }
  if (item.reason === "context_timeout") {
    if (item.effector_min_related_count !== null && item.effector_min_related_count !== undefined) {
      details.append(text("p", `Effector requires at least ${item.effector_min_related_count} related PAMP observations.`));
    }
    if (item.memory_min_related_count !== null && item.memory_min_related_count !== undefined) {
      details.append(text("p", `Memory requires at least ${item.memory_min_related_count} related PAMP observations.`));
    }
  }
  for (const [label, value] of [["Recent danger pressure", item.recent_pressure],
    ["Previous danger pressure", item.previous_pressure], ["Recent / previous pressure", item.trend_ratio]]) {
    if (value !== null && value !== undefined) details.append(text("p", `${label}: ${numeric(value).toFixed(3)}`));
  }
  for (const [label, score, threshold] of [["Effector score", item.effector_score, item.effector_threshold],
    ["Memory score", item.memory_score, item.memory_threshold]]) {
    if (score !== null && score !== undefined) {
      details.append(text("p", `${label}: ${numeric(score).toFixed(3)}${threshold !== null && threshold !== undefined ? ` / threshold ${numeric(threshold).toFixed(3)}` : ""}`));
    }
  }
  if (item.evidence_id) details.append(text("p", `Triggering evidence ID: ${item.evidence_id}`));
  details.append(text("small", `Stored reason: ${item.reason || "unknown"}`));
  container.append(details);
  return container;
}

/** Load current T Cell states and recent lifecycle transitions.
 * @returns {Promise<void>} Completes after rendering the T Cell tab.
 */
async function loadTCell() {
  const payload = await api("t-cell", "/api/immune/t-cell", false);
  if (!payload) return;
  renderTCellStateHelp(payload.rules);
  byId("t-cell-status").textContent = payload.available
    ? "Read-only view of stored cells and the newest 100 state transitions. A configured persistent store may include previous runs."
    : "No T Cell store is available for this run.";
  const counts = Object.fromEntries((payload.states || []).map((item) => [item.state, item.count]));
  const waiting = Object.fromEntries((payload.waiting || []).map((item) => [item.waiting_for, item.count]));
  const signals = Object.fromEntries((payload.signals || []).map((item) => [item.evidence_signal, item.count]));
  [0, 1, 2, 3, 4, 5].forEach((stateNumber) => {
    byId(`t-cell-count-${stateNumber}`).textContent = compact(counts[stateNumber] || 0);
  });
  const total = Object.values(counts).reduce((sum, count) => sum + numeric(count), 0);
  renderImmuneTotals("t-cell-summary", [
    ["Cells tracked", compact(total)],
    ["Waiting for support", compact(waiting.co_stimulation || 0)],
    ["Waiting for context", compact(waiting.context || 0)],
    ["Anergic", compact(counts[2] || 0)],
    ["Effector / memory", `${compact(counts[4] || 0)} / ${compact(counts[5] || 0)}`],
    ["Stored PAMP / DAMP", `${compact(signals.PAMP || 0)} / ${compact(signals.DAMP || 0)}`],
    ["Store size", formatBytes(payload.store_bytes || 0)],
  ]);
  const latest = payload.transitions?.[0];
  const now = byId("t-cell-now");
  now.replaceChildren();
  if (!payload.available) {
    now.textContent = "No T Cell decisions are stored for this run.";
  } else {
    if (payload.signals?.length) {
      now.append(`Stored observations: ${compact(signals.PAMP || 0)} PAMP and ${compact(signals.DAMP || 0)} DAMP. `);
    }
    now.append(`${compact(waiting.co_stimulation || 0)} cells are waiting for co-stimulation and ${compact(waiting.context || 0)} for later context. `);
    if (latest) {
      now.append(`Latest change for ${latest.profile_ip || "a cell"}: ${tCellReasonLabels[latest.reason] || latest.reason} (`, buildTimeElement(latest.created_at), ").");
      if (latest.value !== null && latest.value !== undefined && latest.threshold !== null && latest.threshold !== undefined) {
        now.append(` Co-stimulation: ${numeric(latest.value).toFixed(3)} / threshold ${numeric(latest.threshold).toFixed(3)}.`);
      }
      if (latest.reason === "context_effector" && latest.effector_score != null && latest.effector_threshold != null) {
        now.append(` Effector score: ${numeric(latest.effector_score).toFixed(3)} / threshold ${numeric(latest.effector_threshold).toFixed(3)}.`);
      }
      if (latest.reason === "context_memory" && latest.memory_score != null && latest.memory_threshold != null) {
        now.append(` Memory score: ${numeric(latest.memory_score).toFixed(3)} / threshold ${numeric(latest.memory_threshold).toFixed(3)}.`);
      }
    } else {
      now.append("No state changes have been recorded yet.");
    }
  }
  const reasonCounts = new Map();
  (payload.transitions || []).forEach((item) => reasonCounts.set(item.reason, (reasonCounts.get(item.reason) || 0) + 1));
  const reasons = byId("t-cell-reasons");
  reasons.replaceChildren();
  [...reasonCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).forEach(([reason, count]) => {
    const pill = text("span", `${tCellReasonNames[reason] || String(reason).replaceAll("_", " ")} · ${compact(count)}`, "immune-type-pill");
    pill.title = tCellReasonLabels[reason] || reason;
    reasons.append(pill);
  });
  if (!reasonCounts.size) reasons.append(text("span", "No state changes stored yet.", "muted"));
  renderTable("t-cell-cells", sortLocalRows("t-cell-cells", payload.cells || []), [
    (item) => item.profile_ip, (item) => item.regex_type,
    (item) => text("code", item.antigen_value, "immune-antigen"),
    (item) => tCellStateDetail(item), (item) => buildTimeElement(item.updated_at),
  ]);
  const stateNames = {0: "mature", 1: "recognized", 2: "anergic",
    3: "activated", 4: "effector", 5: "memory"};
  renderTable("t-cell-transitions", sortLocalRows("t-cell-transitions", payload.transitions || []), [
    (item) => buildTimeElement(item.created_at), (item) => item.profile_ip,
    (item) => text("code", item.antigen_value, "immune-antigen"),
    (item) => `${stateNames[item.from_state] || "start"} → ${stateNames[item.to_state] || item.to_state}`,
    (item) => tCellTransitionDetail(item),
  ]);
}

/** Load the config that this run started with and draw the Configuration tab. */
async function loadConfiguration() {
  const payload = await api("configuration", "/api/configuration");
  if (!payload) return;
  state.configuration = payload;
  const status = byId("configuration-status");
  if (payload.captured) {
    // say in plain words what the page is: the settings of this run, to look at and not to change.
    const viewOnly = addIconToControl(text("span", "View only", "config-view-only"), "lock");
    viewOnly.title = "This page shows the settings and can't change them. To change a setting, edit the configuration file and start Slips again.";
    status.replaceChildren(viewOnly, text("span",
      `The ${payload.total} settings this run started with, read from ${payload.source || "run.yaml"}`));
  } else {
    status.replaceChildren(text("span", "Slips did not save the settings of this run."));
  }
  byId("configuration-source").textContent = payload.source || "Run YAML snapshot";
  byId("configuration-yaml-content").textContent = payload.redacted_yaml || "No YAML snapshot is available.";
  byId("configuration-all-count").textContent = payload.total;
  byId("configuration-changed-count").textContent = payload.changed_total || 0;
  byId("configuration-secret-count").textContent = payload.secret_total || 0;
  renderConfigurationSummary(payload.sections || []);
  renderConfiguration();
}

/** Send a whitelist change to the server, then reload the whitelist.
 * @param {object} change - The rule: its value, direction, what to ignore, and the action.
 * @returns {Promise<object>} The saved rule as the server returned it.
 */
async function saveWhitelistRule(change) {
  if ((change.dst_port || String(change.value || "").includes("->"))
      && !state.whitelists?.supports_dst_port_rules) {
    throw new Error("Restart Slips with the updated code to use destination-port rules.");
  }
  const response = await fetch("/api/whitelists", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(change),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
  await loadWhitelists();
  return payload;
}

/** Send a review decision, or a delete, of an alert or evidence to the server.
 * @param {string} entity "alert" or "evidence".
 * @param {object} change What to do: the action, the ID, the note, and the new status or how much to delete.
 * @returns {Promise<object>} The saved decision, or how many records were deleted.
 */
async function saveReviewChange(entity, change) {
  if (!state.reviewAvailable) {
    throw new Error(state.archiveSource ? "Detection archives are read-only."
      : "Restart Slips manually to enable the new review controls.");
  }
  const response = await fetch(`/api/${entity}-review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(change),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
  return payload;
}

/** Update the Ignore, FP and TP buttons of an evidence everywhere it is shown on the page.
 * @param {string} identifier - Evidence ID.
 * @param {object} result - The saved fields: ignored, or the review status and note.
 */
function syncEvidenceQuickActions(identifier, result = {}) {
  if (result.status || typeof result.ignored === "boolean") state.evidenceWorkspace.recordTypesSignature = "";
  const changes = result.status ? {review_status: result.status, review_note: result.note} : result;
  document.querySelectorAll(".evidence-quick-actions").forEach((actions) => {
    if (actions.dataset.evidenceId !== identifier) return;
    Object.assign(actions.evidenceRecord, changes);
    const record = actions.evidenceRecord;
    actions.querySelectorAll("button").forEach((button) => {
      button.disabled = !state.reviewAvailable || state.evidenceReviewPending.has(identifier);
      const ignore = button.dataset.decision === "ignore";
      const active = ignore ? Boolean(record.ignored) : record.review_status === button.dataset.decision;
      button.setAttribute("aria-pressed", String(active));
      if (ignore) {
        button.textContent = record.ignored ? "Unignore" : "Ignore";
        button.title = record.ignored ? "Show this evidence again" : "Hide this evidence without deleting it";
      }
    });
    if (record.ignored) actions.closest(".evidence-card")?.setAttribute("hidden", "");
  });
  const selected = state.evidenceDetail.record;
  if (selected?.id === identifier) Object.assign(selected, changes);
  if (result.ignored) {
    state.evidenceDetail.records = state.evidenceDetail.records.filter((item) => item.id !== identifier);
    const position = state.evidenceDetail.records.findIndex((item) => item.id === selected?.id);
    const count = document.querySelector('.evidence-navigation-count');
    if (count) count.textContent = `Record ${position + 1} of ${state.evidenceDetail.records.length}`;
    document.querySelectorAll('[data-evidence-step]').forEach((button) => {
      const index = position + Number(button.dataset.evidenceStep);
      button.disabled = position < 0 || index < 0 || index >= state.evidenceDetail.records.length;
    });
  }
  document.querySelectorAll('.review-editor[data-entity="evidence"]').forEach((editor) => {
    if (editor.dataset.recordId !== identifier || !result.status) return;
    editor.querySelector("select").value = result.status;
    editor.querySelector(".review-current").textContent = `Current: ${result.status.replaceAll("_", " ")}`;
    editor.dispatchEvent(new CustomEvent("review-status", { detail: result.status }));
  });
}

/** Build the Ignore, FP and TP buttons of one evidence.
 * @param {object} record - One evidence, not a group.
 * @returns {HTMLElement} The buttons.
 */
function buildEvidenceQuickActions(record) {
  const actions = document.createElement("div");
  actions.className = "evidence-quick-actions";
  actions.dataset.evidenceId = record.id;
  actions.evidenceRecord = record;
  actions.setAttribute("role", "group");
  actions.setAttribute("aria-label", "Quick evidence review");
  actions.addEventListener("click", (event) => event.stopPropagation());
  actions.addEventListener("keydown", (event) => event.stopPropagation());
  [["ignore", record.ignored ? "Unignore" : "Ignore", "Hide this evidence without deleting it"],
    ["false_positive", "FP", "Mark this evidence as false positive"],
    ["true_positive", "TP", "Mark this evidence as true positive"]].forEach(([decision, label, title]) => {
    const button = text("button", label, `evidence-quick-${decision}`);
    button.type = "button";
    button.dataset.decision = decision;
    button.title = !state.reviewAvailable ? "Reviews are unavailable for this run"
      : decision === "ignore" && record.ignored ? "Show this evidence again" : title;
    button.disabled = !state.reviewAvailable || state.evidenceReviewPending.has(record.id);
    button.setAttribute("aria-pressed", String(decision === "ignore"
      ? Boolean(record.ignored) : record.review_status === decision));
    button.addEventListener("click", async () => {
      if (state.evidenceReviewPending.has(record.id)) return;
      state.evidenceReviewPending.add(record.id);
      syncEvidenceQuickActions(record.id);
      try {
        const result = await saveReviewChange("evidence", decision === "ignore"
          ? {action: "ignore", id: record.id, ignored: !record.ignored}
          : {action: "review", id: record.id, status: decision});
        syncEvidenceQuickActions(record.id, result);
        if (result.ignored && state.evidenceDetail.record?.id === record.id) closeEvidenceDetail(false, true);
        toast(result.p2p_feedback_note || (decision === "ignore"
          ? result.ignored ? "Evidence ignored. Find it under Review → Ignored." : "Evidence visible again."
          : `${label} saved.`));
        await refreshAfterReview("evidence", true);
      } catch (error) { toast(error.message); }
      finally {
        state.evidenceReviewPending.delete(record.id);
        syncEvidenceQuickActions(record.id);
      }
    });
    actions.append(button);
  });
  return actions;
}

/** Reload the open tab after an alert or evidence was reviewed.
 * @param {string} entity "alert" or "evidence", the thing that was reviewed.
 * @param {boolean} keepOpen True if the reviewed record still exists and should stay open.
 * @returns {Promise<void>} Resolves after the tab is reloaded.
 */
async function refreshAfterReview(entity, keepOpen = false) {
  if (!keepOpen) {
    closeDrawer();
    closeEvidenceDetail(false, true);
  }
  if (state.activeTab === "hosts" && state.host) {
    if (!keepOpen) {
      resetPage("hostAlerts");
      resetPage("host-evidence");
    }
    await refreshHostWorkspace();
    return;
  }
  if (state.activeTab === "alerts") {
    if (!keepOpen) {
      state.alertsWorkspace.alert = null;
      setAlertPaneCount(state.alertsWorkspace.host ? 2 : 1);
      resetPage("alerts");
    }
    state.alertsWorkspace.listLoadedAt = Date.now();
    await loadAlerts();
    if (state.alertsWorkspace.host) {
      await loadAlertHostAlerts(true, keepOpen);
      if (!keepOpen && !state.alertsWorkspace.items.length) closeAlertHostPane();
    }
    return;
  }
  if (state.activeTab === "evidence") {
    if (!keepOpen) {
      clearEvidenceSelection();
      resetPage("evidence");
    }
    state.evidenceWorkspace.listLoadedAt = Date.now();
    await loadEvidence();
    if (keepOpen && state.evidenceWorkspace.group) await loadEvidenceGroupRecords(true);
    return;
  }
  await currentLoader()();
}

/** Build a button that shows or hides an optional form, like Review or Whitelist. The form starts hidden,
 * so a record opens with its facts only and the forms take space only when asked for.
 * @param {string} label Text of the button, for example "Review".
 * @param {string} iconName A key of ICON_SHAPES.
 * @param {HTMLElement} panel The form that the button shows and hides.
 * @param {Array<Function>} closers Shared by the buttons of one record. Opening one form closes the others.
 * @returns {HTMLButtonElement} The button.
 */
function buildPanelToggle(label, iconName, panel, closers) {
  const button = addIconToControl(text("button", label, "secondary panel-toggle"), iconName);
  button.type = "button";
  button.setAttribute("aria-expanded", "false");
  panel.hidden = true;
  /** Show or hide the form and say so on the button. */
  const showPanel = (visible) => {
    panel.hidden = !visible;
    if (panel instanceof HTMLDetailsElement) panel.open = visible;
    button.setAttribute("aria-expanded", String(visible));
  };
  closers.push(() => showPanel(false));
  button.addEventListener("click", () => {
    const visible = panel.hidden;
    closers.forEach((closePanel) => closePanel());
    showPanel(visible);
    if (visible) panel.scrollIntoView({ block: "nearest" });
  });
  // a <details> form can also be folded from its own title, keep the button in step with it.
  panel.addEventListener("toggle", () => { if (!panel.open && !panel.hidden) showPanel(false); });
  return button;
}

/** Build the Review button of an alert or evidence. It also shows the saved decision, when there is one.
 * @param {HTMLElement} editor The form made by buildReviewEditor.
 * @param {Array<Function>} closers Shared by the buttons of one record.
 * @returns {HTMLButtonElement} The button.
 */
function buildReviewToggle(editor, closers) {
  const button = buildPanelToggle("Review", "review", editor, closers);
  const decision = text("small", "", "panel-toggle-state");
  button.append(decision);
  /** Write the saved decision on the button. Records that nobody reviewed yet show no decision. */
  const showDecision = (status) => {
    const reviewed = Boolean(status) && !["unreviewed", "active"].includes(status);
    decision.textContent = reviewed ? status.replaceAll("_", " ") : "";
    decision.hidden = !reviewed;
  };
  showDecision(editor.dataset.reviewStatus);
  editor.addEventListener("review-status", (event) => showDecision(event.detail));
  return button;
}

/** Build the form used to review or delete one alert or evidence.
 * @param {string} entity "alert" or "evidence".
 * @param {object} record The alert or evidence.
 * @returns {HTMLElement} The form: review status, note, and the delete options.
 */
function buildReviewEditor(entity, record) {
  const identifier = entity === "alert" ? record.alert_id : record.id;
  const panel = document.createElement("section");
  panel.className = "surface review-editor";
  panel.dataset.entity = entity;
  panel.dataset.recordId = identifier;
  panel.append(text("h3", entity === "alert" ? "Review this alert" : "Review this evidence"));
  const availability = text("p", state.archiveSource ? "Detection archives are read-only."
    : "Restart Slips manually to enable review actions in the running web server.", "muted review-availability");
  availability.hidden = state.reviewAvailable;
  panel.append(availability);
  const current = record.review_status || (entity === "alert" ? "active" : "unreviewed");
  panel.dataset.reviewStatus = current;
  const currentStatus = text("p", `Current: ${current.replaceAll("_", " ")}`, "muted review-current");
  if (record.review_updated_at) currentStatus.append(" · ", buildTimeElement(record.review_updated_at));
  panel.append(currentStatus);
  const status = document.createElement("select");
  const states = entity === "alert"
    ? [["active", "Active"], ["in_review", "In review"], ["resolved", "Resolved"]]
    : [["unreviewed", "Unreviewed"], ["in_review", "In review"],
      ["true_positive", "True positive"], ["false_positive", "False positive"],
      ["expected_behavior", "Expected behavior"], ["inconclusive", "Inconclusive"]];
  states.forEach(([value, label]) => {
    const option = new Option(label, value);
    status.append(option);
  });
  status.value = current;
  const note = document.createElement("textarea");
  note.rows = 3;
  note.maxLength = 2000;
  note.placeholder = "What did you check? Add context for future review.";
  note.value = record.review_note || "";
  const decisionLabel = text("label", "Decision");
  decisionLabel.append(status);
  const verdict = document.createElement("select");
  if (entity === "alert") {
    [["", "No verdict"], ["true_positive", "True positive"],
      ["false_positive", "False positive"], ["expected_behavior", "Expected behavior"],
      ["inconclusive", "Inconclusive"]]
      .forEach(([value, label]) => verdict.append(new Option(label, value)));
    verdict.value = record.review_verdict || "";
  }
  const noteLabel = text("label", "Analyst note");
  noteLabel.append(note);
  panel.append(decisionLabel);
  if (entity === "alert") {
    const verdictLabel = text("label", "Human verdict for linked flows");
    verdictLabel.append(verdict);
    panel.append(verdictLabel);
  }
  panel.append(noteLabel);
  panel.append(text("p", "TP, FP and expected-behavior verdicts inform P2P report accuracy. In review, resolved without a verdict, and inconclusive do not confirm a detection. Conflicting verdicts suspend learning. For an alert with several evidence types, review each evidence before confirming its detector.", "muted"));
  const feedback = text("p", "", "review-feedback");
  feedback.setAttribute("role", "alert");
  feedback.hidden = true;
  panel.append(feedback);
  status.addEventListener("change", () => {
    const required = entity === "alert" && status.value === "resolved";
    note.required = required;
    noteLabel.firstChild.textContent = required ? "Analyst note (required to resolve)" : "Analyst note";
    feedback.hidden = true;
  });
  status.dispatchEvent(new Event("change"));
  const actions = document.createElement("div");
  actions.className = "review-actions";
  const save = text("button", "Save review", "secondary");
  save.type = "button";
  save.disabled = !state.reviewAvailable;
  save.addEventListener("click", async () => {
    if (entity === "alert" && status.value === "resolved" && !note.value.trim()) {
      feedback.textContent = "Add an analyst note before resolving this alert.";
      feedback.hidden = false;
      note.focus();
      return;
    }
    save.disabled = true;
    try {
      const result = await saveReviewChange(entity, { action: "review", id: identifier,
        status: status.value, verdict: entity === "alert" ? verdict.value : "",
        note: note.value });
      Object.assign(record, { review_status: result.status, review_note: result.note,
        review_updated_at: null, ...(entity === "alert" ? { review_verdict: result.verdict } : {}) });
      if (entity === "evidence") syncEvidenceQuickActions(identifier, result);
      currentStatus.textContent = `Current: ${result.status.replaceAll("_", " ")}`;
      panel.dispatchEvent(new CustomEvent("review-status", { detail: result.status }));
      note.value = result.note;
      feedback.hidden = true;
      toast(result.p2p_feedback_note || (result.p2p_feedback === "pending"
        ? "Review saved. P2P feedback is queued for retry."
        : status.value === "resolved"
        ? "Review saved. The alert is now in Resolved; use the Review filter to see it."
        : "Review saved."));
      await refreshAfterReview(entity, true);
    } catch (error) {
      feedback.textContent = error.message;
      feedback.hidden = false;
    }
    finally { save.disabled = false; }
  });
  const depth = document.createElement("select");
  const depths = entity === "alert"
    ? [["alert", "Alert only"], ["evidence", "Alert + unshared evidence"],
      ["flows", "Alert + unshared evidence + flows"]]
    : [["evidence", "Evidence only"], ["flows", "Evidence + unshared flows"]];
  depths.forEach(([value, label]) => depth.append(new Option(label, value)));
  const remove = addIconToControl(text("button", "Delete…", "secondary review-delete"), "trash");
  remove.type = "button";
  remove.disabled = !state.reviewAvailable;
  remove.addEventListener("click", async () => {
    if (!note.value.trim()) { toast("Add a deletion reason first."); return; }
    const label = depth.selectedOptions[0].textContent;
    if (!window.confirm(`Permanently delete ${label.toLowerCase()}? Shared records will be kept.`)) return;
    remove.disabled = true;
    try {
      const result = await saveReviewChange(entity, { action: "delete", id: identifier,
        depth: depth.value, note: note.value });
      toast(`Deleted. ${result.evidence_removed} evidence and ${result.flows_removed} flow rows removed; ${result.shared_preserved} shared evidence kept.`);
      await refreshAfterReview(entity);
    } catch (error) { toast(error.message); }
    finally { remove.disabled = false; }
  });
  actions.append(save, depth, remove);
  panel.append(actions);
  return panel;
}

/** Collect the values that the user may want to whitelist, taken from an evidence and its flows.
 * @param {object|null} record - The evidence, when there is one.
 * @param {object[]} groups - The flows that caused the evidence.
 * @returns {Map<string, object>} Suggested rule values, each with its direction, label and rule type.
 */
function collectWhitelistSuggestions(record, groups = []) {
  const choices = new Map();
  /** Add one suggested value. A value seen as both source and destination gets the direction "both".
   * @param {string} value - Rule value.
   * @param {string} direction - "src", "dst" or "both".
   * @param {string} label - Text shown next to the suggestion.
   */
  const add = (value, direction, label, ruleType = "ip") => {
    if (value === null || value === undefined || value === "" || choices.size >= 200) return;
    const key = String(value);
    const existing = choices.get(key);
    if (existing?.label === "Profile host IP" && direction !== "both") {
      choices.set(key, { direction, label, ruleType });
      return;
    }
    choices.set(key, {
      direction: existing && existing.direction !== direction ? "both" : direction,
      label: label === "HTTP host" || existing?.label.startsWith("Resolved evidence")
        ? label : existing?.label || label,
      ruleType,
    });
  };
  /** Suggest the IP of one side of a flow, the IP with its port, and the port on any IP.
   * @param {string|null} ip - IP of this side, when known.
   * @param {number|string|null} port - Port of this side, when known.
   * @param {string} direction - "src" or "dst".
   * @param {string} label - Text shown next to the suggestion.
   */
  const addSide = (ip, port, direction, label) => {
    if (ip) add(ip, direction, `${label} IP`);
    if (port !== null && port !== undefined && /^\d+$/.test(String(port))
        && Number(port) > 0 && Number(port) <= 65535) {
      if (ip) add(`${String(ip).includes(":") ? `[${ip}]` : ip}:${port}`,
        direction, `${label} IP and port`);
      add(`*:${port}`, direction, `${label} port on any IP`);
    }
  };
  /** Suggest a domain. The port and the trailing dot are removed, and IPs are skipped.
   * @param {string} name - HTTP host, TLS server name or DNS name seen in the traffic.
   * @param {string} direction - "src" or "dst".
   * @param {string} label - Text shown next to the suggestion.
   */
  const addDomain = (name, direction, label) => {
    if (typeof name !== "string") return;
    const domain = name.trim().replace(/:\d+$/, "").replace(/\.$/, "").toLowerCase();
    if (!validatePeerAddress(domain) && domain.length <= 253
        && /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(domain)) {
      add(domain, direction, label, "domain");
    }
  };
  if (record?.profile_ip) add(record.profile_ip, "both", "Profile host IP");
  const icmpEvidence = isIcmpProtocol(record?.proto);
  addSide(null, icmpEvidence ? null : record?.src_port, "src", "Evidence source");
  addSide(null, icmpEvidence ? null : record?.dst_port, "dst", "Evidence destination");
  for (const role of ["attacker", "victim"]) {
    const entity = record?.[role];
    if (!entity) continue;
    const direction = String(entity.direction || "").toLowerCase().includes("src")
      ? "src" : String(entity.direction || "").toLowerCase().includes("dst") ? "dst" : "both";
    if (String(entity.ioc_type || "").toUpperCase() === "DOMAIN") {
      addDomain(entity.value, direction, "Evidence domain");
    }
    (Array.isArray(entity.DNS_resolution) ? entity.DNS_resolution : []).forEach((ip) => {
      if (validatePeerAddress(ip)) addSide(ip, null, direction, "Resolved evidence");
    });
    [...(entity.queries || []), ...(entity.CNAME || []), entity.SNI, entity.rDNS]
      .forEach((domain) => addDomain(domain, direction, "Observed domain"));
    if (String(entity.ioc_type || "").toUpperCase() !== "IP") continue;
    const port = icmpEvidence ? null : direction === "src" ? record.src_port
      : direction === "dst" ? record.dst_port : null;
    addSide(entity.value, port, direction, role);
  }
  groups.forEach((group) => {
    [group.network_flow, ...(group.protocol_flows || [])].filter(Boolean).forEach((row) => {
      const flow = row.flow && typeof row.flow === "object" ? row.flow : row;
      const icmp = isIcmpProtocol(flowValue(flow, "proto", "protocol"));
      addSide(flowValue(flow, "saddr", "src_ip", "id.orig_h"),
        icmp ? null : flowValue(flow, "sport", "src_port", "id.orig_p"), "src", "Flow source");
      addSide(flowValue(flow, "daddr", "dst_ip", "id.resp_h"),
        icmp ? null : flowValue(flow, "dport", "dst_port", "id.resp_p"), "dst", "Flow destination");
      addDomain(flow.host, "dst", "HTTP host");
      addDomain(flow.server_name, "dst", "TLS server name");
      addDomain(flow.query, "dst", "DNS query");
      for (const [field, direction] of [["smac", "src"], ["dmac", "dst"]]) {
        const mac = flow[field];
        if (typeof mac === "string" && /^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(mac)) {
          add(mac.toLowerCase(), direction, "Flow MAC address", "mac");
        }
      }
      if (flow.uri && String(flow.uri).startsWith("/")) {
        add(String(flow.uri), "both", "Request URI", "uri");
      }
    });
  });
  return choices;
}

/** Fill the suggestion list of a whitelist form with the values of an evidence and its flows.
 * @param {Element} editor - The whitelist form that has the suggestion list.
 * @param {object|null} record - The evidence, when there is one.
 * @param {object[]} groups - The flows that caused the evidence.
 */
function updateWhitelistSuggestions(editor, record, groups = []) {
  const list = editor.querySelector("datalist");
  if (!list) return;
  list.replaceChildren();
  const choices = collectWhitelistSuggestions(record, groups);
  (state.whitelists?.organizations || []).forEach((organization) => {
    choices.set(organization, {direction: "both", label: "Supported organization", ruleType: "organization"});
  });
  choices.forEach((choice, value) => {
    const option = document.createElement("option");
    option.value = value;
    option.label = `${choice.label} · ${choice.direction}`;
    option.dataset.direction = choice.direction;
    option.dataset.ruleType = choice.ruleType;
    list.append(option);
  });
  const quick = editor.querySelector(".whitelist-quick-values");
  if (!quick) return;
  quick.replaceChildren();
  const ranked = [...choices.entries()].sort(([leftValue, left], [rightValue, right]) => {
    /** Returns the position of a suggestion in the list: HTTP hosts first, plain IPs last. */
    const getSuggestionRank = (value, choice) => choice.label === "HTTP host" ? 0
      : choice.ruleType === "domain" ? 1
        : choice.label.includes("Flow destination IP and port") ? 2
          : choice.ruleType === "uri" ? 3 : value.startsWith("*:") ? 4
            : choice.label.includes("IP and port") ? 5 : 6;
    return getSuggestionRank(leftValue, left) - getSuggestionRank(rightValue, right);
  });
  const domains = ranked.filter(([, choice]) => choice.ruleType === "domain");
  const addresses = ranked.filter(([value, choice]) => choice.ruleType === "ip" && validatePeerAddress(value))
    .sort(([, left], [, right]) => Number(left.label.startsWith("Resolved evidence"))
      - Number(right.label.startsWith("Resolved evidence")));
  const endpoints = ranked.filter(([, choice]) => choice.label.includes("IP and port"));
  const paths = ranked.filter(([, choice]) => choice.ruleType === "uri");
  const quickChoices = new Map([
    ...domains.slice(0, 1), ...addresses.slice(0, 4),
    ...endpoints.slice(0, 1), ...paths.slice(0, 1), ...ranked,
  ]);
  [...quickChoices.keys()].slice(0, 8).forEach((suggestion) => {
    const chip = text("button", suggestion, "whitelist-quick-value");
    chip.type = "button";
    chip.title = choices.get(suggestion).label;
    chip.addEventListener("click", () => {
      const input = editor.querySelector(".whitelist-form input[list]");
      input.value = suggestion;
      input.dispatchEvent(new Event("input"));
      input.focus();
    });
    quick.append(chip);
  });
}

/** Build the form used to add a whitelist rule of any type (IP, domain, organization, MAC, URI).
 * @param {string} kind - Prefix that keeps the ids of this form unique, one for the tab and one per evidence.
 * @param {object|null} record - The evidence the rule is made from, when there is one.
 * @returns {Element} A <details> with the form inside, folded until the user clicks its title or the caller sets open.
 * The form saves the rule itself when submitted.
 */
function buildWhitelistEditor(kind, record = null, host = null) {
  const section = document.createElement("details");
  section.className = "surface whitelist-editor";
  const summary = document.createElement("summary");
  let editorTitle = "Add a whitelist rule";
  if (host) editorTitle = "Whitelist this host";
  else if (record) editorTitle = "Whitelist future matches from this evidence";
  summary.append(text("span", editorTitle));
  section.append(
    summary,
    text("p", "Choose an IP, domain / HTTP host, organization, MAC address, or URI path. Existing evidence stays in the record.", "muted"),
  );
  const form = document.createElement("form");
  form.className = "whitelist-form";
  if (record) section.append(text("div", "", "whitelist-quick-values"));
  const ruleTypeLabel = document.createElement("label");
  ruleTypeLabel.append(text("span", "Rule type"));
  const ruleType = document.createElement("select");
  [["ip", "IP or port"], ["domain", "Domain / HTTP host"],
    ["organization", "Organization"], ["mac", "MAC address"], ["uri", "Request URI"]].forEach(([key, label]) => {
    const option = text("option", label);
    option.value = key;
    ruleType.append(option);
  });
  ruleTypeLabel.append(ruleType);
  const valueLabel = document.createElement("label");
  valueLabel.append(text("span", "IP or port"));
  const value = document.createElement("input");
  value.type = "text";
  value.required = true;
  value.maxLength = 128;
  value.placeholder = "192.168.1.10:443 or *:443";
  value.setAttribute("list", `${kind}-whitelist-values`);
  valueLabel.append(value);
  const ruleHint = text("p", "", "muted whitelist-rule-hint");
  const list = document.createElement("datalist");
  list.id = `${kind}-whitelist-values`;
  const directionLabel = document.createElement("label");
  directionLabel.append(text("span", "Applies on"));
  const direction = document.createElement("select");
  [["dst", "Destination"], ["src", "Source"], ["both", "Both sides"]].forEach(([key, label]) => {
    const option = text("option", label);
    option.value = key;
    direction.append(option);
  });
  directionLabel.append(direction);
  const dstPortLabel = document.createElement("label");
  dstPortLabel.append(text("span", "Destination port (optional)"));
  const dstPort = document.createElement("input");
  dstPort.className = "whitelist-dst-port";
  dstPort.type = "number";
  dstPort.min = "1";
  dstPort.max = "65535";
  dstPort.step = "1";
  dstPort.placeholder = "Any destination port";
  dstPortLabel.append(dstPort);
  const dstPortHint = text("p", "", "muted whitelist-dst-port-hint");
  if (host) {
    value.value = host.ip;
    direction.value = "both";
  }
  value.addEventListener("input", () => {
    const selected = Array.from(list.options).find((option) => option.value === value.value);
    if (selected) {
      ruleType.value = selected.dataset.ruleType || "ip";
      ruleType.dispatchEvent(new Event("change"));
      direction.value = selected.dataset.direction;
    }
    updateDestinationPort();
  });
  const ignoreLabel = document.createElement("label");
  ignoreLabel.append(text("span", "Suppress"));
  const ignored = document.createElement("select");
  [["alerts", "Future evidence and alerts"], ["flows", "Flows"],
    ["both", "Flows, evidence and alerts"],
    ["blocking", "Blocking only (keep alerts)"]].forEach(([key, label]) => {
    const option = text("option", label);
    option.value = key;
    ignored.append(option);
  });
  ignoreLabel.append(ignored);
  const typeLabel = document.createElement("label");
  typeLabel.append(text("span", "Evidence type"));
  const evidenceType = document.createElement("select");
  evidenceType.className = "whitelist-evidence-type";
  const allTypes = text("option", "All evidence types");
  allTypes.value = "";
  evidenceType.append(allTypes);
  const typeNames = new Set(state.whitelists?.evidence_types || []);
  if (record?.evidence_type) typeNames.add(record.evidence_type);
  typeNames.forEach((name) => {
    const option = text("option", formatEvidenceTypeName(name));
    option.value = name;
    evidenceType.append(option);
  });
  if (record?.evidence_type) evidenceType.value = record.evidence_type;
  evidenceType.addEventListener("change", () => {
    if (evidenceType.value) ignored.value = "alerts";
    ignored.disabled = Boolean(evidenceType.value);
    updateDestinationPort();
  });
  ignored.disabled = Boolean(evidenceType.value);
  ignored.addEventListener("change", () => {
    const blocking = ignored.value === "blocking";
    if (blocking) {
      direction.value = "both";
      evidenceType.value = "";
    }
    direction.disabled = blocking;
    evidenceType.disabled = blocking || !["ip", "domain"].includes(ruleType.value);
    if (ignored.value !== "alerts") dstPort.value = "";
    if (ruleType.value === "ip") {
      value.placeholder = blocking ? "192.168.1.10" : "192.168.1.10:443 or *:443";
    }
    updateDestinationPort();
  });
  typeLabel.append(evidenceType);
  ruleType.addEventListener("change", () => {
    const type = ruleType.value;
    const uri = type === "uri";
    const ip = type === "ip";
    const scoped = ip || type === "domain";
    allAddresses.disabled = !ip;
    if (!ip) {
      allAddresses.checked = false;
      value.disabled = false;
      dstPort.value = "";
      if (!scoped) evidenceType.value = "";
      if (ignored.value === "blocking") ignored.value = "alerts";
    }
    const labels = {ip: "IP or port", domain: "Domain / HTTP host", organization: "Organization",
      mac: "MAC address", uri: "Request URI"};
    const placeholders = {ip: "192.168.1.10:443 or *:443", domain: "icanhazip.com",
      organization: (state.whitelists?.organizations || ["google", "microsoft", "apple", "facebook", "twitter"]).join(", "),
      mac: "aa:bb:cc:dd:ee:ff", uri: "/path?query=value"};
    valueLabel.querySelector("span").textContent = labels[type];
    value.maxLength = uri ? 256 : type === "domain" ? 253 : 128;
    value.placeholder = placeholders[type];
    directionLabel.hidden = uri;
    ignoreLabel.hidden = uri;
    typeLabel.hidden = !scoped;
    evidenceType.disabled = !scoped;
    ignored.disabled = Boolean(evidenceType.value);
    ignored.querySelector('option[value="blocking"]').disabled = !ip;
    if (uri) {
      direction.value = "both";
      ignored.value = "flows";
      direction.disabled = false;
      evidenceType.disabled = false;
    } else if (previousType === "uri") {
      ignored.value = "alerts";
      direction.value = "dst";
    }
    const hints = {
      ip: "",
      domain: "Matches this host and its subdomains, including HTTP Host, TLS server name and DNS names. Enter a name without a scheme, port or path. Evidence type limits which evidence this rule ignores.",
      organization: "Supported organizations: " + placeholders.organization + ". Matches known organization IPs and domains, for all evidence types.",
      mac: "Matches this device address on the selected side, for all evidence types.",
      uri: "Exact request path and query, across ALL hosts and ports. Matching future HTTP records and their detections are suppressed. To allow one host, choose Domain / HTTP host.",
    };
    ruleHint.textContent = hints[type];
    ruleHint.hidden = !hints[type];
    previousType = type;
    updateDestinationPort();
  });
  let previousType = "ip";
  /** Enable the destination port field only when it can be used: IP rules that ignore alerts,
   * on a slips that supports it. A rule with a destination port always uses the "src" direction.
   */
  function updateDestinationPort() {
    const supported = state.whitelists?.supports_dst_port_rules === true;
    const ip = ruleType.value === "ip";
    const portless = record && (isIcmpProtocol(record.proto)
      || String(record.proto || "").toLowerCase() === "arp"
      || /^ARP_/.test(String(record.evidence_type || "").toUpperCase()));
    const available = supported && ip && !portless && ignored.value === "alerts";
    dstPortLabel.hidden = !ip || portless;
    dstPortHint.hidden = !ip || portless;
    dstPort.disabled = !available;
    direction.disabled = ignored.value === "blocking" || (available && Boolean(dstPort.value));
    if (available && dstPort.value) {
      direction.value = "src";
      value.placeholder = "192.168.1.10";
    }
    dstPortHint.textContent = supported
      ? "Destination port limits evidence/alert exceptions to connections FROM this source IP TO that port. Enter a source IP without :port; leave the field empty for any destination port."
      : "Restart Slips with the updated code to enable destination-port conditions.";
  }
  dstPort.addEventListener("input", updateDestinationPort);
  section.addEventListener("whitelist-capabilities", updateDestinationPort);
  const save = text("button", "Add rule", "secondary");
  save.type = "submit";
  const feedback = text("p", "Rules take effect for future traffic and detections while Slips is running.", "muted whitelist-feedback");
  const deviceAddresses = state.deviceView && host ? (host.device_ips || host.all_ips || [host.ip]) : [];
  const allAddresses = document.createElement("input");
  allAddresses.type = "checkbox";
  allAddresses.addEventListener("change", () => {
    value.disabled = allAddresses.checked;
    ruleType.disabled = allAddresses.checked;
  });
  if (deviceAddresses.length > 1) {
    const deviceLabel = text("label", "");
    deviceLabel.append(allAddresses, text("span", `Apply to all ${deviceAddresses.length} known device addresses`));
    form.append(deviceLabel);
    section.append(text("p", "This saves a separate rule for each listed address. New addresses require their own rule.", "muted"));
  }
  form.append(ruleTypeLabel, valueLabel, list, directionLabel, dstPortLabel, ignoreLabel, typeLabel, save);
  section.append(form, ruleHint, dstPortHint, feedback);
  updateDestinationPort();
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    save.disabled = true;
    feedback.textContent = "Saving rule…";
    try {
      if (dstPort.value && dstPort.disabled) {
        throw new Error("Destination-port conditions are unavailable; restart Slips with the updated code.");
      }
      const values = allAddresses.checked ? deviceAddresses : [value.value];
      const saved = [];
      for (const address of values) {
        const port = dstPort.disabled ? "" : dstPort.value;
        const source = address.includes(":") && !address.startsWith("[") ? `[${address}]` : address;
        const result = await saveWhitelistRule({
          action: "add", rule_type: allAddresses.checked ? "ip" : ruleType.value,
          value: port ? `${source}->*:${port}` : address, direction: direction.value,
          ignore: ignored.value, evidence_type: evidenceType.value,
          ...(port ? { dst_port: port } : {}),
        });
        saved.push(result.value);
        feedback.textContent = `${saved.join(", ")} saved to the configured whitelist file.`;
      }
      feedback.textContent += ignored.value === "blocking"
        ? " Blocking and ARP poisoning will stop within a few seconds; detections stay enabled."
        : " New matching activity will be suppressed within a few seconds.";
      value.value = "";
      toast("Whitelist rule added");
    } catch (error) {
      feedback.textContent = `Could not add rule: ${error.message}`;
    } finally {
      save.disabled = false;
    }
  });
  updateWhitelistSuggestions(section, record);
  return section;
}

/** Draw the table of whitelist rules, filtered by the search box and the selected rule type. */
function renderWhitelists() {
  const payload = state.whitelists;
  if (!payload) return;
  const query = byId("whitelists-search").value.trim().toLowerCase();
  const type = byId("whitelists-type").value;
  const rows = sortLocalRows("whitelists-table", (payload.rules || []).filter((rule) =>
    (!type || rule.type === type) && (!query || JSON.stringify(rule).toLowerCase().includes(query))));
  byId("whitelists-count").textContent = `${rows.length} of ${payload.total} rule${payload.total === 1 ? "" : "s"}`;
  byId("whitelists-type-chips").querySelectorAll("button").forEach((button) => {
    const selected = button.dataset.ruleType === type;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
  renderTable("whitelists-table", rows, [
    (row) => text("span", row.type, "type-chip"),
    (row) => row.type === "MAC address" ? buildMacIdentityNode(row.value) : text("code", row.value),
    (row) => row.type === "Request URI" ? "Request" : row.direction === "both" ? "Source or destination" : row.direction === "src" ? "Source" : "Destination",
    (row) => row.type === "Request URI" ? "Flow and detections" : row.ignore === "blocking" ? "Blocking only (keep alerts)" : row.ignore === "both" ? "Flows and alerts" : row.ignore === "alerts" ? "Evidence and alerts" : "Flows",
    (row) => row.evidence_type ? formatEvidenceTypeName(row.evidence_type) : "All",
    (row) => row.dst_port || "Any",
    (row) => row.effect,
    (row) => row.source,
    (row) => {
      if (!row.managed) return "—";
      const remove = text("button", "Remove", "secondary");
      remove.type = "button";
      remove.addEventListener("click", async () => {
        if (!window.confirm(`Remove whitelist rule ${row.value}?`)) return;
        remove.disabled = true;
        try {
          await saveWhitelistRule({
            action: "remove", rule_type: row.rule_type || ({"IP address": "ip", "Domain": "domain",
              "Organization": "organization", "MAC address": "mac", "Request URI": "uri"})[row.type],
            value: row.value, direction: row.direction,
            ignore: row.ignore, evidence_type: row.evidence_type,
          });
          toast("Whitelist rule removed");
        } catch (error) {
          remove.disabled = false;
          toast(`Could not remove rule: ${error.message}`);
        }
      });
      return remove;
    },
  ]);
}

/** Build one place that rules come from: its name, an On or Off mark, and its facts on one line.
 * @param {string} name Name of the place, for example "Local rules file".
 * @param {boolean} enabled True when slips uses this place.
 * @param {Array<Node|string|null>} facts What to show about it. Empty ones are left out.
 * @returns {HTMLElement} The name and the facts.
 */
function buildWhitelistSource(name, enabled, facts) {
  const source = document.createElement("div");
  source.className = "whitelist-source";
  const title = text("dt", name);
  title.append(text("span", enabled ? "On" : "Off", `status ${enabled ? "ok" : ""}`));
  const details = document.createElement("dd");
  facts.filter(Boolean).forEach((fact) => details.append(fact instanceof Node ? fact : text("span", fact)));
  source.append(title, details);
  return source;
}

/** Draw where the whitelist rules come from: the local file and the list of benign domains from the internet.
 * @param {object} payload The whitelists of this run, as the server sent them.
 */
function renderWhitelistSources(payload) {
  let onlineList = null;
  if (payload.online_source) {
    const isLink = /^https?:\/\//.test(payload.online_source);
    onlineList = text(isLink ? "a" : "span", payload.online_source);
    onlineList.title = payload.online_source;
    if (isLink) { onlineList.href = payload.online_source; onlineList.target = "_blank"; onlineList.rel = "noopener noreferrer"; }
  }
  const limit = numeric(payload.online_domain_limit);
  byId("whitelists-sources").replaceChildren(
    buildWhitelistSource("Local rules file", Boolean(payload.local_enabled), [
      text("code", payload.local_source || "No file saved"),
      `${compact(payload.total)} rule${payload.total === 1 ? "" : "s"} read`,
    ]),
    buildWhitelistSource("Online benign domains", Boolean(payload.online_enabled), [
      `${compact(payload.online_domains_loaded)} domains loaded now`,
      limit ? `limit of ${compact(limit)} in the settings` : null,
      numeric(payload.online_update_period) > 0 ? `refreshed every ${formatSettingDuration(numeric(payload.online_update_period))}` : null,
      onlineList,
    ]),
  );
}

/** Draw the rule type buttons of the Whitelists tab. Each one shows how many rules of that type exist
 * and filters the table to them, so the numbers are useful and need no cards of their own.
 * @param {object} payload The whitelists of this run, as the server sent them.
 */
function renderWhitelistTypeChips(payload) {
  const ruleTypes = [["", "All", payload.total], ["IP address", "IP addresses"], ["Domain", "Domains"],
    ["Organization", "Organizations"], ["MAC address", "MAC addresses"], ["Request URI", "Request URIs"]];
  byId("whitelists-type-chips").replaceChildren(...ruleTypes.map(([ruleType, label, total]) => {
    const button = text("button", `${label} `);
    button.type = "button";
    button.dataset.ruleType = ruleType;
    button.append(text("span", compact(total ?? payload.counts?.[ruleType])));
    button.addEventListener("click", () => {
      byId("whitelists-type").value = ruleType;
      byId("whitelists-type").dispatchEvent(new Event("change"));
    });
    return button;
  }));
}

/** Load the whitelist rules from the server and update the whitelist forms and the table. */
async function loadWhitelists() {
  const payload = await api("whitelists", "/api/whitelists");
  if (!payload) return;
  state.whitelists = payload;
  document.querySelectorAll(".whitelist-editor").forEach((editor) => {
    editor.dispatchEvent(new Event("whitelist-capabilities"));
  });
  document.querySelectorAll(".whitelist-evidence-type").forEach((select) => {
    const selected = select.value;
    select.replaceChildren();
    const all = text("option", "All evidence types");
    all.value = "";
    select.append(all);
    (payload.evidence_types || []).forEach((name) => {
      const option = text("option", formatEvidenceTypeName(name));
      option.value = name;
      select.append(option);
    });
    select.value = selected;
  });
  // with no rule yet there is no list to read, so the form is the first thing to show. only done once.
  const newRule = byId("whitelists-new-rule");
  if (!payload.total && !state.whitelistFormOffered && newRule?.getAttribute("aria-expanded") === "false") newRule.click();
  state.whitelistFormOffered = true;
  byId("whitelists-status").textContent = "Slips raises no evidence or alert for traffic that matches these rules. Evidence marked “Whitelisted” was left out of the host score.";
  renderWhitelistSources(payload);
  renderWhitelistTypeChips(payload);
  renderWhitelists();
}

async function loadFirewall() {
  const search = byId("firewall-search").value.trim();
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  if (state.localSorts["firewall-table"].key) {
    params.set("sort", state.localSorts["firewall-table"].key);
    params.set("order", state.localSorts["firewall-table"].order);
  }
  params.set("history_sort", state.localSorts["firewall-history-table"].key);
  params.set("history_order", state.localSorts["firewall-history-table"].order);
  const historyPage = state.pages.firewall;
  const historyCursor = historyPage.cursors[historyPage.index];
  if (historyCursor) params.set("history_offset", historyCursor);
  const payload = await api("firewall", `/api/firewall?${params}`);
  if (!payload) return;
  state.firewall = payload;
  renderFirewall(payload);
}

/** Remove the time window numbers from the description of a blocking event.
 * @param {string} value Description of the event as slips saved it.
 * @returns {string} The description without "N timewindows" and "in timewindowN".
 */
function formatEnforcementEventText(value) {
  return String(value || "—").replace(/\b\d+\s+timewindows?\s*·?\s*/gi, "")
    .replace(/\s+in\s+timewindow-?\d+\b/gi, "");
}

/** Draw the table of the IPs that are blocked now and the history of blocks and unblocks.
 * @param {object} payload Firewall API response.
 */
function renderFirewall(payload) {
  byId("firewall-disabled").hidden = payload.enabled;
  byId("firewall-stats").hidden = !payload.enabled;
  if (!payload.enabled) return;
  byId("firewall-count").textContent = `${payload.page_size} active enforcement record${payload.page_size === 1 ? "" : "s"}`;
  const impact = payload.impact || {};
  setSummaryCards([
    ["Packets stopped (estimated)", compact(impact.packets)],
    ["Flows stopped (estimated)", compact(impact.flows)],
    ["Evidence while blocked", compact(impact.evidence)],
  ], "firewall-impact-summary");
  const rules = sortLocalRows("firewall-table", payload.items.map((row) => ({
    ...row,
    origin: row.recovered
      ? `${row.recovery_status || "Recovered"}${row.origin_run ? ` · ${row.origin_run}` : ""}`
      : "Current run",
  })));
  renderTable("firewall-table", rules, [
    (row) => buildDeviceIdentityNode(row),
    (row) => text("span", row.status, `status ${["blocked", "overdue", "stale"].includes(row.status) ? "bad" : "warn"}`),
    (row) => row.origin,
    (row) => buildTimeElement(row.blocked_at, formatTime),
    (row) => row.unblock_at ? buildTimeElement(row.unblock_at) : "Schedule unavailable",
    (row) => row.remaining_seconds === null ? "Schedule unavailable" : formatDuration(row.remaining_seconds),
    (row) => compact(row.stopped_packets),
    (row) => compact(row.stopped_flows),
    (row) => compact(row.evidence_while_blocked),
    (row) => compact(row.evidence_count),
    (row) => compact(row.alert_count),
  ], (row) => openHost(row.ip));
  const history = sortLocalRows("firewall-history-table", payload.history || []);
  const historyPage = state.pages.firewall;
  historyPage.items = history;
  historyPage.total = payload.history_total || 0;
  historyPage.next = payload.history_next_cursor || null;
  byId("firewall-history-count").textContent = `${payload.history_total || 0} block/unblock event${payload.history_total === 1 ? "" : "s"} match this view.`;
  renderTable("firewall-history-table", history, [
    (row) => buildTimeElement(row.timestamp, formatTime),
    (row) => buildHostIdentityNode(row.ip),
    (row) => text("span", row.action, `status ${row.action === "unblocked" ? "ok" : "bad"}`),
    (row) => formatEnforcementEventText(row.details),
  ], (row) => openHost(row.ip));
  pager("firewall", "firewall-history-pager", loadFirewall);
}

/** Render ARP poisoner host state, transitions, and detector evidence. */
function renderArpPoisoning() {
  const payload = state.arpPoisoning;
  if (!payload) return;
  const search = byId("arp-poisoning-search").value.trim().toLowerCase();
  const matches = (row) => !search
    || JSON.stringify(row).toLowerCase().includes(search);
  const hosts = (payload.hosts || []).filter(matches);
  const events = (payload.events || []).filter(matches);
  const evidence = (payload.evidence || []).filter(matches);
  byId("arp-poisoning-count").textContent = `${hosts.length} shown · ${payload.counts.hosts} hosts`;
  renderTable("arp-poisoning-hosts-table",
    sortLocalRows("arp-poisoning-hosts-table", hosts), [
      (row) => buildHostIdentityNode(row.ip),
      (row) => text("span", row.status,
        `status ${row.status === "released" ? "ok" : "bad"}`),
      (row) => buildTimeElement(row.poisoned_at, formatTime),
      (row) => buildTimeElement(row.unblock_at, formatTime),
      (row) => buildTimeElement(row.released_at, formatTime),
      (row) => row.remaining_seconds === null
        ? "—" : formatDuration(row.remaining_seconds),
      (row) => buildMacIdentityNode(row.mac),
    ], (row) => openHost(row.ip));
  renderTable("arp-poisoning-events-table",
    sortLocalRows("arp-poisoning-events-table", events), [
      (row) => buildTimeElement(row.timestamp, formatTime),
      (row) => buildHostIdentityNode(row.ip),
      (row) => text("span", row.action,
        `status ${row.action === "released" ? "ok" : "bad"}`),
      (row) => buildTimeElement(row.unblock_at, formatTime),
      (row) => formatEnforcementEventText(row.details),
    ], (row) => openHost(row.ip));
  renderTable("arp-poisoning-evidence-table",
    sortLocalRows("arp-poisoning-evidence-table", evidence), [
      (row) => buildTimeElement(row.timestamp, formatTime),
      (row) => buildHostIdentityNode(row.profile_ip),
      (row) => threat(row.threat_level),
      (row) => text("span", formatEvidenceTypeName(row.evidence_type)),
      (row) => `${Math.round(numeric(row.confidence) * 100)}%`,
      (row) => compact(row.flow_count),
      (row) => compact(row.alert_count),
      (row) => buildEvidenceDescriptionNode(row),
    ], (row) => openHost(row.profile_ip));
}

/** Load the bounded, run-scoped ARP poisoner and detector view. */
async function loadArpPoisoning() {
  const path = state.hideExcluded
    ? "/api/arp-poisoning?hide_excluded=1" : "/api/arp-poisoning";
  const payload = await api("arpPoisoning", path);
  if (!payload) return;
  state.arpPoisoning = payload;
  const counts = payload.counts || {};
  const module = payload.module || {};
  byId("arp-poisoning-disabled").hidden = module.enabled;
  byId("arp-poisoning-stats").hidden = !module.enabled;
  if (!module.enabled) {
    byId("arp-poisoning-status").textContent = "ARP poisoning not enabled in this run.";
    return;
  }
  byId("arp-poisoning-status").textContent = `arp_poisoner is ${module.state}${module.pid ? ` · PID ${module.pid}` : ""}.`;
  setSummaryCards([
    ["Module", module.state || "not started"],
    ["Poisoned now", compact(counts.active)],
    ["Released", compact(counts.released)],
    ["Transitions", compact(counts.transitions)],
    ["ARP evidence", compact(counts.evidence)],
  ], "arp-poisoning-summary");
  renderArpPoisoning();
}

/** Get the first and last timestamp of the two P2P history charts, so both use the same time axis.
 * @param {object} payload - P2P API response with the reliability history and the trust history.
 * @returns {Array<number>|null} First and last timestamp, or null when there are no samples.
 */
function getP2PChartTimeBounds(payload) {
  const timestamps = [];
  for (const [history, metric] of [[payload.trust_history || [], "reliability"],
    [payload.calculated_trust_history || [], "trust"]]) {
    for (const row of history) {
      if (row.timestamp !== null && row.timestamp !== undefined
        && row[metric] !== null && row[metric] !== undefined
        && Number.isFinite(Number(row.timestamp)) && Number.isFinite(Number(row[metric]))) {
        timestamps.push(Number(row.timestamp));
      }
    }
  }
  if (!timestamps.length) return null;
  if (payload.trust_range === "all") {
    for (const peer of payload.peers || []) {
      if (Number.isFinite(Number(peer.first_seen)) && Number(peer.first_seen) > 0) {
        timestamps.push(Number(peer.first_seen));
      }
    }
  }
  return [Math.min(...timestamps), Math.max(...timestamps)];
}

/** Draw the history chart of one P2P metric, one line per peer.
 * @param {Array<object>} history - Saved samples of each peer.
 * @param {Array<object>} peers - The peers shown in the peers table.
 * @param {string} metric - "reliability" or "trust".
 * @param {Array<number>|null} timeBounds - First and last timestamp, the same for both charts.
 */
function renderP2PMetricChart(history, peers, metric, timeBounds) {
  peers = [...peers].sort((left, right) => String(left.peer_id).localeCompare(String(right.peer_id)));
  const chartId = metric === "trust" ? "p2p-calculated-trust-chart" : "p2p-trust-chart";
  const revision = JSON.stringify([state.p2p?.trust_range, byId(chartId).clientWidth, timeBounds, history,
    peers.map((peer) => [peer.peer_id, peer.ip, peer.first_seen])]);
  state.p2pChartRevisions ||= new Map();
  if (state.p2pChartRevisions.get(metric) === revision) return;
  state.p2pChartRevisions.set(metric, revision);
  const rows = history.filter((row) => row.timestamp !== null && row.timestamp !== undefined
    && row[metric] !== null && row[metric] !== undefined
    && Number.isFinite(Number(row.timestamp))
    && Number.isFinite(Number(row[metric])));
  const measuredPeers = new Set(rows.map((row) => String(row.peer_id)));
  const peerIds = peers.map((peer) => String(peer.peer_id)).filter((peerId) => measuredPeers.has(peerId));
  rows.forEach((row) => { if (!peerIds.includes(String(row.peer_id))) peerIds.push(String(row.peer_id)); });
  const colors = new Map(peers.map((peer, index) => [String(peer.peer_id), index]));
  const peerIndexes = new Map(peerIds.map((peerId, index) => [peerId, index]));
  const peerIps = new Map(peers.map((peer) => [String(peer.peer_id), peer.ip]));
  const points = rows.map((row) => ({
    ts: numeric(row.timestamp),
    [`peer_${peerIndexes.get(String(row.peer_id))}`]: numeric(row[metric]),
  })).sort((left, right) => left.ts - right.ts);
  const series = peerIds.map((peerId, index) => ({
    key: `peer_${index}`,
    className: `peer-trust-line-${(colors.get(peerId) ?? index) % 8}`,
    label: `${peerIps.get(peerId) || "Unknown IP"} · ${shortenPeerId(peerId)}`,
  }));
  const minimumReliability = rows.length
    ? Math.max(0, Math.floor((Math.min(...rows.map((row) => Number(row[metric]))) - 0.01) * 10) / 10)
    : 0;
  renderLineChart(
    metric === "trust" ? "p2p-calculated-trust-chart" : "p2p-trust-chart",
    points,
    series,
    (value) => numeric(value).toFixed(3),
    metric === "trust" ? 0 : minimumReliability,
    metric === "trust" ? 0.85 : 1,
    timeBounds,
  );
  const legend = byId(metric === "trust" ? "p2p-calculated-trust-legend" : "p2p-trust-legend");
  legend.replaceChildren();
  peerIds.forEach((peerId, index) => {
    const item = document.createElement("span");
    item.className = "p2p-trust-legend-item";
    const marker = document.createElement("i");
    marker.className = `peer-trust-key peer-trust-line-${(colors.get(peerId) ?? index) % 8}`;
    if (peerIps.get(peerId)) item.append(marker, buildHostIdentityNode(peerIps.get(peerId)),
      text("code", shortenPeerId(peerId)));
    else item.append(marker, text("code", shortenPeerId(peerId)));
    item.title = peerId;
    legend.append(item);
  });
}

/** Build the rows of the P2P messages table: the saved messages, plus the reports that are only in the trust db. */
function buildP2PMessageRows(payload) {
  // the same report can be in both lists
  const distinctMessages = new Map([...(payload.activity || []), ...(payload.report_activity || [])]
    .filter((record) => record && typeof record === "object")
    .map((record) => [buildP2PMessageKey(record), record]));
  const activity = [...distinctMessages.values()]
    .map((record) => {
      const content = record.message && typeof record.message === "object" ? record.message : null;
      const evaluation = content?.evaluation && typeof content.evaluation === "object"
        ? content.evaluation : {};
      return {
        ...record,
        message_type: String(record.message_type || "unknown"),
        direction: String(record.direction || "unknown"),
        peer: String(record.peer || record.peer_id || ""),
        target: String(record.target || content?.key || ""),
        score: evaluation.score !== null && evaluation.score !== undefined
          && Number.isFinite(Number(evaluation.score)) ? Number(evaluation.score) : null,
        confidence: evaluation.confidence !== null && evaluation.confidence !== undefined
          && Number.isFinite(Number(evaluation.confidence)) ? Number(evaluation.confidence) : null,
      };
    });
  /** Build a key from the peer, target and time of a report, used to not list the same report twice. */
  const buildReportKey = (peer, target, timestamp) =>
    `${peer}\u0000${target}\u0000${Number(timestamp).toFixed(3)}`;
  const retained = new Set(activity
    .filter((row) => row.direction === "received" && ["report", "blame"].includes(row.message_type))
    .map((row) => buildReportKey(row.peer, row.target, row.report_time || row.timestamp)));
  for (const report of payload.reports || []) {
    const key = buildReportKey(report.peer_id, report.target, report.timestamp);
    if (retained.has(key)) continue;
    retained.add(key);
    activity.push({
      timestamp: report.timestamp,
      direction: "received",
      message_type: "report",
      peer: report.peer_id,
      target: report.target,
      score: report.score,
      confidence: report.confidence,
      archived_report: true,
    });
  }
  return activity.map((row) => ({ ...row, detection_type: getEvidenceTypeLabel(row) }));
}

/** Format a time for the P2P tables: only the time for today, the date and time for older days.
 * @param {number|string} value Unix timestamp.
 * @returns {string} The formatted local time.
 */
function formatP2PTime(value) {
  const amount = Number(value);
  if (!Number.isFinite(amount) || amount < 946684800) return formatTime(value);
  return formatClockOrDay(amount);
}

/** Draw the P2P messages table, filtered by the selected message type. */
function renderP2PMessages() {
  const payload = state.p2p || {};
  const filter = byId("p2p-message-filter").value;
  const rows = buildP2PMessageRows(payload);
  const cutoff = state.networkScopeVersion < 3 && byId("p2p-range").value === "connection" ? state.currentNetworkStart ?? Infinity : 0;
  const visible = rows.filter((row) => {
    if (numeric(row.timestamp) < cutoff) return false;
    if (state.p2pSelectedPeer && row.peer !== state.p2pSelectedPeer.peer_id
      && row.peer !== state.p2pSelectedPeer.ip) return false;
    if (filter === "all") return true;
    if (filter === "reports") return ["report", "blame"].includes(row.message_type);
    if (filter === "received-report") return row.direction === "received"
      && row.message_type === "report";
    if (filter === "sent-report") return row.direction === "sent"
      && row.message_type === "report";
    return row.message_type === filter;
  });
  const sorted = sortLocalRows("p2p-activity-table", visible);
  const shown = sorted.slice(0, state.p2pVisibleMessages);
  byId("p2p-message-count").textContent = `${shown.length} shown · ${visible.length} matching · ${rows.length} retained`;
  const peerFilter = byId("p2p-peer-filter");
  peerFilter.hidden = !state.p2pSelectedPeer;
  peerFilter.replaceChildren();
  if (state.p2pSelectedPeer) {
    peerFilter.append(text("span", `Peer: ${state.p2pSelectedPeer.ip || "Unknown IP"} · ${shortenPeerId(state.p2pSelectedPeer.peer_id)}`));
    const clear = text("button", "×");
    clear.type = "button";
    clear.title = "Show messages from all peers";
    clear.addEventListener("click", () => {
      state.p2pSelectedPeer = null;
      state.p2pVisibleMessages = 12;
      renderP2PPeers();
      renderP2PMessages();
    });
    peerFilter.append(clear);
  }
  document.querySelectorAll("[data-p2p-filter]").forEach((button) => {
    const active = button.dataset.p2pFilter === filter;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  const more = byId("p2p-load-more");
  more.hidden = shown.length >= sorted.length;
  more.textContent = `Load more (${sorted.length - shown.length} remaining)`;
  renderTable("p2p-activity-table", shown, [
    (row) => buildTimeElement(row.timestamp, formatP2PTime),
    (row) => row.direction,
    (row) => ["report", "blame"].includes(row.message_type) ? buildEvidenceTypeCell(row) : row.message_type,
    (row) => buildP2PPeerIdentityNode(row.peer),
    (row) => buildHostOrTextNode(row.target),
    (row) => row.score === null || row.score === undefined ? "—" : numeric(row.score).toFixed(3),
    (row) => row.confidence === null || row.confidence === undefined
      ? "—" : numeric(row.confidence).toFixed(3),
  ], openP2PMessage);
  document.querySelectorAll("#p2p-activity-table tbody tr[data-clickable]").forEach((row, index) => {
    row.dataset.messageKey = buildP2PMessageKey(shown[index]);
    row.classList.toggle("selected", row.dataset.messageKey === state.p2pSelectedMessage);
  });
  const selected = rows.find((row) => buildP2PMessageKey(row) === state.p2pSelectedMessage);
  renderP2PMessageDetail(selected || null);
}

/** Build a key that identifies a P2P message, so the selected message stays selected after a reload.
 * @param {object} record P2P message or saved report.
 * @returns {string} The key.
 */
function buildP2PMessageKey(record) {
  return JSON.stringify([record.timestamp, record.report_time, record.direction,
    record.message_type, record.peer, record.target]);
}

/** Get the content of a P2P message.
 * A report that is only in the trust db has just the target, score and confidence.
 * @param {object} record The selected message or report.
 * @returns {object} The content to show and to copy.
 */
function getP2PMessageContent(record) {
  return record.message && typeof record.message === "object"
    ? record.message : record.archived_report
      ? { key: record.target, evaluation: { score: record.score, confidence: record.confidence } }
      : record;
}

/** Get the IP of a peer from what the page already knows. No network lookup is done.
 * @param {string} peerId Full peer ID.
 * @param {string} hint IP that came with the report, when there is one.
 * @returns {string} The IP, or "" when it is not known.
 */
function getP2PPeerAddress(peerId, hint = "") {
  const peers = [...(state.p2p?.peers || []), ...(state.p2pGraph?.payload?.peers || [])];
  const peer = peers.find((item) => item.peer_id === peerId);
  return validatePeerAddress(hint) || validatePeerAddress(peer?.ip) || validatePeerAddress(peerId);
}

/** Build the text label of a peer: its IP when known, then its short ID.
 * @param {string} peerId Full peer ID, or "*" for all peers.
 * @param {string} hint IP that came with the report, when there is one.
 * @returns {string} The label.
 */
function formatP2PPeerLabel(peerId, hint = "") {
  if (peerId === "*") return "* all peers";
  const ip = getP2PPeerAddress(peerId, hint);
  return `${ip && ip !== peerId ? `${ip} · ` : ""}${shortenPeerId(peerId)}`;
}

/** Build the peer cell of the P2P tables: the host label of the peer's IP and its short ID.
 * @param {string} peerId Peer ID, or "*" for all peers.
 * @returns {HTMLElement} The cell content.
 */
function buildP2PPeerIdentityNode(peerId) {
  const wrapper = document.createElement("span");
  wrapper.className = "p2p-activity-peer";
  if (peerId === "*") {
    wrapper.textContent = "* all peers";
    return wrapper;
  }
  wrapper.title = peerId || "";
  const ip = getP2PPeerAddress(peerId);
  if (ip) wrapper.append(buildHostIdentityNode(ip));
  if (ip !== peerId) {
    const id = text("code", shortenPeerId(peerId));
    id.title = peerId || "";
    wrapper.append(id);
  }
  return wrapper;
}

/** Draw the details of the selected P2P message next to the messages table.
 * @param {object|null} record The selected message, or null when none is selected.
 */
function renderP2PMessageDetail(record) {
  const panel = byId("p2p-message-detail");
  panel.replaceChildren();
  if (!record) {
    panel.append(text("p", "Select a message to inspect its content.", "muted"));
    return;
  }
  const heading = document.createElement("div");
  heading.className = "p2p-detail-heading";
  const title = document.createElement("div");
  title.append(text("h3", ["report", "blame"].includes(record.message_type) ? getEvidenceTypeLabel(record) : ["Message · ", buildTimeElement(record.timestamp)]),
    text("strong", `${record.message_type} · ${record.direction}`));
  const copy = text("button", "Copy JSON", "secondary");
  copy.type = "button";
  copy.addEventListener("click", () => copyText(panel.querySelector(".p2p-message-content").textContent, "Message JSON"));
  heading.append(title, copy);
  panel.append(heading);
  if (["report", "blame"].includes(record.message_type)) panel.append(buildPeerDetectionPanel(record));
  const facts = [
    ["Time", buildTimeElement(record.timestamp)],
    ["Direction", record.direction],
    ["Type", record.message_type],
    ["Peer", record.peer === "*" ? "* (broadcast to all peers)" :
      formatP2PPeerLabel(record.peer)],
    ["Target", record.target || "—"],
    ["Maliciousness score (1 = fully malicious)", record.score === null || record.score === undefined ? "—" : numeric(record.score).toFixed(3)],
    ["Confidence", record.confidence === null || record.confidence === undefined
      ? "—" : numeric(record.confidence).toFixed(3)],
  ];
  if (record.report_time) facts.splice(1, 0, ["Peer report time", buildTimeElement(record.report_time)]);
  const list = document.createElement("dl");
  list.className = "p2p-message-facts";
  facts.forEach(([label, value]) => {
    const detail = text("dd", value);
    if (label === "Peer") detail.title = record.peer || "";
    list.append(text("dt", label), detail);
  });
  panel.append(list, text("h4", record.archived_report ? "Stored report fields" : "Payload"));
  if (record.archived_report) panel.append(text("p", "The original message is no longer retained; these report fields remain in the trust database.", "muted"));
  const payload = text("pre", "", "p2p-message-content");
  renderJson(payload, JSON.stringify(getP2PMessageContent(record), null, 2));
  panel.append(payload);
}

/** Select a P2P message and show its details.
 * @param {object} record The message to open.
 */
function openP2PMessage(record) {
  state.p2pSelectedMessage = buildP2PMessageKey(record);
  renderP2PMessageDetail(record);
  document.querySelectorAll("#p2p-activity-table tbody tr[data-clickable]").forEach((row) => {
    row.classList.toggle("selected", row.dataset.messageKey === state.p2pSelectedMessage);
  });
}

/** Copy a text to the clipboard.
 * Uses the old copy command when the clipboard API can't be used, for example over plain HTTP.
 * @param {string} value Text to copy.
 * @param {string} label Name of what is copied, used in the message shown to the user.
 * @returns {Promise<void>} Resolves after the user is told if the copy worked.
 */
async function copyText(value, label) {
  try {
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(value);
        copied = true;
      } catch (_) { /* the clipboard API was refused, try the old copy command below. */ }
    }
    if (!copied) {
      const active = document.activeElement;
      const input = document.createElement("textarea");
      input.value = value;
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.append(input);
      try {
        input.select();
        if (!document.execCommand("copy")) throw new Error("Browser denied clipboard access");
      } finally {
        input.remove();
        active?.focus?.({ preventScroll: true });
      }
    }
    toast(`${label} copied`);
  } catch {
    toast(`Could not copy ${label.toLowerCase()}`);
  }
}

/** Draw the peers table: address, state, trust and reliability.
 * Clicking a peer filters the messages table to that peer.
 */
function renderP2PPeers() {
  const peers = sortLocalRows("p2p-peers-table", state.p2p?.peers || []);
  byId("p2p-peer-count").textContent = String(peers.length);
  renderTable("p2p-peers-table", peers, [
    (row) => row.ip ? buildHostIdentityNode(row.ip) : text("span", "Unknown IP", "muted"),
    (row) => { const id = text("code", shortenPeerId(row.peer_id), "p2p-short-id"); id.title = row.peer_id || ""; return id; },
    (row) => text("span", row.connected ? "connected" : "offline", `status ${row.connected ? "ok" : "warn"}`),
    (row) => {
      if (row.trust === null || row.trust === undefined) return "—";
      const value = text("code", numeric(row.trust).toFixed(3));
      value.title = "Slips peer trust calculated from reliability and local reputation";
      const inputs = row.trust_details;
      if (!inputs) return value;
      const wrapper = document.createElement("div");
      wrapper.className = "p2p-trust-value";
      const learned = numeric(inputs.agreement);
      wrapper.append(value, text("small", learned > 0
        ? `+${learned.toFixed(3)} from agreement`
        : inputs.local_assessed ? "Local assessment" : "Communication only"));
      wrapper.title = `Base trust: ${numeric(inputs.communication).toFixed(5)} from communication`
        + ` ${numeric(inputs.local_behavior) < 0 ? "−" : "+"} ${Math.abs(numeric(inputs.local_behavior)).toFixed(5)} from local behavior`
        + (learned > 0 ? ` + ${learned.toFixed(5)} from corroborated targets` : "")
        + ` = ${numeric(row.trust).toFixed(5)}. `
        + (inputs.local_assessed
          ? `Local maliciousness ${numeric(inputs.local_maliciousness).toFixed(3)}; confidence ${numeric(inputs.local_confidence).toFixed(3)}. `
          : `No local benign or malicious assessment. Communication alone contributes at most ${numeric(inputs.communication_limit).toFixed(3)}. `)
        + "Each peer and target IP earns agreement credit only once. Analyst reviews also adjust trust per evidence type; see Report accuracy.";
      return wrapper;
    },
    (row) => {
      const value = document.createElement("div");
      value.className = "p2p-reliability";
      value.append(text("code", row.reliability === null || row.reliability === undefined
        ? "—" : numeric(row.reliability).toFixed(3)));
      const track = document.createElement("span");
      track.className = "p2p-reliability-track";
      const fill = document.createElement("span");
      fill.style.width = `${Math.max(0, Math.min(100, numeric(row.reliability) * 100))}%`;
      track.append(fill);
      value.append(track);
      return value;
    },
    (row) => compact(row.reports_received),
    (row) => {
      const items = row.report_accuracy || [];
      if (!items.length && !row.agreed_reports) return text("span", "Not validated", "muted");
      const value = text("span", `${row.agreed_reports ? `Agreed ${row.agreed_reports} · ` : ""}TP ${row.confirmed_reports || 0} · FP ${row.false_reports || 0}`);
      value.title = `${row.agreed_reports || 0} distinct targets corroborated by local detections and other peer IDs.\n`
        + items.map((item) => `${formatEvidenceTypeName(item.evidence_type)} · ${item.rule_version.slice(0, 8)}: ${item.confirmed} TP, ${item.false_positive} FP, review adjustment ${item.adjustment.toFixed(3)}`).join("\n");
      return value;
    },
    (row) => buildTimeElement(row.last_seen, formatP2PTime),
  ], (row) => {
    state.p2pSelectedPeer = state.p2pSelectedPeer?.peer_id === row.peer_id ? null : row;
    state.p2pVisibleMessages = 12;
    byId("p2p-messages-section").open = true;
    renderP2PPeers();
    renderP2PMessages();
  });
  document.querySelectorAll("#p2p-peers-table tbody tr[data-clickable]").forEach((row, index) => {
    row.classList.toggle("selected", peers[index].peer_id === state.p2pSelectedPeer?.peer_id);
  });
}

/** Get the info of a sender or receiver shown in the P2P graph.
 * @param {string} id Peer ID, "@local" for this slips, or "*" for all peers.
 * @param {object} payload P2P graph API response.
 * @returns {object} The ID, IP, label and detail text of the peer.
 */
function getP2PGraphPeer(id, payload) {
  if (id === "@local") {
    const ip = validatePeerAddress(state.headerNetwork?.host_ip)
      || [...state.ownAddresses].find((address) => !["127.0.0.1", "::1"].includes(address) && validatePeerAddress(address)) || "";
    return { id, ip, label: `This Slips · ${state.computerName || "local"}`,
      detail: [ip, shortenPeerId(payload.local_peer_id || "Local instance")].filter(Boolean).join(" · ") };
  }
  if (id === "*") return { id, ip: "", label: "All peers", detail: "Broadcast · recipients not recorded" };
  const peer = (payload.peers || []).find((item) => item.peer_id === id);
  const ip = validatePeerAddress(peer?.ip) || validatePeerAddress(id);
  const name = state.hostNames.get(ip)?.name;
  return { id, ip, label: ip || shortenPeerId(id || "Unknown peer"), detail: name || shortenPeerId(id || "Identity not recorded") };
}

/** Group the P2P reports by sender, reported host and receiver, after applying the graph filters.
 * Only the first 1000 messages are used.
 * @param {object} payload P2P graph API response with the messages and the older saved reports.
 * @returns {object[]} One group per sender/host/receiver, each with its reports.
 */
function groupP2PGraphReports(payload) {
  const bounded = { ...payload, activity: (payload.activity || []).slice(0, 1000), reports: (payload.reports || []).slice(0, 200) };
  const rows = buildP2PMessageRows(bounded).filter((row) => ["report", "blame", "catchup"].includes(row.message_type)
    && ["sent", "received"].includes(row.direction));
  const range = byId("p2p-graph-range").value;
  const seconds = ({ "1h": 3600, "24h": 86400, "7d": 604800 })[range];
  const cutoff = Math.max(seconds ? Date.now() / 1000 - seconds : 0,
    state.networkScopeVersion < 3 && range === "connection" ? state.currentNetworkStart ?? Infinity : 0);
  const search = byId("p2p-graph-search").value.trim().toLowerCase();
  const direction = byId("p2p-graph-direction").value;
  const peer = byId("p2p-graph-peer").value;
  const type = byId("p2p-graph-type").value;
  const groups = new Map();
  rows.sort((left, right) => numeric(right.timestamp) - numeric(left.timestamp));
  rows.forEach((record) => {
    if (numeric(record.timestamp) < cutoff || (direction !== "all" && record.direction !== direction)) return;
    const sender = record.direction === "sent" ? "@local" : record.peer || "@unknown";
    const receiver = record.direction === "received" ? "@local" : record.peer || "@unknown";
    if (peer && peer !== sender && peer !== receiver) return;
    const detections = getPeerDetections(record);
    if (type && !detections.some((item) => item.evidence_type === type)) return;
    const from = getP2PGraphPeer(sender, payload), to = getP2PGraphPeer(receiver, payload);
    const target = record.target || "Host not supplied";
    const targetName = state.hostNames.get(target)?.name || "";
    const haystack = [from.id, from.ip, from.label, from.detail, to.id, to.ip, to.label, to.detail,
      target, targetName, getEvidenceTypeLabel(record), ...detections.map((item) => item.description)].join(" ").toLowerCase();
    if (search && !haystack.includes(search) && !haystack.replaceAll(" ", "_").includes(search)) return;
    const key = JSON.stringify([sender, target, receiver]);
    if (!groups.has(key)) groups.set(key, { key, sender: from, receiver: to, target, records: [], types: new Set(), latest: numeric(record.timestamp) });
    const group = groups.get(key);
    group.records.push(record);
    detections.forEach((item) => group.types.add(item.evidence_type));
  });
  return [...groups.values()];
}

/** Create one SVG element.
 * The text is set with textContent, so values sent by peers can't add markup.
 * @param {string} tag SVG element name.
 * @param {object} attributes Attributes to set on the element.
 * @param {string} content Optional text of the element.
 * @returns {SVGElement} The new element, not added to the page yet.
 */
function createP2PGraphSvgElement(tag, attributes = {}, content = "") {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, String(value)));
  if (content) node.textContent = content;
  return node;
}

/** Make an SVG element work like a button: it runs the action on click, Enter or Space.
 * @param {SVGElement} node The route or peer element.
 * @param {string} label Label read by screen readers.
 * @param {Function} action Function to run when the element is selected.
 */
function bindP2PGraphAction(node, label, action) {
  node.setAttribute("tabindex", "0");
  node.setAttribute("role", "button");
  node.setAttribute("aria-label", label);
  node.addEventListener("click", action);
  node.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); action(); }
  });
}

/** Select a route of the P2P graph and show its first report.
 * @param {string} key Key of the sender/host/receiver group.
 */
function selectP2PGraphRoute(key) {
  state.p2pGraph.selected = key;
  state.p2pGraph.highlightPeer = null;
  const first = state.p2pGraph.groups.find((group) => group.key === key)?.records[0];
  state.p2pGraph.message = first ? buildP2PMessageKey(first) : null;
  state.p2pGraph.detailLimit = 20;
  renderP2PGraphSelection();
  renderP2PGraphDetail();
  byId("p2p-graph-detail").hidden = false;
}

/** Get the key used to pick the color of an IP or peer in the graph.
 * The same IPv6 written in two ways gets the same key, so it gets the same color.
 * @param {string} identity IP address, or the ID of a peer whose IP is not known.
 * @returns {string} The IP in its standard form, or the peer ID as it is.
 */
function getP2PGraphColorKey(identity) {
  if (typeof identity === "string" && /^[\da-f:.]+$/i.test(identity)) {
    try { return new URL(`http://${identity.includes(":") ? `[${identity}]` : identity}`).hostname.replace(/^\[|\]$/g, ""); }
    catch (_) { /* not a valid IP, use the value as it is. */ }
  }
  return identity;
}

/** Give each IP and peer in the graph its own color, and keep the same color between reloads.
 * Colors of up to 3000 IPs and peers are remembered.
 * @param {object[]} groups The routes shown in the graph.
 * @returns {Map<string,string>} Color of each IP or peer, for the current theme.
 */
function assignP2PGraphColors(groups) {
  const hues = state.p2pGraph.colorHues ||= new Map();
  const identities = new Set(groups.flatMap((group) => [group.target,
    group.sender.ip || group.sender.id, group.receiver.ip || group.receiver.id]).map(getP2PGraphColorKey));
  const assigned = new Map(), used = new Set();
  [...identities].sort().forEach((identity) => {
    if (hues.has(identity) && !used.has(hues.get(identity))) {
      assigned.set(identity, hues.get(identity)); used.add(hues.get(identity));
    }
  });
  const palette = [2100, 300, 1600, 2750, 3450, 1900, 650, 3100, 2400, 1000, 100, 1350];
  [...identities].sort().forEach((identity) => {
    if (assigned.has(identity)) return;
    let hash = 2166136261;
    for (const character of identity) hash = Math.imul(hash ^ character.charCodeAt(0), 16777619) >>> 0;
    const choices = palette.slice(hash % palette.length).concat(palette.slice(0, hash % palette.length));
    let hue = choices.find((value) => !used.has(value));
    if (hue === undefined) {
      const occupied = [...used].sort((a, b) => a - b);
      let gap = -1;
      occupied.forEach((start, index) => {
        const distance = (occupied[index + 1] ?? occupied[0] + 3600) - start;
        if (distance > gap) { gap = distance; hue = (start + Math.floor(distance / 2)) % 3600; }
      });
    }
    assigned.set(identity, hue); used.add(hue);
  });
  assigned.forEach((hue, identity) => { hues.delete(identity); hues.set(identity, hue); });
  for (const identity of hues.keys()) {
    if (hues.size <= 3000) break;
    if (!identities.has(identity)) hues.delete(identity);
  }
  return new Map([...assigned].map(([identity, hue]) =>
    [identity, `hsl(${hue / 10} 62% ${document.documentElement.dataset.theme === "light" ? 32 : 72}%)`]));
}

/** Highlight the selected route or peer in the graph. The graph is not redrawn. */
function renderP2PGraphSelection() {
  const graph = state.p2pGraph;
  const svg = byId("p2p-report-graph");
  svg.querySelectorAll(".p2p-graph-peer").forEach((node) => {
    node.setAttribute("aria-pressed", String(node.dataset.peer === graph.highlightPeer));
  });
  svg.querySelectorAll("[data-route]").forEach((node) => {
    const group = graph.groups.find((item) => item.key === node.dataset.route);
    const selected = group?.key === graph.selected;
    node.classList.toggle("selected", selected);
    node.classList.toggle("related", Boolean(group && [group.sender.id, group.receiver.id].includes(graph.highlightPeer)));
    node.setAttribute("aria-pressed", String(selected));
  });
  const highlighted = graph.groups.flatMap((group) => [group.sender, group.receiver]).find((peer) => peer.id === graph.highlightPeer);
  if (!highlighted) graph.highlightPeer = null;
  const selected = graph.groups.find((group) => group.key === graph.selected);
  byId("p2p-graph-selection").textContent = highlighted
    ? `Highlighted ${highlighted.label}. All routes remain visible; use Peer above to filter.`
    : selected ? `Selected report about ${selected.target}. All routes remain visible.`
    : "Select a report to inspect it; select a peer to highlight its routes.";
  byId("p2p-graph-clear").disabled = !highlighted && !selected;
}

/** Draw the P2P graph as three fixed columns: sender, reported host, receiver.
 * @param {object[]} groups The routes to draw.
 */
function drawP2PGraph(groups) {
  const svg = byId("p2p-report-graph");
  const scroll = byId("p2p-graph-scroll");
  const savedScroll = [scroll.scrollLeft, scroll.scrollTop];
  const height = Math.max(200, groups.length * 106 + 80);
  svg.setAttribute("viewBox", `0 0 1200 ${height}`);
  svg.replaceChildren();
  const definitions = createP2PGraphSvgElement("defs");
  const marker = createP2PGraphSvgElement("marker", { id: "p2p-graph-arrow", markerWidth: 10, markerHeight: 10, refX: 8, refY: 4, orient: "auto", markerUnits: "userSpaceOnUse" });
  marker.append(createP2PGraphSvgElement("path", { d: "M0,0 L8,4 L0,8 Z", class: "p2p-graph-arrow" }));
  definitions.append(marker); svg.append(definitions);
  [[146, "Reporting peer"], [600, "Report about host"], [1054, "Recipient"]].forEach(([x, label]) =>
    svg.append(createP2PGraphSvgElement("text", { x, y: 32, class: "p2p-graph-column", "text-anchor": "middle" }, label)));
  const colors = assignP2PGraphColors(groups);
  /** Get the color of an IP or peer. */
  const color = (identity) => colors.get(getP2PGraphColorKey(identity));
  const positions = {};
  ["sender", "receiver"].forEach((role) => {
    const nodes = new Map();
    groups.forEach((group, index) => {
      if (!nodes.has(group[role].id)) nodes.set(group[role].id, { peer: group[role], slots: [] });
      nodes.get(group[role].id).slots.push(110 + index * 106);
    });
    positions[role] = new Map();
    [...nodes.values()].map((entry) => ({ ...entry, desired: entry.slots.reduce((a, b) => a + b, 0) / entry.slots.length }))
      .sort((a, b) => a.desired - b.desired || a.peer.id.localeCompare(b.peer.id))
      .forEach((entry, index, entries) => {
        const previous = index ? positions[role].get(entries[index - 1].peer.id).y + 88 : 110;
        const y = Math.max(previous, Math.min(entry.desired, height - 70 - (entries.length - index - 1) * 88));
        positions[role].set(entry.peer.id, { ...entry.peer, y });
      });
  });
  /** Cut a text to `limit` characters and end it with "…". */
  const short = (value, limit) => value.length > limit ? `${value.slice(0, limit - 1)}…` : value;
  groups.forEach((group, index) => {
    const y = 110 + index * 106;
    const route = createP2PGraphSvgElement("g", { class: "p2p-graph-route", "data-route": group.key });
    route.style.setProperty("--target-color", color(group.target));
    route.style.setProperty("--sender-color", color(group.sender.ip || group.sender.id));
    route.style.setProperty("--receiver-color", color(group.receiver.ip || group.receiver.id));
    const fromY = positions.sender.get(group.sender.id).y, toY = positions.receiver.get(group.receiver.id).y;
    route.append(createP2PGraphSvgElement("path", { d: `M276,${fromY} C350,${fromY} 370,${y} 438,${y}`, "marker-end": "url(#p2p-graph-arrow)" }),
      createP2PGraphSvgElement("path", { d: `M790,${y} C850,${y} 850,${toY} 924,${toY}`, "marker-end": "url(#p2p-graph-arrow)" }));
    bindP2PGraphAction(route, `Inspect ${group.records.length} reports about ${group.target} from ${group.sender.label} to ${group.receiver.label}`, () => selectP2PGraphRoute(group.key));
    route.classList.toggle("selected", group.key === state.p2pGraph.selected);
    route.classList.toggle("related", [group.sender.id, group.receiver.id].includes(state.p2pGraph.highlightPeer));
    route.setAttribute("aria-pressed", String(group.key === state.p2pGraph.selected));
    const card = createP2PGraphSvgElement("g", { class: "p2p-graph-report" });
    const names = [...group.types].map(formatEvidenceTypeName).join(" + ") || "Evidence type unavailable";
    card.append(createP2PGraphSvgElement("rect", { x: 442, y: y - 38, width: 348, height: 76, rx: 10 }),
      createP2PGraphSvgElement("title", {}, `${group.target}\n${names}\n${group.records.length} recorded messages\nLast report: ${buildTimeTooltip(group.latest)}`),
      createP2PGraphSvgElement("text", { x: 458, y: y - 16, class: "p2p-graph-target" }, short(`About ${group.target}`, 37)),
      createP2PGraphSvgElement("text", { x: 458, y: y + 6, class: "p2p-graph-evidence" }, short(names, 44)),
      createP2PGraphSvgElement("text", { x: 458, y: y + 26, class: "p2p-graph-meta" }, `${group.records.length} report${group.records.length === 1 ? "" : "s"} · ${formatP2PTime(group.latest)}`));
    route.append(card); svg.append(route);
  });
  ["sender", "receiver"].forEach((role) => positions[role].forEach((peer) => {
    const x = role === "sender" ? 16 : 924;
    const node = createP2PGraphSvgElement("g", { class: `p2p-graph-peer${peer.id === "@local" ? " graph-local" : ""}`,
      "data-peer": peer.id });
    node.style.setProperty("--peer-color", color(peer.ip || peer.id));
    node.append(createP2PGraphSvgElement("rect", { x, y: peer.y - 34, width: 260, height: 68, rx: 10 }),
      createP2PGraphSvgElement("title", {}, `${peer.label}\n${peer.detail}\n${peer.id === "@local" ? state.p2pGraph.payload.local_peer_id || "This instance" : peer.id}`),
      createP2PGraphSvgElement("text", { x: x + 14, y: peer.y - 6, class: "p2p-graph-peer-name" }, short(peer.label, 28)),
      createP2PGraphSvgElement("text", { x: x + 14, y: peer.y + 17, class: "p2p-graph-meta" }, short(peer.detail, 33)));
    bindP2PGraphAction(node, `Highlight reports involving ${peer.label}`, () => {
      state.p2pGraph.highlightPeer = state.p2pGraph.highlightPeer === peer.id ? null : peer.id;
      state.p2pGraph.selected = null; state.p2pGraph.message = null;
      renderP2PGraphSelection(); renderP2PGraphDetail();
    });
    node.setAttribute("aria-pressed", String(state.p2pGraph.highlightPeer === peer.id));
    svg.append(node);
  }));
  svg.style.width = `${state.p2pGraph.zoom * 100}%`;
  scroll.scrollLeft = savedScroll[0]; scroll.scrollTop = savedScroll[1];
}

/** Returns true if a report has a detection that happened before we connected to the current network.
 * @param {object} record P2P message with the times of its detections.
 * @returns {boolean} True if the "current network" filter would hide the detection.
 */
function isP2PReportBeforeConnection(record) {
  const start = numeric(state.currentNetworkStart);
  return start > 0 && getPeerDetections(record).some((item) => numeric(item.observed_at) > 0 && numeric(item.observed_at) < start);
}

/** Open the Hosts tab on a reported host to see its local alerts or evidence.
 * @param {string} target IP of the reported host.
 * @param {string} activity Which list to open in the host page, like "alerts" or "evidence".
 */
async function openP2PGraphHost(target, activity) {
  const graph = state.p2pGraph;
  const group = graph.groups.find((item) => item.key === graph.selected);
  const report = group?.records.find((item) => buildP2PMessageKey(item) === graph.message) || group?.records[0];
  const includeEarlier = report?.direction === "sent" && isP2PReportBeforeConnection(report)
    && byId("p2p-graph-range").value === "connection";
  if (includeEarlier) {
    state.networkOnly = false;
    byId("network-filter").checked = false;
    resetViewsAfterNetworkChange(false);
  }
  byId("host-range").value = "all";
  byId("host-from").hidden = byId("host-to").hidden = true;
  state.hostActivity = activity;
  state.hostActivityPreferred = true;
  await inspectHost(target);
  if (includeEarlier) {
    toast("Showing full-run history across network connections to include the original detection.");
  }
}

/** Draw the reports of the selected route and the details of the selected report. */
function renderP2PGraphDetail() {
  const graph = state.p2pGraph;
  const group = graph.groups.find((item) => item.key === graph.selected);
  const panel = byId("p2p-graph-detail");
  panel.hidden = !group;
  if (!group) {
    if (graph.detailSignature !== "empty") panel.replaceChildren(text("p", "Select a report card or arrow to inspect its evidence and reported network activity.", "muted"));
    graph.detailSignature = "empty";
    return;
  }
  const selected = group.records.find((record) => buildP2PMessageKey(record) === graph.message) || group.records[0];
  const signature = JSON.stringify([group.key, group.records, buildP2PMessageKey(selected), graph.detailLimit, group.sender, group.receiver, state.networkOnly, state.currentNetworkStart, byId("p2p-graph-range").value]);
  if (signature === graph.detailSignature) return;
  graph.detailSignature = signature;
  const preserveRaw = graph.detailSelection === buildP2PMessageKey(selected)
    && panel.querySelector("details.json-details")?.open;
  graph.detailSelection = buildP2PMessageKey(selected);
  const top = panel.scrollTop;
  panel.replaceChildren();
  panel.append(text("h3", `Reports about ${group.target}`));
  const summary = text("p", "", "p2p-graph-delivery");
  summary.append(text("strong", group.sender.label), document.createTextNode(" → "), text("strong", group.receiver.label));
  panel.append(summary, text("p", `${group.records.length} recorded message${group.records.length === 1 ? "" : "s"} · ${group.types.size} evidence type${group.types.size === 1 ? "" : "s"}`, "muted"));
  if (group.receiver.id === "*") panel.append(text("p", "Sent as a broadcast. Individual recipients are not recorded.", "muted"));
  if (isP2PReportBeforeConnection(selected)) {
    panel.append(text("p", `Originally detected before the current network connection; this graph shows when the report was ${selected.direction === "sent" ? "sent" : "received"}.${selected.direction === "sent" ? " Open local evidence or alerts to include the original detection history." : ""}`, "muted p2p-graph-history-note"));
  }
  const ip = validatePeerAddress(group.target);
  if (ip) {
    const actions = text("div", "", "p2p-graph-detail-actions");
    [["Open local evidence", "evidence"], ["Open local alerts", "alerts"]].forEach(([label, activity]) => {
      const button = text("button", label, "secondary"); button.type = "button";
      button.addEventListener("click", () => openP2PGraphHost(ip, activity).catch(() => {}));
      actions.append(button);
    });
    panel.append(actions);
  }
  const table = document.createElement("table"); table.className = "p2p-graph-report-list";
  table.setAttribute("aria-label", "Reports on selected route");
  const head = document.createElement("thead"), headings = document.createElement("tr");
  ["Message time", "Evidence", "Confidence"].forEach((label) => headings.append(text("th", label)));
  head.append(headings); table.append(head);
  const body = document.createElement("tbody");
  group.records.slice(0, graph.detailLimit || 20).forEach((record) => {
    const row = document.createElement("tr"); const key = buildP2PMessageKey(record);
    row.classList.toggle("selected", key === buildP2PMessageKey(selected));
    const time = document.createElement("td"), button = text("button", buildTimeElement(record.timestamp, formatP2PTime), "p2p-graph-report-select");
    button.title = buildTimeTooltip(record.timestamp);
    button.type = "button"; button.setAttribute("aria-label", `Inspect report ${formatP2PTime(record.timestamp)} ${getEvidenceTypeLabel(record)}`);
    button.addEventListener("click", () => { graph.message = key; renderP2PGraphDetail(); });
    time.append(button);
    row.append(time, text("td", getEvidenceTypeLabel(record)), text("td", record.confidence == null ? "—" : `${Math.round(numeric(record.confidence) * 100)}%`));
    body.append(row);
  });
  table.append(body); const wrap = text("div", "", "table-wrap"); wrap.append(table); panel.append(wrap);
  if (group.records.length > (graph.detailLimit || 20)) {
    const more = text("button", "Show more reports", "secondary"); more.type = "button";
    more.addEventListener("click", () => { graph.detailLimit = (graph.detailLimit || 20) + 20; renderP2PGraphDetail(); });
    panel.append(more);
  }
  const report = { ...selected, peer_ip: (graph.payload.peers || []).find((item) => item.peer_id === selected.peer)?.ip };
  panel.append(text("p", `Selected report · maliciousness ${selected.score == null ? "unavailable" : numeric(selected.score).toFixed(3)} · confidence ${selected.confidence == null ? "unavailable" : `${Math.round(numeric(selected.confidence) * 100)}%`}`, "muted"),
    buildPeerDetectionPanel(report), rawBlock(getP2PMessageContent(selected), "P2P message"));
  if (preserveRaw) panel.querySelector("details.json-details").open = true;
  panel.scrollTop = top;
}

/** Redraw the P2P graph, only when its routes or the selection changed. */
function renderP2PGraph() {
  const graph = state.p2pGraph;
  if (!graph.payload) return;
  const all = groupP2PGraphReports(graph.payload);
  const limit = Math.min(48, Math.max(1, Number(byId("p2p-graph-limit").value) || 12));
  const visible = all.slice(0, limit).sort((a, b) => a.sender.id.localeCompare(b.sender.id)
    || a.receiver.id.localeCompare(b.receiver.id) || a.target.localeCompare(b.target));
  graph.groups = visible;
  if (!visible.some((group) => group.key === graph.selected)) { graph.selected = null; graph.message = null; }
  const reports = all.reduce((count, group) => count + group.records.length, 0);
  byId("p2p-graph-status").textContent = `Showing ${visible.length} of ${all.length} routes, from ${reports} saved report${reports === 1 ? "" : "s"}. Connection updates are not counted here.`;
  byId("p2p-graph-empty").hidden = visible.length > 0;
  byId("p2p-graph-scroll").hidden = !visible.length;
  const signature = JSON.stringify([visible.map((group) => [group.key, group.records, group.sender, group.receiver]), state.computerName, document.documentElement.dataset.theme]);
  if (signature !== graph.signature) { drawP2PGraph(visible); graph.signature = signature; }
  renderP2PGraphSelection();
  renderP2PGraphDetail();
}

/** Load the data of the P2P graph and fill its peer and type filters. */
async function loadP2PGraph() {
  const payload = await api("p2p-graph", `/api/p2p-graph?${rangeQuery("p2p-graph")}`);
  if (!payload) return;
  state.p2pGraph.payload = payload;
  /** Fill a <select> with new options and keep the selected one when it is still there. */
  const replaceOptions = (id, options, first) => {
    const select = byId(id), selected = select.value;
    const signature = JSON.stringify(options);
    if (select.dataset.options === signature) return;
    select.replaceChildren(text("option", first)); select.firstChild.value = "";
    options.forEach(([value, label]) => { const option = text("option", label); option.value = value; select.append(option); });
    if (options.some(([value]) => value === selected)) select.value = selected;
    select.dataset.options = signature;
  };
  const rows = buildP2PMessageRows(payload);
  const identities = [...new Set(rows.map((record) => record.peer).filter(Boolean))].sort();
  replaceOptions("p2p-graph-peer", identities.map((id) => {
    const peer = getP2PGraphPeer(id, payload); return [id, `${peer.label}${peer.detail ? ` · ${peer.detail}` : ""}`];
  }), "All peers");
  const types = [...new Set(rows.flatMap((record) => getPeerDetections(record).map((item) => item.evidence_type)))].sort();
  replaceOptions("p2p-graph-type", types.map((type) => [type, formatEvidenceTypeName(type)]), "All evidence types");
  renderP2PGraph();
  if (!state.p2pGraph.namesRequestedAt || Date.now() - state.p2pGraph.namesRequestedAt > 60000) {
    state.p2pGraph.namesRequestedAt = Date.now();
    const ips = [...new Set(state.p2pGraph.groups.flatMap((group) =>
      [group.sender.ip, group.receiver.ip, validatePeerAddress(group.target)]).filter(Boolean))].slice(0, 100);
    ips.filter((ip) => !state.hostNames.has(ip) || Date.now() - state.hostNames.get(ip).checkedAt > 60000)
      .forEach((ip) => state.pendingHostNames.add(ip));
    if (state.pendingHostNames.size) loadHostNames();
  }
}

/** Connect the filters and the zoom buttons of the P2P graph to their handlers. */
function bindP2PGraph() {
  byId("p2p-graph-clear").addEventListener("click", () => {
    state.p2pGraph.selected = null; state.p2pGraph.highlightPeer = null; state.p2pGraph.message = null;
    renderP2PGraphSelection(); renderP2PGraphDetail();
  });
  ["direction", "peer", "type", "range", "limit"].forEach((name) => byId(`p2p-graph-${name}`).addEventListener("change", renderP2PGraph));
  let timer;
  byId("p2p-graph-search").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(renderP2PGraph, 200); });
  byId("p2p-graph-search").addEventListener("keydown", (event) => { if (event.key === "Enter") { clearTimeout(timer); renderP2PGraph(); } });
  byId("p2p-graph-reset").addEventListener("click", () => {
    byId("p2p-graph-search").value = ""; byId("p2p-graph-peer").value = ""; byId("p2p-graph-type").value = "";
    byId("p2p-graph-direction").value = "all";
    const range = byId("p2p-graph-range");
    const defaultRange = state.defaultHistoryRange || "24h";
    range.value = [...range.options].some((option) => option.value === defaultRange) ? defaultRange : "all";
    renderP2PGraph();
  });
  [["zoom-in", 0.25], ["zoom-out", -0.25], ["fit", 0]].forEach(([name, amount]) => {
    byId(`p2p-graph-${name}`).addEventListener("click", () => {
      state.p2pGraph.zoom = amount ? Math.min(2, Math.max(0.75, state.p2pGraph.zoom + amount)) : 1;
      byId("p2p-report-graph").style.width = `${state.p2pGraph.zoom * 100}%`;
    });
  });
}

/** Ask the server to continue the catch-up with a peer, to get the next part of its history.
 * @param {string} peer Full ID of a peer from the catch-up transfers table.
 * @returns {Promise<object>} Status of the transfer: queued or receiving.
 */
async function continueP2PCatchup(peer) {
  const response = await fetch("/api/p2p-catchup/resume", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({peer}),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
  return payload;
}

/** Draw the P2P catch-up tab: the history received from peers and how far the catch-up with each peer got.
 * @param {object} payload Catch-up API response with the history and the transfers.
 */
function renderP2PCatchup(payload = {}) {
  const allRecords = payload.incidents || [];
  const records = sortLocalRows("p2p-catchup-table", allRecords.filter((record) => Boolean(record.via)));
  const localTotal = payload.local_total ?? allRecords.filter((record) => !record.via).length;
  const importedTotal = payload.imported_total ?? Math.max(0, numeric(payload.total) - localTotal);
  const connected = payload.connected_peers ?? state.p2p?.counts?.connected;
  const messages = sortLocalRows("p2p-catchup-exchanges", (payload.activity || state.p2p?.activity || []).filter((item) =>
    ["catchup_request", "catchup_page"].includes(item.message_type) && (!payload.network || item.network === payload.network)).slice(0, 100));
  const transfers = payload.transfers || [];
  const status = byId("p2p-catchup-status");
  const receiving = transfers.filter((item) => item.state === "receiving").length;
  const partial = transfers.some((item) => item.state === "partial");
  status.textContent = receiving ? `Receiving network history from ${receiving} peers…`
    : partial ? "Partial history received; transfer limits or a timeout left gaps."
    : transfers.some((item) => item.state === "complete") ? "Catch-up complete with responding peers."
    : "Waiting for peers that support network catch-up.";
  if (connected === 0) status.textContent = "No peers connected.";
  const counts = byId("p2p-catchup-counts");
  counts.replaceChildren();
  [[importedTotal, "Received"], [records.length, "Shown"], [localTotal, "Available to share"]].forEach(([value, label]) => {
    const metric = text("span", "");
    metric.append(text("strong", compact(value)), text("small", label));
    counts.append(metric);
  });
  counts.title = `${importedTotal} incident summaries received from peers; ${records.length} shown. ${localTotal} local summaries available to share; storing them does not send them.`;
  const exchanges = byId("p2p-catchup-exchange-section");
  if (!exchanges.dataset.initialized || (exchanges.dataset.hasMessages === "false" && messages.length)) exchanges.open = messages.length > 0;
  exchanges.dataset.initialized = "true";
  exchanges.dataset.hasMessages = String(messages.length > 0);
  byId("p2p-catchup-exchange-count").textContent = compact(messages.length);
  const exchangeDetail = byId("p2p-catchup-exchange-detail");
  exchangeDetail.hidden = true;
  exchangeDetail.replaceChildren();
  /** Build a key that identifies one catch-up message, so the selected one stays selected after a reload. */
  const buildExchangeKey = (item) => JSON.stringify([item.timestamp, item.direction, item.peer, item.message_type, item.nonce, item.after, item.cursor]);
  /** Show the details of one catch-up request or response. */
  const inspectExchange = (item) => {
    state.p2pCatchupSelection = {kind: "exchange", key: buildExchangeKey(item)};
    byId("p2p-catchup-detail").hidden = true;
    exchangeDetail.hidden = false;
    exchangeDetail.replaceChildren();
    const request = item.message_type === "catchup_request";
    const action = item.direction === "sent"
      ? request ? `This Slips requested information from ${formatP2PPeerLabel(item.peer)}` : `This Slips queued a reply to ${formatP2PPeerLabel(item.peer)}`
      : request ? `${formatP2PPeerLabel(item.peer)} requested information from this Slips` : `This Slips received a reply from ${formatP2PPeerLabel(item.peer)}`;
    const heading = text("h4", action);
    heading.title = item.peer || "";
    exchangeDetail.append(heading, text("p", [buildTimeElement(item.timestamp), ` · ${item.lane === "fresh" ? "Recent warnings and withdrawals" : "Incident history"}`]));
    if (item.since || item.requested_since) exchangeDetail.append(text("p", ["Requested observations since ", buildTimeElement(item.since || item.requested_since)]));
    if (!request) {
      exchangeDetail.append(text("p", `${numeric(item.records)} records in this reply${item.more ? " · more pages available" : ""}`));
      const list = document.createElement("ul");
      (item.incidents || []).forEach((record) => {
        const line = text("li", [`${record.target} · ${formatEvidenceTypeName(record.evidence_type)} · observed by ${formatP2PPeerLabel(record.author)} · ${record.state} · `, buildTimeElement(record.last_seen)]);
        line.title = record.author || "";
        list.append(line);
      });
      exchangeDetail.append(list);
    }
    exchangeDetail.append(rawBlock(item, "Catch-up request or reply"));
  };
  renderTable("p2p-catchup-exchanges", messages, [
    (item) => buildTimeElement(item.timestamp, formatP2PTime),
    (item) => item.direction === "sent" ? "This Slips → peer" : "Peer → this Slips",
    (item) => buildP2PPeerIdentityNode(item.peer),
    (item) => item.message_type === "catchup_request" ? "Request" : "Reply",
    (item) => item.lane === "fresh" ? "Recent warnings and withdrawals" : "Incident history",
    (item) => item.message_type === "catchup_page" ? numeric(item.records) : "—",
  ], inspectExchange);
  const selectedExchange = state.p2pCatchupSelection?.kind === "exchange"
    ? messages.find((item) => buildExchangeKey(item) === state.p2pCatchupSelection.key) : null;
  if (selectedExchange) inspectExchange(selectedExchange);
  if (!messages.length) byId("p2p-catchup-exchanges").querySelector("tbody td").textContent = "No catch-up requests or replies recorded in this run for this network.";
  const incidentDetail = byId("p2p-catchup-detail");
  incidentDetail.hidden = true;
  incidentDetail.replaceChildren();
  const transferRows = sortLocalRows("p2p-catchup-transfers-table", transfers);
  renderTable("p2p-catchup-transfers-table", transferRows, [
    (item) => buildP2PPeerIdentityNode(item.peer),
    (item) => {
      const stateNames = {partial: "Paused", complete: "Complete", receiving: "Receiving", pending: "Queued", unsupported: "Unsupported", cooldown: "Waiting"};
      const progress = text("span", "", "p2p-transfer-progress");
      progress.append(text("strong", stateNames[item.state] || item.state || "Waiting", `p2p-transfer-state ${item.state || ""}`),
        text("small", item.lane === "fresh" ? "Recent activity" : item.lane === "history" ? "Incident history" : ""));
      if (item.coverage_start) progress.append(text("small", ["History since ", buildTimeElement(item.coverage_start)]));
      if (item.state === "receiving" && item.waiting && item.retries > 1 && item.retry_limit) {
        progress.append(text("small", `Retry ${item.retries - 1} of ${item.retry_limit} · ${item.retry_interval_seconds} seconds apart`));
      }
      if (item.state === "partial" && item.pause_reason) progress.append(text("small", item.pause_reason));
      return progress;
    },
    (item) => compact(item.received || 0),
    (item) => compact(item.skipped || 0),
    (item) => formatBytes(item.bytes || 0),
    (item) => {
      if (!["partial", "complete"].includes(item.state)) return "—";
      const resume = text("button", item.state === "partial" ? "Continue catch-up" : "Check again", "secondary");
      resume.type = "button";
      resume.title = item.state === "partial" ? "Request another bounded transfer after a timeout or transfer limit" : "Ask this peer for newer incident summaries";
      resume.addEventListener("click", async () => {
        const feedback = byId("p2p-catchup-action-status");
        feedback.hidden = false;
        feedback.classList.remove("error");
        feedback.textContent = `Requesting catch-up from ${formatP2PPeerLabel(item.peer)}…`;
        resume.disabled = true;
        try {
          const result = await continueP2PCatchup(item.peer);
          feedback.textContent = result.status === "receiving" ? `Already receiving from ${formatP2PPeerLabel(item.peer)}.` : `Catch-up queued for ${formatP2PPeerLabel(item.peer)}; waiting for the peer.`;
          await loadP2P();
        } catch (error) {
          feedback.classList.add("error");
          feedback.textContent = `Could not continue catch-up: ${error.message}`;
        } finally { resume.disabled = false; }
      });
      return resume;
    },
  ]);
  const body = byId("p2p-catchup-table").querySelector("tbody");
  body.replaceChildren();
  records.forEach((record) => {
    const row = document.createElement("tr");
    const labels = ["info", "low", "medium", "high", "critical"];
    const authors = document.createElement("span");
    authors.append(buildP2PPeerIdentityNode(record.author));
    if (record.via && record.author !== record.via) authors.append(text("span", " via "), buildP2PPeerIdentityNode(record.via));
    const values = [buildTimeElement(record.last_seen), record.target, formatEvidenceTypeName(record.evidence_type),
      labels[record.threat] || "unknown", `${Math.round(numeric(record.confidence) * 100)}%`,
      authors,
      text("span", [record.state === "withdrawn" ? "Withdrawn" : record.expired ? "Historical · expired" : "Recently observed",
        ...(record.protection?.state && record.protection.expires > Date.now()/1000
          ? [` · firewall ${record.protection.state} until `, buildTimeElement(record.protection.expires)] : [])])];
    values.forEach((value) => row.append(cell(value)));
    row.title = `${record.description || ""}\nFirst observed: ${buildTimeTooltip(record.first_seen)}\nReceived: ${buildTimeTooltip(record.received)}\nExpires: ${buildTimeTooltip(record.expires)}\n${record.count || 1} observations · ${record.victim?.value ? `affected host ${record.victim.value}` : "affected host not supplied"}`;
    row.dataset.clickable = "true";
    row.tabIndex = 0;
    const incidentKey = JSON.stringify([record.author, record.incident]);
    /** Show the details of one incident from the catch-up history. */
    const inspect = () => {
      state.p2pCatchupSelection = {kind: "incident", key: incidentKey};
      exchangeDetail.hidden = true;
      const detail = byId("p2p-catchup-detail"); detail.hidden = false; detail.replaceChildren();
      const delivery = text("p", "Observed by ");
      delivery.append(buildP2PPeerIdentityNode(record.author));
      if (record.via && record.author !== record.via) delivery.append(text("span", " → forwarded by "), buildP2PPeerIdentityNode(record.via));
      delivery.append(text("span", " → this Slips"));
      detail.append(text("h4", `${formatEvidenceTypeName(record.evidence_type)} · ${record.target}`), text("p", record.description || ""),
        text("p", `${record.target} → ${record.victim?.value || "affected host not supplied"}${record.dst_port ? ` · destination port ${record.dst_port}` : ""}`),
        delivery,
        text("p", ["First observed ", buildTimeElement(record.first_seen), " · last observed ", buildTimeElement(record.last_seen), " · received ", buildTimeElement(record.received), " · expires ", buildTimeElement(record.expires)]));
      detail.append(rawBlock(record, "Network catch-up incident"));
    };
    row.addEventListener("click", inspect);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") inspect(); });
    body.append(row);
    if (state.p2pCatchupSelection?.kind === "incident" && state.p2pCatchupSelection.key === incidentKey) inspect();
  });
  if (!records.length) { const row = document.createElement("tr"); const cell = text("td", "No imported incidents in this network.", "empty-state"); cell.colSpan = 7; row.append(cell); body.append(row); }
}

async function loadP2P() {
  const params = rangeQuery("p2p");
  const payload = await api("p2p", `/api/p2p?${params}`);
  if (!payload) return;
  state.p2p = payload;
  renderP2PCatchup(payload.catch_up);
  const counts = payload.counts || {};
  byId("p2p-disabled").hidden = payload.enabled;
  byId("p2p-stats").hidden = !payload.enabled;
  if (!payload.enabled) {
    byId("p2p-status").textContent = "P2P not enabled in this run.";
    return;
  }
  let status = "P2P worker stopped. Check the Logs tab for the startup error.";
  if (payload.worker_running !== false) {
    if (!payload.listener) status = "P2P is waiting for Pigeon to announce its listener.";
    else if (counts.connected) status = `${counts.connected} of ${counts.known || 0} known peers connected`;
    else status = "P2P is listening. No peers are connected.";
  }
  byId("p2p-status").textContent = status;
  const receivedReports = numeric(counts.reports_received);
  byId("p2p-report-status").textContent = receivedReports
    ? `${compact(receivedReports)} detection reports received in the current scoring window. Peer evidence has a From P2P tag in Evidence, and alerts with peer evidence show Includes P2P.`
    : "No detection reports received in the current scoring window. Connections and pings do not create P2P evidence or alert tags. Earlier reports stay in recent messages and the report graph.";
  byId("p2p-message-summary").textContent = `${compact(counts.reports_sent)} reports sent · ${compact(receivedReports)} received`;
  byId("p2p-updated").replaceChildren(document.createTextNode("Updated "), buildTimeElement(Date.now(), formatShortTime));
  const reliability = (payload.peers || []).filter((peer) => peer.reliability !== null
    && peer.reliability !== undefined).map((peer) => Number(peer.reliability))
    .filter((value) => Number.isFinite(value));
  const average = reliability.length
    ? (reliability.reduce((sum, value) => sum + value, 0) / reliability.length).toFixed(2) : "—";
  setSummaryCards([
    ["Connected peers", `${compact(counts.connected)} / ${compact(counts.known)}`],
    ["Reports sent · current window", compact(counts.reports_sent)],
    ["Reports received · current window", compact(counts.reports_received)],
    ["Requests sent / received · current window", `${compact(counts.requests_sent)} / ${compact(counts.requests_received)}`],
    ["Average reliability", average],
  ], "p2p-summary");
  const identity = byId("p2p-identity");
  identity.replaceChildren();
  [["Local peer ID", payload.local_peer_id],
    ["Listen address", payload.listener]].forEach(([label, value]) => {
    const line = document.createElement("div");
    line.className = "p2p-identity-row";
    const summary = label === "Local peer ID" ? shortenPeerId(value) : shortenP2PAddress(value);
    const code = text("code", value ? summary : "—");
    code.title = value || "";
    const copy = text("button", "Copy", "p2p-copy-link");
    copy.type = "button";
    copy.addEventListener("click", () => copyText(value, label));
    line.append(text("span", label), code);
    if (value) line.append(copy);
    identity.append(line);
  });
  const timeBounds = getP2PChartTimeBounds(payload);
  renderP2PMetricChart(payload.trust_history || [], payload.peers || [], "reliability", timeBounds);
  renderP2PMetricChart(payload.calculated_trust_history || [], payload.peers || [], "trust", timeBounds);
  renderP2PPeers();
  renderP2PMessages();
}

async function loadHosts() {
  syncFilterPopups();
  const page = state.pages.hosts;
  const revision = page.revision;
  const generation = (page.refreshGeneration || 0) + 1;
  page.refreshGeneration = generation;
  page.refreshing = true;
  state.requests.get("hostsMore")?.abort();
  state.requests.get("hostsRefreshMore")?.abort();
  const path = listPath("hosts");
  const wanted = Math.max(100, page.items.length);
  const scroll = document.querySelector(".hosts-list-table").scrollTop;
  /** Returns true if this is still the newest reload and the filters did not change since it started. */
  const valid = () => page.refreshGeneration === generation
    && page.revision === revision && listPath("hosts") === path;
  try {
    const payload = await api("hosts", path);
    if (!payload || !valid()) return;
    const rows = [...payload.items];
    const known = new Set(rows.map((row) => row.device_id || row.ip));
    let next = payload.next_cursor;
    /** Draw the hosts loaded so far in the table and put the scroll back where it was. */
    const publish = () => {
      payload.items = [...rows];
      payload.page_size = rows.length;
      payload.next_cursor = next;
      rows.forEach(rememberHostRecord);
      refreshHostLabels();
      applyPage("hosts", payload);
      renderHostFilterChips();
      renderHostsPage();
      document.querySelector(".hosts-list-table").scrollTop = scroll;
    };
    // when the user scrolled down, wait for all the pages before redrawing so the table does not jump.
    const published = !scroll || page.items.length <= rows.length;
    if (published) publish();
    let extended = false;
    while (rows.length < wanted && next) {
      const params = new URLSearchParams(path.split("?", 2)[1]);
      params.set("cursor", next);
      const following = await api("hostsRefreshMore", `/api/hosts?${params}`);
      if (!following || !valid()) return;
      following.items.forEach((row) => {
        const key = row.device_id || row.ip;
        if (!known.has(key)) { known.add(key); rows.push(row); }
      });
      extended = true;
      if (following.next_cursor === next) break;
      next = following.next_cursor;
    }
    if (extended || !published) publish();
  } finally {
    if (page.refreshGeneration === generation) page.refreshing = false;
  }
}

/** Load the next page of hosts and add it to the end of the table. */
async function loadMoreHosts() {
  const page = state.pages.hosts;
  if (!page.next || page.loadingMore || page.refreshing) return;
  page.loadingMore = true;
  const revision = page.revision;
  const params = new URLSearchParams(listPath("hosts").split("?", 2)[1]);
  params.set("cursor", page.next);
  try {
    const payload = await api("hostsMore", `/api/hosts?${params}`);
    if (!payload || page.revision !== revision) return;
    payload.items.forEach(rememberHostRecord);
    const known = new Set(page.items.map((row) => row.ip));
    page.items.push(...payload.items.filter((row) => !known.has(row.ip)));
    page.next = payload.next_cursor;
    page.total = payload.total;
    renderHostsPage();
  } finally {
    if (page.revision === revision) page.loadingMore = false;
  }
}

/** Load the next page of hosts when the table is scrolled close to its end. */
function loadMoreHostsNearScrollEnd() {
  if (state.activeTab !== "hosts" || state.host || byId("hosts-list-view").hidden) return;
  const table = document.querySelector(".hosts-list-table");
  if (table.scrollTop + table.clientHeight >= table.scrollHeight - 250) {
    loadMoreHosts().catch(() => {});
  }
}

/** Draw the Hosts table with all the hosts loaded so far. */
function renderHostsPage() {
  const page = state.pages.hosts;
  renderTable("hosts-table", page.items, [
    (row) => buildHostIdentityNode(getPreferredHostIp(row)),
    (row) => {
      const value = document.createElement("span");
      value.className = "hosts-mac-vendor";
      if (row.mac_vendor) {
        const vendor = text("strong", row.mac_vendor);
        vendor.title = row.mac_vendor;
        value.append(vendor);
      }
      value.append(buildMacIdentityNode(row.mac));
      return value;
    },
    (row) => text("span", row.scope || "—", `hosts-scope-${row.scope || "unknown"}`),
    (row) => buildHostPeakScoreCell(row),
    (row) => compact(row.load?.flows),
    (row) => formatBytes(row.load?.bytes),
    (row) => compact(row.evidence_count),
    (row) => compact(row.alert_count),
    (row) => buildTimeElement(row.last_seen || row.load?.last_seen || row.observed_at, formatShortTime),
    (row) => row.hostname || "—",
    (row) => tiFeeds(row),
    (row) => slipsScore(row),
    (row) => HOST_REVIEW_LABELS[row.user_status] || "Unmarked",
    (row) => (row.user_labels || []).join(", ") || "—",
  ], (row) => openHost(getPreferredHostIp(row), row));
  document.querySelectorAll("#hosts-table tbody tr").forEach((row) => {
    ["hostname", "ti", "score"].forEach((key, index) => {
      const td = row.cells[9 + index];
      if (td) td.hidden = !document.querySelector(`[data-host-column="${key}"]`).checked;
    });
  });
  const shown = page.items.length;
  const unit = state.deviceView ? "devices" : "hosts";
  byId("hosts-count").textContent = `${compact(page.total)} ${unit} · sorted by ${page.sort.replaceAll("_", " ")}`;
  byId("hosts-list-status").textContent = `${shown} of ${compact(page.total)} ${unit} loaded${page.next ? " · scroll for more" : ""} · A full bar means the peak score reached the alert threshold of ${numeric(page.items[0]?.alert_threshold).toFixed(1)} · Hover a score to see the current score`;
  byId("hosts-more").hidden = !page.next;
  applySortIndicators("hosts");
}

/** Format a time of the Hosts table as a local time without the date. */
function formatShortTime(value) {
  if (!numeric(value)) return "—";
  return formatEvidenceTime(value);
}

/** Build the table cell that shows the highest score of a host next to the alert threshold. */
function buildHostPeakScoreCell(row) {
  const wrapper = document.createElement("span");
  wrapper.className = "hosts-peak-cell";
  const level = String(row.max_threat_level || "info").toLowerCase();
  const peak = row.peak_alert_score === null || row.peak_alert_score === undefined
    ? null : Number(row.peak_alert_score);
  const threshold = numeric(row.alert_threshold) || 5;
  const hasNoEvidence = row.has_evidence === false || (row.has_evidence === undefined
    && !numeric(row.evidence_count) && !numeric(row.alert_count) && !numeric(peak));
  const label = text("span", hasNoEvidence ? "No evidence" : level,
    `hosts-threat-level${hasNoEvidence ? " muted" : ` status threat-${level}`}`);
  const value = text("strong", peak === null ? "—" : peak.toFixed(2));
  const track = text("span", "", "hosts-score-track");
  const fill = text("span", "", `hosts-score-fill${numeric(peak) >= threshold ? " over-threshold" : ""}`);
  fill.style.width = `${Math.min(100, Math.max(0, numeric(peak) / Math.max(threshold, 1) * 100))}%`;
  track.append(fill);
  wrapper.title = `Current score: ${row.alert_score ?? "unavailable"} · peak: ${peak ?? "unavailable"} · alert threshold: ${threshold}`;
  wrapper.append(label, value, track);
  return wrapper;
}

/** Draw the threat level and scope filter buttons of the Hosts tab and mark the selected ones. */
function renderHostFilterChips() {
  const groups = [
    ["hosts-threat-chips", "hosts-threat", [["", "All"], ["critical_or_more", "Critical+"], ["high_or_more", "High+"], ["medium_or_more", "Medium+"], ["low_or_more", "Low+"], ["info_or_more", "Info+"]]],
    ["hosts-scope-chips", "hosts-scope", [["", "All"], ["local", "Local"], ["public", "Public"]]],
  ];
  groups.forEach(([targetId, selectId, options]) => {
    const target = byId(targetId);
    const select = byId(selectId);
    target.replaceChildren();
    options.forEach(([value, label]) => {
      const button = text("button", label, `hosts-filter-chip ${select.value === value ? "active" : ""}`);
      button.type = "button";
      button.addEventListener("click", () => {
        select.value = value;
        resetPage("hosts");
        loadHosts().catch(() => {});
      });
      target.append(button);
    });
  });
}

/** Render cached rDNS or the most recently associated DNS domain. */
function contextName(record) {
  const value = record.dns_name || "—";
  const source = record.dns_name_source || "No cached DNS context";
  const element = text("code", value);
  element.title = source;
  return element;
}

/** Build the reverse DNS line of a host from the saved lookup result. No lookup is done here.
 * @param {object} host The open host and its saved IP info.
 * @returns {HTMLElement} The name or the result of the lookup, with the time of the lookup on hover.
 */
function buildReverseDnsDetails(host) {
  const info = host.ti || {};
  const lookup = info.reverse_dns_lookup || {};
  const labels = {
    no_record: "Lookup returned no reverse DNS name",
    error: "Lookup failed; Slips will retry",
    resolved: "Name was found; cached name has expired",
  };
  const value = info.reverse_dns || labels[lookup.status] || "No lookup result recorded yet";
  const element = text("span", Array.isArray(value) ? value.join(", ") : value);
  element.title = lookup.checked_at
    ? `System resolver lookup: ${buildTimeTooltip(lookup.checked_at)}. This is a current lookup, not a DNS answer captured in the traffic.`
    : "Reverse DNS is looked up in the background. An empty result does not mean the host has no name.";
  return element;
}

/** Build the label of the network that an alert or evidence was seen in. */
function buildNetworkLabel(record) {
  const label = record.network_label || "Unknown network (not recorded)";
  const element = text("span", label);
  if (record.network_id) element.title = record.network_id;
  return element;
}

/** Render names of threat-intelligence feeds that contain this IP. */
function tiFeeds(record) {
  const feeds = Array.isArray(record.ti_feeds) ? record.ti_feeds : [];
  const element = text("span", feeds.length ? feeds.join(", ") : "—");
  element.title = feeds.length
    ? `${feeds.length} matching threat-intelligence feed${feeds.length === 1 ? "" : "s"}`
    : "No cached threat-intelligence feed match";
  return element;
}

function detailRow(label, value) {
  const row = document.createElement("div");
  row.className = "detail-row";
  row.append(text("strong", label), value instanceof Node ? value : text("span", value));
  return row;
}

/** Build a compact group of labeled investigation values. */
function investigationStats(entries) {
  const grid = document.createElement("div");
  grid.className = "investigation-summary";
  entries.forEach(([label, value, tone = ""]) => {
    const card = document.createElement("div");
    card.className = `investigation-stat ${tone}`.trim();
    card.append(text("small", label), value instanceof Node ? value : text("strong", value));
    grid.append(card);
  });
  return grid;
}

/** Build a heading that explains the contents of an investigation section. */
function investigationHeading(title, explanation = "") {
  const heading = document.createElement("div");
  heading.className = "investigation-section-head";
  heading.append(text("h3", title));
  if (explanation) heading.append(text("p", explanation));
  return heading;
}

/** Save the state of the open host page before opening another host, so that Back can bring it back.
 * @returns {object} The host IP, filters, pages, open evidence and scroll positions.
 */
function saveHostPageState() {
  const content = byId("evidence-detail-content");
  return {
    ip: state.host.ip,
    activity: state.hostActivity,
    preferred: state.hostActivityPreferred,
    groups: { ...state.hostActivityGroups },
    threats: { ...state.hostActivityThreats },
    evidenceFilters: { origin: state.hostEvidence.origin, selectedType: state.hostEvidence.selectedType },
    controls: Object.fromEntries(["host-range", "host-from", "host-to", "host-alert-search",
      "host-evidence-search", "host-flow-search"].map((id) => [id, byId(id).value])),
    pages: Object.fromEntries(["hostAlerts", "hostFlows", "host-evidence"].map((name) =>
      [name, { index: state.pages[name].index, sort: state.pages[name].sort,
        order: state.pages[name].order, cursors: [...state.pages[name].cursors] }])),
    evidence: state.evidenceDetail.inHostPane ? {
      record: state.evidenceDetail.record,
      records: state.evidenceDetail.records,
      fields: [...content.querySelectorAll(".review-editor :is(input, select, textarea)")].map((node) =>
        ({ value: node.value, checked: node.checked })),
      openPanels: [...content.querySelectorAll(".panel-toggle")].map((node) => node.getAttribute("aria-expanded") === "true"),
      details: [...content.querySelectorAll("details")].map((node) => node.open),
      tabs: [...content.querySelectorAll(".evidence-flow-tabs")].map((node) =>
        [...node.children].findIndex((tab) => tab.getAttribute("aria-selected") === "true")),
    } : null,
    scroll: [...document.querySelectorAll("#host-detail-view, .host-left-column, .host-center-column, "
      + ".host-right-column, #host-detail-view .table-wrap, #evidence-detail")]
      .map((node) => ({ node, top: node.scrollTop, left: node.scrollLeft })),
    windowScroll: [window.scrollX, window.scrollY],
  };
}

/** Set the text of the host Back button: "← Back" when there is a previous host, "← Hosts" otherwise. */
function updateHostBackButton() {
  const previous = state.hostHistory.at(-1);
  const button = byId("host-back");
  button.textContent = previous ? "← Back" : "← Hosts";
  button.title = previous ? `Return to the investigation of ${previous.ip}` : "Return to the Hosts inventory";
}

/** Go back to the previous host page, or to the Hosts table when there is none.
 * @returns {Promise<void>} Resolves when the previous page is shown.
 */
async function goBackHost() {
  const previous = state.hostHistory.pop();
  if (!previous) { closeHost(); return; }
  closeDrawer();
  window.clearTimeout(state.timer);
  try {
    await openHost(previous.ip, null, previous);
  } finally {
    schedulePoll();
  }
}

/** Open the host page of an IP that was clicked in an alert, evidence or flow.
 * @param {string} ip The IP that was clicked.
 * @returns {Promise<void>} Resolves after the host page is loaded.
 */
async function inspectHost(ip) {
  if (!ip) return;
  if (state.activeTab === "hosts" && !byId("host-detail-view").hidden) {
    if (state.host?.ip === ip) return;
    if (state.host) {
      state.hostHistory.push(saveHostPageState());
      if (state.hostHistory.length > 12) state.hostHistory.shift();
    }
  } else state.hostHistory = [];
  closeDrawer();
  if (state.activeTab !== "hosts") switchTab("hosts");
  window.clearTimeout(state.timer);
  try {
    await openHost(ip);
  } finally {
    schedulePoll();
  }
}

/** Render an IP as a host-workspace navigation control.
 * @param {string} ip IP of the host that the button opens.
 * @param {HTMLElement|null} label Element to show inside the button. With null, the usual label of the IP (IP and name) is built.
 * @returns {HTMLButtonElement} The button, disabled when there is no IP.
 */
function hostLink(ip, label = null) {
  const button = document.createElement("button");
  button.className = "ip-link";
  button.type = "button";
  button.append(label || buildHostIdentityNode(ip));
  button.title = ip ? `Open host workspace for ${ip}` : "No host address available";
  button.disabled = !ip;
  button.addEventListener("click", (event) => {
    event.stopPropagation();
    const graph = state.p2pGraph;
    const group = button.closest("#p2p-graph-detail") && graph.groups.find((item) => item.key === graph.selected);
    if (group?.target === ip) openP2PGraphHost(ip, "evidence").catch(() => {});
    else inspectHost(ip).catch(() => {});
  });
  return button;
}

/**
 * Render stored A/AAAA resolution context as labeled, readable fields.
 *
 * @param {Object} dns DNS resolution object stored for the selected IP.
 * @returns {HTMLElement} Structured DNS content for the host workspace.
 */
function renderDnsDetails(dns) {
  const container = document.createElement("div");
  container.className = "dns-details";
  if (!dns || typeof dns !== "object" || Array.isArray(dns) || !Object.keys(dns).length) {
    container.append(text("p", "No stored A or AAAA resolution for this IP.", "muted"));
    return container;
  }
  const asList = (value) => {
    if (Array.isArray(value)) return value.map(String).filter(Boolean);
    return value === undefined || value === null || value === "" ? [] : [String(value)];
  };
  const facts = document.createElement("div");
  facts.className = "dns-facts";
  const addFact = (label, value) => {
    const fact = document.createElement("div");
    fact.className = "dns-fact";
    fact.append(text("small", label), value instanceof Node ? value : text("strong", value));
    facts.append(fact);
  };
  addFact("Last DNS observation", dns.ts ? buildTimeElement(dns.ts) : "Unknown");
  addFact("Latest DNS flow UID", dns.uid ? text("code", dns.uid) : "Unknown");
  container.append(facts);

  const addValues = (label, values, renderer) => {
    if (!values.length) return;
    const section = document.createElement("section");
    section.className = "dns-section";
    const list = document.createElement("div");
    list.className = "dns-values";
    values.forEach((value) => list.append(renderer(value)));
    section.append(text("small", label, "dns-label"), list);
    container.append(section);
  };
  addValues("Domains pointing to this IP", asList(dns.domains), (domain) =>
    text("code", domain, "dns-chip dns-domain"));
  addValues("Hosts that requested the resolution", asList(dns["resolved-by"]), (ip) =>
    hostLink(ip));

  const knownFields = new Set(["ts", "uid", "domains", "resolved-by", "timewindows"]);
  const additional = Object.entries(dns).filter(([key]) => !knownFields.has(key) && !isInternalPeriodField(key));
  if (additional.length) {
    const section = document.createElement("section");
    section.className = "dns-section";
    section.append(text("small", "Additional DNS fields", "dns-label"));
    additional.forEach(([key, value]) => section.append(
      detailRow(
        key.replaceAll("_", " "),
        typeof value === "object" ? JSON.stringify(displayData(value)) : value,
      ),
    ));
    container.append(section);
  }
  return container;
}
/** Cancel requests whose results belong exclusively to drawer content. */
function cancelDrawerRequests() {
  ["alertDetail", "alertGroup", "evidenceGroup", "hostFlowDetail"].forEach((key) =>
    state.requests.get(key)?.abort());
}

/** Show whether the current investigation has a previous drawer panel. */
function updateDrawerBackButton() {
  const returnToEvidence = byId("drawer").classList.contains("alert-over-evidence")
    && Boolean(state.evidenceDetail.record);
  const back = byId("drawer-back");
  back.hidden = state.drawerHistory.length === 0 && !returnToEvidence;
  back.textContent = state.drawerHistory.length ? "← Back" : "← Back to evidence";
}

/** Open a drawer panel and preserve the current panel for Back navigation. */
function openDrawer(kind, title) {
  cancelDrawerRequests();
  const drawer = byId("drawer");
  const body = byId("drawer-body");
  if (drawer.classList.contains("open")) {
    state.drawerHistory.push({
      kind: byId("drawer-kind").textContent,
      title: byId("drawer-title").textContent,
      nodes: Array.from(body.childNodes),
      scrollTop: body.scrollTop,
    });
  } else {
    state.drawerHistory = [];
  }
  state.drawerGeneration += 1;
  byId("drawer-kind").textContent = kind;
  byId("drawer-title").textContent = title;
  body.replaceChildren();
  body.scrollTop = 0;
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  byId("drawer-backdrop").classList.add("open");
  updateDrawerBackButton();
  return state.drawerGeneration;
}

/** Restore the immediately previous drawer panel and its scroll position. */
function backDrawer() {
  const previous = state.drawerHistory.pop();
  if (!previous) {
    if (byId("drawer").classList.contains("alert-over-evidence")) closeDrawer();
    return;
  }
  cancelDrawerRequests();
  state.drawerGeneration += 1;
  byId("drawer-kind").textContent = previous.kind;
  byId("drawer-title").textContent = previous.title;
  const body = byId("drawer-body");
  body.replaceChildren(...previous.nodes);
  window.requestAnimationFrame(() => {
    body.scrollTop = previous.scrollTop;
  });
  updateDrawerBackButton();
}

function closeDrawer() {
  cancelDrawerRequests();
  state.drawerGeneration += 1;
  state.drawerHistory = [];
  byId("drawer").classList.remove("open");
  byId("drawer").classList.remove("alert-over-evidence");
  byId("drawer").setAttribute("aria-hidden", "true");
  byId("drawer-backdrop").classList.remove("open");
  byId("drawer-backdrop").classList.remove("alert-over-evidence");
  byId("drawer-body").replaceChildren();
  updateDrawerBackButton();
}

/** Apply and persist a bounded investigation-panel width. */
function setDrawerWidth(width) {
  const minimum = Math.min(440, window.innerWidth * 0.9);
  const maximum = window.innerWidth * 0.94;
  const bounded = Math.max(minimum, Math.min(Number(width) || 860, maximum));
  byId("drawer").style.width = `${bounded}px`;
  try {
    window.localStorage.setItem("slips-drawer-width", String(Math.round(bounded)));
  } catch (_) {
    // The panel still resizes when browser storage is unavailable.
  }
}

/** Bind pointer and keyboard controls to the drawer's left resize edge. */
function initDrawerResize() {
  const drawer = byId("drawer");
  const handle = byId("drawer-resize");
  try {
    const stored = Number(window.localStorage.getItem("slips-drawer-width"));
    if (stored) setDrawerWidth(stored);
  } catch (_) {
    // Use the stylesheet default when browser storage is unavailable.
  }
  let startX = 0;
  let startWidth = 0;
  const move = (event) => setDrawerWidth(startWidth + startX - event.clientX);
  const stop = () => {
    document.body.classList.remove("drawer-resizing");
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", stop);
  };
  handle.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    startX = event.clientX;
    startWidth = drawer.getBoundingClientRect().width;
    document.body.classList.add("drawer-resizing");
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", stop);
  });
  handle.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    event.preventDefault();
    const delta = event.key === "ArrowLeft" ? 40 : -40;
    setDrawerWidth(drawer.getBoundingClientRect().width + delta);
  });
  window.addEventListener("resize", () =>
    setDrawerWidth(drawer.getBoundingClientRect().width));
}

const jsonSources = new WeakMap();

/** Show JSON text with colors. The text stays the same, so it can still be selected and copied.
 * @param {HTMLPreElement} container The <pre> element to fill.
 * @param {string} source Indented JSON text to show.
 */
function renderJson(container, source) {
  if (jsonSources.get(container) === source) return;
  const code = document.createElement("code");
  container.classList.add("json-view");
  container.tabIndex = 0;
  container.setAttribute("aria-label", "JSON record");
  if (source.length <= 262144) {
    const tokens = /("(?:\\.|[^"\\])*")(?=\s*:)|("(?:\\.|[^"\\])*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false)\b|\b(null)\b/g;
    const fragment = document.createDocumentFragment();
    let offset = 0;
    let count = 0;
    for (const match of source.matchAll(tokens)) {
      if (++count > 12000) break;
      fragment.append(source.slice(offset, match.index));
      const kind = match[1] !== undefined ? "key" : match[2] !== undefined ? "string"
        : match[3] !== undefined ? "number" : match[4] !== undefined ? "boolean" : "null";
      const token = document.createElement("span");
      token.className = `json-${kind}`;
      token.textContent = match[0];
      fragment.append(token);
      offset = match.index + match[0].length;
    }
    if (count <= 12000) {
      fragment.append(source.slice(offset));
      code.append(fragment);
    } else code.textContent = source;
  } else code.textContent = source;
  container.replaceChildren(code);
  jsonSources.set(container, source);
}

/** Build a collapsed JSON view of a record with a copy button.
 * The JSON is only drawn when the view is opened.
 * @param {object} record The record to show.
 * @param {string} label Name of the kind of record, like "evidence".
 * @returns {HTMLDetailsElement} The collapsed view and its copy button.
 */
function rawBlock(record, label) {
  const details = document.createElement("details");
  details.className = "json-details";
  const summary = text("summary", `View complete ${label} record (JSON)`);
  const copy = addIconToControl(text("button", "Copy JSON", "secondary json-copy"), "copy");
  copy.type = "button";
  copy.addEventListener("click", () => copyText(details.querySelector("pre")?.textContent
    ?? JSON.stringify(displayData(record), null, 2), `${label} JSON`));
  details.append(summary, copy);
  details.addEventListener("toggle", () => {
    if (details.open && !details.querySelector("pre")) {
      const pre = document.createElement("pre");
      renderJson(pre, JSON.stringify(displayData(record), null, 2));
      details.append(pre);
    }
  });
  return details;
}

/** Create one accessible card for an individual alert. */
function alertCard(record) {
  const button = document.createElement("button");
  const level = String(record.threat_level || "info").toLowerCase();
  button.type = "button";
  button.className = `investigation-card threat-${level}`;
  const heading = document.createElement("div");
  heading.className = "investigation-card-head";
  heading.append(
    text("span", buildTimeElement(record.alert_time, formatTime), "investigation-card-title"),
    threat(level),
  );
  const metadata = document.createElement("div");
  metadata.className = "investigation-card-meta";
  metadata.append(
    text("span", record.label || "Unlabeled alert"),
    text("span", `${compact(record.evidence_count)} related evidence`),
    text("span", `ID ${record.alert_id}`),
  );
  button.append(heading, metadata);
  button.addEventListener("click", () => openAlert(record));
  return button;
}

/** Build the card of one evidence.
 * @param {object} record The evidence.
 * @param {object[]|null} contextRecords The list this evidence is in, used by the previous/next buttons.
 * @param {boolean} inAlertPane True to open the evidence next to its alert in the Alerts tab.
 * @returns {HTMLElement} The evidence card.
 */
function buildEvidenceCard(record, contextRecords = null, inAlertPane = false) {
  const card = document.createElement("div");
  card.className = "evidence-card";
  card.hidden = Boolean(record.ignored);
  const button = document.createElement("button");
  const level = String(record.threat_level || "info").toLowerCase();
  button.type = "button";
  button.className = `investigation-card threat-${level}`;
  const heading = document.createElement("div");
  heading.className = "investigation-card-head";
  heading.append(
    buildEvidenceTypeCell(record),
    threat(level),
  );
  button.append(heading, buildEvidenceDescriptionNode(record, "investigation-description"));
  const metadata = document.createElement("div");
  metadata.className = "investigation-card-meta";
  metadata.append(
    text("span", buildTimeElement(record.timestamp, formatTime)),
    text("span", `${compact(record.flow_count)} triggering flows`),
    text("span", record.module ? `Module: ${record.module}` : "Module unknown"),
  );
  button.append(metadata);
  button.addEventListener("click", () => openEvidence(record, contextRecords, inAlertPane).catch(() => {}));
  card.append(button, buildEvidenceQuickActions(record));
  return card;
}

/** Read one normalized field from a stored network or protocol record. */
function flowValue(flow, ...names) {
  for (const name of names) {
    const value = flow?.[name];
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return null;
}

const PROTOCOL_FIELDS = {
  packet_timing: [["Packet direction: originator", ["is_orig"]], ["Packet kind", ["kind"]],
    ["Events observed", ["event_count"]], ["Application protocol", ["service"]]],
  smb_mapping: [["Requested share path", ["path"]], ["Service", ["service"]], ["Share type", ["share_type"]]],
  smb_files: [["Action", ["action"]], ["Share path", ["path"]], ["File name", ["name"]],
    ["Previous name", ["prev_name"]], ["Reported file size", ["size"]], ["File ID", ["fuid"]],
    ["Write seen", ["write_seen"]], ["Read seen", ["read_seen"]]],
  smb_cmd: [["Command", ["command"]], ["Subcommand", ["sub_command"]], ["Reply status", ["status"]], ["SMB version", ["version"]], ["Account", ["username"]]],
  ntlm: [["Account", ["username"]], ["Domain", ["domainname"]], ["Authentication succeeded", ["success"]]],
  dce_rpc: [["Endpoint", ["endpoint"]], ["Operation", ["operation"]], ["Named pipe", ["named_pipe"]], ["Reply round-trip time", ["rtt"]]],
  dns: [
    ["Query", ["query"]], ["Query type", ["qtype_name", "qtype"]],
    ["Query class", ["qclass_name", "qclass"]], ["Result", ["rcode_name", "rcode"]],
    ["Answers", ["answers"]], ["TTLs", ["TTLs", "ttls"]],
  ],
  http: [
    ["Method", ["method"]], ["Host", ["host", "hostname"]], ["URI", ["uri", "url"]],
    ["HTTP version", ["version", "http_version"]], ["Status", ["status_code"]],
    ["Status message", ["status_msg"]], ["User agent", ["user_agent"]],
    ["Request body", ["request_body_len"]], ["Response body", ["response_body_len"]],
    ["HTTP transaction", ["trans_depth"]],
    ["Request Content-Type header", ["request_content_type"]],
    ["Response Content-Type header", ["response_content_type"]],
    ["Request headers recorded", ["request_headers_complete"]],
    ["Response headers recorded", ["response_headers_complete"]],
    ["Request Content-Encoding", ["request_content_encoding"]],
    ["Response Content-Encoding", ["response_content_encoding"]],
    ["Request MIME types", ["orig_mime_types"]], ["Request file IDs", ["orig_fuids"]],
    ["Response MIME types", ["resp_mime_types"]], ["Response file IDs", ["resp_fuids"]],
  ],
  ssl: [
    ["Server name", ["server_name", "sni"]], ["TLS version", ["version", "sslversion"]],
    ["Validation", ["validation_status"]], ["Cipher", ["cipher"]], ["Curve", ["curve"]],
    ["Certificate subject", ["subject"]], ["Certificate issuer", ["issuer"]],
    ["Valid from", ["notbefore"]], ["Valid until", ["notafter"]],
    ["Session resumed", ["resumed"]], ["Established", ["established"]],
    ["JA3 client", ["ja3"]], ["JA3 server", ["ja3s"]], ["DNS over HTTPS", ["is_DoH"]],
    ["Certificate chain IDs", ["cert_chain_fuids"]],
    ["Client certificate chain IDs", ["client_cert_chain_fuids"]],
  ],
  ssh: [
    ["SSH version", ["version"]], ["Authentication successful", ["auth_success"]],
    ["Authentication attempts", ["auth_attempts"]], ["Client", ["client"]],
    ["Server", ["server"]], ["Cipher", ["cipher_alg"]], ["MAC algorithm", ["mac_alg"]],
    ["Key exchange", ["kex_alg"]], ["Compression", ["compression_alg"]],
    ["Host-key algorithm", ["host_key_alg"]], ["Host key", ["host_key"]],
  ],
  dhcp: [
    ["Client address", ["client_addr"]], ["Server address", ["server_addr"]],
    ["Requested address", ["requested_addr"]], ["Host name", ["host_name"]],
    ["Client MAC", ["smac"]], ["Related UIDs", ["uids"]],
  ],
  ftp: [["Negotiated data port", ["used_port"]]],
  smtp: [["Last server reply", ["last_reply"]]],
  tunnel: [["Tunnel type", ["tunnel_type"]], ["Action", ["action"]]],
  notice: [
    ["Notice", ["note"]], ["Message", ["msg"]], ["Scanner", ["scanning_ip"]],
    ["Scanned port", ["scanned_port"]], ["Destination", ["dst"]],
  ],
  files: [
    ["File size", ["size"]], ["Source analyzer", ["source"]], ["Analyzers", ["analyzers"]],
    ["MD5", ["md5"]], ["SHA1", ["sha1"]], ["Transmitting hosts", ["tx_hosts"]],
    ["Receiving hosts", ["rx_hosts"]],
  ],
  arp: [
    ["Source IP", ["saddr", "src_ip", "orig_h"]],
    ["Destination IP", ["daddr", "dst_ip", "resp_h"]],
    ["Operation", ["operation"]], ["Source MAC", ["smac", "src_hw"]],
    ["Destination MAC", ["dmac", "dst_hw"]], ["Source hardware", ["src_hw"]],
    ["Destination hardware", ["dst_hw"]],
  ],
  software: [
    ["Software", ["software", "software_name"]], ["Version", ["unparsed_version"]],
    ["Major version", ["version_major"]], ["Minor version", ["version_minor"]],
  ],
  weird: [["Anomaly", ["name"]], ["Additional information", ["addl"]]],
  login: [
    ["Protocol", ["proto"]], ["Successful", ["success"]], ["Parser confused", ["confused"]],
    ["User", ["user"]], ["Client user", ["client_user"]], ["Password", ["password"]],
  ],
};

/** Normalize the type stored for one alternative protocol record. */
function protocolType(record) {
  const flow = record?.flow || {};
  const type = String(record?.flow_type || flow.type_ || flow.type || "protocol").toLowerCase();
  if (type === "tls") return "ssl";
  if (type === "file" || type === "fileinfo") return "files";
  return type;
}

/** Return whether a protocol field contains displayable data. */
function hasProtocolValue(value) {
  return value !== undefined && value !== null && value !== "";
}

/** Format arrays, objects, booleans, sizes, and scalar protocol values. */
function protocolValueText(label, value) {
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) {
    if (!value.length) return "None";
    return value.map((item) => {
      if (!item || typeof item !== "object") return String(displayValue(item));
      return Object.entries(item)
        .map(([key, nested]) => key + ": " + JSON.stringify(displayData(nested)))
        .join(" · ");
    }).join(", ");
  }
  if (value && typeof value === "object") return JSON.stringify(displayData(value));
  if (/body|file size/i.test(label) && Number.isFinite(Number(value))) return formatBytes(value);
  return String(displayValue(value));
}

/** Get the text to show for the certificate validation result of a TLS flow.
 * When the capture has no real date, an "expired" or "not yet valid" result can't be trusted, so we say that.
 * @param {object} flow TLS flow. Its saved validation status is not changed.
 * @returns {object} The text to show, a note that explains it, and uncertain=true when the dates can't be checked.
 */
function getTlsValidationStatus(flow) {
  const raw = String(flowValue(flow, "validation_status") || "");
  const timestamp = flowValue(flow, "starttime", "ts");
  const numericTime = Number(timestamp);
  const seconds = Number.isFinite(numericTime) ? numericTime
    : Date.parse(String(timestamp)) / 1000;
  const calendarTime = timestamp !== null && Number.isFinite(seconds) && seconds >= 946684800;
  const dateError = /not yet valid|certificate (?:has )?expired|certificate_expired/i.test(raw);
  const uncertain = Boolean(raw && dateError && !calendarTime);
  return {
    text: uncertain ? "Certificate dates unknown" : raw,
    uncertain,
    note: uncertain
      ? "This capture has no original calendar date, so certificate dates cannot be checked reliably. The original validation result is shown below. It is not a new check against today's date."
      : raw ? "This is the validation result recorded for the captured connection, not a new check against today's date." : "",
  };
}

/** Build the visible labeled fields for a protocol-specific record. */
function protocolDetails(type, flow) {
  const definitions = PROTOCOL_FIELDS[type] || [];
  const validation = type === "ssl" ? getTlsValidationStatus(flow) : null;
  const details = definitions.map(([label, names]) => {
    const value = flowValue(flow, ...names);
    if (validation && label === "Validation" && hasProtocolValue(value)) {
      return [validation.uncertain ? "Certificate date validity" : "Validation at capture time", validation.text];
    }
    return hasProtocolValue(value) ? [label, protocolValueText(label, value)] : null;
  }).filter(Boolean);
  if (validation?.uncertain) details.push(["Original validation in log", flow.validation_status]);
  if (details.length || definitions.length) return details;
  const excluded = new Set([
    "uid", "starttime", "endtime", "saddr", "daddr", "sport", "dport", "proto",
    "appproto", "interface", "type", "type_", "flow_source", "ground_truth_label",
    "detailed_ground_truth_label", "label", "detailedlabel",
  ]);
  return Object.entries(flow).filter(([name, value]) =>
    !excluded.has(name) && !isInternalPeriodField(name) && hasProtocolValue(value)).slice(0, 16).map(([name, value]) => [
    name.replaceAll("_", " "), protocolValueText(name, value),
  ]);
}

/** Return the protocol outcome shown prominently beside its title. */
function protocolOutcome(type, flow) {
  if (type === "dns") return flowValue(flow, "rcode_name", "rcode");
  if (type === "http") {
    const code = flowValue(flow, "status_code");
    const message = flowValue(flow, "status_msg");
    return [code, message].filter(hasProtocolValue).join(" ");
  }
  if (type === "ssl") return getTlsValidationStatus(flow).text;
  if (type === "ssh" && hasProtocolValue(flow.auth_success)) {
    return flow.auth_success === true || String(flow.auth_success).toLowerCase() === "true"
      ? "Authentication succeeded" : "Authentication failed";
  }
  return null;
}

/** Format the time between two packets as a duration, in seconds or milliseconds.
 * @param {number} seconds Seconds between the two packets.
 * @returns {string} The duration with its unit, like "250 ms" or "2.5 s".
 */
function formatPacketGap(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds > 0 && seconds < 0.000001) return "<0.001 ms";
  const milliseconds = seconds > 0 && seconds < 1;
  const amount = milliseconds ? seconds * 1000 : seconds;
  return `${Number(amount.toFixed(3))} ${milliseconds ? "ms" : "s"}`;
}

/** Convert a list of packet values (gaps or sizes) to numbers.
 * If any value is bad the whole list is dropped, because removing one value would shift the others.
 * @param {number[]|string} value JSON array, or a comma-separated list as Zeek writes it.
 * @returns {number[]} The numbers, or [] when the list is not valid or has more than 256 values.
 */
function parsePacketTimingVector(value) {
  const items = typeof value === "string" ? value.split(",") : value;
  if (!Array.isArray(items) || !items.length || items.length > 256) return [];
  if (items.some((item) => !["number", "string"].includes(typeof item) || String(item).trim() === "")) return [];
  const values = items.map(Number);
  return values.every((item) => Number.isFinite(item) && item >= 0) ? values : [];
}

/** Build the "Packet timing" card of a flow: the gaps between its packets and their sizes.
 * @param {object} record Packet timing record of the flow. It is not changed.
 * @returns {HTMLElement} The card with the timing numbers and a table of the packets.
 */
function buildPacketTimingFlowCard(record) {
  const flow = record?.flow && typeof record.flow === "object" ? record.flow : record;
  const card = document.createElement("section");
  card.className = "protocol-card protocol-packet_timing";
  card.append(text("h4", "Packet timing", "packet-timing-title"));
  const context = document.createElement("div");
  context.className = "protocol-context";
  context.append(text("span", `Connection UID: ${flow.uid || "Unknown"}`));
  const timestamp = flowValue(flow, "starttime", "ts") ?? record.event_time;
  if (timestamp !== null && timestamp !== undefined) context.append(text("span", "Observed: "), buildTimeElement(timestamp));
  card.append(context);
  let times = parsePacketTimingVector(flow.times);
  if (times.some((value, index) => index && value < times[index - 1])) times = [];
  const lengths = parsePacketTimingVector(flow.lengths);
  const gaps = times.slice(1).map((value, index) => value - times[index]);
  const ordered = [...gaps].sort((a, b) => a - b);
  const median = ordered.length
    ? (ordered[Math.floor((ordered.length - 1) / 2)] + ordered[Math.ceil((ordered.length - 1) / 2)]) / 2 : null;
  const originator = [true, "T", "true", 1].includes(flow.is_orig);
  const responder = [false, "F", "false", 0].includes(flow.is_orig);
  const direction = originator ? "Originator → responder" : responder ? "Responder → originator" : "Not supplied";
  const services = (Array.isArray(flow.service) ? flow.service : String(flow.service || "").split(","))
    .filter((item) => !["", "-", "(empty)", "none"].includes(String(item).toLowerCase()))
    .map((item) => String(item).toLowerCase() === "ssl" ? "TLS" : String(item));
  const metrics = [
    ["Packet direction", direction],
    ["Packet kind", {data: "Application data", ack: "TCP ACK", keepalive: "TCP keepalive"}[flow.kind] || flow.kind || "Not supplied"],
    ["Application protocol", services.length ? services.join(", ") : "Not identified"],
    ["Packets in this sample", times.length ? String(times.length) : "Unavailable"],
    ["Median gap", formatPacketGap(median)],
    ["Gap range", gaps.length ? `${formatPacketGap(ordered[0])} – ${formatPacketGap(ordered.at(-1))}` : "—"],
  ];
  const grid = document.createElement("div");
  grid.className = "protocol-details packet-timing-metrics";
  metrics.forEach(([label, value]) => {
    const field = document.createElement("div");
    field.className = "protocol-field";
    field.append(text("small", label), text("strong", value));
    grid.append(field);
  });
  card.append(grid);
  if (!times.length) {
    card.append(text("p", "No usable ordered packet sample is available; gaps cannot be calculated.", "muted"));
  } else {
    const total = Number(flow.event_count);
    const cumulative = Number.isInteger(total) && total > times.length ? ` · ${total} selected events observed in total` : "";
    card.append(text("p", `${times.length} selected packets · ${gaps.length} gaps · sample spans ${formatPacketGap(times.at(-1) - times[0])}${cumulative}.`, "muted packet-timing-caption"));
    const scroll = document.createElement("div");
    scroll.className = "packet-gap-scroll";
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "Selected packet gaps and payload sizes");
    const table = document.createElement("table");
    table.className = "packet-gap-table";
    const head = document.createElement("thead");
    const labels = document.createElement("tr");
    ["#", "Gap from previous", "Payload"].forEach((label) => {
      const cell = text("th", label); cell.scope = "col"; labels.append(cell);
    });
    head.append(labels);
    const body = document.createElement("tbody");
    times.forEach((stamp, index) => {
      const row = document.createElement("tr");
      const packet = document.createElement("td");
      packet.append(buildTimeElement(stamp, () => String(index + 1)));
      const gap = text("td", index ? formatPacketGap(gaps[index - 1]) : "—");
      gap.title = index ? `From ${buildTimeTooltip(times[index - 1])} to ${buildTimeTooltip(stamp)}` : "First selected packet in this sample";
      const size = lengths.length === times.length ? `${lengths[index]} B` : "—";
      row.append(packet, gap, text("td", size));
      body.append(row);
    });
    table.append(head, body);
    scroll.append(table);
    card.append(scroll, text("p", "Gaps are between selected packets in this direction, not every packet in the connection. Hover a packet number for its full timestamp.", "muted packet-timing-caption"));
  }
  card.append(rawBlock(record, "packet timing summary"));
  return card;
}

/** Build the "Why this was flagged" panel of a periodic packets evidence.
 * It only shows the numbers that the detector saved with the evidence, nothing is recomputed here.
 * @param {object} record Evidence with the packet timing details of the detector.
 * @returns {HTMLElement|null} The panel, or null when the evidence has no packet timing details.
 */
function buildPacketTimingEvidencePanel(record) {
  if (!["PERIODIC_PACKETS", "SUSPICIOUS_PACKET_HEARTBEAT"].includes(record.evidence_type)) return null;
  const details = record.detection_details?.packet_timing;
  if (!details || typeof details.period !== "number" || !Number.isFinite(details.period) || details.period <= 0) return null;
  const grouped = details.mode === "burst-to-burst";
  const panel = document.createElement("section");
  panel.className = "surface packet-timing-decision";
  panel.append(text("h3", "Why this was flagged"), text("p",
    record.evidence_type === "SUSPICIOUS_PACKET_HEARTBEAT"
      ? "Small, similarly sized data packets repeated from the connection originator on an expected TLS port, without an identified application protocol."
      : grouped ? "Groups of selected packets within one TCP connection followed a repeating schedule."
        : "Selected packets within one TCP connection followed a repeating schedule."));
  const facts = [["Fitted interval", formatPacketGap(details.period)]];
  const extraFacts = [["Rhythm basis", grouped ? "Between packet groups" : "Between selected packets"]];
  [["support", "Gaps matching the rhythm"], ["jitter", "Timing variation"],
    ["uniform_size_fraction", "Packets sharing one payload size"], ["missed", "Gaps spanning multiple cycles"]]
    .forEach(([key, label]) => {
      const value = details[key];
      if (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1) {
        (key === "support" || key === "jitter" ? facts : extraFacts)
          .push([label, `${Number((value * 100).toFixed(1))}%`]);
      }
    });
  if (typeof details.sent === "number" && Number.isFinite(details.sent) && details.sent >= 0) extraFacts.push(["Median packet payload", `${details.sent} B`]);
  panel.append(investigationStats(facts));
  if (Number.isInteger(details.count) && details.count > 0 && typeof details.span === "number" && Number.isFinite(details.span) && details.span >= 0) {
    panel.append(text("p", `Decision based on ${details.count} selected packets over ${formatPacketGap(details.span)}${details.continuation ? "; continuing a previously reported pattern" : ""}.`, "muted"));
  }
  const more = document.createElement("details");
  more.className = "packet-timing-extra";
  more.append(text("summary", "More detection details"), investigationStats(extraFacts),
    text("p", `${grouped ? "The rhythm was fitted between packet groups, rather than every adjacent selected packet. " : ""}A matching gap spans one interval or an allowed whole multiple. Timing variation describes matching gaps after accounting for those multiples; it is separate from detection confidence.`, "muted"));
  panel.append(more);
  return panel;
}

/** Render one alternative-flow record as readable protocol activity. */
function protocolFlowCard(record) {
  const flow = record?.flow && typeof record.flow === "object" ? record.flow : record;
  const type = protocolType(record);
  if (type === "packet_timing") return buildPacketTimingFlowCard(record);
  const displayType = type === "ssl" ? "TLS" : type.toUpperCase();
  const card = document.createElement("section");
  card.className = "protocol-card protocol-" + type;
  const heading = document.createElement("div");
  heading.className = "protocol-card-head";
  heading.append(text("h4", displayType + " flow"));
  const outcome = protocolOutcome(type, flow);
  const validation = type === "ssl" ? getTlsValidationStatus(flow) : null;
  if (outcome) {
    const isFailure = type === "ssl" ? !/^(?:ok|valid|verified)$/i.test(outcome)
      : /NXDOMAIN|SERVFAIL|REFUSED|failed|invalid|error/i.test(outcome);
    const status = validation?.uncertain ? "unknown" : isFailure ? "failure" : "success";
    heading.append(text("span", outcome, "protocol-outcome " + status));
  }
  const context = document.createElement("div");
  context.className = "protocol-context";
  const timestamp = flowValue(flow, "starttime", "ts") ?? record?.event_time;
  context.append(
    text("span", "Alternative protocol flow: " + displayType),
    text("span", "UID: " + (record.uid || flow.uid || "Unknown")),
  );
  if (timestamp !== null && timestamp !== undefined && timestamp !== "") {
    const observed = Number.isFinite(Number(timestamp))
      ? formatTime(timestamp) : String(timestamp);
    context.append(text("span", "Observed: "), buildTimeElement(timestamp, () => observed));
  }
  const grid = document.createElement("div");
  grid.className = "protocol-details";
  const details = protocolDetails(type, flow);
  if (!details.length) grid.append(text("p", "No parsed protocol fields are available.", "muted"));
  details.forEach(([label, value]) => {
    const field = document.createElement("div");
    const isAddress = type === "arp" && /^(?:Source|Destination) IP$/.test(label);
    field.className = "protocol-field" + (isAddress || /query|host|uri|server name/i.test(label) ? " important" : "");
    field.append(text("small", label), isAddress ? hostLink(value)
      : /(?:MAC|hardware)$/.test(label) ? buildMacIdentityNode(value) : text("strong", value));
    grid.append(field);
  });
  card.append(heading, context, grid, rawBlock(record, displayType + " protocol flow"));
  if (validation?.note) {
    const note = text("p", validation.note, "muted protocol-validation-note");
    grid.before(note);
  }
  return card;
}

/** Get the ground truth label that came with the input flow. Empty placeholders like "-" are skipped.
 * @param {object} record Flow, or a row of the host flows table that has the raw flow.
 * @returns {string} The label, or "" when the input has no label.
 */
function getInputFlowLabel(record) {
  const flow = record?.raw || record?.flow || record || {};
  for (const key of ["ground_truth_label", "detailed_ground_truth_label"]) {
    const value = flow[key];
    if (typeof value === "string" && value.trim()
        && !["-", "(empty)"].includes(value.trim())) return value.trim();
  }
  return "";
}

/** Returns true if a field is a time window field of slips (like twid), which we don't show to the user.
 * @param {string} key Name of the field.
 * @returns {boolean} True for time window fields.
 */
function isInternalPeriodField(key) {
  return /^(?:tw|twid|twstart|currenttw|releasetw|timewindows?|timewindowid|remainingtimewindows|extratimewindows|alertscoretwid)$/.test(
    key.replace(/[_ -]/g, "").toLowerCase());
}

/** Build the "Additional fields" table of a flow: the fields that are not shown in the summary above it.
 * Empty fields are hidden until the user asks for them.
 * @param {object} flow Fields of the Zeek flow.
 * @param {string[]} displayedFields Fields already shown in the flow summary.
 * @returns {HTMLElement} The table and the button that shows the empty fields.
 */
function buildFlowFieldList(flow, displayedFields = []) {
  const container = document.createElement("div");
  container.className = "evidence-flow-fields";
  const omitted = new Set(displayedFields);
  if (!getInputFlowLabel(flow)) {
    ["label", "ground_truth_label", "detailed_ground_truth_label", "detailedlabel"]
      .forEach((key) => omitted.add(key));
  }
  const fields = Object.entries(flow || {}).filter(([key]) => !omitted.has(key) && !isInternalPeriodField(key));
  if (!fields.length) return container;
  /** Returns true if a field has no value. */
  const empty = ([, value]) => value === "" || value === null || value === undefined
    || (Array.isArray(value) && value.length === 0);
  const populated = fields.filter((item) => !empty(item));
  const emptyFields = fields.filter(empty);
  const heading = text("h5", "Additional fields", "evidence-flow-fields-title");
  const table = document.createElement("table");
  table.className = "evidence-flow-table";
  const tbody = document.createElement("tbody");
  /** Add the fields to the table, two fields per row. */
  const appendRows = (items, hidden) => {
    for (let index = 0; index < items.length; index += 2) {
      const row = document.createElement("tr");
      row.hidden = hidden;
      if (hidden) row.dataset.empty = "true";
      const pair = items.slice(index, index + 2);
      pair.forEach(([key, value]) => {
        const label = text("th", key.replaceAll("_", " "));
        label.scope = "row";
        const cell = text("td", "");
        cell.append(!hidden && /^(?:[sd]mac|(?:src|dst|sender|target)_hw|(?:src|dst|client|server|gateway)_mac|mac(?:_addr(?:ess)?)?)$/i.test(key)
          ? buildMacIdentityNode(value) : document.createTextNode(hidden ? "—" : protocolValueText(key, value)));
        if (pair.length === 1) cell.colSpan = 3;
        row.append(label, cell);
      });
      tbody.append(row);
    }
  };
  appendRows(populated, false);
  appendRows(emptyFields, true);
  table.append(tbody);
  container.append(heading, table);
  const emptyCount = emptyFields.length;
  if (emptyCount) {
    const toggle = text("button", `Show ${emptyCount} empty fields`, "evidence-flow-empty-toggle");
    toggle.type = "button";
    let showing = false;
    toggle.addEventListener("click", () => {
      showing = !showing;
      tbody.querySelectorAll('[data-empty="true"]').forEach((row) => { row.hidden = !showing; });
      toggle.textContent = `${showing ? "Hide" : "Show"} ${emptyCount} empty fields`;
    });
    container.append(toggle);
  }
  return container;
}

/** Build the card of one flow, with a tab for the connection and a tab for each of its protocol records (DNS, HTTP, TLS ...).
 * @param {object} group The connection and the protocol records that have the same UID.
 * @param {number} position Number of this flow among the flows of the evidence.
 * @param {number} total How many flows the evidence has.
 * @param {string|null} title Optional heading, used when the card is not shown inside an evidence.
 * @param {object|null} evidence The evidence that these flows belong to, when there is one.
 * @returns {HTMLElement} The flow card.
 */
function buildFlowCard(group, position = 1, total = 1, title = null, evidence = null) {
  if (group.network_flow === undefined && group.protocol_flows === undefined) {
    group = group.table === "altflows"
      ? { uid: group.uid, network_flow: null, protocol_flows: [group] }
      : { uid: group.uid, network_flow: group, protocol_flows: [] };
  }
  const record = group.network_flow;
  const allRelated = Array.isArray(group.protocol_flows) ? group.protocol_flows : [];
  const timingEvidence = ["PERIODIC_PACKETS", "SUSPICIOUS_PACKET_HEARTBEAT"].includes(evidence?.evidence_type);
  const related = allRelated.filter((item) => timingEvidence || protocolType(item) !== "packet_timing");
  const arpOnly = !record && related.length > 0
    && related.every((protocol) => protocolType(protocol) === "arp");
  const flow = record?.flow && typeof record.flow === "object" ? record.flow : {};
  const timestamp = flowValue(flow, "starttime", "ts") ?? record?.event_time;
  const observed = timestamp === null || timestamp === undefined || timestamp === ""
    ? "—" : Number.isFinite(Number(timestamp)) ? formatTime(timestamp) : String(timestamp);
  const card = document.createElement("article");
  card.className = "flow-card flow-group";
  const heading = document.createElement("div");
  heading.className = "flow-card-head";
  const uid = group.uid || record?.uid || flow.uid || "Unknown UID";
  heading.append(text("strong", title || `Triggering flow · ${position} of ${total}`));
  if (related.length) {
    const protocols = related.filter((item) => protocolType(item) !== "packet_timing").length;
    const samples = related.length - protocols;
    const counts = [
      protocols ? `${protocols} ${arpOnly ? "ARP" : "related protocol"} ${protocols === 1 ? "record" : "records"}` : "",
      samples ? `${samples} packet timing ${samples === 1 ? "sample" : "samples"}` : "",
    ].filter(Boolean);
    heading.append(text("span", counts.join(" · "), "flow-related-count"));
  }
  const flowActions = document.createElement("div");
  flowActions.className = "evidence-flow-actions";
  flowActions.append(text("code", `UID ${uid}`));
  const copy = text("button", "Copy", "evidence-detail-link");
  copy.type = "button";
  copy.addEventListener("click", () => copyText(uid, "Flow UID"));
  flowActions.append(copy);
  heading.append(flowActions);
  card.append(heading);
  let path = null;
  let metrics = null;
  if (record) {
    const srcIp = flowValue(flow, "saddr", "src_ip", "id.orig_h");
    const dstIp = flowValue(flow, "daddr", "dst_ip", "id.resp_h");
    const srcPort = flowValue(flow, "sport", "src_port", "id.orig_p");
    const dstPort = flowValue(flow, "dport", "dst_port", "id.resp_p");
    const icmp = isIcmpProtocol(flowValue(flow, "proto", "protocol"));
    const packets = flowValue(flow, "pkts", "packets")
      ?? numeric(flowValue(flow, "spkts")) + numeric(flowValue(flow, "dpkts"));
    const bytes = flowValue(flow, "bytes")
      ?? numeric(flowValue(flow, "sbytes")) + numeric(flowValue(flow, "dbytes"));
    path = document.createElement("div");
    path.className = "flow-path";
    const source = document.createElement("div");
    source.className = "flow-endpoint";
    source.append(text("small", "Source host"), hostLink(srcIp));
    if (srcPort !== null) source.append(text("div", (icmp ? "ICMP type " : "Port ") + srcPort, "port-label"));
    const destination = document.createElement("div");
    destination.className = "flow-endpoint";
    destination.append(text("small", "Destination host"), hostLink(dstIp));
    if (dstPort !== null) destination.append(text("div", (icmp ? "ICMP code " : "Port ") + dstPort, "port-label"));
    path.append(source, text("span", "→", "flow-arrow"), destination);
    metrics = document.createElement("div");
    metrics.className = "flow-metrics";
    [
      ["Observed", buildTimeElement(timestamp, () => observed)],
      ["Transport", flowValue(flow, "proto", "protocol") || "—"],
      ["Application", flowValue(flow, "appproto", "app_proto", "service") || "—"],
      ["State", flowValue(flow, "state", "conn_state") || "—"],
      ["Packets", compact(packets)], ["Bytes", formatBytes(bytes)],
      ["Duration", numeric(flowValue(flow, "dur", "duration")).toFixed(3) + " s"],
      ...(getInputFlowLabel(flow) ? [["Input label", getInputFlowLabel(flow)]] : []),
      ["Interface", flow.interface || "—"],
    ].forEach(([label, value]) => {
      const metric = document.createElement("div");
      metric.className = "flow-metric";
      metric.append(text("small", label), text("strong", value));
      metrics.append(metric);
    });
    card.append(path);
  } else {
    card.append(text(
      "p",
      arpOnly
        ? "ARP packets are recorded separately. Zeek does not create a conn.log connection record for ARP."
        : !related.length
          ? "The full connection record is unavailable."
          : "No connection record is available for this UID. The available protocol records are shown below.",
      arpOnly ? "muted" : "flow-missing",
    ));
  }
  const tabs = document.createElement("div");
  tabs.className = "evidence-flow-tabs";
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", `Records for flow ${position}`);
  const panels = document.createElement("div");
  panels.className = "evidence-flow-panels";
  const entries = [];
  if (record) {
    entries.push(["conn · flow", () => {
      const connection = document.createElement("div");
      const displayed = ["uid", "starttime", "ts", "endtime", "saddr", "src_ip", "id.orig_h",
        "daddr", "dst_ip", "id.resp_h", "sport", "src_port", "id.orig_p", "dport",
        "dst_port", "id.resp_p", "proto", "protocol", "appproto", "app_proto", "service",
        "state", "conn_state", "pkts", "packets", "spkts", "dpkts", "bytes", "sbytes",
        "dbytes", "dur", "duration", "label", "ground_truth_label", "interface"];
      connection.append(metrics, buildFlowFieldList(flow, displayed), rawBlock(record, "flow"));
      return connection;
    }]);
  }
  related.forEach((protocol, index) => {
    const type = protocolType(protocol);
    entries.push([`${arpOnly ? "" : "Related "}${type === "packet_timing" ? "Packet timing" : type.toUpperCase()} · ${index + 1}`, () => {
      const panel = document.createElement("div");
      const displayed = ["uid", "starttime", "ts", "type", "type_",
        ...(PROTOCOL_FIELDS[type] || []).flatMap(([, names]) => names)];
      panel.append(protocolFlowCard(protocol));
      if (type !== "packet_timing") panel.append(buildFlowFieldList(protocol.flow || protocol, displayed));
      return panel;
    }]);
  });
  const timingIndex = timingEvidence ? related.findIndex((item) => protocolType(item) === "packet_timing") : -1;
  const initialIndex = timingIndex >= 0 ? (record ? 1 : 0) + timingIndex : record && related.length ? 1 : 0;
  entries.forEach(([label, build], index) => {
    const panel = document.createElement("div");
    let rendered = false;
    /** Build the content of this tab the first time it is opened. */
    const show = () => {
      if (!rendered) {
        panel.append(build());
        rendered = true;
      }
    };
    const tab = text("button", label, index === initialIndex ? "active" : "");
    tab.type = "button";
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", String(index === initialIndex));
    panel.setAttribute("role", "tabpanel");
    panel.hidden = index !== initialIndex;
    if (!panel.hidden) show();
    tab.addEventListener("click", () => {
      show();
      tabs.querySelectorAll("[role=tab]").forEach((button) => {
        button.classList.toggle("active", button === tab);
        button.setAttribute("aria-selected", String(button === tab));
      });
      panels.querySelectorAll(":scope > [role=tabpanel]").forEach((item) => {
        item.hidden = item !== panel;
      });
    });
    tabs.append(tab);
    panels.append(panel);
  });
  if (entries.length) card.append(tabs, panels);
  return card;
}

/** Close the open evidence. If it was opened from another evidence, go back to that one.
 * @param {boolean} restoreFocus True to put the focus back on the element that opened the evidence.
 * @param {boolean} closeAll True to close everything instead of going back to the previous evidence.
 */
function closeEvidenceDetail(restoreFocus = true, closeAll = false) {
  if (!state.evidenceDetail.record) return;
  state.requests.get("evidenceFlows")?.abort();
  state.evidenceDetail.generation += 1;
  const previous = closeAll ? null : state.evidenceDetail.history.pop();
  if (previous) {
    state.evidenceDetail.record = previous.record;
    state.evidenceDetail.records = previous.records;
    byId("evidence-detail-content").replaceChildren(...previous.nodes);
    if (byId("drawer").classList.contains("open")) {
      byId("drawer").classList.add("alert-over-evidence");
      byId("drawer-backdrop").classList.add("alert-over-evidence");
    }
    window.scrollTo(0, previous.scrollY);
    updateDrawerBackButton();
    return;
  }
  state.evidenceDetail.history = [];
  state.evidenceDetail.record = null;
  state.evidenceDetail.records = [];
  if (state.evidenceDetail.inPane) {
    const workspace = byId("evidence-workspace");
    workspace.classList.remove("has-detail");
    byId("evidence-detail-divider").hidden = true;
    document.querySelector("main").append(byId("evidence-detail"));
    state.evidenceDetail.inPane = false;
    state.evidenceWorkspace.record = null;
    highlightEvidenceSelection();
    renderEvidenceGroup();
  }
  if (state.evidenceDetail.inAlertPane) {
    document.querySelector("main").append(byId("evidence-detail"));
    state.evidenceDetail.inAlertPane = false;
    setAlertPaneCount(state.alertsWorkspace.grouping === "individual" ?
      state.alertsWorkspace.alert ? 2 : 1 :
      state.alertsWorkspace.alert ? 3 : state.alertsWorkspace.host ? 2 : 1);
  }
  if (state.evidenceDetail.inHostPane) {
    document.querySelector("main").append(byId("evidence-detail"));
    byId("host-workspace").classList.remove("has-evidence");
    byId("host-evidence-divider").hidden = true;
    byId("host-evidence-pane").hidden = true;
    state.evidenceDetail.inHostPane = false;
  }
  byId("drawer").classList.remove("alert-over-evidence");
  byId("drawer-backdrop").classList.remove("alert-over-evidence");
  document.body.classList.remove("evidence-detail-active", "host-evidence-active");
  byId("evidence-detail").hidden = true;
  byId("evidence-detail").classList.remove("active");
  byId("evidence-detail-content").replaceChildren();
  if (state.activeTab === "evidence" && !state.evidenceWorkspace.group) {
    state.evidenceWorkspace.record = null;
    highlightEvidenceSelection();
  }
  updateDrawerBackButton();
  if (restoreFocus) state.evidenceDetail.trigger?.focus?.({ preventScroll: true });
}

/** Build the one-line headline of an evidence from its description and its first flow.
 * @param {object} record The evidence.
 * @param {object[]} groups The flows that caused the evidence, when they are loaded.
 * @returns {string} The headline shown at the top of the evidence page.
 */
function buildEvidenceDetailHeadline(record, groups = []) {
  if (isPeerReport(record)) {
    const detection = getPeerDetections(record)[0];
    const connection = getPeerConnection(detection || {}, record);
    if (connection.src_ip && connection.dst_ip) {
      if (detection.evidence_type === "UNKNOWN_PORT" && connection.dst_port !== undefined && !isIcmpProtocol(connection.proto)) {
        const protocol = connection.proto ? `/${connection.proto.toUpperCase()}` : "";
        return `${connection.src_ip} connected to unknown port ${connection.dst_port}${protocol} on ${connection.dst_ip}`;
      }
      return `${getEvidenceTypeLabel(record)}: ${connection.src_ip} → ${connection.dst_ip}`;
    }
    return `${getEvidenceTypeLabel(record)} · report about ${validatePeerAddress(record.profile_ip || record.attacker?.value) || "an unspecified host"}`;
  }
  if (MACHINE_LEARNING_EVIDENCE[record.evidence_type]) {
    return `${getEvidenceTypeLabel(record)}${record.profile_ip ? ` · ${record.profile_ip}` : ""}`;
  }
  if (record.evidence_type === "UNKNOWN_PORT") {
    const flow = groups[0]?.network_flow?.flow;
    const source = flowValue(flow, "saddr");
    const destination = flowValue(flow, "daddr");
    const port = flowValue(flow, "dport") ?? record.dst_port;
    const protocol = flowValue(flow, "proto") ?? record.proto;
    if (source && destination && port) {
      return `${source} connected to unknown port ${port}${protocol ? `/${String(protocol).toUpperCase()}` : ""} on ${state.ownAddresses.has(destination) ? "this device" : destination}`;
    }
  }
  return String(getReadableEvidenceDescription(record) || (record.evidence_type ? formatEvidenceTypeName(record.evidence_type) : "Evidence"))
    .split(/\.(?:\s|$)/)[0];
}

/** Get the evidence description without its first sentence, when that sentence is already shown as the headline.
 * @param {object} record The evidence. It is not changed.
 * @param {string} headline The headline shown above the description.
 * @returns {string} The rest of the description.
 */
function getEvidenceDescriptionRemainder(record, headline) {
  const description = getReadableEvidenceDescription(record).trim();
  if (description.toLowerCase().startsWith(headline.toLowerCase())) {
    return description.slice(headline.length).replace(/^[\s.;:]+/, "");
  }
  if (record.evidence_type === "UNKNOWN_PORT" && /^Connection to unknown destination port \d+\/(TCP|UDP) destination IP [\da-f:.]+\.$/i.test(description)
      && headline.includes(" connected to unknown port ")) return "";
  return description;
}

/** Hide the profile IP label when the headline or the description already shows that IP.
 * @param {HTMLElement} label Element that shows the profile IP.
 * @param {object} record The evidence.
 * @param {HTMLElement[]} copy The headline and description elements.
 */
function updateEvidenceProfileLabel(label, record, copy) {
  label.hidden = !record.profile_ip || copy.some((element) => !element.hidden
    && [...element.querySelectorAll("[data-host-ip]")].some((host) => host.dataset.hostIp === record.profile_ip));
}

/** Open the details of one evidence, in a pane or as a full page, and load its flows.
 * @param {object} record The evidence.
 * @param {object[]|null} contextRecords The list this evidence is in, used by the previous/next buttons.
 * @param {boolean} inAlertPane True to keep the alert open next to the evidence.
 * @returns {Promise<void>} Resolves after the flows that caused the evidence are loaded.
 */
async function openEvidence(record, contextRecords = null, inAlertPane = false) {
  const detail = state.evidenceDetail;
  const drawer = byId("drawer");
  const cameFromDrawer = drawer.classList.contains("open");
  if (detail.record && drawer.classList.contains("alert-over-evidence")) {
    detail.history.push({
      record: detail.record,
      records: detail.records,
      nodes: Array.from(byId("evidence-detail-content").childNodes),
      scrollY: window.scrollY,
    });
    drawer.classList.remove("alert-over-evidence");
    byId("drawer-backdrop").classList.remove("alert-over-evidence");
  }
  if (!detail.record) detail.trigger = document.activeElement;
  const groupRecords = state.evidenceWorkspace.records;
  const pageRecords = state.pages.evidence.items;
  const context = contextRecords || (
    groupRecords.some((item) => item.id === record.id) ? groupRecords
      : pageRecords.some((item) => item.id === record.id) ? pageRecords : [record]
  );
  if (state.activeTab === "evidence"
      && (groupRecords.some((item) => item.id === record.id)
        || pageRecords.some((item) => item.id === record.id))) {
    state.evidenceWorkspace.record = record;
    if (state.evidenceWorkspace.group) {
      document.querySelectorAll("#evidence-right .evidence-record-row").forEach((button) => {
        button.classList.toggle("selected", button.dataset.evidenceId === record.id);
      });
    } else {
      highlightEvidenceSelection();
      renderEvidenceGroup();
    }
  }
  const visibleContext = context.filter((item) => Boolean(item.ignored) === Boolean(record.ignored));
  detail.records = visibleContext;
  detail.record = record;
  const generation = ++detail.generation;
  const position = visibleContext.findIndex((item) => item.id === record.id);
  const page = byId("evidence-detail");
  const content = byId("evidence-detail-content");
  const inPane = !inAlertPane && state.activeTab === "evidence" && (detail.inPane || !cameFromDrawer);
  const inHostPane = !inAlertPane && state.activeTab === "hosts" && Boolean(state.host)
    && (detail.inHostPane || !cameFromDrawer);
  if (inPane) {
    const workspace = byId("evidence-workspace");
    workspace.classList.add("has-detail");
    updateEvidencePaneLayout();
    workspace.append(page);
  }
  if (inAlertPane) {
    setAlertPaneCount(state.alertsWorkspace.grouping === "individual" ? 3 : 4);
    byId("alerts-evidence-pane").append(page);
  }
  if (inHostPane) {
    byId("host-workspace").classList.add("has-evidence");
    byId("host-evidence-divider").hidden = false;
    byId("host-evidence-pane").hidden = false;
    byId("host-evidence-pane").append(page);
  }
  detail.inPane = inPane;
  detail.inAlertPane = inAlertPane;
  detail.inHostPane = inHostPane;
  page.hidden = false;
  page.classList.add("active");
  document.body.classList.toggle("evidence-detail-active", !inPane && !inAlertPane && !inHostPane);
  document.body.classList.toggle("host-evidence-active", inHostPane);
  content.replaceChildren();
  if (inPane || inAlertPane || inHostPane) page.scrollTop = 0;
  else window.scrollTo(0, 0);

  const toolbar = document.createElement("div");
  toolbar.className = "evidence-detail-toolbar";
  const breadcrumb = document.createElement("div");
  breadcrumb.className = "evidence-detail-breadcrumb";
  const back = text("button", inAlertPane || cameFromDrawer ? "← Back to alert" : inPane || inHostPane ? "← Close record" : "← Back to evidence", "evidence-detail-link");
  back.type = "button";
  back.addEventListener("click", closeEvidenceDetail);
  breadcrumb.append(back);
  const controls = document.createElement("div");
  controls.className = "evidence-detail-controls";
  if (visibleContext.length > 1 && position >= 0) {
    controls.append(text("span", `Record ${position + 1} of ${visibleContext.length}`, "muted evidence-navigation-count"));
    [["↑ prev", position - 1], ["next ↓", position + 1]].forEach(([label, index]) => {
      const button = text("button", label, "secondary");
      button.type = "button";
      button.dataset.evidenceStep = String(index - position);
      button.disabled = index < 0 || index >= visibleContext.length;
      button.addEventListener("click", () => {
        const records = detail.records;
        const current = records.findIndex((item) => item.id === detail.record?.id);
        const next = records[current + Number(button.dataset.evidenceStep)];
        if (next) openEvidence(next, records, inAlertPane).catch(() => {});
      });
      controls.append(button);
    });
  }
  const close = text("button", "×", "secondary evidence-detail-close");
  close.type = "button";
  close.setAttribute("aria-label", "Close evidence details");
  close.addEventListener("click", closeEvidenceDetail);
  controls.append(close);
  toolbar.append(breadcrumb, controls);

  const banner = document.createElement("section");
  banner.className = `evidence-detail-banner threat-${String(record.threat_level || "info").toLowerCase()}`;
  const bannerCopy = document.createElement("div");
  const meta = document.createElement("div");
  meta.className = "evidence-detail-meta";
  meta.append(buildEvidenceTypeCell(record),
    text("span", record.module || "Unknown module"),
    text("span", buildTimeElement(record.timestamp, formatTime)),
    buildNetworkLabel(record));
  if (MACHINE_LEARNING_EVIDENCE[record.evidence_type]
      || getPeerDetections(record).some((item) => MACHINE_LEARNING_EVIDENCE[item.evidence_type])) {
    meta.append(text("span", "Machine learning (ML)", "info-pill"));
  }
  let headlineText = buildEvidenceDetailHeadline(record);
  const headline = text("h2", "");
  headline.append(isPeerReport(record) ? text("span", headlineText)
    : buildEvidenceDescriptionNode({...record, description: headlineText}));
  const description = isPeerReport(record)
    ? buildPeerEvidenceDescription(record)
    : buildEvidenceDescriptionNode({...record, description: getEvidenceDescriptionRemainder(record, headlineText)}, "evidence-detail-description");
  description.hidden = !isPeerReport(record) && !getEvidenceDescriptionRemainder(record, headlineText);
  const profileLabel = text("span", "", "evidence-profile-host");
  profileLabel.append(text("span", "Profile: "), buildDeviceIdentityNode(record, "profile_ip"));
  updateEvidenceProfileLabel(profileLabel, record, [headline, description]);
  meta.append(profileLabel);
  bannerCopy.append(meta, headline, description);
  const bannerStats = document.createElement("div");
  bannerStats.className = "evidence-detail-stats";
  bannerStats.append(investigationStats([
    ["Threat", threat(record.threat_level)],
    ["Host score then", slipsScore(record)],
    ["Confidence", `${Math.round(numeric(record.confidence) * 100)}%`],
  ]));
  const reviewEditor = buildReviewEditor("evidence", record);
  const whitelistSection = buildWhitelistEditor("evidence-detail", isPeerReport(record)
    ? { ...record, evidence_type: "P2P_REPORT" } : record);
  const panelClosers = [];
  const recordActions = document.createElement("div");
  recordActions.className = "evidence-detail-actions";
  recordActions.append(buildEvidenceQuickActions(record),
    buildReviewToggle(reviewEditor, panelClosers),
    buildPanelToggle("Whitelist", "whitelist", whitelistSection, panelClosers));
  bannerStats.append(recordActions);
  const alertCount = record.alert_ids?.length || 0;
  if (alertCount) bannerStats.append(text("span", `Part of ${compact(alertCount)} alert${alertCount === 1 ? "" : "s"}`, "evidence-detail-alert-count"));
  banner.append(bannerCopy, bannerStats);

  const columns = document.createElement("div");
  columns.className = "evidence-detail-columns";
  const flowSection = document.createElement("section");
  flowSection.className = "evidence-detail-flows";
  const flowHeading = investigationHeading("Triggering flows", "Each flow includes its related parsed protocol records.");
  const flowList = document.createElement("div");
  flowList.className = "evidence-detail-flow-list";
  flowList.append(text("p", "Loading triggering flows…", "muted"));
  flowSection.append(flowHeading, flowList);
  const side = document.createElement("aside");
  side.className = "evidence-detail-side";
  const recordCard = document.createElement("details");
  recordCard.className = "surface evidence-detail-record";
  const recordHead = document.createElement("summary");
  recordHead.className = "evidence-detail-record-head";
  recordHead.append(text("span", "Evidence record"));
  const recordLinks = document.createElement("div");
  const copyId = text("button", "Copy ID", "evidence-detail-link");
  copyId.type = "button";
  copyId.addEventListener("click", () => copyEvidenceId(record.id)
    .catch(() => toast("Could not copy the evidence ID.")));
  recordLinks.append(copyId);
  recordHead.append(recordLinks);
  recordCard.append(recordHead,
    detailRow("Evidence ID", text("code", record.id || "—")),
    detailRow(isPeerReport(record) ? "Received" : "Detected", buildTimeElement(record.timestamp)),
    detailRow("Network", buildNetworkLabel(record)),
    detailRow("Module", record.module || "—"),
    detailRow("Method", record.method || "—"),
    detailRow("Signal", record.evidence_signal || "—"));
  if (!isPeerReport(record)) recordCard.append(detailRow("Protocol", record.proto || "—"),
    detailRow(isIcmpProtocol(record.proto) ? "ICMP type" : "Source port",
      isIcmpProtocol(record.proto) ? record.icmp_type ?? record.src_port ?? "—" : record.src_port ?? "—"),
    detailRow(isIcmpProtocol(record.proto) ? "ICMP code" : "Destination port",
      isIcmpProtocol(record.proto) ? record.icmp_code ?? record.dst_port ?? "—" : record.dst_port ?? "—"));
  if (record.evidence_type === "MALICIOUS_IP_FROM_P2P_NETWORK") {
    recordCard.append(detailRow("Reporting peers", buildReportingPeersLabel(record)));
  }
  if (alertCount) {
    const links = document.createElement("div");
    links.className = "evidence-detail-alert-links";
    record.alert_ids.forEach((id) => {
      const button = text("button", id, "evidence-detail-link");
      button.type = "button";
      button.addEventListener("click", () => {
        openAlert({ alert_id: id }).catch(() => {});
      });
      links.append(button);
    });
    recordCard.append(detailRow("Alerts", links));
  } else recordCard.append(detailRow("Alerts", "None"));
  side.append(recordCard);
  const json = document.createElement("section");
  json.className = "surface evidence-detail-json";
  json.append(rawBlock(record, "evidence"));
  const showJson = text("button", "JSON", "evidence-detail-link");
  showJson.type = "button";
  showJson.addEventListener("click", () => {
    json.querySelector("details").open = true;
    json.scrollIntoView({ block: "nearest" });
  });
  recordLinks.append(showJson);
  side.append(json);
  columns.append(flowSection, side);
  content.append(toolbar, banner, reviewEditor, whitelistSection);
  if (!state.archiveSource) content.append(explanationCard("evidence", () => ({ id: record.id })));
  content.append(columns);

  if (record.whitelisted) {
    const notice = document.createElement("section");
    notice.className = "whitelist-notice";
    notice.append(text("h3", "Excluded from scoring by whitelist"),
      text("p", "Slips retained this evidence for visibility, but a whitelist rule prevented it from raising the host score or an alert."));
    const matches = Array.isArray(record.whitelist_matches) ? record.whitelist_matches : [];
    if (matches.length) {
      const list = document.createElement("ul");
      matches.forEach((match) => list.append(text("li",
        `${match.entity} ${match.type.toLowerCase()} ${match.value} matched rule ${match.rule} (${match.direction}; suppress ${match.ignore}).`)));
      notice.append(list);
    } else notice.append(text("p", "The matching entity is unavailable in the retained evidence data.", "muted"));
    flowSection.prepend(notice);
  }
  if (isPeerReport(record)) {
    flowHeading.querySelector("h3").textContent = "What the peer reported";
    flowHeading.querySelector("p").textContent = "The peer sent detection details, without its flow records.";
    flowList.replaceChildren(buildPeerDetectionPanel(record));
    recordCard.append(detailRow("Received from", getEvidenceReporter(record)),
      detailRow("Report kind", record.peer_report?.message_type || "report"),
      detailRow("Peer maliciousness", record.peer_report?.score ?? "Not supplied"));
    return;
  }
  const portScan = ["HORIZONTAL_PORT_SCAN", "VERTICAL_PORT_SCAN"].includes(String(record.evidence_type).toUpperCase());
  if (portScan) flowHeading.querySelector("p").textContent = "Port-scan evidence links at most 20 flows; each includes related protocol records.";
  const packetDecision = buildPacketTimingEvidencePanel(record);
  if (packetDecision) flowList.before(packetDecision);
  const arpDecision = record.detection_details?.arp_scan;
  if (arpDecision?.continuation) {
    flowList.before(text("p", `Continuing confirmed ARP scan: approximately ${arpDecision.targets} distinct unfamiliar targets over ${Number(arpDecision.window_seconds).toFixed(1)} seconds. Familiar neighbours are excluded. Only representative requests are linked; repeats do not increase the target estimate.`, "muted"));
  } else if (arpDecision?.version === 1) {
    flowList.before(text("p", `ARP discovery assessment: ${arpDecision.targets} distinct targets in ${arpDecision.window_seconds} seconds; ${arpDecision.familiar_targets} familiar and ${arpDecision.unfamiliar_targets} unfamiliar to this source before the burst. This detector requires at least ${arpDecision.min_unfamiliar_targets} unfamiliar targets and ${Math.round(100 * arpDecision.min_unfamiliar_ratio)}% unfamiliar targets, plus an ordered sweep or a large search. Observed replies: ${arpDecision.replied_targets}; observed two-way application traffic: ${arpDecision.used_targets}. ${arpDecision.truncated ? "The configured target limit was reached; these counts cover retained targets only." : arpDecision.sampled_flows ? "Up to 20 representative requests are linked; retries count once." : "One representative request is linked per target; retries count once."}`, "muted"));
  } else if (String(record.evidence_type).toUpperCase() === "ARP_SCAN") {
    flowList.before(text("p", "Legacy ARP scan evidence: no unfamiliar-target assessment was recorded. The linked flow count is not an unfamiliar-host count. This record does not establish whether the current ARP scan rule is satisfied.", "flow-missing"));
  }
  const flowStatus = text("p", "", "muted evidence-flow-status");
  const flowItems = document.createElement("div");
  const moreFlows = text("button", "Load more triggering flows", "secondary");
  moreFlows.type = "button";
  moreFlows.hidden = true;
  let cursor = "";
  let loaded = 0;
  let unavailable = 0;
  let recovered = 0;
  let pendingFlows = [];
  let pageMetadata = {};
  const suggestions = [];
  /** Load the next 20 flows of the evidence and add their cards. */
  const loadFlowPage = async () => {
    moreFlows.disabled = true;
    try {
      const params = new URLSearchParams({ limit: "20" });
      if (cursor) params.set("cursor", cursor);
      const payload = pendingFlows.length
        ? { ...pageMetadata, items: pendingFlows.splice(0, 20), recovered_flow_count: 0, unavailable_flow_count: 0 }
        : await api("evidenceFlows", `/api/evidence/${escapePath(record.id)}/flows?${params}`);
      if (!payload || generation !== detail.generation) return;
      if (payload.items.length > 20) {
        pendingFlows = payload.items.slice(20);
        payload.items = payload.items.slice(0, 20);
      }
      pageMetadata = { ...payload, items: [] };
      if (!loaded && !cursor) flowList.replaceChildren(flowStatus, flowItems, moreFlows);
      const batch = document.createDocumentFragment();
      payload.items.forEach((flow, index) => batch.append(
        buildFlowCard(flow, loaded + index + 1, payload.linked_uid_count, null, record),
      ));
      flowItems.append(batch);
      loaded += payload.items.length;
      unavailable += numeric(payload.unavailable_flow_count);
      recovered += numeric(payload.recovered_flow_count);
      suggestions.push(...payload.items.slice(0, Math.max(0, 20 - suggestions.length)));
      updateWhitelistSuggestions(whitelistSection, record, suggestions);
      headlineText = buildEvidenceDetailHeadline(record, suggestions);
      headline.replaceChildren(buildEvidenceDescriptionNode({...record, description: headlineText}));
      if (!isPeerReport(record)) {
        const remainder = getEvidenceDescriptionRemainder(record, headlineText);
        description.replaceChildren(...buildEvidenceDescriptionNode({...record, description: remainder}).childNodes);
        description.hidden = !remainder;
        updateEvidenceProfileLabel(profileLabel, record, [headline, description]);
      }
      cursor = payload.next_cursor || "";
      moreFlows.hidden = !cursor && !pendingFlows.length;
      moreFlows.textContent = "Load more triggering flows";
      flowStatus.textContent = `${compact(loaded)} of ${compact(payload.linked_uid_count)} linked flows loaded`
        + (unavailable ? ` · ${compact(unavailable)} unavailable in loaded pages` : "")
        + (recovered ? ` · ${compact(recovered)} recovered from Zeek logs` : "");
      if (!payload.linked_uid_count) {
        flowStatus.textContent = record.evidence_type === "PASSWORD_GUESSING"
          && String(record.description || "").includes("Zeek notice.log")
          ? "Zeek's password-guessing notice supplied no connection IDs. Its sessions cannot be recovered from this notice."
          : "No triggering flow records are available.";
      }
    } catch (_) {
      if (generation !== detail.generation) return;
      if (!loaded) flowList.replaceChildren(flowStatus, flowItems, moreFlows);
      flowStatus.textContent = "Triggering flows could not be loaded. Retry loading this page.";
      moreFlows.hidden = false;
      moreFlows.textContent = "Retry loading flows";
    } finally {
      moreFlows.disabled = false;
    }
  };
  moreFlows.addEventListener("click", loadFlowPage);
  await loadFlowPage();
}

async function openAlert(record) {
  const generation = openDrawer("ALERT", "Alert details");
  if (state.evidenceDetail.record) {
    byId("drawer").classList.add("alert-over-evidence");
    byId("drawer-backdrop").classList.add("alert-over-evidence");
    updateDrawerBackButton();
  }
  const body = byId("drawer-body");
  if (record.evidence === undefined) {
    body.append(text("p", "Loading alert evidence…", "muted"));
    const params = new URLSearchParams({
      range: "all", review: "all", limit: "1", search: record.alert_id,
    });
    try {
      const payload = await api("alertDetail", `/api/alerts?${params}`);
      if (!payload || generation !== state.drawerGeneration) return;
      const detailed = payload.items.find((item) => item.alert_id === record.alert_id);
      if (!detailed) {
        body.replaceChildren(text("p", "This alert is no longer available.", "muted"));
        return;
      }
      record = detailed;
    } catch (_) {
      if (generation !== state.drawerGeneration) return;
      body.replaceChildren(text("p", "Alert evidence could not be loaded.", "muted"));
      return;
    }
    body.replaceChildren();
  }
  const reviewEditor = buildReviewEditor("alert", record);
  const drawerActions = document.createElement("div");
  drawerActions.className = "record-actions";
  drawerActions.append(buildReviewToggle(reviewEditor, []));
  body.append(
    drawerActions,
    reviewEditor,
    investigationStats([
      ["Created", buildTimeElement(record.alert_time)],
      ["Affected host", hostLink(record.ip_alerted)],
      ["Network", buildNetworkLabel(record)],
      ["Highest threat", threat(record.threat_level)],
      ["Slips score", slipsScore(record), "danger"],
      ["Evidence", compact(record.evidence_count), "accent"],
    ]),
    investigationStats([
      ["Alert ID", record.alert_id],
      ["Classification", record.label || "—"],
    ]),
    investigationHeading("Related evidence", "Select evidence to inspect its triggering flows"),
  );
  if (!record.evidence?.length) body.append(text("p", "No related durable evidence is available."));
  const evidenceList = document.createElement("div");
  evidenceList.className = "investigation-list";
  record.evidence?.forEach((item) => evidenceList.append(buildEvidenceCard(item, record.evidence)));
  body.append(
    evidenceList,
    investigationHeading("Complete alert data", "Original durable alert object and evidence links"),
    rawBlock(record, "alert"),
  );
}

/** Build the time range query of the open host, plus the hide-whitelisted filter when it is on. */
function buildHostRangeParams() {
  const params = rangeQuery("host");
  if (state.hideExcluded) params.set("hide_excluded", "1");
  return params;
}

/**
 * Show what slips saved about this IP in older runs, one section per network.
 * @param {Object[]} profiles Saved host records of this IP.
 * @param {HTMLElement|null} currentEditorTarget Element of the identity card where the name and note form goes.
 */
function renderPermanentProfiles(profiles, currentEditorTarget = null, currentNetworkId = null) {
  const container = byId("host-permanent-profiles");
  const profileIp = profiles?.[0]?.ip || "";
  if (container.dataset.profileIp === profileIp
      && document.activeElement?.closest(".profile-network-name-form, .host-annotation-form")
      && (container.contains(document.activeElement)
        || currentEditorTarget?.contains(document.activeElement))) return;
  const openSections = new Map();
  if (container.dataset.profileIp === profileIp) {
    container.querySelectorAll("details.host-profile-facts").forEach((details) => {
      openSections.set(details.dataset.key, details.open);
    });
  }
  container.replaceChildren();
  container.dataset.profileIp = profileIp;
  if (!profiles?.length) {
    container.append(text("p", "No permanent identity clues recorded yet.", "muted"));
    return;
  }
  const labels = {
    hostname: "Names", reverse_dns: "Reverse DNS", dns_name: "DNS names",
    mdns_hostname: "mDNS address record owners",
    mdns_name: "Old mDNS question associations · ownership unverified", sni: "HTTPS SNI",
    http_host: "HTTP hosts", url: "Requested URLs", mac: "MAC addresses",
    asn: "ASN", country: "Country",
    threat_feed: "Threat feed appearances",
  };
  profiles.forEach((profile, index) => {
    const group = document.createElement("section");
    group.className = "permanent-host-profile";
    const title = text("strong", `Network: ${profile.network_label || profile.network_id}`);
    group.append(title);
    const observation = getHostProfileNetworkObservation(profile);
    group.append(text("small", observation.label, "host-network-observation muted"));
    group.append(text("small", ["Record first saved ", buildTimeElement(profile.first_seen), " · Last updated ", buildTimeElement(profile.last_seen)], "muted"));
    const annotationKey = JSON.stringify([profile.network_id, profile.ip]);
    const annotation = document.createElement("form");
    annotation.className = "host-annotation-form";
    annotation.hidden = !state.hostAnnotationEditorOpen.has(annotationKey);
    const nameLabel = text("label", "Custom name");
    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.maxLength = 80;
    nameInput.placeholder = "e.g. Sebastian's iPad";
    nameInput.value = state.hostAnnotationDrafts.get(annotationKey)?.name ?? profile.user_name ?? "";
    const deviceMac = (profile.facts || []).filter((fact) => fact.kind === "mac")
      .sort((a, b) => Number(b.last_seen || 0) - Number(a.last_seen || 0))
      .map((fact) => String(fact.value || "").toLowerCase())
      .find((mac) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)
        && mac !== "00:00:00:00:00:00" && !(parseInt(mac.slice(0, 2), 16) & 1));
    const nameScope = text("small", "", "muted host-name-scope");
    if (deviceMac && profile.network_id !== "public") {
      nameScope.append("Name and note follow MAC ", buildMacIdentityNode(deviceMac), " across its observed IP addresses.");
    } else {
      nameScope.textContent = "No device MAC recorded. Name and note are saved on this network profile; a confirmed mDNS hostname can link addresses with unknown MACs.";
    }
    const noteLabel = text("label", "Note");
    const noteInput = document.createElement("textarea");
    noteInput.maxLength = 1000;
    noteInput.rows = 3;
    noteInput.placeholder = "How you recognize this host";
    noteInput.value = state.hostAnnotationDrafts.get(annotationKey)?.note ?? profile.user_note ?? "";
    const statusLabel = text("label", "Review mark");
    const statusInput = document.createElement("select");
    statusInput.setAttribute("aria-label", "Review mark");
    statusInput.append(new Option("Unmarked", ""), ...Object.entries(HOST_REVIEW_LABELS)
      .map(([value, label]) => new Option(label, value)));
    statusInput.value = state.hostAnnotationDrafts.get(annotationKey)?.status ?? profile.user_status ?? "";
    statusLabel.append(statusInput);
    const labelsLabel = text("label", "Labels (comma separated)");
    const labelsInput = document.createElement("input");
    labelsInput.type = "text";
    labelsInput.maxLength = 410;
    labelsInput.placeholder = "e.g. investigate, printer, lab";
    labelsInput.value = state.hostAnnotationDrafts.get(annotationKey)?.labels ?? (profile.user_labels || []).join(", ");
    labelsLabel.append(labelsInput);
    /** Keep what the user typed in the form, so it is not lost when the host page is redrawn. */
    const rememberDraft = () => state.hostAnnotationDrafts.set(annotationKey, {
      name: nameInput.value, note: noteInput.value, status: statusInput.value, labels: labelsInput.value,
    });
    statusInput.addEventListener("change", rememberDraft);
    labelsInput.addEventListener("input", rememberDraft);
    nameInput.addEventListener("input", rememberDraft);
    noteInput.addEventListener("input", rememberDraft);
    nameLabel.append(nameInput);
    noteLabel.append(noteInput);
    const annotationSave = text("button", "Save host review", "secondary");
    annotationSave.type = "submit";
    const annotationFeedback = text("small", "", "network-name-feedback");
    annotation.append(statusLabel, labelsLabel, nameLabel, nameScope, noteLabel, annotationSave, annotationFeedback);
    const annotationEdit = text("button", profile.user_name || profile.user_note
      ? "Edit host review and identity" : "Mark or name this host", "secondary profile-network-name-action");
    annotationEdit.type = "button";
    annotationEdit.addEventListener("click", () => {
      annotation.hidden = !annotation.hidden;
      if (annotation.hidden) state.hostAnnotationEditorOpen.delete(annotationKey);
      else {
        state.hostAnnotationEditorOpen.add(annotationKey);
        nameInput.focus();
      }
    });
    annotation.addEventListener("submit", async (event) => {
      event.preventDefault();
      annotationSave.disabled = true;
      annotationFeedback.textContent = "Saving…";
      try {
        const response = await fetch("/api/host-annotation", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ip: profile.ip, network_id: profile.network_id,
            name: nameInput.value, note: noteInput.value,
            status: statusInput.value,
            labels: labelsInput.value.split(",").map((label) => label.trim()).filter(Boolean),
          }),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
        profile.user_name = payload.name;
        profile.user_note = payload.note;
        profile.user_status = payload.status;
        profile.user_labels = payload.labels;
        state.hostAnnotationDrafts.delete(annotationKey);
        state.hostAnnotationEditorOpen.delete(annotationKey);
        if (!state.host || state.host.ip !== profile.ip) return;
        const currentProfile = state.host.permanent_profiles?.find(
          (item) => item.network_id === profile.network_id,
        );
        if (currentProfile) {
          currentProfile.user_name = payload.name;
          currentProfile.user_note = payload.note;
          currentProfile.user_status = payload.status;
          currentProfile.user_labels = payload.labels;
        }
        if ((getVisibleHostProfiles(state.host)[0]?.network_id || state.host.annotation_profile?.network_id) === profile.network_id) {
          state.host.user_name = payload.name;
          state.host.user_note = payload.note;
          state.host.user_status = payload.status;
          state.host.user_labels = payload.labels;
          state.hostNames.delete(profile.ip);
          rememberHostRecord(state.host);
          if (!payload.name) {
            state.pendingHostNames.add(profile.ip);
            loadHostNames();
          }
          refreshHostLabels();
        }
        annotation.hidden = true;
        annotationFeedback.textContent = "";
        document.activeElement?.blur();
        renderHostCards(state.host);
        toast("Host review and identity saved.");
      } catch (error) {
        annotationFeedback.textContent = error.message;
        annotationSave.disabled = false;
      }
    });
    if (profile.user_name) group.append(text("p", `Custom name: ${profile.user_name}`, "host-user-name"));
    if (profile.user_note) group.append(text("p", profile.user_note, "host-user-note"));
    if (currentEditorTarget && (currentNetworkId === null ? index === 0 : profile.network_id === currentNetworkId)) {
      currentEditorTarget.append(annotationEdit, annotation);
    } else {
      group.append(annotationEdit, annotation);
    }
    const form = document.createElement("form");
    form.className = "network-name-form profile-network-name-form";
    form.hidden = !state.networkNameEditorOpen.has(profile.network_id);
    const label = text("label", "Network name");
    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 80;
    input.placeholder = "Name this network";
    input.autocomplete = "off";
    input.value = state.networkNameDrafts.get(profile.network_id)
      ?? profile.network_name ?? "";
    input.disabled = profile.network_name === undefined;
    input.addEventListener("input", () => {
      state.networkNameDrafts.set(profile.network_id, input.value);
    });
    label.append(input);
    const save = text("button", "Save name", "secondary");
    save.type = "submit";
    save.disabled = input.disabled;
    form.append(label, save);
    const feedback = text("small", "", "network-name-feedback");
    form.append(feedback);
    const edit = text("button", profile.network_name ? "Edit name" : "Name network", "secondary profile-network-name-action");
    edit.type = "button";
    edit.disabled = input.disabled;
    edit.addEventListener("click", () => {
      form.hidden = !form.hidden;
      if (form.hidden) state.networkNameEditorOpen.delete(profile.network_id);
      else {
        state.networkNameEditorOpen.add(profile.network_id);
        input.focus();
      }
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = true;
      feedback.textContent = "Saving…";
      try {
        const response = await fetch("/api/network-name", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ip: profile.ip,
            network_id: profile.network_id,
            name: input.value,
          }),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
        profile.network_name = payload.name;
        profile.network_label = payload.name || profile.default_network_label;
        title.textContent = `Network: ${profile.network_label}`;
        renderHostNetworkClues(getVisibleHostProfiles(state.host));
        feedback.textContent = "";
        state.networkNameDrafts.delete(profile.network_id);
        state.networkNameEditorOpen.delete(profile.network_id);
        form.hidden = true;
        edit.textContent = payload.name ? "Edit name" : "Name network";
        document.activeElement?.blur();
        toast(payload.name ? "Network name saved." : "Network name removed.");
      } catch (error) {
        feedback.textContent = error.message;
        save.disabled = false;
      }
    });
    group.append(edit, form);
    const byKind = new Map();
    (profile.facts || []).forEach((fact) => {
      if (fact.kind === "country" && ["private", "unknown"].includes(String(fact.value).trim().toLowerCase())) return;
      if (!byKind.has(fact.kind)) byKind.set(fact.kind, []);
      byKind.get(fact.kind).push(fact);
    });
    Object.entries(labels).forEach(([kind, label]) => {
      const values = byKind.get(kind) || [];
      if (!values.length) return;
      const details = document.createElement("details");
      details.className = "host-profile-facts";
      details.dataset.key = JSON.stringify([profile.network_id, kind]);
      details.open = openSections.has(details.dataset.key)
        ? openSections.get(details.dataset.key)
        : ["hostname", "mdns_hostname", "mdns_name", "dns_name"].includes(kind);
      const summary = document.createElement("summary");
      summary.append(text("span", label), text("span", compact(values.length), "count-chip"));
      details.append(summary);
      const list = document.createElement("ul");
      values.forEach((fact) => {
        const item = document.createElement("li");
        item.append(kind === "mac" ? buildMacIdentityNode(fact.value) : text("span", fact.value, "host-profile-value"));
        item.append(text("small", [`Seen ${compact(fact.observations)}× · `, buildTimeElement(fact.first_seen), " to ", buildTimeElement(fact.last_seen)], "muted"));
        list.append(item);
      });
      details.append(list);
      group.append(details);
    });
    container.append(group);
  });
}

/** Decide how sure we are that the open device was on a network:
 * its MAC was seen there, only traffic of its IP was seen there, or nothing was seen.
 * @param {object} profile Saved record of the IP on one network, with its facts.
 * @returns {object} The text to show, the first and last time seen, and verified=true when we are sure.
 */
function getHostProfileNetworkObservation(profile) {
  const selectedMac = normalizeMac(state.host?.mac);
  const macFacts = (profile.facts || []).filter((fact) => fact.kind === "mac"
    && ["locally_administered", "universally_administered"].includes(classifyMac(fact.value)))
    .sort((left, right) => numeric(right.last_seen) - numeric(left.last_seen));
  const mac = normalizeMac(macFacts[0]?.value);
  if (selectedMac && mac === selectedMac && profile.network_id !== "public") {
    const matches = macFacts.filter((fact) => normalizeMac(fact.value) === selectedMac);
    const knownNetwork = String(profile.network_id || "").startsWith("gateway:");
    return { verified: knownNetwork, source: "mac", label: knownNetwork
      ? "Matching device MAC observed on this network."
      : "Matching device MAC recorded in an unidentified capture. Network identity is unverified.",
      first: Math.min(...matches.map((fact) => numeric(fact.first_seen))),
      last: Math.max(...matches.map((fact) => numeric(fact.last_seen))) };
  }
  if (selectedMac && mac && mac !== selectedMac) {
    return { verified: false, differentDevice: true,
      label: "A different device MAC was recorded for this IP on this network." };
  }
  if (profile.endpoint_last_seen !== null && profile.endpoint_last_seen !== undefined) {
    return { verified: !selectedMac, source: "traffic", first: profile.endpoint_first_seen, last: profile.endpoint_last_seen,
      label: "IP traffic was captured from this network. Device attachment is unverified." };
  }
  return { verified: false,
    label: "Device presence is unverified. Saved address metadata alone does not establish a network visit." };
}

/** Show the mDNS names of the open host and the networks we are sure it was on. */
function renderHostNetworkClues(profiles) {
  const mdns = byId("host-mdns-names");
  const networks = byId("host-networks-seen");
  mdns.replaceChildren();
  networks.replaceChildren();
  const names = new Map();
  profiles.filter((profile) => !getHostProfileNetworkObservation(profile).differentDevice)
    .forEach((profile) => (profile.facts || []).forEach((fact) => {
    if (fact.kind !== "mdns_hostname" || !fact.value) return;
    const previous = names.get(fact.value) || { observations: 0, last_seen: 0 };
    names.set(fact.value, {
      observations: previous.observations + numeric(fact.observations),
      last_seen: Math.max(previous.last_seen, numeric(fact.last_seen)),
    });
  }));
  const sortedNames = [...names].sort((left, right) => right[1].last_seen - left[1].last_seen);
  sortedNames.slice(0, 4).forEach(([name, details]) => {
    const row = document.createElement("div");
    row.className = "host-clue-row";
    row.append(text("code", name), text("small", [`${compact(details.observations)}× · `, buildTimeElement(details.last_seen, formatShortTime)]));
    mdns.append(row);
  });
  if (!sortedNames.length) mdns.append(text("p", "No mDNS address record owners recorded.", "muted"));
  if (sortedNames.length > 4) mdns.append(text("small", `+ ${sortedNames.length - 4} more saved names`, "muted"));
  const observed = profiles.map((profile) => ({ profile, observation: getHostProfileNetworkObservation(profile) }))
    .filter(({ observation }) => observation.verified);
  observed.slice(0, 4).forEach(({ profile, observation }) => {
    const row = document.createElement("div");
    row.className = "host-clue-row";
    row.title = observation.label;
    row.append(text("strong", profile.network_label || profile.network_id || "Unidentified network"),
      text("small", [`${observation.source === "mac" ? "MAC observed" : "IP traffic"} · `,
        buildTimeElement(observation.first, stamp => new Date(stamp * 1000).toLocaleDateString()), " – ",
        buildTimeElement(observation.last, stamp => new Date(stamp * 1000).toLocaleDateString())]));
    networks.append(row);
  });
  if (!observed.length) networks.append(text("p", "No verified device network history recorded.", "muted"));
  if (observed.length > 4) networks.append(text("small", `+ ${observed.length - 4} more verified networks`, "muted"));
  if (profiles.length > observed.length) networks.append(text("small",
    `${profiles.length - observed.length} unverified address histories are available below.`, "muted"));
}

/** Get the saved host records to show: only the ones of the current network when the network filter is on, all of them otherwise.
 * @param {object|null} host Data of the open host.
 * @returns {object[]} The host records to show.
 */
function getVisibleHostProfiles(host) {
  return usesNetworkScope("host") && Array.isArray(host?.current_network_profiles)
    ? host.current_network_profiles : host?.permanent_profiles || [];
}

/** Fill the subtitle of the host page: its scope, if it was seen on the current network, its vendor and its MAC.
 * @param {object} host Data of the open host.
 */
function renderHostScope(host) {
  const scoped = usesNetworkScope("host");
  const capture = host.capture_network;
  const label = capture?.name || state.headerNetwork?.name || "current network";
  const identityNetwork = getVisibleHostProfiles(host)[0]?.network_label || "identity network not recorded";
  const status = scoped && capture ? host.seen_on_current_network
    ? `Observed on ${label}` : `No observed activity on ${label}`
    : `Saved network: ${identityNetwork} · full history`;
  byId("host-subtitle").replaceChildren(
    document.createTextNode(`${host.scope || "unknown scope"} · ${status} · ${host.mac_vendor || "vendor unknown"} · `),
    host.mac ? buildMacIdentityNode(host.mac) : document.createTextNode("MAC unknown"));
  byId("host-saved-history-label").textContent = scoped
    ? "History · saved identity clues from all networks" : "All saved identity clues and network names";
  const notice = byId("host-network-scope-note");
  notice.hidden = !scoped || host.seen_on_current_network !== false;
  const thisConnection = byId("host-range").value === "connection";
  notice.replaceChildren(text("span", thisConnection
    ? "No activity was observed for this host during this connection. "
    : `No activity was recorded for this host on ${label} in the selected time range. `));
  const earlier = text("button", thisConnection ? "Show earlier activity" : "Show all networks", "secondary");
  earlier.type = "button";
  earlier.addEventListener("click", () => {
    byId("host-range").value = "all";
    if (thisConnection) byId("host-range").dispatchEvent(new Event("change"));
    else {
      byId("network-filter").checked = false;
      byId("network-filter").dispatchEvent(new Event("change"));
    }
  });
  notice.append(earlier);
}

const HOST_REVIEW_LABELS = { to_analyze: "To analyze", in_review: "Under review", reviewed: "Reviewed" };

function renderHostCards(host) {
  byId("host-title").replaceChildren(buildDeviceIdentityNode({ ...host, ip: getPreferredHostIp(host) }));
  renderHostScope(host);
  const scopedProfiles = getVisibleHostProfiles(host);
  const networkScoped = usesNetworkScope("host");
  const verifiedNetworks = (host.permanent_profiles || [])
    .filter((profile) => getHostProfileNetworkObservation(profile).verified).length;
  const exactAggregates = host.exact_aggregates !== false;
  const evidenceRangeLabel = byId("host-range").selectedOptions[0]?.textContent || "selected range";
  const evidenceScopeLabel = `${evidenceRangeLabel}, ${networkScoped ? "current network only" : "all networks"}`;
  setSummaryCards([
    ["Current score", slipsScore(host)],
    ["Peak score", pastPeakSlipsScore(host)],
    ["Alerts", exactAggregates ? compact(host.alert_count) : "—"],
    ["Evidence", exactAggregates ? compact(host.evidence_count) : "—"],
    ["Flows", exactAggregates ? compact(host.load?.flows) : "—"],
    ["Traffic", exactAggregates ? formatBytes(host.load?.bytes) : "—"],
    ["Packets", exactAggregates ? compact(host.load?.packets) : "—"],
    [networkScoped ? "IP traffic observed" : host.mac ? "Verified device networks" : "IP capture networks", networkScoped
      ? host.seen_on_current_network ? "Current network" : "No current observations"
      : `${compact(verifiedNetworks)} network${verifiedNetworks === 1 ? "" : "s"}`],
  ], "host-summary");
  const summaryCards = byId("host-summary").children;
  ["host-current-score", "host-peak-score"].forEach((id, index) => {
    summaryCards[index].id = id;
    summaryCards[index].classList.add("host-score-card");
  });
  // the range and the network are shown once, in the filter chips of the page. the cards repeat them only on hover.
  [...summaryCards].slice(2, 7).forEach((card) => { card.title = `Counted in: ${evidenceScopeLabel}`; });
  const threshold = Number(host.alert_threshold);
  if (host.alert_threshold !== null && host.alert_threshold !== undefined && Number.isFinite(threshold)) {
    summaryCards[0].append(text("small", `Slips alerts at ${threshold.toFixed(1)}`));
  }
  summaryCards[1].append(text("small", `Highest in: ${evidenceRangeLabel}`));
  summaryCards[4].append(text("small", `${compact(host.load?.inbound_flows)} in · ${compact(host.load?.outbound_flows)} out`));
  summaryCards[5].append(text("small", `${formatBytes(host.load?.inbound_bytes)} in · ${formatBytes(host.load?.outbound_bytes)} out`));
  const identity = byId("host-identity");
  const editingCurrentHost = identity.dataset.profileIp === host.ip
    && identity.contains(document.activeElement)
    && document.activeElement.closest(".host-annotation-form");
  if (!editingCurrentHost) {
    const annotationEntry = document.createElement("div");
    annotationEntry.id = "host-annotation-entry";
    const displayedName = text("span", "—");
    displayedName.id = "host-displayed-name";
    identity.replaceChildren(
      text("h4", "Name and notes", "host-identity-group"),
      detailRow("Name", host.user_name || displayedName),
      detailRow("Review", HOST_REVIEW_LABELS[host.user_status] || "Unmarked"),
      detailRow("Labels", (host.user_labels || []).join(", ") || "—"),
      detailRow("Note", host.user_note || "—"),
      ...((networkScoped ? scopedProfiles.length : host.permanent_profiles?.length) || host.annotation_profile?.network_id
        ? [annotationEntry] : []),
      text("h4", "Seen on the network", "host-identity-group"),
      detailRow("Hostname", host.hostname || "Unknown"),
      detailRow("Reverse DNS", buildReverseDnsDetails(host)),
      detailRow("MAC", buildMacIdentityNode(host.mac)),
      detailRow("Vendor", host.mac_vendor || "Unknown"),
      detailRow("DNS", host.dns?.domains?.[0] || "No A/AAAA record"),
    );
    identity.dataset.profileIp = host.ip;
    refreshHostLabels();
  }
  renderPermanentProfiles(host.permanent_profiles?.length ? host.permanent_profiles
    : host.annotation_profile?.network_id ? [host.annotation_profile] : [], byId("host-annotation-entry"),
  networkScoped && Array.isArray(host.current_network_profiles) ? scopedProfiles[0]?.network_id || "" : null);
  renderHostNetworkClues(scopedProfiles);
  if (networkScoped && host.capture_network) {
    const networks = byId("host-networks-seen");
    networks.replaceChildren();
    if (host.seen_on_current_network) {
      const row = text("div", "", "host-clue-row");
      row.append(text("strong", host.capture_network.name || "Current monitored network"),
        text("small", ["IP traffic observed ", buildTimeElement(host.last_seen)]));
      networks.append(row);
    } else networks.append(text("p", "No observations on the current network.", "muted"));
  }
  byId("host-dns-details").replaceChildren(renderDnsDetails(host.dns));
  renderJson(byId("host-ti"), Object.keys(host.ti || {}).length
    ? JSON.stringify(displayData(host.ti), null, 2)
    : "No cached threat-intelligence data.");
  byId("host-ti-copy").hidden = !Object.keys(host.ti || {}).length;
}

/** Build the value of state.hostEvidence for a host whose evidence types are not loaded yet.
 * @param {string} origin Source filter of the host evidence list: "" for all sources, "local" or "p2p".
 * @param {string|null} selectedType Evidence type that is unfolded when the list is grouped by type.
 * null unfolds the first type once the types are loaded, "" leaves every type folded.
 * @returns {object} origin and selectedType as given, plus what loadHostEvidenceTypes() fills later:
 * types (the loaded types with their counts), next (cursor of the next page of types), total (number of types),
 * matching (number of evidence that match the filters), signature (the query the types were loaded with)
 * and loadedAt (when they were loaded, in milliseconds).
 */
function buildEmptyHostEvidenceState(origin = "", selectedType = null) {
  return { origin, types: [], selectedType, next: null,
    total: 0, matching: 0, signature: "", loadedAt: 0 };
}

/** Clear the search boxes, the threat filter and the evidence filters of the host page.
 * It runs for the first host that is opened and when the run changes. After that the filters are kept from one host to the next.
 */
function resetHostActivityFilters() {
  state.hostActivityThreats = { alerts: "", evidence: "", flows: "" };
  state.hostEvidence = buildEmptyHostEvidenceState();
  ["host-alert-search", "host-evidence-search", "host-flow-search", "host-activity-threat"]
    .forEach((id) => { byId(id).value = ""; });
  byId("host-activity-filter-notice").hidden = true;
}

/** Show on the "Filters for this host" button how many filters of the host evidence list are on.
 * The search, the source, the threat and the "group by" each count as one.
 */
function updateHostEvidenceFilterCount() {
  const activeFilterCount = [byId("host-evidence-search").value.trim(), state.hostEvidence.origin,
    state.hostActivityThreats.evidence, state.hostActivityGroups.evidence].filter(Boolean).length;
  const button = byId("host-evidence-filter-button");
  button.dataset.active = String(activeFilterCount > 0);
  button.querySelector(".filter-count").textContent = String(activeFilterCount);
  button.querySelector(".filter-count").hidden = !activeFilterCount;
}

/** Build the "Filters for this host" button that opens the filters of the host evidence list.
 * @returns {HTMLButtonElement} The button. It stays hidden until the Evidence list of a host is shown.
 */
function buildHostEvidenceFilterButton() {
  const button = text("button", "", "filter-popup-trigger secondary");
  button.id = "host-evidence-filter-button";
  button.type = "button";
  button.hidden = true;
  button.setAttribute("aria-label", "Filters for this host's evidence");
  button.setAttribute("popovertarget", "host-evidence-filter-popup");
  button.setAttribute("aria-expanded", "false");
  button.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 5h18l-7 8v6l-4 2v-8z"/></svg><span>Filters for this host</span><span class="filter-count" hidden></span>';
  return button;
}

/** Build a drop-down list with the given choices.
 * @param {string} id Id of the select.
 * @param {string} ariaLabel Name of the select read by screen readers.
 * @param {Array<string[]>} choices Pairs of label and value, one per option.
 * @returns {HTMLSelectElement} The select, with its first option selected.
 */
function buildFilterSelect(id, ariaLabel, choices) {
  const select = document.createElement("select");
  select.id = id;
  select.setAttribute("aria-label", ariaLabel);
  choices.forEach(([label, value]) => select.append(new Option(label, value)));
  return select;
}

/** Load the evidence of the open host again from its first page, after one of its filters changed. */
function reloadHostEvidenceAfterFilterChange() {
  state.hostEvidence.selectedType = null;
  resetPage("host-evidence");
  updateHostEvidenceFilterCount();
  loadHostEvidence().catch(() => {});
}

/** Build the "group by", source and threat selects of the host evidence list.
 * Changing one of them saves the choice in the page state and reloads the evidence of the host.
 * @returns {{grouping: HTMLSelectElement, origin: HTMLSelectElement, level: HTMLSelectElement}} The three selects.
 */
function buildHostEvidenceFilterSelects() {
  const grouping = buildFilterSelect("host-evidence-grouping", "Group this host's evidence", [
    ["None", ""], ["Type · all matching records", "type"],
    ["Threat · current page", "threat"], ["Module · current page", "module"],
    ["Score handling · current page", "handling"]]);
  const origin = buildFilterSelect("host-evidence-origin", "Host evidence source",
    [["All sources", ""], ["Detected locally", "local"], ["From P2P", "p2p"]]);
  const level = buildFilterSelect("host-evidence-threat", "Host evidence threat",
    buildThreatFilterChoices("All threats"));
  grouping.addEventListener("change", () => {
    state.hostActivityGroups.evidence = grouping.value;
    saveViewPreferences();
    reloadHostEvidenceAfterFilterChange();
  });
  origin.addEventListener("change", () => {
    state.hostEvidence.origin = origin.value;
    reloadHostEvidenceAfterFilterChange();
  });
  level.addEventListener("change", () => {
    state.hostActivityThreats.evidence = level.value;
    reloadHostEvidenceAfterFilterChange();
  });
  return { grouping, origin, level };
}

/** Turn off the search and all the filters of the host evidence list, then reload the list. */
function resetHostEvidenceFilters() {
  ["host-evidence-search", "host-evidence-grouping", "host-evidence-origin", "host-evidence-threat"]
    .forEach((id) => { byId(id).value = ""; });
  state.hostActivityGroups.evidence = "";
  state.hostEvidence.origin = "";
  state.hostActivityThreats.evidence = "";
  saveViewPreferences();
  reloadHostEvidenceAfterFilterChange();
}

/** Build the popup with the filters of the host evidence list: "group by", source, threat and a reset button.
 * @returns {HTMLElement} The popup. The "Filters for this host" button opens it.
 */
function buildHostEvidenceFilterPopup() {
  const popup = text("div", "", "filter-popup");
  popup.id = "host-evidence-filter-popup";
  popup.dataset.filterTab = "host-evidence";
  popup.dataset.recordFilters = "true";
  popup.setAttribute("popover", "auto");
  popup.setAttribute("role", "dialog");
  popup.setAttribute("aria-label", "Filters for this host's evidence");
  const heading = text("div", "", "filter-popup-heading");
  const close = text("button", "×", "text-button");
  close.type = "button";
  close.setAttribute("aria-label", "Close host evidence filters");
  close.addEventListener("click", () => popup.hidePopover());
  heading.append(text("h3", "Evidence for this host"), close);
  popup.append(heading, text("p", "These controls affect only this host's evidence records.", "muted"));
  const fields = text("div", "", "filter-popup-fields");
  const { grouping, origin, level } = buildHostEvidenceFilterSelects();
  [["Group by", grouping], ["Source", origin], ["Threat", level]].forEach(([label, control]) => {
    const field = text("label", label);
    field.append(control);
    fields.append(field);
  });
  const reset = text("button", "Reset host evidence filters", "secondary");
  reset.type = "button";
  reset.addEventListener("click", resetHostEvidenceFilters);
  popup.append(fields, reset);
  return popup;
}

/** Add the list of evidence types to the host evidence panel. It is shown when the evidence is grouped by type.
 * The list keeps the evidence table and its footer in tableWrap and tableFoot,
 * so that renderHostEvidenceTypes() can move them under the type that is unfolded.
 */
function addHostEvidenceTypeSections() {
  const panel = byId("host-evidence-panel");
  const typeSections = text("div", "", "host-evidence-type-sections");
  typeSections.id = "host-evidence-type-sections";
  typeSections.hidden = true;
  typeSections.tableWrap = panel.querySelector(".host-evidence-wrap");
  typeSections.tableFoot = byId("host-evidence-count").parentElement;
  panel.prepend(typeSections);
}

/** Add the "Filters for this host" button and its popup after the search box of the host evidence list,
 * and the list of evidence types used when the evidence is grouped by type. Runs once, when the page loads.
 */
function addHostEvidenceFilterControls() {
  const button = buildHostEvidenceFilterButton();
  const popup = buildHostEvidenceFilterPopup();
  popup.addEventListener("toggle", () => {
    const isOpen = popup.matches(":popover-open");
    button.setAttribute("aria-expanded", String(isOpen));
    if (isOpen) positionFilterPopup(popup);
  });
  byId("host-evidence-search").after(button, popup);
  addHostEvidenceTypeSections();
}

/** Show the alerts, evidence or flows list of the open host and load it. */
function showHostActivity(name) {
  if (name !== "evidence" && state.evidenceDetail.inHostPane) closeEvidenceDetail(false, true);
  state.hostActivity = name;
  byId("host-activity-filter-notice").hidden = true;
  ["alerts", "evidence", "flows"].forEach((item) => {
    byId(`host-${item}-panel`).hidden = item !== name;
    const tab = document.querySelector(`[data-host-activity="${item}"]`);
    tab.classList.toggle("active", item === name);
    tab.setAttribute("aria-selected", String(item === name));
  });
  const choices = {
    alerts: [["type", "Evidence type"], ["threat", "Threat"], ["module", "Module"], ["review", "Review state"]],
    evidence: [["type", "Type"], ["threat", "Threat"], ["module", "Module"], ["handling", "Score handling"]],
    flows: [["protocol", "Protocol"], ["direction", "Direction"], ["peer", "Peer"], ["label", "Label"], ["state", "State"], ["threat", "Linked threat"]],
  };
  const grouping = byId("host-activity-group");
  grouping.replaceChildren(new Option("No grouping", ""),
    ...choices[name].filter(([value]) => name !== "flows" || value !== "label"
      || state.pages.hostFlows.items.some((row) => getInputFlowLabel(row)))
      .map(([value, label]) => new Option(value === "label" ? "Input label" : label, value)));
  grouping.value = state.hostActivityGroups[name];
  byId("host-activity-threat").value = state.hostActivityThreats[name];
  // the Evidence list has its own filters in the "Filters for this host" popup, so the shared selects are hidden for it.
  byId("host-activity-group").closest("label").hidden = name === "evidence";
  byId("host-activity-threat").closest("label").hidden = name === "evidence";
  byId("host-evidence-filter-button").hidden = name !== "evidence";
  if (name === "evidence") {
    byId("host-evidence-grouping").value = state.hostActivityGroups.evidence;
    byId("host-evidence-origin").value = state.hostEvidence.origin;
    byId("host-evidence-threat").value = state.hostActivityThreats.evidence;
    updateHostEvidenceFilterCount();
  } else if (byId("host-evidence-filter-popup").matches(":popover-open")) {
    byId("host-evidence-filter-popup").hidePopover();
  }
  byId("host-activity-threat-label").firstChild.textContent = name === "flows" ? "Linked threat " : "Threat ";
  byId("host-alert-search").hidden = name !== "alerts";
  byId("host-evidence-search").hidden = name !== "evidence";
  byId("host-flow-search").hidden = name !== "flows";
  const note = byId("host-activity-group-note");
  note.hidden = name === "evidence" || !grouping.value;
  note.textContent = note.hidden ? "" : "Groups in this page; filters cover the selected range";
  if (!state.host) return Promise.resolve();
  return ({ alerts: loadHostAlerts, evidence: loadHostEvidence, flows: loadHostFlows })[name]().catch(() => {});
}

/** Show a notice that says which filters are on in the alerts or evidence list of the host, with a button to clear them.
 * @param {string} kind "alerts" or "evidence".
 * @param {number} total How many records match the filters.
 */
function renderHostActivityFilterNotice(kind, total) {
  if (state.hostActivity !== kind) return;
  const notice = byId("host-activity-filter-notice");
  const search = byId(`host-${kind === "alerts" ? "alert" : "evidence"}-search`);
  const filters = [];
  const threatSelect = byId(kind === "evidence" ? "host-evidence-threat" : "host-activity-threat");
  if (state.hostActivityThreats[kind]) filters.push(`Threat: ${threatSelect.selectedOptions[0]?.textContent}`);
  if (kind === "evidence" && state.hostEvidence.origin) filters.push(`Source: ${byId("host-evidence-origin").selectedOptions[0]?.textContent}`);
  if (search.value.trim()) filters.push(`Search: ${search.value.trim()}`);
  notice.hidden = filters.length === 0;
  notice.replaceChildren();
  if (notice.hidden) return;
  const available = kind === "alerts" ? state.host?.alert_count : state.host?.evidence_count;
  notice.append(text("span", `${compact(total)} matching ${kind} · ${compact(available)} in this range. ${filters.join(" · ")}`));
  const clear = text("button", "Clear activity filters", "secondary");
  clear.type = "button";
  clear.addEventListener("click", () => {
    search.value = "";
    state.hostActivityThreats[kind] = "";
    if (kind === "evidence") {
      state.hostEvidence.origin = "";
      byId("host-evidence-origin").value = "";
      byId("host-evidence-threat").value = "";
      state.hostEvidence.selectedType = null;
      updateHostEvidenceFilterCount();
    }
    resetPage(kind === "alerts" ? "hostAlerts" : "host-evidence");
    scheduleViewPreferencesSave();
    showHostActivity(kind);
  });
  notice.append(clear);
}

/** Get the name of the group that a row of the host lists goes in, based on the selected "group by".
 * @param {string} kind "alerts", "evidence" or "flows".
 * @param {object} row One alert, evidence or flow.
 * @param {string} group The "group by" choice, given when the Evidence tab uses this function for its own list.
 * @returns {string} The group name, shown as the heading of the group.
 */
function getHostActivityGroupValue(kind, row, group = state.hostActivityGroups[kind]) {
  if (group === "threat") return row.threat_level || row.linked_threat_level || "No linked evidence";
  if (group === "type") {
    const types = countAlertEvidenceTypes(row);
    const type = getPeerDetections(row)[0]?.evidence_type || row.evidence_type;
    return kind === "alerts" ? types.length ? types.map((item) => formatEvidenceTypeName(item.type)).join(" + ") : "Unknown type"
      : type ? formatEvidenceTypeName(type) : "Unknown type";
  }
  if (group === "module") {
    if (kind === "evidence") return row.module || "Unknown module";
    const modules = (row.evidence_modules || []).map((item) => item.module);
    return modules.length ? modules.join(" + ") : "Module unavailable";
  }
  if (group === "review") return (row.review_status || "active").replaceAll("_", " ");
  if (group === "handling") return row.whitelisted ? "Excluded" : "Scored";
  if (group === "protocol") return [row.proto, row.app_proto].filter(Boolean).join(" / ") || "Unknown protocol";
  if (group === "direction") return row.direction || "Unknown direction";
  if (group === "peer") return row.peer || "Unknown peer";
  if (group === "label") return getInputFlowLabel(row) || "No input label";
  if (group === "state") return row.state || "Unknown state";
  return "";
}

/** Sort the rows of one page so that the rows of the same group are next to each other.
 * @param {string} kind "alerts", "evidence" or "flows".
 * @param {object[]} rows The rows of the page.
 * @returns {object[]} The rows ordered by group.
 */
function groupHostPageRows(kind, rows) {
  if (!state.hostActivityGroups[kind]) return rows;
  return rows.map((row, index) => ({ row, index })).sort((left, right) =>
    getHostActivityGroupValue(kind, left.row).localeCompare(getHostActivityGroupValue(kind, right.row))
      || left.index - right.index).map(({ row }) => row);
}

/** Add a heading row above each group in a host table that is already drawn.
 * @param {string} kind "evidence" or "flows".
 * @param {string} tableId Id of the table.
 * @param {object[]} rows The rows of the table, in the order they are shown.
 */
function addHostTableGroups(kind, tableId, rows) {
  if (!state.hostActivityGroups[kind]) return;
  const body = byId(tableId).querySelector("tbody");
  const rendered = Array.from(body.children);
  const counts = new Map();
  rows.forEach((row) => {
    const label = getHostActivityGroupValue(kind, row);
    counts.set(label, (counts.get(label) || 0) + 1);
  });
  let previous = null;
  rows.forEach((row, index) => {
    const label = getHostActivityGroupValue(kind, row);
    if (label === previous) return;
    previous = label;
    const heading = document.createElement("tr");
    heading.className = "host-activity-group-row";
    const cell = document.createElement("th");
    cell.colSpan = byId(tableId).querySelectorAll("thead th:not([hidden])").length;
    cell.scope = "rowgroup";
    cell.textContent = `${label} · ${counts.get(label)} on this page`;
    heading.append(cell);
    body.insertBefore(heading, rendered[index]);
  });
}

/** Hide the rows of the host flows table that don't match the search box. No request is made. */
function filterVisibleHostFlows() {
  const query = byId("host-flow-search").value.trim().toLowerCase();
  document.querySelectorAll("#host-flows-table tbody tr:not(.host-activity-group-row)").forEach((row) => {
    row.hidden = Boolean(query) && !row.textContent.toLowerCase().includes(query);
  });
  document.querySelectorAll("#host-flows-table tbody .host-activity-group-row").forEach((row) => {
    let next = row.nextElementSibling;
    row.hidden = true;
    while (next && !next.classList.contains("host-activity-group-row")) {
      if (!next.hidden) row.hidden = false;
      next = next.nextElementSibling;
    }
  });
}

/** Load one page of the alerts of the open host in the selected time range. */
async function loadHostAlerts() {
  if (!state.host) return;
  const ip = state.host.ip;
  const page = state.pages.hostAlerts;
  const params = buildHostRangeParams();
  if (state.deviceView && state.host.device_id) params.set("device_id", state.host.device_id);
  else params.set("profile", ip);
  params.set("limit", "50");
  params.set("details", "false");
  params.set("summary", "1");
  params.set("modules", "1");
  if (state.hostActivityThreats.alerts) params.set("threat", state.hostActivityThreats.alerts);
  const search = byId("host-alert-search").value.trim();
  if (search) params.set("search", search);
  const liveRange = byId("host-range").value === "live";
  const newestSavedAlert = Math.max(0, ...(state.host.alerts || [])
    .filter((alert) => !state.deviceView || state.host.all_ips.includes(alert.ip_alerted))
    .map((alert) => numeric(alert.alert_time)));
  let showingEarlier = liveRange && !search && !state.hostActivityThreats.alerts && (page.index > 0
    || (numeric(state.host.alert_count) > 0 && newestSavedAlert > 0
      && newestSavedAlert < Date.now() / 1000 - 3600));
  if (showingEarlier) params.set("range", "all");
  if (page.cursors[page.index]) params.set("cursor", page.cursors[page.index]);
  let payload = await api("hostAlerts", `/api/alerts?${params}`);
  if (payload && !showingEarlier && liveRange && !search && !state.hostActivityThreats.alerts && page.index === 0
    && !numeric(payload.total) && numeric(state.host?.alert_count) > 0) {
    params.set("range", "all");
    payload = await api("hostAlerts", `/api/alerts?${params}`);
    showingEarlier = Boolean(payload?.total);
  }
  if (!payload || state.host?.ip !== ip) return;
  showingEarlier = showingEarlier && params.get("range") === "all";
  const alerts = payload.items.filter((item) =>
    !state.deviceView ? item.ip_alerted === ip : state.host.all_ips.includes(item.ip_alerted));
  page.items = alerts;
  page.total = payload.total;
  page.next = payload.next_cursor;
  byId("host-alerts-title").textContent = showingEarlier
    ? "Earlier alerts for this host" : "Alerts for this host";
  byId("host-alert-count").textContent = showingEarlier
    ? `${alerts.length} shown · ${compact(payload.total)} earlier alerts in the full run`
    : `${alerts.length} shown · ${compact(payload.total)} alerts in this range`;
  const list = byId("host-alerts");
  renderHostActivityFilterNotice("alerts", payload.total);
  list.replaceChildren();
  if (showingEarlier) {
    const context = document.createElement("div");
    context.className = "host-alert-history-context";
    context.append(text("span", "No alerts in Live. Showing earlier alerts from this run."));
    const allRange = document.createElement("button");
    allRange.type = "button";
    allRange.textContent = "Use Full run for all host data";
    allRange.addEventListener("click", () => {
      byId("host-range").value = "all";
      byId("host-range").dispatchEvent(new Event("change"));
    });
    context.append(allRange);
    list.append(context);
  }
  const groupedAlerts = groupHostPageRows("alerts", alerts);
  const groupCounts = new Map();
  groupedAlerts.forEach((item) => {
    const label = getHostActivityGroupValue("alerts", item);
    groupCounts.set(label, (groupCounts.get(label) || 0) + 1);
  });
  let previousGroup = null;
  groupedAlerts.forEach((item) => {
    if (state.hostActivityGroups.alerts) {
      const label = getHostActivityGroupValue("alerts", item);
      if (label !== previousGroup) list.append(text("h4", `${label} · ${groupCounts.get(label)} on this page`, "host-activity-group-heading"));
      previousGroup = label;
    }
    const button = document.createElement("button");
    button.type = "button";
    button.className = "host-alert-chip";
    button.classList.add(String(item.threat_level || "info").toLowerCase());
    button.append(
      buildTimeElement(item.alert_time),
      threat(item.threat_level),
      text("strong", summarizeAlertEvidenceTypes(item), "host-alert-label"),
      text("span", `${compact(item.evidence_count)} evidence`, "count-chip"),
    );
    if (item.summary && countAlertEvidenceTypes(item).length <= 1) {
      button.append(text("small", item.summary, "host-alert-summary"));
    }
    button.addEventListener("click", () => openAlert(item));
    list.append(button);
  });
  if (!alerts.length) list.append(text("p", "No alerts for this host in the selected range.", "muted"));
  pager("hostAlerts", "host-alerts-pager", loadHostAlerts);
}

/** Build the query that loads the evidence of the open host.
 * The list of evidence and the list of evidence types are loaded with the same filters, so their numbers agree.
 * @returns {URLSearchParams} The host or its device, the time range, the search, the threat and source filters,
 * the sorting and, when the list is grouped by type, the type that is unfolded. The caller adds the cursor of the page.
 */
function buildHostEvidenceQuery() {
  const params = buildHostRangeParams();
  params.set("include_full_total", "0");
  params.set("limit", "100");
  params.set("sort", state.pages["host-evidence"].sort);
  params.set("order", state.pages["host-evidence"].order);
  const search = byId("host-evidence-search").value.trim();
  if (search) params.set("search", search);
  if (state.hostActivityThreats.evidence) params.set("threat", state.hostActivityThreats.evidence);
  if (state.hostEvidence.origin) params.set("origin", state.hostEvidence.origin);
  if (state.deviceView && state.host.device_id) params.set("device_id", state.host.device_id);
  else params.set("profile", state.host.ip);
  params.set("details", "false");
  if (state.hostActivityGroups.evidence === "type" && state.hostEvidence.selectedType) {
    params.set("record_type", state.hostEvidence.selectedType);
  }
  return params;
}

/** Build the query that loads the evidence types of the open host and how many evidence each type has.
 * It has the filters of the evidence list, but covers every type and is sorted by type name.
 * @returns {URLSearchParams} The query of the first page of types, without a cursor.
 */
function buildHostEvidenceTypesQuery() {
  const params = buildHostEvidenceQuery();
  params.delete("record_type");
  params.set("record_group", "type");
  params.set("sort", "type");
  params.set("order", "asc");
  return params;
}

/** Load the evidence types of the open host and how many evidence each type has, for the list grouped by type.
 * The counts cover all the evidence that match the filters, not only the page of evidence that is loaded.
 * If no type is unfolded yet, or the unfolded one is not in the loaded types, the first type is unfolded.
 * @param {boolean} reset True to load the types from the first page (skipped when the same query was loaded
 * less than 15 seconds ago). False to add the next page of types to the list.
 * @returns {Promise<boolean>} True if state.hostEvidence has the types of the filters that are on now.
 * False when the request was cancelled, or the host, the filters or the grouping changed while it was running.
 */
async function loadHostEvidenceTypes(reset = true) {
  // openHost() and resetHostActivityFilters() replace state.hostEvidence, a reply that arrives after that is dropped.
  const hostEvidence = state.hostEvidence;
  const params = buildHostEvidenceTypesQuery();
  const requestedQuery = params.toString();
  if (requestedQuery !== hostEvidence.signature) reset = true;
  const loadedRecently = Date.now() - hostEvidence.loadedAt < 15000;
  if (reset && requestedQuery === hostEvidence.signature && loadedRecently) return true;
  if (!reset && hostEvidence.next) params.set("cursor", hostEvidence.next);
  const typesResponse = await api("hostEvidenceTypes", `/api/evidence?${params}`);
  const listChanged = hostEvidence !== state.hostEvidence || state.hostActivityGroups.evidence !== "type";
  if (!typesResponse || listChanged) return false;
  if (buildHostEvidenceTypesQuery().toString() !== requestedQuery) return false;
  hostEvidence.types = reset ? typesResponse.items : [...hostEvidence.types, ...typesResponse.items];
  hostEvidence.next = typesResponse.next_cursor;
  hostEvidence.total = typesResponse.total;
  hostEvidence.matching = typesResponse.matching_total;
  hostEvidence.signature = requestedQuery;
  hostEvidence.loadedAt = Date.now();
  const selectedTypeIsLoaded = hostEvidence.types.some(
    (loadedType) => loadedType.evidence_type === hostEvidence.selectedType);
  // null means no type was chosen yet. "" means the user folded every type, that is kept.
  if (hostEvidence.selectedType === null || (hostEvidence.selectedType && !selectedTypeIsLoaded)) {
    hostEvidence.selectedType = hostEvidence.types[0]?.evidence_type || "";
  }
  return true;
}

/** Put the host evidence table and its footer back at their normal place in the host evidence panel.
 * @param {boolean} hidden True to hide them, used when the evidence is grouped by type and every type is folded.
 */
function moveHostEvidenceTableToPanel(hidden) {
  const panel = byId("host-evidence-panel");
  const typeSections = byId("host-evidence-type-sections");
  panel.insertBefore(typeSections.tableWrap, byId("host-evidence-title"));
  panel.insertBefore(typeSections.tableFoot, byId("host-evidence-title"));
  typeSections.tableWrap.hidden = hidden;
  typeSections.tableFoot.hidden = hidden;
}

/** Build the entry of one evidence type in the host evidence list grouped by type.
 * Its button unfolds the evidence of that type, or folds it when it is the unfolded one.
 * @param {object} evidenceType One type sent by the server, with its evidence_type and evidence_count.
 * @returns {HTMLElement} The section, with the class "expanded" when this type is the unfolded one.
 */
function buildHostEvidenceTypeSection(evidenceType) {
  const section = text("section", "", "host-evidence-type-section");
  const expanded = state.hostEvidence.selectedType === evidenceType.evidence_type;
  section.classList.toggle("expanded", expanded);
  const toggle = text("button", "", "evidence-record-type-toggle");
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", String(expanded));
  toggle.append(text("span", expanded ? "▾" : "▸", "muted"),
    buildEvidenceTypeCell(evidenceType), text("span", `${compact(evidenceType.evidence_count)} records`, "count-chip"));
  toggle.addEventListener("click", () => {
    state.hostEvidence.selectedType = expanded ? "" : evidenceType.evidence_type;
    resetPage("host-evidence");
    renderHostEvidenceTypes();
    if (state.hostEvidence.selectedType) loadHostEvidence().catch(() => {});
  });
  section.append(toggle);
  return section;
}

/** Draw the list of evidence types of the open host, used when its evidence is grouped by type.
 * The evidence table and its footer are moved under the unfolded type, this way they keep their event handlers.
 * Without grouping by type the list is hidden and the table goes back to its normal place in the panel.
 */
function renderHostEvidenceTypes() {
  const typeSections = byId("host-evidence-type-sections");
  if (state.hostActivityGroups.evidence !== "type") {
    typeSections.hidden = true;
    typeSections.replaceChildren();
    moveHostEvidenceTableToPanel(false);
    return;
  }
  typeSections.hidden = false;
  typeSections.replaceChildren(text("small", `${compact(state.hostEvidence.total)} types · ${compact(state.hostEvidence.matching)} matching records for this host`, "muted"));
  let expandedSection = null;
  state.hostEvidence.types.forEach((evidenceType) => {
    const section = buildHostEvidenceTypeSection(evidenceType);
    typeSections.append(section);
    if (state.hostEvidence.selectedType === evidenceType.evidence_type) expandedSection = section;
  });
  if (!state.hostEvidence.types.length) {
    // the signature stays empty until the first reply with the types arrives.
    const emptyListNote = state.hostEvidence.signature
      ? "No matching evidence records for this host." : "Loading evidence types…";
    typeSections.append(text("p", emptyListNote, "muted"));
  }
  if (state.hostEvidence.next) {
    const more = text("button", "Load more types", "secondary");
    more.type = "button";
    more.addEventListener("click", async () => {
      if (await loadHostEvidenceTypes(false)) renderHostEvidenceTypes();
    });
    typeSections.append(more);
  }
  if (expandedSection) {
    expandedSection.append(typeSections.tableWrap, typeSections.tableFoot);
    typeSections.tableWrap.hidden = false;
    typeSections.tableFoot.hidden = false;
  } else {
    moveHostEvidenceTableToPanel(true);
  }
}

/** Load one page of the evidence of the open host and draw it in the Evidence list of the host page.
 * When the list is grouped by type, the types are loaded first and only the evidence of the unfolded type is listed.
 * @returns {Promise<void>} Resolves when the list is drawn. Nothing is drawn when the reply is for a host
 * or for filters that changed while the request was running.
 */
async function loadHostEvidence() {
  if (!state.host) return;
  const ip = state.host.ip;
  const page = state.pages["host-evidence"];
  updateHostEvidenceFilterCount();
  if (state.hostActivityGroups.evidence === "type") {
    if (!await loadHostEvidenceTypes(true) || state.host?.ip !== ip) return;
    renderHostEvidenceTypes();
    if (!state.hostEvidence.selectedType) return;
  } else renderHostEvidenceTypes();
  const params = buildHostEvidenceQuery();
  const requestedQuery = params.toString();
  const search = byId("host-evidence-search").value.trim();
  if (page.cursors[page.index]) params.set("cursor", page.cursors[page.index]);
  const path = "/api/evidence?" + params;
  const payload = await api("hostEvidence", path);
  if (!payload || state.host?.ip !== ip) return;
  // a filter changed while the request was running, the reply is for the old filters.
  if (requestedQuery !== buildHostEvidenceQuery().toString()) return;
  page.items = payload.items;
  page.total = payload.total;
  page.next = payload.next_cursor;
  renderHostActivityFilterNotice("evidence", payload.total);
  byId("host-evidence-title").textContent = "Related evidence · " + payload.total;
  byId("host-evidence-count").textContent =
    payload.page_size + " shown · " + compact(payload.total) + " evidence records" +
    (search ? " matching search" : "");
  // grouped by type, the reply only has the evidence of the unfolded type, so the page is not grouped again.
  const groupedByType = state.hostActivityGroups.evidence === "type";
  const groupedRows = groupedByType ? payload.items : groupHostPageRows("evidence", payload.items);
  renderTable("host-evidence-table", groupedRows, [
    (row) => buildTimeElement(row.timestamp, formatTime),
    (row) => threat(row.threat_level),
    (row) => {
      const label = document.createElement("div");
      label.append(buildEvidenceTypeCell(row), buildEvidenceQuickActions(row));
      return label;
    },
    (row) => buildReportingPeersLabel(row),
    (row) => text("code", row.module || "—"),
    (row) => whitelistHandling(row),
    (row) => Math.round(numeric(row.confidence) * 100) + "%",
    (row) => compact(row.flow_count),
    (row) => row.alert_ids?.length ? compact(row.alert_ids.length) : "none",
    (row) => {
      const description = buildEvidenceDescriptionNode(row, "host-evidence-description");
      description.title = row.description || "";
      return description;
    },
  ], (record) => openEvidence(record, groupedRows));
  if (!groupedByType) addHostTableGroups("evidence", "host-evidence-table", groupedRows);
  applySortIndicators("host-evidence");
  pager("host-evidence", "host-evidence-pager", loadHostEvidence);
}

async function loadHostFlows() {
  if (!state.host) return;
  const ip = state.host.ip;
  const deviceView = state.deviceView;
  const page = state.pages.hostFlows;
  const params = buildHostRangeParams();
  params.set("limit", byId("host-flow-limit").value);
  params.set("sort", state.localSorts["host-flows-table"].key);
  params.set("order", state.localSorts["host-flows-table"].order);
  if (state.hostActivityThreats.flows) params.set("threat", state.hostActivityThreats.flows);
  if (state.hideExcluded) params.set("hide_excluded", "1");
  if (page.cursors[page.index]) params.set("cursor", page.cursors[page.index]);
  const path = `/api/hosts/${escapePath(ip)}/flows?${params}`;
  const payload = await api("hostFlows", path);
  if (!payload || state.host?.ip !== ip || state.deviceView !== deviceView) return;
  const hostIps = new Set(deviceView && Array.isArray(payload.host_ips)
    ? payload.host_ips : [ip]);
  const scopedItems = payload.items.filter((row) =>
    hostIps.has(row.src_ip) || hostIps.has(row.dst_ip));
  const discarded = payload.items.length - scopedItems.length;
  page.items = scopedItems;
  page.total = discarded ? scopedItems.length : payload.total;
  page.next = payload.next_cursor;
  byId("host-flow-count").textContent =
    `${scopedItems.length} shown · ` +
    (deviceView ? `device view · ${hostIps.size} addresses` : "exact profile IP only") +
    (discarded ? ` · ${discarded} rows outside the selected ${deviceView ? "device" : "profile"} discarded` :
      ` · ${compact(payload.total)} flows match this range`);
  renderHostFlows();
}

/** Open a flow of the host flows table in the side drawer, using the same flow card as the evidence page.
 * @param {object} row The clicked row of the host flows table.
 */
async function openHostFlow(row) {
  const title = [row.app_proto, row.proto].filter(Boolean).join(" · ").toUpperCase();
  openDrawer("FLOW", `${title || "Flow"} · ${formatTransportFields(row)}`);
  const container = document.createElement("section");
  container.className = "host-flow-inspector";
  const context = document.createElement("div");
  context.className = "host-flow-context";
  context.append(text("span", row.direction || "Flow", "status"), text("span", "Peer", "muted"), buildHostIdentityNode(row.peer));
  const contents = document.createElement("div");
  const group = { uid: row.uid, protocol_flows: [], network_flow: {
    uid: row.uid, table: "flows", event_time: row.event_time, label: row.label,
    flow: Object.keys(row.raw || {}).length ? row.raw : {
      uid: row.uid, starttime: row.event_time, saddr: row.src_ip, daddr: row.dst_ip,
      sport: row.src_port, dport: row.dst_port, proto: row.proto, appproto: row.app_proto,
      state: row.state, dur: row.duration, pkts: row.packets, bytes: row.bytes,
    },
  } };
  contents.append(buildFlowCard(group, 1, 1, "Connection details"));
  const footer = document.createElement("div");
  footer.className = "host-flow-protocol-status";
  const status = text("span", "Loading related protocol records…", "muted");
  status.setAttribute("role", "status");
  const more = text("button", "Load related protocol records", "secondary");
  more.type = "button";
  footer.append(status, more);
  container.append(context, contents, footer);
  byId("drawer-body").append(container);
  let cursor = null;
  /** Load the next 20 protocol records (DNS, HTTP, TLS ...) of this flow and redraw the card. */
  const loadProtocols = async () => {
    const generation = state.drawerGeneration;
    more.disabled = true;
    try {
      const params = new URLSearchParams({ limit: "20" });
      if (cursor) params.set("cursor", cursor);
      const payload = await api("hostFlowDetail", `/api/flows/${escapePath(row.uid)}?${params}`, false, true);
      if (!payload || generation !== state.drawerGeneration || !container.isConnected) return;
      if (payload.not_found) throw new Error("Flow detail endpoint unavailable");
      if (payload.network_flow && Object.keys(payload.network_flow.flow || {}).length) {
        group.network_flow = payload.network_flow;
      }
      const active = group.protocol_flows.length
        ? contents.querySelector('[role="tab"].active')?.textContent : null;
      group.protocol_flows.push(...(payload.protocol_flows || []));
      cursor = payload.next_cursor;
      contents.replaceChildren(buildFlowCard(group, 1, 1, "Connection details"));
      if (active) [...contents.querySelectorAll('[role="tab"]')]
        .find((tab) => tab.textContent === active)?.click();
      const total = numeric(payload.protocol_flow_total);
      status.textContent = total
        ? `${group.protocol_flows.length} of ${compact(total)} related protocol records loaded`
        : "No related protocol records were stored for this UID.";
      more.textContent = "Load more protocol records";
      more.hidden = !cursor;
    } catch (_) {
      if (generation !== state.drawerGeneration || !container.isConnected) return;
      status.textContent = "Related protocol records could not be loaded. The connection details remain available.";
      more.textContent = "Retry loading protocol records";
      more.hidden = false;
    } finally {
      more.disabled = false;
    }
  };
  more.addEventListener("click", loadProtocols);
  await loadProtocols();
}

/** Sort and draw the loaded page of the host flows.
 * The other pages are loaded with the pager under the table.
 */
function renderHostFlows() {
  const page = state.pages.hostFlows;
  const hasLabels = page.items.some((row) => getInputFlowLabel(row));
  byId("host-flows-table").querySelector('th[data-sort="label"]').hidden = !hasLabels;
  if (!hasLabels) {
    if (state.localSorts["host-flows-table"].key === "label") {
      state.localSorts["host-flows-table"] = { key: "event_time", order: "desc" };
    }
    if (state.hostActivityGroups.flows === "label") state.hostActivityGroups.flows = "";
  }
  if (state.hostActivity === "flows") {
    const grouping = byId("host-activity-group");
    const option = grouping.querySelector('option[value="label"]');
    if (hasLabels && !option) grouping.add(new Option("Input label", "label"));
    else if (!hasLabels && option) option.remove();
    grouping.value = state.hostActivityGroups.flows;
    byId("host-activity-group-note").hidden = !grouping.value;
  }
  const rows = groupHostPageRows("flows", sortLocalRows("host-flows-table", page.items.map((row) => ({
    ...row,
    label: getInputFlowLabel(row),
    protocol: [row.proto, row.app_proto].filter(Boolean).join(" / "),
    ports: formatTransportFields(row),
  }))));
  renderTable("host-flows-table", rows, [
    (row) => buildTimeElement(row.event_time, formatTime),
    (row) => text("span", row.direction, `status ${row.direction === "inbound" ? "ok" : "warn"}`),
    (row) => buildHostIdentityNode(row.peer),
    (row) => row.protocol,
    (row) => row.ports,
    (row) => row.state || "—",
    (row) => compact(row.packets),
    (row) => formatBytes(row.bytes),
    (row) => `${numeric(row.duration).toFixed(3)} s`,
    ...(hasLabels ? [(row) => getInputFlowLabel(row) || "—"] : []),
    (row) => row.linked_threat_level ? threat(row.linked_threat_level) : "—",
  ], openHostFlow);
  addHostTableGroups("flows", "host-flows-table", rows);
  filterVisibleHostFlows();
  pager("hostFlows", "host-flows-pager", loadHostFlows);
}

async function loadHostSummary() {
  if (!state.host) return;
  const params = buildHostRangeParams();
  params.set("max_points", "600");
  const payload = await api("hostSummary",
    `/api/hosts/${escapePath(state.host.ip)}/traffic-summary?${params}`);
  if (!payload) return;
  const hostIps = Array.isArray(payload.host_ips) ? payload.host_ips
    : state.deviceView && Array.isArray(state.host.all_ips) ? state.host.all_ips : [state.host.ip];
  const includesAliases = hostIps.some((address) => address !== state.host.ip);
  const status = byId("host-traffic-status");
  if (includesAliases && !state.deviceView) {
    status.textContent = "Traffic aggregates withheld because the running backend grouped unrelated addresses through a shared next-hop MAC. Historical rows below are filtered to the exact profile IP.";
    renderLineChart("host-flow-chart", [], [{ key: "inbound_flows" }]);
    renderLineChart("host-byte-chart", [], [{ key: "inbound_bytes" }]);
    renderBars("host-protocols", []);
    renderBars("host-peers", []);
    return;
  }
  status.textContent = state.deviceView && includesAliases
    ? `Traffic and peers combine ${hostIps.length} verified device addresses.`
    : "Traffic and peers match the exact profile IP only.";
  renderLineChart("host-flow-chart", payload.timeline, [
    { key: "inbound_flows" }, { key: "outbound_flows", className: "secondary-line" },
  ]);
  renderLineChart("host-byte-chart", payload.timeline, [
    { key: "inbound_bytes" }, { key: "outbound_bytes", className: "secondary-line" },
  ]);
  renderBars("host-protocols", payload.protocols);
  renderBars("host-peers", payload.peers);
}

/** Render score history and explain how much evidence has a persisted score. */
function renderHostScoreHistory(payload) {
  // show the IP whose score is drawn, a device can have several IPs.
  byId("host-score-source").textContent = payload.score_profile_ip || state.host?.ip || "";
  let points = Array.isArray(payload.timeline) ? payload.timeline : [];
  if (points.length === 1 && !points[0].current) {
    points = [{ ...points[0], ts: numeric(points[0].ts) - 1 }, points[0]];
  }
  // a gap between two samples is long when it is over 15 minutes and over 3 times the time one sample covers.
  const maxGapSeconds = Math.max(900, numeric(payload.bucket_seconds) * 3);
  const longGaps = points.slice(1)
    .map((point, index) => numeric(point.ts) - numeric(points[index].ts))
    .filter((gapSeconds) => gapSeconds > maxGapSeconds);
  renderLineChart("host-score-chart", points, [
    { key: "score", maxGapSeconds },
    { key: "peak_score", className: "secondary-line", maxGapSeconds },
    { key: "threshold", className: "threshold-line" },
  ]);
  const total = numeric(payload.evidence_total);
  const scored = numeric(payload.scored_evidence);
  const status = byId("host-score-history-status");
  if (payload.history_unavailable) {
    const selectedRange = byId("host-range").selectedOptions[0]?.textContent || "selected range";
    const current = payload.current_score === null || payload.current_score === undefined
      ? "unavailable"
      : `${numeric(payload.current_score).toFixed(3)} / ${numeric(payload.threshold).toFixed(3)}`;
    status.textContent = `No persisted score history is available for ${selectedRange} from the currently running web backend. Current score: ${current}. Restart only the web interface to load the updated history endpoint; Slips analysis does not need to restart.`;
  } else if (payload.compatibility_source) {
    const inspected = numeric(payload.inspected_evidence);
    const rangeLabel = byId("host-range").selectedOptions[0]?.textContent || "selected range";
    const completeness = payload.compatibility_limited
      ? `newest ${compact(inspected)} of ${compact(total)} evidence records`
      : `all ${compact(total)} evidence records`;
    status.textContent = `${compact(scored)} real ${payload.mode} score samples from ${completeness} in ${rangeLabel} · peak ${numeric(payload.peak_score).toFixed(3)} / ${numeric(payload.threshold).toFixed(3)} · ${compact(payload.reset_count)} detected resets${payload.compatibility_limited ? " · partial compatibility history until the web backend next starts" : ""}.`;
  } else if (total > 0 && scored === 0) {
    status.textContent = `${compact(total)} evidence records exist, but none has a persisted processed-score sample. They may still be queued for the Evidence Handler or predate score persistence.`;
  } else if (total > scored) {
    status.textContent = `${compact(scored)} of ${compact(total)} evidence records have real ${payload.mode} samples · peak ${numeric(payload.peak_score).toFixed(3)} / ${numeric(payload.threshold).toFixed(3)} · ${compact(payload.reset_count)} detected resets.`;
  } else {
    status.textContent = `${compact(scored)} processed score samples · peak ${numeric(payload.peak_score).toFixed(3)} / ${numeric(payload.threshold).toFixed(3)} · ${compact(payload.reset_count)} detected resets.`;
  }
  if (longGaps.length) {
    status.textContent += ` ${compact(longGaps.length)} period${longGaps.length === 1 ? "" : "s"} without saved score samples (longest ${formatDuration(Math.max(...longGaps))}); score lines stop across these gaps.`;
  }
}

/** Recover bounded, range-aware score samples through an older evidence API. */
async function loadLegacyScoreHistory(params) {
  const evidenceLimit = 600;
  const records = [];
  let cursor = "";
  let total = 0;
  do {
    const query = new URLSearchParams(params);
    query.set("profile", state.host.ip);
    query.set("limit", String(Math.min(100, evidenceLimit - records.length)));
    query.set("sort", "time");
    query.set("order", "desc");
    query.set("details", "false");
    if (state.hideExcluded) query.set("hide_excluded", "1");
    if (cursor) query.set("cursor", cursor);
    const response = await fetch(`/api/evidence?${query}`, { cache: "no-store" });
    const page = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(page.detail || page.error || `HTTP ${response.status}`);
    }
    total = numeric(page.total);
    records.push(...(Array.isArray(page.items) ? page.items : []));
    cursor = page.next_cursor || "";
  } while (cursor && records.length < evidenceLimit);

  const timeline = records
    .filter((row) => row.alert_score !== null
      && row.alert_score !== undefined
      && Number.isFinite(Number(row.alert_score)))
    .map((row) => ({
      ts: numeric(row.timestamp),
      timewindow: row.twid || "",
      score: Number(row.alert_score),
      peak_score: Number(row.alert_score),
      threshold: Number(row.alert_threshold),
    }))
    .sort((left, right) => left.ts - right.ts);
  let previous = null;
  let resetCount = 0;
  timeline.forEach((point) => {
    point.reset_reason = previous && point.timewindow !== previous.timewindow
      ? "time window changed"
      : previous && point.score < previous.score
        ? "score decreased (possible reset)"
        : "";
    if (point.reset_reason) resetCount += 1;
    previous = point;
  });
  const threshold = timeline.find((point) => Number.isFinite(point.threshold))?.threshold
    ?? numeric(state.host.alert_threshold);
  timeline.forEach((point) => { point.threshold = threshold; });
  return {
    timeline,
    score_profile_ip: state.host.ip,
    threshold,
    mode: state.host.alert_score_mode || "Slips",
    peak_score: Math.max(...timeline.map((point) => point.score), 0),
    evidence_total: total,
    inspected_evidence: records.length,
    scored_evidence: timeline.length,
    reset_count: resetCount,
    compatibility_source: true,
    compatibility_limited: total > records.length,
  };
}

/** Load bounded score history without fabricating a timeline on older servers. */
async function loadHostScoreHistory() {
  if (!state.host) return;
  const ip = state.host.ip;
  const generation = state.hostOpenGeneration;
  const params = buildHostRangeParams();
  params.set("max_points", "600");
  if (state.deviceView) params.set("device", "1");
  if (state.archiveSource) params.set("archive", state.archiveSource);
  const path = `/api/hosts/${escapePath(ip)}/score-history?${params}`;
  try {
    const response = await fetch(path, { cache: "no-store" });
    if (response.status === 404) {
      if (state.host?.ip !== ip || generation !== state.hostOpenGeneration) return;
      const history = await loadLegacyScoreHistory(params);
      if (state.host?.ip === ip && generation === state.hostOpenGeneration) renderHostScoreHistory(history);
      return;
    }
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.detail || payload.error || `HTTP ${response.status}`);
    applyRunIdentity(payload.run_identity);
    if (state.host?.ip !== ip || generation !== state.hostOpenGeneration) return;
    renderHostScoreHistory(payload);
  } catch (error) {
    if (state.host?.ip === ip && generation === state.hostOpenGeneration) {
      showError(`Score history unavailable: ${error.message}`);
    }
  }
}

/** Show a page that explains why slips has no profile for an IP that appears in evidence or flows.
 * @param {string} ip The IP that was clicked.
 * @param {number} generation Number of the host open request that asked for this page. Nothing is shown if a newer host was opened since.
 */
async function showUnprofiledHost(ip, generation = state.hostOpenGeneration) {
  let direction = "";
  try {
    let config = state.configuration;
    if (!config) {
      const response = await fetch("/api/configuration", { cache: "no-store" });
      if (response.ok) {
        config = await response.json();
        applyRunIdentity(config.run_identity);
        state.configuration = config;
      }
    }
    direction = config?.sections?.find((section) => section.key === "parameters")
      ?.settings?.find((setting) => setting.key === "analysis_direction")?.value || "";
  } catch (error) {
    // the explanation is still shown when the config can't be loaded, just without the analysis direction.
  }
  if (generation !== state.hostOpenGeneration) return;
  updateHostBackButton();
  const explanation = direction === "out"
    ? "This run analyzes outgoing traffic only (analysis_direction: out). Slips profiles the source IP; a destination can appear in evidence or a flow without getting its own Host profile."
    : "This IP appears in evidence or traffic, but Slips did not create a Host profile for it in this run. Host workspaces show only profiled IPs.";
  state.host = null;
  byId("hosts-list-view").hidden = true;
  byId("host-detail-view").hidden = false;
  syncFilterPopups();
  byId("host-detail-view").classList.add("unprofiled");
  byId("host-title").replaceChildren(buildHostIdentityNode(ip));
  byId("host-subtitle").textContent = "No Slips profile in this run";
  byId("host-unprofiled-reason").textContent = explanation;
  byId("host-unprofiled").hidden = false;
  clearError();
}

/** Open the page of a host.
 * The filters of the host page are kept from the host that was open before. Only the first host opened in a run starts without filters.
 * @param {string} ip IP of the host. When hosts are grouped by device and this is an IPv6 address, the IPv4 profile of the device is opened if there is one.
 * @param {object|null} summary Row of the Hosts table, used to pick the starting time range when the user did not choose one for the host page.
 * @param {object|null} previous State saved by saveHostPageState(), given when going back to this host.
 * @returns {Promise<void>} Resolves after the host and its lists are loaded.
 */
async function openHost(ip, summary = null, previous = null) {
  const generation = ++state.hostOpenGeneration;
  if (summary) ip = getPreferredHostIp(summary) || ip;
  if (summary) state.hostHistory = [];
  if (!previous && !state.hostOpenedInRun) resetHostActivityFilters();
  state.hostOpenedInRun = true;
  if (previous) {
    state.hostActivity = previous.activity;
    state.hostActivityPreferred = previous.preferred;
    state.hostActivityGroups = { ...previous.groups };
    state.hostActivityThreats = { ...previous.threats };
    state.hostEvidence = buildEmptyHostEvidenceState(
      previous.evidenceFilters?.origin || "", previous.evidenceFilters?.selectedType ?? null);
    Object.entries(previous.controls).forEach(([id, value]) => { byId(id).value = value; });
    byId("host-from").hidden = byId("host-to").hidden = byId("host-range").value !== "custom";
  } else {
    // the evidence filters are kept for the new host, the loaded evidence types of the previous host are not.
    state.hostEvidence = buildEmptyHostEvidenceState(state.hostEvidence.origin, state.hostEvidence.selectedType);
    byId("host-activity-filter-notice").hidden = true;
  }
  updateHostBackButton();
  ["hostAlerts", "hostEvidence", "hostEvidenceTypes", "hostFlows", "hostSummary", "hostScore"].forEach((key) =>
    state.requests.get(key)?.abort());
  if (state.evidenceDetail.inHostPane && state.host?.ip !== ip) closeEvidenceDetail(false, true);
  if (summary && !state.rangeChoices.has("host-range")) {
    ["range", "from", "to"].forEach((name) => {
      byId(`host-${name}`).value = byId(`hosts-${name}`).value;
    });
    const custom = byId("host-range").value === "custom";
    byId("host-from").hidden = byId("host-to").hidden = !custom;
    scheduleViewPreferencesSave();
  }
  const detailParams = buildHostRangeParams();
  applyNetworkSelection(detailParams);
  if (state.deviceView) detailParams.set("device", "1");
  let detail = await api("host", `/api/hosts/${escapePath(ip)}${detailParams.size ? `?${detailParams}` : ""}`, true, true);
  if (!detail || generation !== state.hostOpenGeneration) return;
  if (detail.not_found) {
    await showUnprofiledHost(ip, generation);
    return;
  }
  // the device has an IPv4 address and the IPv6 one was asked for: open the profile of the IPv4 address when slips has one.
  const preferredIp = getPreferredHostIp(detail);
  if (preferredIp && preferredIp !== detail.ip) {
    rememberHostRecord(detail);
    const preferredDetail = await api("host", `/api/hosts/${escapePath(preferredIp)}${detailParams.size ? `?${detailParams}` : ""}`, true, true);
    if (generation !== state.hostOpenGeneration) return;
    if (preferredDetail && !preferredDetail.not_found) detail = preferredDetail;
  }
  ip = detail.ip || ip;
  const detailHasScore = detail.alert_score !== null
    && detail.alert_score !== undefined
    && Number.isFinite(Number(detail.alert_score))
    && detail.alert_threshold !== null
    && detail.alert_threshold !== undefined
    && Number.isFinite(Number(detail.alert_threshold));
  let scoreSource = summary;
  const summaryHasScore = scoreSource?.alert_score !== null
    && scoreSource?.alert_score !== undefined
    && Number.isFinite(Number(scoreSource.alert_score))
    && scoreSource?.alert_threshold !== null
    && scoreSource?.alert_threshold !== undefined
    && Number.isFinite(Number(scoreSource.alert_threshold));
  if (!detailHasScore && !summaryHasScore) {
    const params = new URLSearchParams({ range: "all", search: ip, limit: "100" });
    const hostPage = await api("hostScore", `/api/hosts?${params}`);
    scoreSource = hostPage?.items?.find((row) => row.ip === ip) || null;
  }
  if (generation !== state.hostOpenGeneration) return;
  const host = { ...(scoreSource || {}), ...detail };
  if (!detailHasScore && scoreSource) {
    ["alert_score", "alert_threshold", "alert_score_mode", "alert_score_basis"]
      .forEach((key) => { host[key] = scoreSource[key]; });
  }
  const staleAliases = Array.isArray(detail.all_ips)
    ? detail.all_ips.filter((address) => address !== ip)
    : [];
  host.exact_aggregates = state.deviceView || staleAliases.length === 0;
  host.ignored_aliases = state.deviceView ? [] : staleAliases;
  host.all_ips = state.deviceView ? detail.all_ips : [ip];
  ["hostAlerts", "hostEvidence", "hostEvidenceTypes", "hostFlows", "hostSummary"].forEach((key) => {
    state.requests.get(key)?.abort();
  });
  state.host = host;
  rememberHostRecord(host);
  refreshHostLabels();
  renderHostEvidenceTypes();
  ["hostAlerts", "hostFlows", "host-evidence"].forEach((name) => {
    if (previous) Object.assign(state.pages[name], previous.pages[name]);
    else resetPage(name);
  });
  byId("host-alerts").replaceChildren(text("p", "Loading alerts…", "muted"));
  byId("host-evidence-table").querySelector("tbody").replaceChildren();
  byId("host-flows-table").querySelector("tbody").replaceChildren();
  ["host-alert-count", "host-evidence-count", "host-flow-count"].forEach((id) => {
    byId(id).textContent = "";
    byId(id).title = "";
  });
  byId("hosts-list-view").hidden = true;
  byId("host-detail-view").hidden = false;
  syncFilterPopups();
  byId("host-detail-view").classList.remove("unprofiled");
  byId("host-unprofiled").hidden = true;
  renderHostCards(host);
  const hasExactAlerts = host.alerts?.some((alert) => host.all_ips.includes(alert.ip_alerted));
  const initialActivity = hasExactAlerts || (host.exact_aggregates !== false && host.alert_count)
    ? "alerts" : host.evidence_count ? "evidence" : "flows";
  await Promise.all([
    showHostActivity(previous ? previous.activity : state.hostActivityPreferred ? state.hostActivity : initialActivity),
    loadHostSummary(), loadHostScoreHistory(),
  ]);
  if (!previous || generation !== state.hostOpenGeneration) return;
  if (previous.evidence) {
    await openEvidence(previous.evidence.record, previous.evidence.records);
    if (generation !== state.hostOpenGeneration) return;
    const content = byId("evidence-detail-content");
    content.querySelectorAll(".evidence-flow-tabs").forEach((tabs, index) => {
      tabs.children[previous.evidence.tabs[index]]?.click();
    });
    content.querySelectorAll(".panel-toggle").forEach((node, index) => { if (previous.evidence.openPanels?.[index]) node.click(); });
    content.querySelectorAll("details").forEach((node, index) => { node.open = Boolean(previous.evidence.details[index]); });
    content.querySelectorAll(".review-editor :is(input, select, textarea)").forEach((node, index) => {
      const field = previous.evidence.fields[index];
      if (!field) return;
      node.value = field.value;
      if (field.checked !== undefined) node.checked = field.checked;
    });
  }
  previous.scroll.forEach(({ node, top, left }) => { node.scrollTop = top; node.scrollLeft = left; });
  window.scrollTo(...previous.windowScroll);
  scheduleViewPreferencesSave();
}

async function refreshHostWorkspace() {
  if (!state.host) return;
  const ip = state.host.ip;
  const params = buildHostRangeParams();
  applyNetworkSelection(params);
  if (state.deviceView) params.set("device", "1");
  const detail = await api("host", `/api/hosts/${escapePath(ip)}${params.size ? `?${params}` : ""}`);
  if (!detail || !state.host || state.host.ip !== ip) return;
  const staleAliases = Array.isArray(detail.all_ips)
    ? detail.all_ips.filter((address) => address !== ip)
    : [];
  const host = {
    ...state.host,
    ...detail,
    permanent_profiles: detail.permanent_profiles?.length
      ? detail.permanent_profiles
      : state.host.permanent_profiles || [],
    all_ips: state.deviceView ? detail.all_ips : [ip],
    exact_aggregates: state.deviceView || staleAliases.length === 0,
    ignored_aliases: state.deviceView ? [] : staleAliases,
  };
  state.host = host;
  rememberHostRecord(host);
  refreshHostLabels();
  renderHostCards(host);
  await Promise.all([
    ({ alerts: loadHostAlerts, evidence: loadHostEvidence,
      flows: loadHostFlows })[state.hostActivity](),
    loadHostSummary(), loadHostScoreHistory(),
  ]);
}

function closeHost() {
  state.hostOpenGeneration += 1;
  state.hostHistory = [];
  updateHostBackButton();
  state.requests.get("host")?.abort();
  state.requests.get("hostScore")?.abort();
  if (state.evidenceDetail.inHostPane) closeEvidenceDetail(false, true);
  state.host = null;
  state.requests.get("hostAlerts")?.abort();
  state.requests.get("hostFlows")?.abort();
  state.requests.get("hostSummary")?.abort();
  state.requests.get("hostEvidence")?.abort();
  state.requests.get("hostEvidenceTypes")?.abort();
  byId("host-detail-view").hidden = true;
  byId("host-filter-popup")?.hidePopover();
  syncFilterPopups();
  byId("host-detail-view").classList.remove("unprofiled");
  byId("host-unprofiled").hidden = true;
  byId("hosts-list-view").hidden = false;
  updateHostViewportHeight();
}

/** Make the Hosts tab fill the window height that is left under the tab bar. */
function updateHostViewportHeight() {
  const bottom = byId("hosts").getBoundingClientRect().top;
  byId("hosts").style.setProperty("--hosts-panel-height", `${Math.max(380, window.innerHeight - bottom)}px`);
}

/** Make the Metadata tab fit in the window height, so its cards and the modules table scroll inside it. */
function updateMetadataViewportHeight() {
  const bottom = byId("metadata").getBoundingClientRect().top;
  byId("metadata").style.setProperty("--metadata-panel-height", `${Math.max(380, window.innerHeight - bottom)}px`);
}

function tabLoader(name) {
  return {
    overview: loadOverview,
    alerts: loadAlerts,
    evidence: loadEvidence,
    firewall: loadFirewall,
    "arp-poisoning": loadArpPoisoning,
    p2p: loadP2P,
    "p2p-graph": loadP2PGraph,
    "regex-generator": loadRegexGenerator,
    "t-cell": loadTCell,
    logs: loadLogs,
    configuration: loadConfiguration,
    "threat-intelligence": loadThreatIntelligence,
    whitelists: loadWhitelists,
    metadata: loadMetadata,
    hosts: loadHosts,
  }[name];
}

function currentLoader() {
  if (state.activeTab === "hosts" && state.host) return refreshHostWorkspace;
  return tabLoader(state.activeTab);
}

async function refreshActive() {
  if (document.hidden) return;
  const loader = currentLoader();
  try {
    await loader();
  } catch (_) {
    // Persistent banner and polling backoff handle data-source failures.
  } finally {
    schedulePoll();
  }
}

function activeRangeIsLive() {
  if (state.archiveSource && ["alerts", "evidence", "hosts"].includes(state.activeTab)) return false;
  if (["configuration", "whitelists", "threat-intelligence", "regex-generator", "t-cell"].includes(state.activeTab)) return false;
  if (state.activeTab === "metadata") return true;
  if (["firewall", "arp-poisoning", "p2p", "p2p-graph", "logs"].includes(state.activeTab)) return true;
  if (state.activeTab === "overview") return true;
  if (state.activeTab === "hosts" && state.host) {
    const page = state.hostActivity === "alerts" ? state.pages.hostAlerts
      : state.hostActivity === "evidence" ? state.pages["host-evidence"]
        : state.pages.hostFlows;
    return rangeIsLive("host") && page.index === 0;
  }
  return rangeIsLive(state.activeTab) && state.pages[state.activeTab].index === 0;
}

function schedulePoll() {
  window.clearTimeout(state.timer);
  if (document.hidden || !activeRangeIsLive()) return;
  const interval = state.activeTab === "alerts" && byId("alerts-range").value === "all"
    ? 30000 : 5000;
  const delay = Math.min(interval * (2 ** state.failures), 60000);
  state.timer = window.setTimeout(() => {
    const pending = state.requests.has(state.activeTab)
      || (state.activeTab === "hosts"
        && (state.pages.hosts.refreshing || state.requests.has("host")));
    if (pending) schedulePoll();
    else refreshActive();
  }, delay);
}

/** Poll backend liveness independently from the active tab's data range. */
async function pollBackendStatus() {
  try {
    const scope = buildTitleAlertScope();const request = ++state.titleAlertRequest;
    const params = new URLSearchParams(buildOverviewAlertGroupsPath().split("?", 2)[1]);
    params.set("title_alerts", "1");
    if (state.archiveSource) params.set("alert_archive", state.archiveSource);
    const identity = await api("backendStatus", `/api/identity?${params}`, false, false, 10000);
    if (identity) {
      if (document.hidden) {
        acceptTitleAlertCount(identity.alert_count, scope, request);return;
      }
      updateReviewAvailability(identity.review_actions === true);
      updateNetworkFilterAvailability(identity);
      updateDeviceViewAvailability(identity);
      if (identity.input_type) initializeRanges(identity, identity.run_identity?.saved_view === true);
      acceptTitleAlertCount(identity.alert_count, scope, request);
      state.headerNetwork = identity.current_network || null;
      renderHeaderNetwork(state.overview || {run: {
        interface: identity.current_network?.interface || identity.interface,
        input_type: identity.input_type,
      }});
    }
    if (!document.hidden && Date.now() - state.archivesCheckedAt > 60000) loadArchiveCatalog().catch(() => {});
  } catch (_) {
    // renderConnectionState() already exposes the failure persistently.
  } finally {
    scheduleBackendStatusPoll();
  }
}

/** Build the label of an archive in the history selector from the dates of its first and last detection.
 * @param {object} item One archive of the list, with its start and end time.
 * @returns {string} The date range in local time, then the part number of the archive file.
 */
function formatArchiveChoiceLabel(item) {
  const part = Number(/-(\d+)\.sqlite$/.exec(item.id)?.[1]);
  const start = typeof item.start_time === "number" ? new Date(item.start_time * 1000) : null;
  const end = typeof item.end_time === "number" ? new Date(item.end_time * 1000) : null;
  let dates = "Detection dates unavailable";
  if (start && end && Number.isFinite(start.getTime()) && Number.isFinite(end.getTime())) {
    const options = { year: "numeric", month: "short", day: "numeric" };
    const first = start.toLocaleDateString(undefined, options);
    const last = end.toLocaleDateString(undefined, options);
    dates = first === last ? `${first}, ${start.toLocaleTimeString()}–${end.toLocaleTimeString()}` : `${first} – ${last}`;
  }
  return `Archive · ${dates}${part ? ` · part ${part}` : ""}`;
}

/** Load the list of archives into the history selector and show the status of the history maintenance. */
async function loadArchiveCatalog() {
  state.archivesCheckedAt = Date.now();
  const payload = await api("archiveCatalog", "/api/archives", false, true);
  if (!payload || payload.not_found) return;
  const select = byId("history-source");
  select.replaceChildren(new Option("History · Active", ""));
  (payload.items || []).forEach((item) => {
    const option = new Option(formatArchiveChoiceLabel(item), item.id);
    option.title = `${item.id} · ${formatBytes(item.size_bytes)}\nFrom ${buildTimeTooltip(item.start_time) || "unknown"}\nTo ${buildTimeTooltip(item.end_time) || "unknown"}`;
    select.add(option);
  });
  byId("history-source-label").hidden = !payload.items?.length;
  if ([...select.options].some((option) => option.value === state.archiveSource)) select.value = state.archiveSource;
  else if (state.archiveSource) {
    state.archiveSource = "";
    toast("The selected archive expired. Showing active detection history.");
    resetViewsAfterNetworkChange();
  }
  select.title = select.selectedOptions[0]?.title || "Active detection history";
  const status = payload.maintenance || {};
  const storage = byId("history-storage-status");
  storage.replaceChildren();
  [["Monthly archives", `${payload.items?.length || 0} · ${formatBytes(payload.archive_size_bytes)}`],
    ["Last maintenance pass", status.last_run ? buildTimeElement(status.last_run) : "Waiting for the next pass"],
    ["History maintenance", status.disk_pressure ? "Paused: low disk space" : status.pending_hours || status.pending_archives
      ? `Catching up · ${compact(status.pending_hours || 0)} hours pending · ${status.pending_archives || 0} transfers pending` : "Up to date"]]
    .forEach(([label, value]) => storage.append(detailRow(label, value)));
}

byId("history-source").addEventListener("change", (event) => {
  state.archiveSource = event.currentTarget.value;
  event.currentTarget.title = event.currentTarget.selectedOptions[0]?.title || "Active detection history";
  if (state.archiveSource) {
    state.networkOnly = false;
    byId("network-filter").checked = false;
    byId("alerts-review").value = "all";
    byId("evidence-review").value = "all";
    ["alerts", "evidence", "hosts", "host"].forEach((name) => { byId(`${name}-range`).value = "all"; });
  }
  updateReviewAvailability(true);
  updateConnectionRangeAvailability();
  byId("network-filter").disabled = Boolean(state.archiveSource) || !state.networkFilterSupported;
  renderNetworkSelections(state.networks);
  resetViewsAfterNetworkChange();
});

/** Group by device instead of by IP only when the server supports it. */
function updateDeviceViewAvailability(identity) {
  const supported = identity.device_view_supported === true;
  const changed = supported !== state.deviceViewSupported;
  state.deviceViewSupported = supported;
  state.deviceView = supported;
  if (changed) {
    byId("alerts-list-heading").textContent = state.alertsWorkspace.grouping === "host"
      ? `Alerts grouped by ${state.deviceView ? "device" : "host"}` : "All alerts";
    renderEvidenceGroupControls();
  }
  if (changed && state.overview) resetViewsAfterNetworkChange();
}

/** Show the "connection" option of the range selectors only for a live interface run, not for archives. */
function updateConnectionRangeAvailability() {
  const available = state.networkFilterSupported && state.connectionRangeSupported !== false && !state.archiveSource;
  document.querySelectorAll('select option[value="connection"]').forEach((option) => {
    option.disabled = !available;
    option.hidden = !available;
    option.title = available ? "Activity since the latest reconnection to this network" : "Available during live interface capture";
    if (!available && option.selected) option.parentElement.value = "all";
  });
}

/** Fill the network and interface selectors. The other filters are not changed.
 * @param {object[]} networks State of each monitored interface, from the status poll.
 */
function renderNetworkSelections(networks) {
  const multiple = networks.length > 1;
  byId("network-selection-label").hidden = !multiple || !state.networkFilterSupported;
  byId("interface-selection-label").hidden = !multiple || !state.networkFilterSupported;
  const network = byId("network-selection");
  const iface = byId("interface-selection");
  const groups = new Map();
  networks.filter((item) => item.connected && item.network_id).forEach((item) => {
    const group = groups.get(item.network_id) || {label: item.name || item.local_network || item.interface, interfaces: []};
    group.interfaces.push(item.interface); groups.set(item.network_id, group);
  });
  const choices = [["current", "All active networks"], ["all", "All retained networks"],
    ...[...groups].map(([id, group]) => [id, `${group.label} · ${group.interfaces.join(", ")}`])];
  const interfaceChoices = [["", "All interfaces"], ...networks.map((item) => [item.interface,
    `${item.interface}${item.host_ip ? ` · ${item.host_ip}` : ""}${item.connected ? "" : " · disconnected"}`])];
  [[network, choices], [iface, interfaceChoices]].forEach(([select, entries]) => {
    const signature = JSON.stringify(entries);
    if (select.dataset.options === signature) return;
    select.replaceChildren(...entries.map(([value, label]) => new Option(label, value)));
    select.dataset.options = signature;
  });
  // a saved selection can only be checked once the networks are known, until then it is kept as it is.
  if (networks.length && !choices.some(([value]) => value === state.networkSelection)) state.networkSelection = "current";
  if (networks.length && !interfaceChoices.some(([value]) => value === state.interfaceSelection)) state.interfaceSelection = "";
  network.value = state.networkOnly ? state.networkSelection : "all";
  iface.value = state.interfaceSelection;
  network.disabled = iface.disabled = Boolean(state.archiveSource);
}

byId("network-selection").addEventListener("change", (event) => {
  state.networkSelection = event.currentTarget.value;
  state.networkOnly = state.networkSelection !== "all";
  byId("network-filter").checked = state.networkOnly;
  try {
    window.localStorage.setItem("slips-network-only", state.networkOnly ? "1" : "0");
  } catch (_) {
    // the filter still works when localStorage can't be used, it is just not saved.
  }
  scheduleViewPreferencesSave();
  state.hostNames.clear();
  resetViewsAfterNetworkChange();
});
byId("interface-selection").addEventListener("change", (event) => {
  state.interfaceSelection = event.currentTarget.value;
  scheduleViewPreferencesSave();
  state.hostNames.clear();
  resetViewsAfterNetworkChange();
});

/** Show or hide the network filter based on what the server supports, and reload the tabs when the network changed.
 * @param {Object} identity Run info sent by the server, with its network state.
 */
function updateNetworkFilterAvailability(identity) {
  const supported = identity.network_filter_supported === true
    && identity.input_type === "interface";
  const connectionSupported = supported && !identity.analysis_end;
  const start = Number.isFinite(Number(identity.current_network_start))
    && identity.current_network_start !== null
    ? Number(identity.current_network_start) : null;
  state.networkScopeVersion = identity.network_scope_version || 2;
  const networks = identity.current_networks || identity.current_network?.networks || [];
  const signature = JSON.stringify(networks.map((item) => [item.interface, item.network_id, item.connected, item.connection_start, item.changed_at]));
  if (networks.length) state.networkInventoryInitialized = true;
  state.networks = networks;
  const changed = signature !== state.networkSignature || supported !== state.networkFilterSupported
    || start !== state.currentNetworkStart
    || connectionSupported !== state.connectionRangeSupported;
  const hadConnectionRange = document.querySelector('select option[value="connection"]:checked');
  state.networkFilterSupported = supported;
  state.connectionRangeSupported = connectionSupported;
  state.currentNetworkStart = start;
  state.networkSignature = signature;
  renderNetworkSelections(networks);
  updateConnectionRangeAvailability();
  if (changed) state.hostNames.clear();
  const label = byId("network-filter-label");
  label.hidden = !supported || networks.length > 1;
  byId("network-filter").disabled = !supported || start === null || Boolean(state.archiveSource);
  label.title = start === null
    ? "Waiting for a monitored network connection"
    : "Show hosts, traffic, alerts and evidence recorded on this network, including earlier visits within the selected time range";
  syncFilterPopups();
  const connectionRange = document.querySelector('select option[value="connection"]:checked');
  if (changed && (state.networkOnly || connectionRange || hadConnectionRange) && supported && state.overview) {
    resetViewsAfterNetworkChange();
  }
}

/** Reset the alerts, evidence and hosts tabs after the network filter changed.
 * @param {boolean} reload True to reload the open tab now, false when the caller is about to open another page.
 */
function resetViewsAfterNetworkChange(reload = true) {
  syncFilterPopups();
  ["alerts", "evidence", "hosts", "hostAlerts", "host-evidence", "hostFlows"].forEach(resetPage);
  document.activeElement?.blur();
  closeAlertHostPane();
  closeEvidenceDetail(false, true);
  state.evidenceWorkspace.group = null;
  state.evidenceWorkspace.record = null;
  state.evidenceWorkspace.records = [];
  state.evidenceWorkspace.generation += 1;
  renderEvidenceEmptyState();
  state.overviewAlertQuery = "";
  state.overviewAlertGroups = null;
  state.overviewEvidence = null;
  if (!reload) return;
  if (state.activeTab !== "hosts") loadHosts().catch(() => {});
  if (state.activeTab === "overview") loadOverview().catch(() => {});
  else {
    refreshActive().catch(() => {});
    loadOverview().catch(() => {});
  }
}

byId("network-filter").addEventListener("change", (event) => {
  state.networkOnly = event.currentTarget.checked;
  try {
    window.localStorage.setItem("slips-network-only", state.networkOnly ? "1" : "0");
  } catch (_) {
    // the filter still works when localStorage can't be used, it is just not saved.
  }
  scheduleViewPreferencesSave();
  resetViewsAfterNetworkChange();
});

/** Enable the review buttons only when the server supports reviewing.
 * @param {boolean} available True if the server accepts review actions.
 */
function updateReviewAvailability(available) {
  available = available && !state.archiveSource;
  byId("evidence-export").hidden = Boolean(state.archiveSource);
  state.reviewAvailable = available;
  ["alerts-review", "evidence-review"].forEach((id) => {
    byId(id).disabled = !available;
  });
  document.querySelectorAll(".review-editor").forEach((editor) => {
    editor.querySelectorAll(".review-actions button").forEach((button) => {
      button.disabled = !available;
    });
    const notice = editor.querySelector(".review-availability");
    if (notice) {
      notice.hidden = available;
      notice.textContent = state.archiveSource ? "Detection archives are read-only."
        : "Restart Slips manually to enable review actions in the running web server.";
    }
  });
}

/** Schedule the next lightweight backend heartbeat check. */
function scheduleBackendStatusPoll() {
  window.clearTimeout(state.statusTimer);
  state.statusTimer = window.setTimeout(pollBackendStatus, document.hidden ? 60000 : 5000);
}

const SECTION_TITLES = {
  overview: "Overview", detections: "Detections", hosts: "Hosts",
  peers: "Peers", rules: "Rules", system: "System",
};
/** The page each section opened last, so going back to a section returns to it. */
const lastTabOfSection = {};

/**
 * Give the section of the given page: Detections holds Alerts and Evidence,
 * Rules holds Whitelists, Firewall and ARP isolation, and so on.
 * @param {string} tabName The data-tab name of a page.
 * @returns {string} The data-section name of the section that holds it.
 */
function findSectionOfTab(tabName) {
  return document.querySelector(`.tab[data-tab="${tabName}"]`)?.dataset.section || "overview";
}

/**
 * Show the menu and the page bar of the section that holds the open page.
 * The page bar lists only the pages of that section and is hidden when the
 * section has a single page.
 * @param {string} tabName The data-tab name of the open page.
 */
function showSectionOfTab(tabName) {
  const section = findSectionOfTab(tabName);
  lastTabOfSection[section] = tabName;
  document.body.dataset.section = section;
  byId("section-title").textContent = SECTION_TITLES[section] || "Slips";
  document.querySelectorAll(".section-link[data-section]").forEach((link) => {
    const isOpen = link.dataset.section === section;
    link.classList.toggle("active", isOpen);
    if (isOpen) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  const pagesOfSection = [...document.querySelectorAll(".tabs .tab")]
    .filter((tab) => {
      tab.hidden = tab.dataset.section !== section;
      return !tab.hidden;
    });
  document.querySelector(".tabs").hidden = pagesOfSection.length < 2;
}

/**
 * Open a section of the menu, on the page it showed last, else on its first page.
 * @param {string} section The data-section name.
 */
function openSection(section) {
  const firstTab = document.querySelector(`.tab[data-section="${section}"]`)?.dataset.tab;
  switchTab(lastTabOfSection[section] || firstTab || "overview");
}

/**
 * Write a short count next to a section of the menu, like "3 alerts".
 * @param {string} section The data-section name.
 * @param {string} label The text to show, empty to show nothing.
 * @param {string} tone "warn" to color it as a problem, else empty.
 */
function setSectionCount(section, label, tone = "") {
  const count = byId(`section-count-${section}`);
  if (!count) return;
  count.textContent = label;
  count.classList.toggle("warn", tone === "warn");
}

function switchTab(name) {
  document.querySelectorAll(".filter-popup:popover-open").forEach((popup) => popup.hidePopover());
  showSectionOfTab(name);
  if (name === "alerts" && state.activeTab !== "alerts") resetAlertPaneWidths();
  closeEvidenceDetail(false, true);
  state.activeTab = name;
  syncFilterPopups();
  document.body.classList.toggle("overview-active", name === "overview");
  document.body.classList.toggle("alerts-active", name === "alerts");
  document.body.classList.toggle("evidence-active", name === "evidence");
  document.body.classList.toggle("hosts-active", name === "hosts");
  document.body.classList.toggle("metadata-active", name === "metadata");
  document.body.classList.toggle("configuration-active", name === "configuration");
  document.body.classList.toggle("p2p-active", name === "p2p");
  document.body.classList.toggle("p2p-graph-active", name === "p2p-graph");
  document.querySelectorAll(".tab").forEach((tab) =>
    tab.classList.toggle("active", tab.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((panel) =>
    panel.classList.toggle("active", panel.id === name));
  if (name === "alerts") updateAlertViewportHeight();
  if (name === "evidence") updateEvidenceViewportHeight();
  if (name === "hosts") updateHostViewportHeight();
  if (name === "metadata") updateMetadataViewportHeight();
  currentLoader()().catch(() => {}).finally(schedulePoll);
}

function bindFilters(name, controls, loader) {
  controls.forEach((id) => {
    const element = byId(id);
    const eventName = element.type === "search" ? "input" : "change";
    let timer;
    /** Apply the filters now and cancel the delayed apply that waits for the user to stop typing. */
    const run = () => {
      window.clearTimeout(timer);
      resetPage(name);
      loader().catch(() => {}).finally(schedulePoll);
    };
    element.addEventListener(eventName, () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(run, element.type === "search" ? 250 : 0);
    });
    if (element.type === "search") element.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      run();
    });
  });
}

/**
 * Reset sorting and pagination when a table changes between record and aggregate mode.
 *
 * @param {string} name Table state and element prefix.
 * @param {Function} loader Function that refreshes the selected table.
 */
function bindView(name, loader) {
  byId(`${name}-view`).addEventListener("change", () => {
    const page = state.pages[name];
    page.sort = "time";
    page.order = "desc";
    resetPage(name);
    loader().catch(() => {}).finally(schedulePoll);
  });
}

function bindRange(prefix, pageName, loader) {
  const select = byId(`${prefix}-range`);
  const update = () => {
    const custom = select.value === "custom";
    byId(`${prefix}-from`).hidden = !custom;
    byId(`${prefix}-to`).hidden = !custom;
    resetPage(pageName);
    loader().catch(() => {}).finally(schedulePoll);
  };
  select.addEventListener("change", update);
  [byId(`${prefix}-from`), byId(`${prefix}-to`)].forEach((input) =>
    input.addEventListener("change", update));
}

let viewPreferencesTimer = null;
/** Save the view settings 200 ms after the last change, so many quick changes cause one save. */
function scheduleViewPreferencesSave() {
  window.clearTimeout(viewPreferencesTimer);
  viewPreferencesTimer = window.setTimeout(saveViewPreferences, 200);
}

document.addEventListener("input", (event) => {
  if (VIEW_CONTROL_IDS.includes(event.target.id)) scheduleViewPreferencesSave();
});
document.addEventListener("change", (event) => {
  if (HISTORY_RANGE_IDS.includes(event.target.id)) state.rangeChoices.add(event.target.id);
  if (VIEW_CONTROL_IDS.includes(event.target.id)
      || event.target.closest?.(".hosts-columns")) {
    scheduleViewPreferencesSave();
  }
});
document.addEventListener("click", (event) => {
  if (event.target.closest?.("[data-alert-group], [data-config-filter], [data-p2p-filter], "
      + "#alerts-severity-filters, #evidence-group-controls, "
      + "#hosts-threat-chips, #hosts-scope-chips, #alerts-host-order, #alerts-item-order, "
      + "th[data-sort], [data-host-activity], #configuration-navigation, #p2p-peers-table")) {
    scheduleViewPreferencesSave();
  }
});
document.addEventListener("keyup", (event) => {
  if (event.target.matches?.("th[data-sort], [role=separator]")) scheduleViewPreferencesSave();
});
document.addEventListener("pointerup", (event) => {
  if (event.target.matches?.("[role=separator]")) scheduleViewPreferencesSave();
});

document.querySelectorAll(".tab").forEach((tab) =>
  tab.addEventListener("click", () => switchTab(tab.dataset.tab)));
document.querySelectorAll(".section-link[data-section]").forEach((link) =>
  link.addEventListener("click", () => openSection(link.dataset.section)));
showSectionOfTab(state.activeTab || "overview");
document.querySelectorAll(".refresh-list").forEach((button) =>
  button.addEventListener("click", () => tabLoader(button.dataset.target)().catch(() => {})));
byId("refresh-overview").addEventListener("click", () => loadOverview().catch(() => {}));
document.querySelectorAll(".refresh-list, #refresh-overview").forEach((button) => addIconToControl(button, "refresh"));
[["evidence-export", "download"], ["hosts-export", "download"], ["configuration-yaml-button", "file"],
  ["host-whitelist-action", "whitelist"], ["host-ti-copy", "copy"]].forEach(([id, name]) => addIconToControl(byId(id), name));
byId("overview-alerts-link").addEventListener("click", () => switchTab("alerts"));
byId("toggle-overview-details").addEventListener("click", () => {
  const details = byId("overview-details");
  details.hidden = !details.hidden;
  byId("toggle-overview-details").setAttribute("aria-expanded", String(!details.hidden));
  byId("toggle-overview-details").textContent = details.hidden ? "More run details" : "Hide run details";
  if (!details.hidden) loadMetrics().catch(() => {});
});
byId("load-module-evidence").addEventListener("click", () =>
  loadOverviewEvidenceCounts().catch(() => {}));
byId("metrics-range").addEventListener("change", () => loadMetrics().catch(() => {}));
bindP2PGraph();
byId("p2p-range").addEventListener("change", () => loadP2P().catch(() => {}));
byId("p2p-message-filter").addEventListener("change", () => {
  state.p2pVisibleMessages = 12;
  renderP2PMessages();
});
document.querySelectorAll("[data-p2p-filter]").forEach((button) => {
  button.addEventListener("click", () => {
    byId("p2p-message-filter").value = button.dataset.p2pFilter;
    state.p2pVisibleMessages = 12;
    renderP2PMessages();
  });
});
byId("p2p-load-more").addEventListener("click", () => {
  state.p2pVisibleMessages += 20;
  renderP2PMessages();
});
bindLocalTableSort("p2p-activity-table", renderP2PMessages);
bindLocalTableSort("regex-table", () => loadRegexGenerator().catch(() => {}));
bindLocalTableSort("t-cell-cells", () => loadTCell().catch(() => {}));
bindLocalTableSort("t-cell-transitions", () => loadTCell().catch(() => {}));
bindLocalTableSort("p2p-catchup-transfers-table", () => renderP2PCatchup(state.p2p?.catch_up));
bindLocalTableSort("p2p-catchup-table", () => renderP2PCatchup(state.p2p?.catch_up));
bindLocalTableSort("p2p-catchup-exchanges", () => renderP2PCatchup(state.p2p?.catch_up));
bindLocalTableSort("p2p-peers-table", renderP2PPeers);
bindLocalTableSort("logs-table", () => loadLogs().catch(() => {}));
byId("logs-history-source").addEventListener("change", () => loadLogs().catch(() => {}));
bindLocalTableSort("whitelists-table", renderWhitelists);
bindLocalTableSort("ti-sources-table", renderThreatIntelligence);
byId("ti-search").addEventListener("input", renderThreatIntelligence);
byId("ti-status").addEventListener("change", renderThreatIntelligence);
bindLocalTableSort("firewall-table", () => loadFirewall().catch(() => {}));
bindLocalTableSort("firewall-history-table", () => {
  resetPage("firewall");
  loadFirewall().catch(() => {});
});
bindLocalTableSort("host-flows-table", () => {
  resetPage("hostFlows");
  loadHostFlows().catch(() => {});
});
byId("module-search").addEventListener("input", () =>
  state.overview && renderModules(state.overview.modules));
byId("drawer-close").addEventListener("click", closeDrawer);
byId("drawer-back").addEventListener("click", backDrawer);
byId("drawer-backdrop").addEventListener("click", closeDrawer);
/** Escape closes what is on top: an open filter popup, then the open evidence or the side drawer. */
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const popup = document.querySelector(".filter-popup:popover-open");
  if (popup) {
    event.preventDefault();
    popup.hidePopover();
    byId(`${popup.dataset.filterTab}-filter-button`).focus();
    return;
  }
  const drawer = byId("drawer");
  if (drawer.classList.contains("open")
      && drawer.classList.contains("alert-over-evidence")) {
    event.preventDefault();
    if (state.drawerHistory.length) backDrawer();
    else closeDrawer();
  } else if (state.evidenceDetail.record) {
    event.preventDefault();
    closeEvidenceDetail();
  } else if (drawer.classList.contains("open")) {
    event.preventDefault();
    if (state.drawerHistory.length) backDrawer();
    else closeDrawer();
  }
});
byId("host-back").addEventListener("click", () => goBackHost().catch(() => {}));
byId("host-ti-copy").addEventListener("click", () =>
  copyText(byId("host-ti").textContent, "Threat intelligence JSON"));
document.querySelectorAll("[data-host-activity]").forEach((button) =>
  button.addEventListener("click", () => {
    state.hostActivityPreferred = true;
    showHostActivity(button.dataset.hostActivity);
  }));
byId("host-activity-group").addEventListener("change", () => {
  const kind = state.hostActivity;
  state.hostActivityGroups[kind] = byId("host-activity-group").value;
  const note = byId("host-activity-group-note");
  note.hidden = !state.hostActivityGroups[kind];
  note.textContent = note.hidden ? "" : "Groups in this page; filters cover the selected range";
  if (kind === "alerts") loadHostAlerts().catch(() => {});
  else if (kind === "evidence") loadHostEvidence().catch(() => {});
  else renderHostFlows();
});
byId("host-activity-threat").addEventListener("change", () => {
  const kind = state.hostActivity;
  state.hostActivityThreats[kind] = byId("host-activity-threat").value;
  resetPage({ alerts: "hostAlerts", evidence: "host-evidence", flows: "hostFlows" }[kind]);
  ({ alerts: loadHostAlerts, evidence: loadHostEvidence, flows: loadHostFlows })[kind]().catch(() => {});
});
byId("host-flow-search").addEventListener("input", filterVisibleHostFlows);
bindFilters("hostAlerts", ["host-alert-search"], loadHostAlerts);
byId("host-whitelist-action").addEventListener("click", () => {
  if (!state.host) return;
  openDrawer("HOST WHITELIST", state.host.user_name || state.host.ip);
  const editor = buildWhitelistEditor("host", null, state.host);
  editor.open = true;
  byId("drawer-body").append(editor);
});
byId("hosts-alerts-only").addEventListener("change", () => {
  resetPage("hosts");
  loadHosts().catch(() => {});
});
document.querySelectorAll(".hosts-columns input").forEach((input) =>
  input.addEventListener("change", () => {
    document.querySelectorAll(`#hosts-table [data-host-column="${input.dataset.hostColumn}"]`)
      .forEach((element) => { element.hidden = !input.checked; });
    renderHostsPage();
  }));
byId("hosts-more").addEventListener("click", () => loadMoreHosts().catch(() => {}));
document.querySelector(".hosts-list-table").addEventListener("scroll", loadMoreHostsNearScrollEnd);
byId("hosts-export").addEventListener("click", () => {
  const rows = state.pages.hosts.items;
  const fields = ["ip", "user_name", "user_status", "user_labels", "user_note", "hostname", "mac", "mac_address_type", "mac_vendor", "scope", "max_threat_level", "peak_alert_score", "alert_score", "flows", "bytes", "evidence_count", "alert_count", "last_seen"];
  /** Quote a value for a CSV cell. Values that start with =, +, - or @ get a ' in front so a spreadsheet does not run them as formulas. */
  const escapeCsv = (value) => {
    const plain = String(value ?? "");
    const safe = /^[=+\-@\t\r]/.test(plain) ? `'${plain}` : plain;
    return `"${safe.replaceAll('"', '""')}"`;
  };
  const csv = [fields.join(","), ...rows.map((row) => fields.map((key) =>
    escapeCsv(key === "last_seen" ? row.last_seen || row.load?.last_seen
      : key === "mac_address_type" ? classifyMac(row.mac)
      : ["flows", "bytes"].includes(key) ? row.load?.[key] : row[key])).join(","))].join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  link.download = "slips-hosts-page.csv";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});
byId("host-flow-limit").addEventListener("change", () => {
  resetPage("hostFlows");
  loadHostFlows().catch(() => {});
});
updateWhitelistedEvidenceButtons();
document.querySelectorAll(".excluded-visibility-toggle").forEach((button) => {
  button.addEventListener("click", () => {
    state.hideExcluded = !state.hideExcluded;
    updateWhitelistedEvidenceButtons();
    scheduleViewPreferencesSave();
    ["alerts", "evidence", "hostAlerts", "host-evidence", "hostFlows"].forEach(resetPage);
    if (state.activeTab === "hosts" && state.host) {
      refreshHostWorkspace().catch(() => {});
    } else if (state.activeTab === "alerts" || state.activeTab === "evidence") {
      currentLoader()().catch(() => {});
    } else if (state.activeTab === "arp-poisoning") {
      loadArpPoisoning().catch(() => {});
    }
    schedulePoll();
  });
});

bindFilters("firewall", ["firewall-search"], loadFirewall);
bindFilters("host-evidence", ["host-evidence-search"], loadHostEvidence);
byId("arp-poisoning-search").addEventListener("input", renderArpPoisoning);
["arp-poisoning-hosts-table", "arp-poisoning-events-table",
  "arp-poisoning-evidence-table"].forEach((id) =>
  bindLocalTableSort(id, renderArpPoisoning));
bindFilters("alerts", ["alerts-search"], loadAlerts);
byId("alerts-host-sort").querySelectorAll("[data-alert-mode]")
  .forEach((option) => {
    option.disabled = option.dataset.alertMode !== state.alertsWorkspace.grouping;
  });
byId("alerts-list-heading").textContent = state.alertsWorkspace.grouping === "host"
  ? `Alerts grouped by ${state.deviceView ? "device" : "host"}` : "All alerts";
document.querySelectorAll("[data-alert-group]").forEach((button) => {
  button.addEventListener("click", () => {
    if (byId("alerts-group").value === button.dataset.alertGroup) return;
    byId("alerts-group").value = button.dataset.alertGroup;
    byId("alerts-group").dispatchEvent(new Event("change"));
  });
});
byId("alerts-group").addEventListener("change", () => {
  const workspace = state.alertsWorkspace;
  workspace.grouping = byId("alerts-group").value;
  closeAlertHostPane();
  document.querySelectorAll("[data-alert-group]").forEach((button) => {
    const selected = button.dataset.alertGroup === workspace.grouping;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
  const sort = byId("alerts-host-sort");
  sort.querySelectorAll("[data-alert-mode]").forEach((option) => {
    option.disabled = option.dataset.alertMode !== workspace.grouping;
  });
  if (sort.selectedOptions[0].disabled) {
    sort.value = "time";
    state.pages.alerts.sort = "time";
    state.pages.alerts.order = "desc";
    byId("alerts-host-order").textContent = "↓";
  }
  byId("alerts-list-heading").textContent = workspace.grouping === "host"
    ? `Alerts grouped by ${state.deviceView ? "device" : "host"}` : "All alerts";
  byId("alerts-description").textContent = workspace.grouping === "host"
    ? "Alerts grouped by host. Select a host, then an alert, its evidence, and triggering flows."
    : "Individual alerts. Select an alert to inspect its evidence and triggering flows.";
  byId("alerts-host-sort").previousSibling.textContent = workspace.grouping === "host" ? "Sort hosts " : "Sort alerts ";
  resetPage("alerts");
  loadAlerts().catch(() => {});
});
byId("alerts-review").addEventListener("change", () => {
  closeAlertHostPane();
  resetPage("alerts");
  loadAlerts().catch(() => {});
});
byId("alerts-host-sort").addEventListener("change", () => {
  const page = state.pages.alerts;
  page.sort = byId("alerts-host-sort").value;
  page.order = ["host", "label"].includes(page.sort) ? "asc" : "desc";
  byId("alerts-host-order").textContent = page.order === "asc" ? "↑" : "↓";
  resetPage("alerts");
  loadAlerts().catch(() => {});
});
byId("alerts-host-order").addEventListener("click", () => {
  const page = state.pages.alerts;
  page.order = page.order === "asc" ? "desc" : "asc";
  byId("alerts-host-order").textContent = page.order === "asc" ? "↑" : "↓";
  resetPage("alerts");
  loadAlerts().catch(() => {});
});
byId("alerts-item-sort").addEventListener("change", () => {
  const workspace = state.alertsWorkspace;
  workspace.itemSort = byId("alerts-item-sort").value;
  workspace.itemOrder = ["label", "id"].includes(workspace.itemSort) ? "asc" : "desc";
  byId("alerts-item-order").textContent = workspace.itemOrder === "asc" ? "↑" : "↓";
  loadAlertHostAlerts(true).catch(() => {});
});
byId("alerts-item-order").addEventListener("click", () => {
  const workspace = state.alertsWorkspace;
  workspace.itemOrder = workspace.itemOrder === "asc" ? "desc" : "asc";
  byId("alerts-item-order").textContent = workspace.itemOrder === "asc" ? "↑" : "↓";
  loadAlertHostAlerts(true).catch(() => {});
});
byId("alerts-range").addEventListener("change", () => {
  state.alertsWorkspace.rangeTouched = true;
  state.alertsWorkspace.autoRange = "";
  byId("alerts-range-note").hidden = true;
});
bindFilters("evidence", ["evidence-search", "evidence-threat", "evidence-link"], loadEvidence);
byId("evidence-review").addEventListener("change", () => {
  clearEvidenceSelection();
  resetPage("evidence");
  loadEvidence().catch(() => {});
});
byId("evidence-scored-only").addEventListener("change", () => {
  clearEvidenceSelection();
  resetPage("evidence");
  loadEvidence().catch(() => {});
});
byId("evidence-active-type").addEventListener("click", () => {
  state.evidenceWorkspace.typeFilter = "";
  clearEvidenceSelection();
  resetPage("evidence");
  loadEvidence().catch(() => {});
});
byId("evidence-search").addEventListener("input", clearEvidenceSelection);
byId("evidence-threat").addEventListener("change", clearEvidenceSelection);
byId("evidence-link").addEventListener("change", clearEvidenceSelection);
bindFilters("hosts", ["hosts-search", "hosts-scope", "hosts-threat", "hosts-review"], loadHosts);
byId("configuration-search").addEventListener("input", renderConfiguration);
document.querySelectorAll("[data-config-filter]").forEach((button) => {
  button.addEventListener("click", () => {
    state.configurationFilter = button.dataset.configFilter;
    document.querySelectorAll("[data-config-filter]").forEach((item) => {
      item.classList.toggle("active", item === button);
      item.setAttribute("aria-pressed", String(item === button));
    });
    renderConfiguration();
  });
});
byId("configuration-yaml-button").addEventListener("click", () => {
  const panel = byId("configuration-yaml");
  panel.hidden = !panel.hidden;
  byId("configuration-yaml-button").setAttribute("aria-expanded", String(!panel.hidden));
  if (!panel.hidden) panel.scrollIntoView({ block: "nearest" });
});
byId("configuration-yaml-close").addEventListener("click", () => {
  byId("configuration-yaml").hidden = true;
  byId("configuration-yaml-button").setAttribute("aria-expanded", "false");
  byId("configuration-yaml-button").focus();
});
byId("whitelists-search").addEventListener("input", renderWhitelists);
byId("whitelists-type").addEventListener("change", renderWhitelists);
// the list of rules is what the page is for, so the form to add one stays closed behind a button
// in the toolbar of the list, and opens right above the table.
const whitelistTabEditor = buildWhitelistEditor("tab");
byId("whitelists-editor").append(whitelistTabEditor);
const newWhitelistRule = buildPanelToggle("New rule", "plus", whitelistTabEditor, []);
newWhitelistRule.id = "whitelists-new-rule";
newWhitelistRule.classList.replace("secondary", "primary-action");
byId("whitelists-count").after(newWhitelistRule);
bindView("evidence", loadEvidence);
bindRange("alerts", "alerts", loadAlerts);
bindRange("evidence", "evidence", loadEvidence);
bindRange("hosts", "hosts", loadHosts);
bindRange("host", "hostFlows", async () => {
  resetPage("hostAlerts");
  resetPage("host-evidence");
  await refreshHostWorkspace();
});
bindTableSort("modules", async () => {
  if (state.overview) renderModules(state.overview.modules);
});
bindTableSort("hosts", loadHosts);
bindTableSort("host-evidence", loadHostEvidence);

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    window.clearTimeout(state.timer);
    window.clearTimeout(state.statusTimer);
    state.requests.forEach((controller) => controller.abort());
    scheduleBackendStatusPoll();
  } else {
    refreshActive();
    pollBackendStatus();
  }
});
window.addEventListener("online", () => pollBackendStatus());
window.addEventListener("pageshow", (event) => {
  if (event.persisted) pollBackendStatus();
});
window.addEventListener("beforeunload", () => {
  saveViewPreferences();
  window.clearTimeout(state.statusTimer);
  state.requests.forEach((controller) => controller.abort());
});

addHostEvidenceFilterControls();
initFilterPopups();
initDrawerResize();
initAlertPaneResize();
initEvidencePaneResize();
window.addEventListener("resize", updateEvidenceViewportHeight);
window.addEventListener("resize", updateHostViewportHeight);
window.addEventListener("resize", updateMetadataViewportHeight);
window.setInterval(renderHeaderUptime, 1000);
loadWhitelists().catch(() => {});
updatePageTitle();
updateReviewAvailability(false);
pollBackendStatus().catch(() => {}).finally(() => {
  loadOverview().catch(() => {}).finally(() => {
    if (state.activeTab === "overview") schedulePoll();
  });
});
