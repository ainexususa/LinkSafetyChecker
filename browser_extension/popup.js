"use strict";

const api = typeof browser !== "undefined" ? browser : chrome;
const PREF_KEYS = {
  autoScan: false,
  useTor: false,
  offlineOnly: false,
  saveHistory: true,
  openOnRisk: true
};

let activeTab = null;

function renderResult(resp) {
  const el = document.getElementById("result");
  el.textContent = "";
  if (!resp) {
    el.className = "muted";
    el.textContent = "No scan yet for this tab.";
    return;
  }
  if (!resp.ok) {
    el.className = "muted";
    el.textContent = `Error: ${resp.error || "Scanner unavailable."}`;
    return;
  }
  el.className = "";
  const cls = resp.verdict === "LOW RISK" ? "low" : (resp.verdict === "MODERATE RISK" ? "mod" : "high");
  const badge = document.createElement("span");
  badge.className = `badge ${cls}`;
  badge.textContent = `${resp.verdict} · ${resp.score}/100`;
  el.appendChild(badge);

  const dom = document.createElement("div");
  dom.style.marginTop = "6px";
  dom.style.fontWeight = "600";
  dom.textContent = resp.domain || resp.final_url || "";
  el.appendChild(dom);

  const adv = document.createElement("div");
  adv.className = "muted";
  adv.style.marginTop = "4px";
  adv.textContent = resp.recommendation || "";
  el.appendChild(adv);
}

function loadHistory() {
  api.runtime.sendMessage({ type: "getHistory" }, (resp) => {
    const listEl = document.getElementById("historyList");
    listEl.textContent = "";
    if (!resp || !resp.ok || !Array.isArray(resp.items) || resp.items.length === 0) {
      listEl.textContent = resp && !resp.ok ? `Bridge offline: ${resp.error}` : "No saved scans yet.";
      return;
    }
    for (const item of resp.items) {
      const row = document.createElement("div");
      row.className = "hist-item";
      const dom = document.createElement("span");
      dom.className = "dom";
      dom.textContent = item.domain || item.input_url;
      const sc = document.createElement("span");
      sc.textContent = `${item.score}/100`;
      sc.style.fontWeight = "600";
      row.appendChild(dom);
      row.appendChild(sc);
      listEl.appendChild(row);
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  api.storage.local.get(PREF_KEYS, (items) => {
    for (const key of Object.keys(PREF_KEYS)) {
      const box = document.getElementById(key);
      if (box) {
        box.checked = Boolean(items[key]);
        box.addEventListener("change", () => {
          api.storage.local.set({ [key]: box.checked });
        });
      }
    }
  });

  api.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    activeTab = tabs && tabs[0] ? tabs[0] : null;
    if (activeTab) {
      const key = `tabResult_${activeTab.id}`;
      api.storage.local.get(key, (data) => renderResult(data[key]));
    }
  });

  document.getElementById("btnScan").addEventListener("click", () => {
    if (!activeTab || !activeTab.url) return;
    const el = document.getElementById("result");
    el.className = "muted";
    el.textContent = "Scanning via local Link Safety Checker...";
    api.runtime.sendMessage(
      { type: "scanTab", url: activeTab.url, tabId: activeTab.id, openGui: false },
      (resp) => {
        renderResult(resp);
        loadHistory();
      }
    );
  });

  document.getElementById("btnOpen").addEventListener("click", () => {
    api.runtime.sendMessage({ type: "openGui" }, () => window.close());
  });

  loadHistory();
});
