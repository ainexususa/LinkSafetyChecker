"use strict";

const api = typeof browser !== "undefined" ? browser : chrome;
const HOST_NAME = "com.ainexususa.linksafetychecker";

const DEFAULT_PREFS = {
  autoScan: false,
  useTor: false,
  offlineOnly: false,
  saveHistory: true,
  openOnRisk: true
};

const lastScannedByTab = new Map();

function getPrefs() {
  return new Promise((resolve) => {
    api.storage.local.get(DEFAULT_PREFS, (items) => {
      resolve(Object.assign({}, DEFAULT_PREFS, items || {}));
    });
  });
}

function sendNative(payload) {
  return new Promise((resolve, reject) => {
    try {
      api.runtime.sendNativeMessage(HOST_NAME, payload, (response) => {
        if (api.runtime.lastError) {
          reject(new Error(api.runtime.lastError.message));
          return;
        }
        resolve(response);
      });
    } catch (err) {
      reject(err);
    }
  });
}

function isScannableUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host.startsWith("169.254.")
  ) {
    return false;
  }
  return true;
}

function setBadge(tabId, verdict) {
  let text = "";
  let color = "#64748b";
  if (verdict === "LOW RISK") {
    text = "OK";
    color = "#16a34a";
  } else if (verdict === "MODERATE RISK") {
    text = "!";
    color = "#d97706";
  } else if (verdict === "HIGH RISK") {
    text = "X";
    color = "#dc2626";
  } else if (verdict === "ERR") {
    text = "?";
    color = "#64748b";
  }
  const target = typeof tabId === "number" ? { tabId } : {};
  api.action.setBadgeText(Object.assign({ text }, target));
  api.action.setBadgeBackgroundColor(Object.assign({ color }, target));
}

async function runScan(url, { source = "browser", tabId = null, forceOpenGui = false } = {}) {
  if (!isScannableUrl(url)) {
    return { ok: false, error: "Only public http:// and https:// URLs can be scanned." };
  }
  const prefs = await getPrefs();
  if (typeof tabId === "number") {
    api.action.setBadgeText({ tabId, text: "..." });
    api.action.setBadgeBackgroundColor({ tabId, color: "#2563eb" });
  }

  let resp;
  try {
    resp = await sendNative({
      action: "scan",
      url,
      source,
      tor: Boolean(prefs.useTor),
      offline: Boolean(prefs.offlineOnly),
      save_history: Boolean(prefs.saveHistory),
      open_gui: Boolean(forceOpenGui),
      open_on_risk: Boolean(prefs.openOnRisk && source !== "browser-auto-silent")
    });
  } catch (err) {
    if (typeof tabId === "number") setBadge(tabId, "ERR");
    return { ok: false, error: err.message || "Native host unreachable." };
  }

  if (!resp || !resp.ok) {
    if (typeof tabId === "number") setBadge(tabId, "ERR");
    return resp || { ok: false, error: "Empty response from scanner." };
  }

  if (typeof tabId === "number") {
    setBadge(tabId, resp.verdict);
    api.storage.local.set({ [`tabResult_${tabId}`]: resp });
  }

  if (resp.verdict === "HIGH RISK" && api.notifications) {
    api.notifications.create({
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: `HIGH RISK (${resp.score}/100): ${resp.domain || "Suspicious link"}`,
      message: resp.recommendation || "Avoid opening or entering passwords on this site."
    });
  }
  return resp;
}

api.runtime.onInstalled.addListener(() => {
  api.contextMenus.removeAll(() => {
    api.contextMenus.create({
      id: "lsc-scan-link",
      title: "Check link with Link Safety Checker",
      contexts: ["link"]
    });
    api.contextMenus.create({
      id: "lsc-scan-page",
      title: "Check this page with Link Safety Checker",
      contexts: ["page"]
    });
  });
});

api.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "lsc-scan-link" && info.linkUrl) {
    runScan(info.linkUrl, { source: "browser-menu", tabId: tab ? tab.id : null, forceOpenGui: true });
  } else if (info.menuItemId === "lsc-scan-page" && info.pageUrl) {
    runScan(info.pageUrl, { source: "browser-menu", tabId: tab ? tab.id : null, forceOpenGui: true });
  }
});

api.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab || !tab.url) return;
  const prefs = await getPrefs();
  if (!prefs.autoScan) return;
  if (!isScannableUrl(tab.url)) return;
  if (lastScannedByTab.get(tabId) === tab.url) return;
  lastScannedByTab.set(tabId, tab.url);
  runScan(tab.url, { source: "browser-auto", tabId, forceOpenGui: false });
});

api.tabs.onRemoved.addListener((tabId) => {
  lastScannedByTab.delete(tabId);
  api.storage.local.remove(`tabResult_${tabId}`);
});

api.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || !message.type) return false;
  if (message.type === "scanTab") {
    runScan(message.url, {
      source: "browser",
      tabId: message.tabId,
      forceOpenGui: Boolean(message.openGui)
    }).then(sendResponse);
    return true;
  }
  if (message.type === "openGui") {
    sendNative({ action: "open_gui", scan_id: message.scanId || null })
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
  if (message.type === "getHistory") {
    sendNative({ action: "history", limit: 5 })
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
  return false;
});
