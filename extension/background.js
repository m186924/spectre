/**
 * SPECTRE Background Script
 * =========================
 * Cross-browser forensic evidence capture.
 *
 * Supported:
 *   Firefox, Firefox ESR, Tor Browser  — Manifest V2, `browser.*`
 *   Chromium, Brave                    — Manifest V3, `chrome.*`
 *
 * QubesOS templates: Fedora, Debian, Whonix, Kali, BlackArch
 */

// ---------------------------------------------------------------------------
// Browser Compatibility Layer
// ---------------------------------------------------------------------------

const IS_FIREFOX = typeof browser !== "undefined" &&
                   typeof browser.runtime !== "undefined";
const B = IS_FIREFOX ? browser : chrome;
const badge = IS_FIREFOX ? B.browserAction : (B.action || B.browserAction);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const STATE = {
  enabled: false,
  passiveMode: true,
  connected: false,
  caseId: null,
  caseName: null,
  captureCount: 0,
  pendingHeaders: {},
  excludePatterns: [
    /^about:/,
    /^chrome:/,
    /^chrome-extension:/,
    /^moz-extension:/,
    /^brave:/,
    /^file:\/\/\/usr\/share/,
    /^qubes:\/\//,
    /^resource:/,
    /^data:/,
  ],
};

const NATIVE_HOST = "spectre_native_host";
let nativePort = null;

// ---------------------------------------------------------------------------
// State Persistence (survives Chromium MV3 service-worker restarts)
// ---------------------------------------------------------------------------

async function saveState() {
  try {
    await B.storage.local.set({
      _spectre: {
        enabled: STATE.enabled,
        passiveMode: STATE.passiveMode,
        caseId: STATE.caseId,
        caseName: STATE.caseName,
        captureCount: STATE.captureCount,
      },
    });
  } catch (_) {}
}

async function restoreState() {
  try {
    const data = await B.storage.local.get("_spectre");
    if (data._spectre) {
      Object.assign(STATE, {
        enabled:      data._spectre.enabled ?? false,
        passiveMode:  data._spectre.passiveMode ?? true,
        caseId:       data._spectre.caseId ?? null,
        caseName:     data._spectre.caseName ?? null,
        captureCount: data._spectre.captureCount ?? 0,
      });
    }
  } catch (_) {}
}

// ---------------------------------------------------------------------------
// Native Messaging
// ---------------------------------------------------------------------------

function connectNative() {
  try {
    nativePort = B.runtime.connectNative(NATIVE_HOST);

    nativePort.onMessage.addListener((response) => {
      handleDaemonResponse(response);
    });

    nativePort.onDisconnect.addListener((port) => {
      const error = IS_FIREFOX
        ? (port.error || B.runtime.lastError)
        : B.runtime.lastError;
      console.warn("[SPECTRE] Daemon disconnected:",
                   error?.message || "idle/unknown");
      STATE.connected = false;
      nativePort = null;
      updateBadge();
      setTimeout(connectNative, 5000);
    });

    STATE.connected = true;
    updateBadge();
    sendToDaemon({ type: "get_status" });
    console.log("[SPECTRE] Connected to daemon");
  } catch (e) {
    console.error("[SPECTRE] Connection failed:", e);
    STATE.connected = false;
    updateBadge();
    setTimeout(connectNative, 10000);
  }
}

function sendToDaemon(message) {
  if (!nativePort) {
    console.warn("[SPECTRE] Not connected");
    return;
  }
  try {
    nativePort.postMessage(message);
  } catch (e) {
    console.error("[SPECTRE] Send error:", e);
    STATE.connected = false;
    nativePort = null;
  }
}

function handleDaemonResponse(response) {
  if (response.error) {
    console.error("[SPECTRE] Daemon error:", response.error);
    return;
  }
  if (response.daemon) {
    STATE.caseId       = response.case_id || null;
    STATE.caseName     = response.case_name || null;
    STATE.captureCount = response.total_captures || 0;
    STATE.passiveMode  = response.passive_mode !== false;
    updateBadge();
    saveState();
  }
  if (response.status === "captured") {
    STATE.captureCount++;
    updateBadge();
    saveState();
    console.log(`[SPECTRE] Captured: ${response.evidence_id} ` +
                `(${response.sha256?.substring(0, 12)}...)`);
  }
  if (response.status === "case_set" || response.status === "case_created") {
    STATE.caseId = response.case_id;
    updateBadge();
    saveState();
  }
}

// ---------------------------------------------------------------------------
// HTTP Header Interception
// ---------------------------------------------------------------------------

B.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    if (!STATE.enabled || details.tabId < 0) return;
    if (details.type !== "main_frame") return;
    STATE.pendingHeaders[details.tabId] =
      STATE.pendingHeaders[details.tabId] || {};
    STATE.pendingHeaders[details.tabId].request = {
      method: details.method,
      url: details.url,
      headers: details.requestHeaders || [],
    };
  },
  { urls: ["<all_urls>"] },
  ["requestHeaders"]
);

B.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (!STATE.enabled || details.tabId < 0) return;
    if (details.type !== "main_frame") return;
    STATE.pendingHeaders[details.tabId] =
      STATE.pendingHeaders[details.tabId] || {};
    STATE.pendingHeaders[details.tabId].response = {
      statusCode: details.statusCode,
      statusLine: details.statusLine,
      url: details.url,
      headers: details.responseHeaders || [],
    };
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

// ---------------------------------------------------------------------------
// Passive Capture on Navigation
// ---------------------------------------------------------------------------

B.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!STATE.enabled || !STATE.passiveMode) return;
  if (shouldExclude(details.url)) return;
  setTimeout(() => captureTab(details.tabId, true), 1500);
});

function shouldExclude(url) {
  return STATE.excludePatterns.some((p) => p.test(url));
}

// ---------------------------------------------------------------------------
// Capture
// ---------------------------------------------------------------------------

async function captureTab(tabId, passive = false) {
  if (!STATE.connected || !STATE.caseId) return;

  try {
    const tab = await B.tabs.get(tabId);
    if (!tab || !tab.url || shouldExclude(tab.url)) return;

    const isTor = detectTor(tab.url);

    // Screenshot
    let screenshot = null;
    try {
      const dataUrl = await B.tabs.captureVisibleTab(tab.windowId, {
        format: "png", quality: 100,
      });
      screenshot = dataUrl.replace(/^data:image\/png;base64,/, "");
    } catch (e) {
      console.warn("[SPECTRE] Screenshot failed:", e.message);
    }

    // DOM via content script
    let domSnapshot = null;
    try {
      const r = await B.tabs.sendMessage(tabId, { action: "getDOM" });
      domSnapshot = r?.dom || null;
    } catch (_) {}

    // Body via content script
    let pageBody = null;
    try {
      const r = await B.tabs.sendMessage(tabId, { action: "getBody" });
      pageBody = r?.body || null;
    } catch (_) {}

    // HTTP headers
    const headers = {};
    const pending = STATE.pendingHeaders[tabId];
    if (pending?.response) {
      headers.status_code = pending.response.statusCode;
      headers.status_line = pending.response.statusLine;
      (pending.response.headers || []).forEach((h) => {
        headers[h.name] = h.value;
      });
    }

    // Browser detection
    const ua = navigator.userAgent;
    let browserName = "Unknown";
    if (ua.includes("Tor"))          browserName = "Tor Browser";
    else if (ua.includes("Brave"))   browserName = "Brave";
    else if (ua.includes("Chrom"))   browserName = "Chromium";
    else if (ua.includes("Firefox")) browserName = "Firefox";

    sendToDaemon({
      type: "capture_page",
      url: tab.url,
      title: tab.title || "",
      body: pageBody || "",
      headers,
      screenshot,
      dom: domSnapshot,
      is_tor: isTor,
      browser: browserName,
      user_agent: ua,
      referrer: pending?.request?.headers
        ?.find((h) => h.name.toLowerCase() === "referer")?.value || "",
      passive,
      tab_id: tabId,
    });

    delete STATE.pendingHeaders[tabId];
    flashBadge();
  } catch (e) {
    console.error("[SPECTRE] Capture error:", e);
  }
}

function detectTor(url) {
  if (/\.onion(\/|$|:)/.test(url)) return true;
  if (navigator.userAgent.includes("Tor")) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Manual Capture
// ---------------------------------------------------------------------------

async function manualCapture() {
  const tabs = await B.tabs.query({ active: true, currentWindow: true });
  if (tabs.length > 0) await captureTab(tabs[0].id, false);
}

async function manualScreenshot() {
  const tabs = await B.tabs.query({ active: true, currentWindow: true });
  if (tabs.length === 0) return;
  const tab = tabs[0];
  try {
    const dataUrl = await B.tabs.captureVisibleTab(tab.windowId, {
      format: "png", quality: 100,
    });
    sendToDaemon({
      type: "capture_screenshot",
      url: tab.url,
      title: tab.title,
      screenshot: dataUrl.replace(/^data:image\/png;base64,/, ""),
    });
  } catch (e) {
    console.error("[SPECTRE] Screenshot failed:", e);
  }
}

// ---------------------------------------------------------------------------
// Badge
// ---------------------------------------------------------------------------

function updateBadge() {
  if (!badge) return;
  if (!STATE.enabled) {
    badge.setBadgeText({ text: "OFF" });
    badge.setBadgeBackgroundColor({ color: "#6b7280" });
    return;
  }
  if (!STATE.connected) {
    badge.setBadgeText({ text: "ERR" });
    badge.setBadgeBackgroundColor({ color: "#ef4444" });
    return;
  }
  if (!STATE.caseId) {
    badge.setBadgeText({ text: "---" });
    badge.setBadgeBackgroundColor({ color: "#f59e0b" });
    return;
  }
  const count = STATE.captureCount > 999 ? "999+" : String(STATE.captureCount);
  badge.setBadgeText({ text: count });
  badge.setBadgeBackgroundColor({ color: "#10b981" });
}

function flashBadge() {
  if (!badge) return;
  badge.setBadgeBackgroundColor({ color: "#3b82f6" });
  setTimeout(() => badge.setBadgeBackgroundColor({ color: "#10b981" }), 300);
}

// ---------------------------------------------------------------------------
// Messages from popup / content scripts
// ---------------------------------------------------------------------------

B.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.action) {
    case "getState":
      sendResponse({ ...STATE });
      break;
    case "toggleCapture":
      STATE.enabled = !STATE.enabled;
      updateBadge(); saveState();
      sendResponse({ enabled: STATE.enabled });
      break;
    case "togglePassive":
      STATE.passiveMode = !STATE.passiveMode;
      saveState();
      sendResponse({ passiveMode: STATE.passiveMode });
      break;
    case "manualCapture":
      manualCapture();
      sendResponse({ status: "capturing" });
      break;
    case "manualScreenshot":
      manualScreenshot();
      sendResponse({ status: "capturing" });
      break;
    case "createCase":
      sendToDaemon({ type: "create_case", case_id: message.caseId,
                     case_name: message.caseName });
      sendResponse({ status: "creating" });
      break;
    case "setCase":
      sendToDaemon({ type: "set_case", case_id: message.caseId });
      sendResponse({ status: "setting" });
      break;
    case "exportNow":
      sendToDaemon({ type: "export_now" });
      sendResponse({ status: "exporting" });
      break;
    case "getStats":
      sendToDaemon({ type: "get_stats" });
      sendResponse({ status: "fetching" });
      break;
    case "verifyChain":
      sendToDaemon({ type: "verify_chain" });
      sendResponse({ status: "verifying" });
      break;
  }
  return true;
});

// ---------------------------------------------------------------------------
// Keyboard Shortcuts
// ---------------------------------------------------------------------------

if (B.commands && B.commands.onCommand) {
  B.commands.onCommand.addListener((command) => {
    if (command === "capture-page") manualCapture();
    else if (command === "capture-screenshot") manualScreenshot();
  });
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

(async () => {
  await restoreState();
  updateBadge();
  connectNative();
})();

B.tabs.onRemoved.addListener((tabId) => {
  delete STATE.pendingHeaders[tabId];
});

console.log(`[SPECTRE] Loaded (${IS_FIREFOX ? "Firefox/Tor" : "Chromium"} mode)`);
