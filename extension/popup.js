/**
 * SPECTRE Popup Controller
 * Cross-browser: Firefox/Tor + Chromium/Brave
 */

const B = typeof browser !== "undefined" ? browser : chrome;

const statusDot     = document.getElementById("statusDot");
const caseDisplay   = document.getElementById("caseDisplay");
const caseForm      = document.getElementById("caseForm");
const toggleMaster  = document.getElementById("toggleMaster");
const togglePassive = document.getElementById("togglePassive");
const statTotal     = document.getElementById("statTotal");
const statPending   = document.getElementById("statPending");
const statCases     = document.getElementById("statCases");
const chainStatus   = document.getElementById("chainStatus");

function loadState() {
  B.runtime.sendMessage({ action: "getState" }).then((state) => {
    if (!state.connected) {
      statusDot.className = "status-dot error";
    } else if (!state.enabled) {
      statusDot.className = "status-dot inactive";
    } else {
      statusDot.className = "status-dot active";
    }

    toggleMaster.checked  = state.enabled;
    togglePassive.checked = state.passiveMode;

    if (state.caseId) {
      caseDisplay.textContent = `${state.caseId} — ${state.caseName || "Unnamed"}`;
      caseDisplay.style.display = "block";
      caseForm.style.display = "none";
    } else {
      caseDisplay.style.display = "none";
      caseForm.style.display = "block";
    }

    statTotal.textContent   = state.captureCount || 0;
    statPending.textContent = state.captureCount || 0;
    statCases.textContent   = state.caseId ? "1" : "0";
  });

  B.runtime.sendMessage({ action: "getStats" });
}

toggleMaster.addEventListener("change", () => {
  B.runtime.sendMessage({ action: "toggleCapture" }).then(() => {
    B.storage.local.set({ enabled: toggleMaster.checked });
    loadState();
  });
});

togglePassive.addEventListener("change", () => {
  B.runtime.sendMessage({ action: "togglePassive" }).then(() => {
    B.storage.local.set({ passiveMode: togglePassive.checked });
  });
});

document.getElementById("btnCapture")?.addEventListener("click", () => {
  B.runtime.sendMessage({ action: "manualCapture" });
});

document.getElementById("btnScreenshot")?.addEventListener("click", () => {
  B.runtime.sendMessage({ action: "manualScreenshot" });
});

document.getElementById("btnExport")?.addEventListener("click", () => {
  B.runtime.sendMessage({ action: "exportNow" });
});

document.getElementById("btnCreateCase")?.addEventListener("click", () => {
  const caseId   = document.getElementById("newCaseId")?.value?.trim();
  const caseName = document.getElementById("newCaseName")?.value?.trim();
  if (!caseId) return;

  B.runtime.sendMessage({
    action: "createCase",
    caseId,
    caseName: caseName || caseId,
  });

  setTimeout(loadState, 500);
});

document.getElementById("btnVerify")?.addEventListener("click", () => {
  B.runtime.sendMessage({ action: "verifyChain" });
  if (chainStatus) {
    chainStatus.textContent = "Verifying...";
    chainStatus.style.color = "#f59e0b";
  }
});

loadState();
setInterval(loadState, 5000);
