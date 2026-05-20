/**
 * SPECTRE Content Script
 * ======================
 * Injected into every page to enable DOM and body capture.
 * Cross-browser: Firefox/Tor (browser.*) and Chromium/Brave (chrome.*).
 * Minimal footprint — does NOT modify the page.
 */

const B = typeof browser !== "undefined" ? browser : chrome;

B.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.action) {
    case "getDOM":
      try {
        const serializer = new XMLSerializer();
        sendResponse({ dom: serializer.serializeToString(document) });
      } catch (_) {
        sendResponse({ dom: document.documentElement.outerHTML });
      }
      break;

    case "getBody":
      try {
        sendResponse({ body: document.documentElement.outerHTML });
      } catch (e) {
        sendResponse({ body: null, error: e.message });
      }
      break;

    case "getMetadata":
      try {
        sendResponse({
          metadata: {
            title: document.title,
            url: window.location.href,
            referrer: document.referrer,
            contentType: document.contentType,
            characterSet: document.characterSet,
            lastModified: document.lastModified,
            readyState: document.readyState,
            doctype: document.doctype
              ? `<!DOCTYPE ${document.doctype.name}>`
              : null,
            links: Array.from(document.querySelectorAll("a[href]"))
              .slice(0, 500)
              .map((a) => ({
                href: a.href,
                text: a.textContent.trim().substring(0, 200),
              })),
            images: Array.from(document.querySelectorAll("img[src]"))
              .slice(0, 200)
              .map((img) => ({ src: img.src, alt: img.alt })),
            forms: Array.from(document.querySelectorAll("form"))
              .slice(0, 50)
              .map((f) => ({ action: f.action, method: f.method, id: f.id })),
            metaTags: Array.from(document.querySelectorAll("meta"))
              .map((m) => ({
                name:
                  m.name ||
                  m.getAttribute("property") ||
                  m.getAttribute("http-equiv"),
                content: m.content,
              }))
              .filter((m) => m.name),
            scripts: Array.from(document.querySelectorAll("script[src]"))
              .slice(0, 100)
              .map((s) => s.src),
            cookies: document.cookie ? "[PRESENT]" : "[NONE]",
            frameCount: document.querySelectorAll("iframe").length,
          },
        });
      } catch (e) {
        sendResponse({ metadata: null, error: e.message });
      }
      break;

    case "highlightCapture":
      showCaptureIndicator();
      sendResponse({ status: "ok" });
      break;
  }
  return true;
});

function showCaptureIndicator() {
  const dot = document.createElement("div");
  dot.style.cssText = `
    position:fixed; top:8px; right:8px; width:12px; height:12px;
    border-radius:50%; background:#10b981; z-index:2147483647;
    pointer-events:none; opacity:0.9; transition:opacity 0.5s ease-out;
  `;
  document.body.appendChild(dot);
  setTimeout(() => {
    dot.style.opacity = "0";
    setTimeout(() => dot.remove(), 600);
  }, 800);
}
