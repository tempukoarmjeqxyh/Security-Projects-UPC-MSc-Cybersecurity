/* Optional browser timing. Request logging also works when JavaScript is disabled. */
(() => {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const pageId = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  let total = 0;
  let since = document.visibilityState === "visible" ? performance.now() : null;

  function send(event) {
    const visibleMs = Math.round(total + (since === null ? 0 : performance.now() - since));
    const payload = JSON.stringify({
      page_id: pageId, event, path: location.pathname,
      visible: since !== null, visible_ms: visibleMs
    });
    const blob = new Blob([payload], {type: "application/json"});
    if (!navigator.sendBeacon || !navigator.sendBeacon("/_analytics/visit", blob)) {
      fetch("/_analytics/visit", {method: "POST", body: blob, keepalive: true}).catch(() => {});
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      since = performance.now();
      send("visible");
    } else {
      if (since !== null) total += performance.now() - since;
      since = null;
      send("hidden");
    }
  });
  window.addEventListener("pagehide", () => {
    if (since !== null) total += performance.now() - since;
    since = null;
    send("close");
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      since = document.visibilityState === "visible" ? performance.now() : null;
      send("visible");
    }
  });
  setInterval(() => { if (since !== null) send("heartbeat"); }, 15000);
  send("open");
})();
