document.addEventListener("alpine:init", () => {
  Alpine.data("scanLog", () => ({
    runs: null, open: {},
    async init() { await this.load(); },
    async load() {
      try { this.runs = (await V.api("/api/scans?limit=100")).filter((r) => r.scan_type !== "cve_sync"); }
      catch (e) { V.toast("Scan-Protokoll nicht geladen: " + e.message, true); this.runs = []; }
    },
    summary() {
      const done = (this.runs || []).filter((r) => r.status === "completed" && r.duration_seconds != null);
      if (!done.length) return "";
      const avg = done.reduce((a, r) => a + r.duration_seconds, 0) / done.length;
      return "Mittlere Dauer " + V.duration(avg) + " über " + V.plural(done.length, "Scan", "Scans");
    },
    typeLabel(t) { return t === "hosts" ? "nur betroffene Hosts" : ""; },
    statusLabel(s) { return { completed: "fertig", failed: "fehlgeschlagen", running: "läuft" }[s] || s; },
    statusClass(s) { return { completed: "tag-ok", failed: "tag-crit" }[s] || ""; },
  }));
});
