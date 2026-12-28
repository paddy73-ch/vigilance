document.addEventListener("alpine:init", () => {
  Alpine.data("dockerPage", () => ({
    data: null, onlyRunning: true, onlyFindings: false, host: "",
    async init() {
      try { this.data = await V.api("/api/docker-images"); }
      catch (e) { V.toast("Docker-Images nicht geladen: " + e.message, true); }
    },
    hosts() { return this.data ? [...new Set(this.data.images.map(i => i.host))] : []; },
    crit(i) { return i.trivy && !i.trivy.error ? (i.trivy.counts.CRITICAL || 0) : 0; },
    high(i) { return i.trivy && !i.trivy.error ? (i.trivy.counts.HIGH || 0) : 0; },
    fix(i) { return i.trivy && i.trivy.fixable ? (i.trivy.fixable.CRITICAL || 0) + (i.trivy.fixable.HIGH || 0) : 0; },
    rows() {
      if (!this.data) return [];
      return this.data.images
        .filter(i => (!this.onlyRunning || i.used) && (!this.host || i.host === this.host) &&
                     (!this.onlyFindings || this.crit(i) + this.high(i) > 0))
        .map((i, n) => Object.assign(i, { key: n + i.host + i.name }))
        .sort((a, b) => (this.crit(b) - this.crit(a)) || (this.high(b) - this.high(a)));
    },
    totals() {
      const r = this.rows();
      return { crit: r.reduce((n, i) => n + this.crit(i), 0), high: r.reduce((n, i) => n + this.high(i), 0),
               fix: r.reduce((n, i) => n + this.fix(i), 0), n: r.length };
    },
    summary() {
      if (!this.data) return "Lädt …";
      if (!this.data.images.length) return "Keine Docker-Images gefunden.";
      const t = this.totals();
      return V.plural(t.n, "Image", "Images") + ": " + t.crit + " kritisch, " + t.high + " hoch, davon " + t.fix + " mit Fix.";
    },
    checkedText() {
      if (!this.data || !this.data.checked.length) return "";
      return this.data.checked.map(c => c.host + ": " + (c.error || c.checked_at.slice(0, 16).replace("T", " ") + " UTC")).join(" · ");
    },
  }));
});
