document.addEventListener("alpine:init", () => {
  const LEVEL_NAME = { acute: "Akut", high: "Hoch", medium: "Mittel", low: "Gering" };
  const EXP = {
    network: "lauscht im Netz", local: "lauscht nur lokal", running: "geladen",
    idle: "nicht geladen", unknown: "unbekannt",
  };

  Alpine.data("threatsPage", () => ({
    data: null, LEVELS: ["acute", "high", "medium", "low"], LEVEL_NAME,
    shown: { acute: true, high: true, medium: true, low: false }, more: {}, MAX_ROWS: 4,
    occ(t) { return this.more[t.key] ? t.occurrences : t.occurrences.slice(0, this.MAX_ROWS); },
    // advisory title, else the name CISA gives it (many Debian entries have only the CVE id as title)
    titleOf(t) {
      if (t.title && t.title !== t.key) return t.title;
      return t.kev && t.kev.name ? t.kev.name : "";
    },
    async init() { await this.load(); },
    async load() {
      try {
        this.data = await V.api("/api/threats" + (this.shown.low ? "?include_low=true" : ""));
      } catch (e) { V.toast("Bedrohungen nicht geladen: " + e.message, true); }
    },
    toggle(l) {
      this.shown[l] = !this.shown[l];
      if (l === "low" && this.shown.low) this.load();
    },
    visible() { return this.data ? this.data.items.filter((t) => this.shown[t.level]) : []; },
    summary() {
      if (!this.data) return "Lädt …";
      const c = this.data.counts;
      return "Offene Lücken nach realem Risiko: " + V.n(c.acute) + " akut, " + V.n(c.high) + " hoch, "
        + V.n(c.medium) + " mittel, " + V.n(c.low) + " gering.";
    },
    emptyTitle() {
      return this.data && (this.data.counts.acute + this.data.counts.high + this.data.counts.medium) === 0
        ? "Keine Lücke mit echtem Angriffsrisiko" : "In den gewählten Stufen ist nichts";
    },
    srcOk(name) { const s = this.data && this.data.sources[name]; return !!s && (s.status === "success" || s.status === "skipped"); },
    srcText(name) {
      const s = this.data && this.data.sources[name];
      const label = name === "kev" ? "CISA KEV" : "EPSS";
      if (!s || !s.status) return label + ": noch nicht geladen";
      if (s.status === "error") return label + ": Fehler beim Laden";
      if (s.status === "running") return label + ": wird geladen";
      return label + ": " + V.plural(s.entries, "Eintrag", "Einträge") + (s.note ? ", " + s.note : "") + ", geladen " + V.ago(s.last_success_at);
    },
    exposureGap() { const e = this.data && this.data.exposure; return !!(e && (e.checked < e.hosts || e.partial.length)); },
    exposureText() {
      const e = this.data && this.data.exposure;
      if (!e) return "";
      return "Einsatz geprüft auf " + e.checked + " von " + V.plural(e.hosts, "Host", "Hosts");
    },
    exposureTitle() {
      const e = this.data && this.data.exposure;
      if (!e) return "";
      const parts = [];
      if (e.partial.length) parts.push("Ohne root, daher unbekannt: " + e.partial.join(", "));
      if (e.checked + e.partial.length < e.hosts) parts.push("Übrige: noch nicht gescannt seit dem Update, kein Debian/Ubuntu oder nur Docker-Images");
      return parts.join(". ");
    },
    kevTitle(t) {
      if (!t.kev) return "";
      return "Von CISA als aktiv ausgenutzt gelistet" + (t.kev.name ? ": " + t.kev.name : "") + (t.kev.due_date ? ". Frist für US-Behörden: " + V.day(t.kev.due_date) : "");
    },
    epssText(t) { return t.epss ? "EPSS " + (t.epss.score * 100).toFixed(t.epss.score < 0.01 ? 2 : 1) + " %" : ""; },
    epssTitle(t) {
      if (!t.epss) return "";
      return "Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen (" + t.epss.cve + "). Höher als bei "
        + Math.round(t.epss.percentile * 100) + " % aller bewerteten CVEs. Stand " + V.day(t.epss.date) + ".";
    },
    expText(o) { return EXP[o.exposure] + (o.ports.length ? ": " + o.ports.join(", ") : ""); },
    expTitle(o) {
      return {
        network: "Ein Prozess, der das Paket geladen hat, lauscht auf einer Adresse, die nicht nur lokal ist.",
        local: "Ein Prozess mit dem Paket lauscht, aber nur auf 127.0.0.1 oder ::1.",
        running: "Ein laufender Prozess hat Dateien des Pakets geladen; er lauscht auf keinem Port.",
        idle: "Kein laufender Prozess hat Dateien des Pakets geladen.",
        unknown: "Nicht geprüft: Scan ohne root, kein dpkg, Docker-Image oder noch kein Scan seit dem Update.",
      }[o.exposure];
    },
    // Next steps derived from the findings themselves (no invented workarounds)
    steps(t) {
      const out = [];
      const fixed = t.occurrences.filter((o) => o.fix);
      if (fixed.length) out.push("Update installieren: behoben in " + [...new Set(fixed.map((o) => o.fixed_version).filter(Boolean))].join(", ") + ".");
      else out.push("Noch kein Update der Distribution; die Lücke bleibt bis dahin offen.");
      const net = t.occurrences.filter((o) => o.exposure === "network");
      if (net.length) out.push("Bis zum Update: Zugriff auf " + [...new Set(net.flatMap((o) => o.ports))].join(", ") + " per Firewall auf vertrauenswürdige Netze beschränken.");
      const idle = t.occurrences.filter((o) => o.exposure === "idle");
      if (idle.length) out.push("Auf " + idle.map((o) => o.host.name).join(", ") + " nutzt kein laufender Prozess das Paket. Wenn es nicht gebraucht wird, entfernen.");
      return out;
    },
  }));
});
