document.addEventListener("alpine:init", () => {
  const RETURN_KEY = "vigilance-return-overview";
  const LEVEL_NAME = { acute: "Akut", high: "Hoch", medium: "Mittel", low: "Gering" };
  const EXP = {
    internet: "aus dem Internet erreichbar", network: "lauscht im Netz", local: "lauscht nur lokal", running: "geladen",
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
    pending: [], now: Date.now(), fromOverview: false,
    rs: { rows: [], preview: null, busy: false, bodies: [] },
    async loadRestrictions() {
      try {
        const d = await V.api("/api/threats/restrictions");
        this.rs.rows = d.rows.map((r) => ({ ...r, checked: false, src: r.sources.join(", ") }));
        this.sshWeak = d.ssh_weak || [];
      } catch (e) { this.rs.rows = []; this.sshWeak = []; }
    },
    sshWeak: [],
    sshWeakIds() { return this.sshWeak.map((x) => x.host.id); },
    sshWeakIssues(x) { return x.issues.map((i) => i.text).join("; "); },
    rsSshHosts() { return [...new Set(this.rs.rows.filter((r) => r.ssh_off && !r.pending).map((r) => r.host.id))]; },
    sshAllText() {
      const n = this.rsSshHosts().length;
      return "Vigilance braucht SSH in " + (n === 1 ? "diesem Container" : "diesen " + n + " Containern") +
        " nicht (Zugang über pct). Im nächsten Schritt siehst du die Vorschau, kannst einzelne Container abwählen und vorher Snapshots anlegen lassen. Wo du selbst per SSH hineingehst, lass den Dienst an.";
    },
    sshAllNames() {
      const seen = new Set();
      return this.rs.rows.filter((r) => r.ssh_off && !r.pending && !seen.has(r.host.id) && seen.add(r.host.id))
        .map((r) => r.host.name).sort().join(", ");
    },
    // "Zulassen": the port stays open on purpose; the note says why
    allowing: null,
    startAllow(r) { this.allowing = { key: r.host.id + r.proto + r.port, row: r, note: "" }; },
    async saveAllow() {
      const a = this.allowing;
      if (!a || !a.note.trim()) { V.toast("Bitte eine Begründung angeben", true); return; }
      await this.putAllow(a.row, a.note.trim());
      this.allowing = null;
    },
    async putAllow(r, note) {
      try {
        await V.api("/api/threats/port-allow", { method: "PUT", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ inventory_id: r.host.id, proto: r.proto, port: r.port, note }) });
        V.toast(note === null ? "Zulassung aufgehoben, der Port wird wieder vorgeschlagen" : "Zugelassen: " + r.host.name + " " + r.proto + "/" + r.port);
        await this.loadRestrictions();
      } catch (e) { V.toast(e.message, true); }
    },
    async refreshAll() {
      await this.load();
      await this.loadPending();
      await this.loadRestrictions();
    },
    rsSummary() {
      const open = this.rs.rows.filter((r) => !r.keep_open);
      return V.plural(open.length, "Port", "Ports") + " ohne Einschränkung, davon " + open.filter((r) => r.internet).length + " aus dem Internet erreichbar";
    },
    rsChosen() { return this.rs.rows.filter((r) => r.checked && !r.keep_open && !r.ssh_off && !r.pending); },
    rsAllChecked() { const c = this.rs.rows.filter((r) => !r.keep_open && !r.ssh_off && !r.pending); return c.length && c.every((r) => r.checked); },
    rsCheckAll(on) { for (const r of this.rs.rows) if (!r.keep_open && !r.ssh_off && !r.pending) r.checked = on; },
    rsBodies() {
      const by = {};
      for (const r of this.rsChosen()) {
        const b = by[r.host.id] || (by[r.host.id] = { host: r.host.name, body: { inventory_id: r.host.id, allow: [] } });
        b.body.allow.push({ proto: r.proto, port: r.port, sources: r.src.split(",").map((x) => x.trim()).filter(Boolean), note: r.why.startsWith("Wird über Zoraxy") ? "nur via Zoraxy" : "" });
      }
      return Object.values(by);
    },
    async rsPreview() {
      this.rs.busy = true;
      this.rs.bodies = this.rsBodies();
      const out = [];
      for (const b of this.rs.bodies) {
        try {
          const p = await V.api("/api/firewall/preview", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b.body) });
          if (p.blocked) { out.push({ host: b.host, error: p.blocked }); b.skip = true; }
          else out.push({ host: b.host, changes: p.changes });
        } catch (e) { out.push({ host: b.host, error: e.message }); b.skip = true; }
      }
      this.rs.preview = out;
      this.rs.busy = false;
    },
    async rsApply() {
      this.rs.busy = true;
      const results = [];
      for (const b of this.rs.bodies.filter((x) => !x.skip)) {
        try {
          const c = await V.api("/api/firewall/apply", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b.body) });
          results.push(b.host + ": " + (c.status === "pending" ? "aktiv, bitte bestätigen" : c.message));
        } catch (e) { results.push(b.host + ": " + e.message); }
      }
      this.rs.preview = null;
      this.rs.busy = false;
      V.toast(results.join(" · "));
      await this.loadPending();
      await this.loadRestrictions();
      // started from the overview and something is in its trial period: back there once it is settled
      if (this.fromOverview && this.pending.length) {
        try { sessionStorage.setItem(RETURN_KEY, "1"); } catch (e) { /* no storage: no return */ }
      }
    },
    fw: { host: null, proto: "", port: "", options: [], sources: [], custom: "", preview: null, busy: false },
    async init() {
      await this.load();
      await this.loadPending();
      const restrictAll = new URLSearchParams(location.search).get("restrict") === "all";
      if (restrictAll) {
        // from the overview button "Ports einschränken": select every proposal and open the check at once
        history.replaceState(null, "", location.pathname + location.hash);
        this.fromOverview = true;
        await this.loadRestrictions();
        this.rsCheckAll(true);
        if (this.rsChosen().length) this.rsPreview();
      } else {
        this.loadRestrictions();
      }
      setInterval(() => { this.now = Date.now(); }, 1000);
      setInterval(() => { if (this.pending.length) this.loadPending(); }, 15000);
    },
    async loadPending() {
      try { this.pending = (await V.api("/api/firewall/changes")).changes.filter((c) => c.status === "pending"); }
      catch (e) { this.pending = []; }
    },
    countdown(c) {
      const s = Math.max(0, Math.round((new Date(c.deadline_at) - this.now) / 1000));
      return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0") + " Minuten";
    },
    canRestrict(o, k) {
      return ["lxc", "qemu"].includes(o.host.type) && k.firewall && ["open", "none", "unknown"].includes(k.firewall.state)
        && !this.pending.some((c) => c.inventory_id === o.host.id);
    },
    openRestrict(o, k) {
      const opts = [];
      const add = (value, label) => { if (value && !opts.some((x) => x.value === value)) opts.push({ value, label }); };
      // On the Zoraxy host itself Zoraxy reaches the port over loopback, not through the firewall:
      // "only Zoraxy" would just lock out direct access by IP, so it is not offered there.
      const self = !!this.data.zoraxy_ip && o.host_ip === this.data.zoraxy_ip;
      const viaZoraxy = !self && (k.internet || []).some((e) => e.via === "Zoraxy");
      if (this.data.zoraxy_ip && !self) add(this.data.zoraxy_ip, "Zoraxy (" + this.data.zoraxy_ip + ")" + (viaZoraxy ? ", Route vorhanden" : ""));
      if (o.host_ip) add(o.host_ip.split(".").slice(0, 3).join(".") + ".0/24", "LAN (" + o.host_ip.split(".").slice(0, 3).join(".") + ".0/24)");
      for (const src of this.data.fw_sources || []) add(src, src + " (aus bestehenden Regeln)");
      this.fw = { host: o.host, ip: o.host_ip, proto: k.proto, port: String(k.port), options: opts,
        sources: viaZoraxy && this.data.zoraxy_ip ? [this.data.zoraxy_ip] : [], custom: "", preview: null, busy: false,
        note: viaZoraxy ? "nur via Zoraxy" : (self ? "Zoraxy-Host: Zoraxy greift über Loopback zu, eine Regel „nur Zoraxy“ würde nur den Direktzugriff per IP sperren." : ""), viaInternet: (k.internet || []).some((e) => e.internet && e.via === "Zoraxy") };
    },
    chosenSources() { return [...this.fw.sources, ...(this.fw.custom ? [this.fw.custom] : [])]; },
    body() {
      return { inventory_id: this.fw.host.id, allow: [{ proto: this.fw.proto, port: this.fw.port, sources: this.chosenSources(), note: this.fw.note }] };
    },
    async previewRestrict() {
      this.fw.busy = true;
      try {
        this.fw.preview = await V.api("/api/firewall/preview", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(this.body()) });
      } catch (e) { V.toast(e.message, true); }
      this.fw.busy = false;
    },
    probeText() {
      const p = this.fw.preview;
      if (!p || !p.probe_from) return "";
      const covered = this.chosenSources().some((src) => {
        const [net, len] = src.split("/");
        if (!len) return src === p.probe_from;
        const n = net.split(".").map(Number), a = p.probe_from.split(".").map(Number), bits = Number(len);
        const toInt = (x) => ((x[0] << 24) >>> 0) + (x[1] << 16) + (x[2] << 8) + x[3];
        const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
        return (toInt(n) & mask) === (toInt(a) & mask);
      });
      return covered ? "Danach prüft Vigilance vom Proxmox-Host (" + p.probe_from + "), ob der Port noch antwortet; wenn nicht, nimmt es die Änderung sofort zurück."
        : "Der Proxmox-Host (" + p.probe_from + ") ist nicht unter den Quellen; die Erreichbarkeit kann Vigilance danach nicht selbst prüfen. Prüf sie in den 5 Minuten selbst.";
    },
    async applyRestrict() {
      this.fw.busy = true;
      try {
        const c = await V.api("/api/firewall/apply", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(this.body()) });
        V.toast(c.status === "pending" ? "Regel aktiv, bitte innert 5 Minuten bestätigen" : c.message, c.status !== "pending");
        this.fw.host = null;
        await this.loadPending();
      } catch (e) { V.toast(e.message, true); }
      this.fw.busy = false;
    },
    async confirmChange(c) {
      try { await V.api("/api/firewall/changes/" + c.id + "/confirm", { method: "POST" }); V.toast("Behalten. Gilt ab dem nächsten Scan auch hier."); }
      catch (e) { V.toast(e.message, true); }
      await this.loadPending();
      this.loadRestrictions();
      this.backToOverview();
    },
    async revertChange(c) {
      try { await V.api("/api/firewall/changes/" + c.id + "/revert", { method: "POST" }); V.toast("Zurückgenommen"); }
      catch (e) { V.toast(e.message, true); }
      await this.loadPending();
      this.backToOverview();
    },
    // Came here from the overview button "Ports einschränken": once every change of the trial period is
    // confirmed or taken back, go back to the overview.
    backToOverview() {
      let from = false;
      try { from = sessionStorage.getItem(RETURN_KEY) === "1"; } catch (e) { /* no storage */ }
      if (!from || this.pending.length) return;
      try { sessionStorage.removeItem(RETURN_KEY); } catch (e) { /* ignore */ }
      setTimeout(() => { location.href = "/"; }, 1200);  // let the toast be read
    },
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
    expText(o) {
      if (o.shielded) return "lauscht, Firewall sperrt";
      const net = (o.sockets || []).filter((k) => k.firewall);
      if (o.exposure === "network" && net.length && net.every((k) => ["restricted", "blocked"].includes(k.firewall.state)))
        return "lauscht im Netz, Firewall schränkt ein";
      return EXP[o.exposure];
    },
    expTitle(o) {
      return {
        internet: "Ein Port des Pakets ist über eine Weiterleitung des Routers oder eine Route von Zoraxy aus dem Internet erreichbar.",
        network: "Ein Prozess, der das Paket geladen hat, lauscht auf einer Adresse, die nicht nur lokal ist.",
        local: "Ein Prozess mit dem Paket lauscht, aber nur auf 127.0.0.1 oder ::1.",
        running: "Ein laufender Prozess hat Dateien des Pakets geladen; er lauscht auf keinem Port.",
        idle: "Kein laufender Prozess hat Dateien des Pakets geladen.",
        unknown: "Nicht geprüft: Scan ohne root, kein dpkg, Docker-Image oder noch kein Scan seit dem Update.",
        shielded: "",
      }[o.exposure];
    },
    inetRows() { return this.data ? this.data.internet.entries.filter((e) => e.internet || e.via === "Weiterleitung") : []; },
    lanOnly() { return this.data ? this.data.internet.entries.filter((e) => !e.internet && e.via === "Zoraxy") : []; },
    inetSummary() {
      if (!this.data) return "";
      const i = this.data.internet;
      if (!i.zoraxy_host) return "Zoraxy nicht gefunden";
      return "Zoraxy auf " + i.zoraxy_host + (i.zoraxy_public ? ", vom Router weitergeleitet" : ", laut Weiterleitungen nicht aus dem Internet erreichbar");
    },
    targetText(e) {
      if (e.ports) return " " + e.proto + "/" + (e.ports[0] === e.ports[1] ? e.ports[0] : e.ports[0] + "-" + e.ports[1]);
      return e.origin ? " → " + e.origin : "";
    },
    hostIp(o, k) { return k.scope.kind === "any" && o.host_ip ? " (Host " + o.host_ip + ")" : ""; },
    fwText(k) {
      const f = k.firewall;
      if (!f) return "";
      const by = f.by && f.by.length ? " (" + f.by.join(" + ") + ")" : "";
      if (f.state === "restricted") return "Firewall" + by + ": nur von " + f.allowed.map((a) => a.source).join(", ");
      return {
        open: "Firewall: offen für alle", blocked: "Firewall" + by + ": gesperrt", none: "keine Firewall aktiv",
        unknown: "Firewall: unbekannt",
      }[f.state] || "";
    },
    layerText(name, f) {
      if (!f) return name + ": –";
      const t = { open: "offen für alle", blocked: "gesperrt", none: "keine Einschränkung", unknown: "unbekannt",
        restricted: "nur von " + f.allowed.map((a) => a.source).join(", ") }[f.state];
      return name + ": " + t;
    },
    fwTitle(k) {
      if (!k.firewall) return "Lauscht nur auf der Loopback-Adresse; von aussen nicht erreichbar.";
      const lines = [this.layerText("Proxmox-Firewall", k.pve_firewall), this.layerText("Firewall im Host", k.guest_firewall)];
      for (const f of [k.pve_firewall, k.guest_firewall]) if (f) {
        for (const a of f.allowed) lines.push("Erlaubt: " + a.rule);
        for (const n of f.notes) lines.push(n);
      }
      return [...new Set(lines)].join("\n");
    },
    // Measures already in place: Proxmox firewall rules that limit or block a listening port
    done(t) {
      const out = [];
      for (const o of t.occurrences) {
        for (const k of o.sockets || []) {
          const f = k.firewall;
          if (!f) continue;
          const where = o.host.name + ", " + k.proto + "/" + k.port;
          const by = f.by && f.by.length ? " (" + f.by.join(" + ") + ")" : "";
          if (f.state === "restricted") out.push(where + ": Firewall" + by + " erlaubt nur " + f.allowed.map((a) => a.source + " (" + a.rule + ")").join("; "));
          if (f.state === "blocked") out.push(where + ": Firewall" + by + " sperrt den Zugriff von aussen");
        }
        if (o.sockets && o.sockets.length && o.sockets.every((k) => !k.firewall))
          out.push(o.host.name + ": lauscht nur lokal (" + o.sockets.map((k) => k.proto + "/" + k.port).join(", ") + ")");
      }
      return [...new Set(out)];
    },
    // Next steps derived from the findings themselves (no invented workarounds)
    steps(t) {
      const out = [];
      const fixed = t.occurrences.filter((o) => o.fix);
      if (fixed.length) out.push("Update installieren: behoben in " + [...new Set(fixed.map((o) => o.fixed_version).filter(Boolean))].join(", ") + ".");
      else out.push("Noch kein Update der Distribution; die Lücke bleibt bis dahin offen.");
      const openSocks = [];
      for (const o of t.occurrences) for (const k of o.sockets || []) {
        if (k.firewall && ["open", "none", "unknown"].includes(k.firewall.state)) openSocks.push(o.host.name + " " + k.proto + "/" + k.port);
      }
      if (openSocks.length) out.push("Bis zum Update: " + [...new Set(openSocks)].join(", ") + " per Firewall auf die nötigen Quellen beschränken (z. B. nur Zoraxy), oder den Dienst nur auf der Adresse lauschen lassen, die er braucht.");
      const anyAddr = [];
      for (const o of t.occurrences) for (const k of o.sockets || []) if (k.scope.kind === "any" && k.firewall && k.firewall.state === "restricted") anyAddr.push(o.host.name + " " + k.proto + "/" + k.port);
      const pub = [];
      for (const o of t.occurrences) for (const k of o.sockets || []) for (const e of k.internet || [])
        if (e.internet && e.via === "Zoraxy" && !e.auth) pub.push(e.label);
      if (pub.length) out.push("Aus dem Internet über Zoraxy: " + [...new Set(pub)].join(", ") + ". Wenn nur du darauf zugreifst: in Zoraxy die Regel auf LAN/VPN beschränken (Zugriff dann über WireGuard) oder eine Anmeldung bei Zoraxy davorschalten (Forward Auth).");
      const dock = [];
      for (const o of t.occurrences) for (const k of o.sockets || []) if (k.docker && k.firewall && k.firewall.state !== "restricted" && k.firewall.state !== "blocked") dock.push(o.host.name + " " + k.proto + "/" + k.port);
      if (dock.length) out.push("Von Docker veröffentlicht: " + [...new Set(dock)].join(", ") + ". Eine Firewall im Host (auch ufw) wirkt hier nur über die Kette DOCKER-USER; einfacher ist die Proxmox-Firewall des Gasts.");
      if (anyAddr.length) out.push("Zusätzlich möglich: " + [...new Set(anyAddr)].join(", ") + " lauscht auf allen Adressen; wenn nur ein Proxy zugreift, reicht oft eine Adresse.");
      const idle = t.occurrences.filter((o) => o.exposure === "idle");
      if (idle.length) out.push("Auf " + idle.map((o) => o.host.name).join(", ") + " nutzt kein laufender Prozess das Paket. Wenn es nicht gebraucht wird, entfernen.");
      return out;
    },
  }));
});
