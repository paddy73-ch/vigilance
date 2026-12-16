document.addEventListener("alpine:init", () => {
  // Order and meaning of the host bar (left to right); the bar and the legend both follow it. "fix": an update or removal fixes the worst
  // finding of the package; "nofix": none yet (striped).
  const BAR_KINDS = [
    { key: "clean", cls: "m-OK", label: "keine bekannte Lücke" },
    { key: "maybe", cls: "m-MAYBE", label: "vielleicht entfernbar (Compiler, Frage offen)" },
    { key: "removable", cls: "m-TIDY", label: "entfernbar (alte Kernel-Header, Kernel im Container, Compiler)" },
    { key: "NONE_nofix", cls: "m-NONE nofix", label: "Lücke ohne Bewertung, noch ohne Fix" },
    { key: "NONE_fix", cls: "m-NONE", label: "Lücke ohne Bewertung, behebbar" },
    { key: "LOW_nofix", cls: "m-LOW nofix", label: "niedrige Lücke, noch ohne Fix" },
    { key: "LOW_fix", cls: "m-LOW", label: "niedrige Lücke, behebbar" },
    { key: "MEDIUM_nofix", cls: "m-MEDIUM nofix", label: "mittlere Lücke, noch ohne Fix" },
    { key: "MEDIUM_fix", cls: "m-MEDIUM", label: "mittlere Lücke, behebbar" },
    { key: "HIGH_nofix", cls: "m-HIGH nofix", label: "hohe Lücke, noch ohne Fix" },
    { key: "HIGH_fix", cls: "m-HIGH", label: "hohe Lücke, behebbar" },
    { key: "CRITICAL_nofix", cls: "m-CRITICAL nofix", label: "kritische Lücke, noch ohne Fix" },
    { key: "CRITICAL_fix", cls: "m-CRITICAL", label: "kritische Lücke, behebbar" },
    // at the end, after the severities: Debian rates these unimportant, so they are set apart
    { key: "unimportant", cls: "m-UNIMPORTANT", label: "nur laut Debian unwichtige Lücken" },
  ];

  Alpine.data("overview", () => ({
    data: null,
    suggested: null,     // host ids where "Vorschläge umsetzen" would run something
    nodeSuggested: null, // Proxmox hosts with suggestions: changed alone, with confirmation, so a button of their own
    restrictions: null,  // rows of "Ports ohne Einschränkung" (threat page)
    sshWeak: [],         // hosts whose SSH server accepts a login without a key (threat page)
    recentRuns: [],      // recent action runs and firewall changes: done after the last finished scan?
    recentFw: [],
    error: null,
    busy: false,
    timer: null,
    progress: null,      // running scan: steps and hosts (/api/scans/progress)
    polling: false,

    get k() { return (this.data && this.data.kpis) || {}; },

    async init() {
      await this.load();
      // refresh every minute; every 5 s while a scan is running
      this.timer = setInterval(() => this.load(), 60000);
      window.addEventListener("vigilance-changed", () => this.load());
    },

    async load() {
      try {
        this.data = await V.api("/api/overview");
        this.error = null;
        this.scanCursor(this.scanning());
        if (this.scanning()) { setTimeout(() => this.load(), 5000); this.pollProgress(); }
        else this.progress = null;
      } catch (e) {
        this.error = e.message;
      }
      try { this.suggested = (await V.api("/api/actions/available")).suggested; } catch (e) { this.suggested = []; }
      try {
        const nodes = this.data.hosts.filter((h) => h.type === "node" && (h.upgrade_packages || h.remove_packages));
        const found = await Promise.all(nodes.map(async (h) => (await V.api("/api/actions/available?host_id=" + h.id)).suggested.includes(h.id) ? h.id : null));
        this.nodeSuggested = found.filter((x) => x !== null);
      } catch (e) { this.nodeSuggested = []; }
      try {
        const r = await V.api("/api/threats/restrictions");
        this.restrictions = r.rows;
        this.sshWeak = r.ssh_weak || [];
      } catch (e) { this.restrictions = []; this.sshWeak = []; }
      try { this.recentRuns = await V.api("/api/actions?limit=100"); } catch (e) { this.recentRuns = []; }
      try { this.recentFw = (await V.api("/api/firewall/changes")).changes; } catch (e) { this.recentFw = []; }
    },

    // Something of this kind was done after the newest finished scan started: the counts still show the
    // state before it, so the button waits for the next scan.
    waitsForScan(kinds) {
      const since = this.data && this.data.data_since ? new Date(this.data.data_since).getTime() : 0;
      const after = (iso) => iso && new Date(iso).getTime() > since;
      const runs = Array.isArray(this.recentRuns) ? this.recentRuns : (this.recentRuns.runs || []);
      if (kinds === "firewall") return this.recentFw.some((c) => c.status !== "failed" && after(c.created_at));
      return runs.some((r) => kinds.includes(r.kind) && ["ok", "running", "queued"].includes(r.status) && after(r.created_at));
    },

    // The buttons beside the summary: everything Vigilance can do about what it found. Greyed out when
    // there is nothing to do right now.
    fixActions() {
      if (!this.data) return [];
      const name = (id) => (this.data.hosts.find((h) => h.id === id) || {}).name || "#" + id;
      const list = (ids) => ids.map(name).sort().join(", ");
      const sug = this.suggested || [];
      // the Proxmox host is never part of "all hosts": it is changed alone and only after a confirmation
      const nodeIds = this.nodeSuggested || [];
      const kernels = this.data.kernels || [];
      const rows = this.restrictions || [];
      const ssh = [...new Set(rows.filter((r) => r.ssh_off && !r.pending).map((r) => r.host.id))];
      const ports = rows.filter((r) => !r.keep_open && !r.ssh_off && !r.pending);
      const loading = (x) => x === null;
      const waiting = "erledigt, wartet auf den nächsten Scan" + (this.scanning() ? " (läuft)" : "");
      const wait = (a, kinds) => (a.ready && this.waitsForScan(kinds) ? { ...a, ready: false, note: waiting } : a);
      return [
        wait({ key: "suggested", label: "Vorschläge umsetzen", ready: sug.length > 0,
          note: loading(this.suggested) ? "prüfe …" : (sug.length ? "Updates und Altpakete auf " + V.plural(sug.length, "Host", "Hosts") + ": " + list(sug) : "nichts zu tun"),
          open: { kind: "suggested", hostIds: sug, title: V.plural(sug.length, "Host", "Hosts") } }, ["suggested", "full_upgrade"]),
        ...nodeIds.map((id) => wait({ key: "suggested-node-" + id, label: "Vorschläge für " + name(id) + " umsetzen", ready: true,
          note: "Proxmox-Host: einzeln, mit Simulation und Bestätigung",
          open: { kind: "suggested", hostIds: [id], title: name(id) } }, ["suggested", "full_upgrade"])),
        wait({ key: "kernel", label: "Kernel entfernen", ready: kernels.length > 0,
          note: kernels.length ? "Kernel-Pakete in " + kernels.map((h) => h.name + " (CT " + h.vmid + ")").join(", ") : "nichts zu tun",
          title: kernels.length ? this.kernelText() + " " + this.kernelExtra() : "",
          open: { kind: "kernel_cleanup", hostIds: kernels.map((h) => h.id), title: V.plural(kernels.length, "Container", "Container") } }, ["kernel_cleanup", "suggested"]),
        wait({ key: "ssh", label: "SSH-Dienst abschalten", ready: ssh.length > 0,
          note: loading(this.restrictions) ? "prüfe …" : (ssh.length ? "unnötig in " + V.plural(ssh.length, "Container", "Containern") + ": " + list(ssh) : "nichts zu tun"),
          open: { kind: "ssh_off", hostIds: ssh, title: V.plural(ssh.length, "Container", "Container") } }, ["ssh_off", "ssh_on"]),
        wait({ key: "sshlogin", label: "SSH-Anmeldung absichern", ready: this.sshWeak.length > 0,
          note: loading(this.restrictions) ? "prüfe …" : (this.sshWeak.length ? "Passwort-Anmeldung erlaubt auf " + list(this.sshWeak.map((x) => x.host.id)) : "nichts zu tun"),
          open: { kind: "ssh_harden", hostIds: this.sshWeak.map((x) => x.host.id), title: V.plural(this.sshWeak.length, "Host", "Hosts") } }, ["ssh_harden", "ssh_unharden"]),
        wait({ key: "ports", label: "Ports einschränken", ready: ports.length > 0, href: "/threats?restrict=all",
          note: loading(this.restrictions) ? "prüfe …" : (ports.length ? V.plural(ports.length, "Port", "Ports") + " ohne Einschränkung; öffnet die Prüfung aller Vorschläge auf der Seite Bedrohung" : "nichts zu tun") }, "firewall"),
      ];
    },

    // "Altpaket entfernen" / "Update": to the host (one) or the Hosts page filtered to the affected hosts
    hostLink(p) {
      const ids = p.host_ids || [];
      if (ids.length === 1) return "/hosts/" + ids[0];
      const what = (p.action === "remove" ? "Altpaket " : "Update für ") + (p.display_name || p.package);
      return "/hosts?ids=" + ids.join(",") + "&for=" + encodeURIComponent(what);
    },
    hostLinkTitle(p) {
      const n = (p.host_ids || []).length;
      return n === 1 ? "Zum Host, dort steht der Befehl" : "Zu den " + n + " betroffenen Hosts";
    },
    kernelText() {
      const ks = this.data.kernels;
      const names = ks.map((h) => h.name + " (CT " + h.vmid + ")").join(", ");
      return "Ein Container nutzt immer den Kernel des Proxmox-Hosts; Kernel-Pakete darin werden nie geladen, belegen aber Platz und können Befunde erzeugen. Betroffen: " + names + ".";
    },
    kernelExtra() {
      const ex = this.data.kernels.filter((h) => h.extra.length);
      if (!ex.length) return "";
      const list = ex.map((h) => (h.extra.length > 1 ? "die Pakete " : "das Paket ") + h.extra.join(", ") + " in CT " + h.vmid).join("; ");
      return "Beim Entfernen fällt zusätzlich " + list + " weg. Die Vorschau zeigt alles, bevor etwas läuft.";
    },
    active() { return (this.data ? this.data.hosts : []).filter((h) => h.level !== "stopped"); },
    stopped() { return (this.data ? this.data.hosts : []).filter((h) => h.level === "stopped"); },

    headline() {
      const k = this.k;
      if (!k.patchable) return "Nichts zu tun: Für keinen offenen Befund gibt es ein Update.";
      return V.plural(k.patchable, "offener Befund lässt", "offene Befunde lassen") + " sich jetzt beheben.";
    },
    subline() {
      const k = this.k;
      const parts = [];
      // all hosts, stopped ones included (the counts above include them too), named when stopped
      const all = this.data ? this.data.hosts : [];
      const where = (hs) => {
        const off = hs.filter((h) => h.level === "stopped").map((h) => h.name);
        return V.plural(hs.length, "Host", "Hosts") + (off.length ? " (gestoppt: " + off.join(", ") + ")" : "");
      };
      if (k.patchable_upgrade) parts.push(V.n(k.patchable_upgrade) + " per Update auf " + where(all.filter((h) => h.upgrade_packages)));
      if (k.patchable_remove) parts.push(V.n(k.patchable_remove) + " durch Entfernen alter Paketversionen auf " + where(all.filter((h) => h.remove_packages)));
      let s = parts.length ? parts.join(", ") + "." : "";
      if (k.without_fix) s += (s ? " " : "") + V.n(k.without_fix) + " weitere sind bekannt, für das installierte Release aber noch ohne Fix.";
      return s;
    },
    boardSummary() {
      if (!this.data) return "";
      const a = this.active();
      const need = a.filter((h) => h.level === "critical" || h.level === "warning").length;
      const tidy = a.filter((h) => h.cleanup).length;
      const base = need ? V.plural(need, "Host braucht", "Hosts brauchen") + " Aufmerksamkeit" : "Alle gescannten Hosts sind aktuell";
      return tidy ? base + ", " + V.plural(tidy, "Host", "Hosts") + " zum Aufräumen" : base;
    },
    slotText(h) {
      const reason = V.scanReason(h);
      if (reason) return reason;
      const tidy = this.cleanupText(h);
      if (h.level === "ok") {
        const base = h.without_fix ? "Aktuell, " + V.n(h.without_fix) + " ohne Fix" : "Aktuell";
        return tidy ? base + " · " + tidy : base;
      }
      const parts = [];
      if (h.upgrade_packages) parts.push(V.plural(h.upgrade_packages, "Update", "Updates"));
      if (h.remove_packages) parts.push(V.plural(h.remove_packages, "Altpaket", "Altpakete"));
      return parts.join(", ") + (tidy ? " · " + tidy : "");
    },
    // Fixable findings by severity (or green: nothing to fix); something to tidy up adds a violet
    // fifth at the end, so a host that is fine stays mostly green.
    // The host bar: every installed package once, from harmless (green, left) to critical, then the Debian-unimportant ones (grey, right); see BAR_KINDS / legend.
    barSegments(h) {
      const counts = (h.bar && h.bar.counts) || {};
      return BAR_KINDS.filter((k) => counts[k.key]).map((k) => ({
        key: k.key, cls: k.cls, n: counts[k.key],
        tip: V.plural(counts[k.key], "Paket", "Pakete") + ": " + k.label,
      }));
    },
    barTitle(h) {
      const total = h.bar ? h.bar.total : 0;
      return total ? h.name + ": " + V.plural(total, "Paket", "Pakete") + "\n" + this.barSegments(h).map((s) => s.tip).join("\n") : "";
    },
    legend() {
      const used = new Set(this.active().flatMap((h) => Object.keys((h.bar && h.bar.counts) || {})));
      return BAR_KINDS.filter((k) => used.has(k.key));
    },
    // compilers, old kernel headers, kernels in containers (see the host page)
    cleanupText(h) {
      const c = h.cleanup;
      if (!c) return "";
      const parts = [];
      if (c.old_headers) parts.push(V.plural(c.old_headers, "alter Kernel-Header", "alte Kernel-Header"));
      if (c.kernel) parts.push(V.plural(c.kernel, "Kernel-Paket", "Kernel-Pakete"));
      if (c.build === "ask") parts.push("Compiler: noch nötig?");
      if (c.build === "remove") parts.push("Compiler entfernen");
      return parts.join(", ");
    },

    // every 2 s while a scan runs: which step, which hosts
    async pollProgress() {
      if (this.polling) return;
      this.polling = true;
      try {
        while (true) {
          try { this.progress = await V.api("/api/scans/progress"); } catch (e) { this.progress = null; }
          if (!this.progress || !this.progress.running || !this.scanning()) break;
          await new Promise((r) => setTimeout(r, 2000));
        }
      } finally { this.polling = false; }
    },
    lastScanSeconds() {
      const l = this.data && this.data.last_completed_scan;
      return l ? l.seconds : null;
    },
    scanTitle() {
      const l = this.data && this.data.last_completed_scan;
      if (!l || l.seconds == null) return "Noch kein abgeschlossener Scan";
      return "Dauer des letzten Scans: " + V.duration(l.seconds) + " (gestartet " + V.date(l.started_at) + ")";
    },
    progressSteps() {
      const p = this.progress;
      if (!p || !p.steps) return [];
      return p.steps.map((s) => ({
        key: s.key,
        running: s.seconds == null,
        text: s.label + (s.detail ? " (" + s.detail + ")" : ""),
        time: s.seconds == null ? "läuft seit " + V.duration(V.secondsSince(s.started_at)) : V.duration(s.seconds),
        failed: !!s.failed,
      }));
    },
    progressHosts() {
      const h = this.progress && this.progress.hosts;
      if (!h || !h.total) return "";
      let t = h.done + " von " + h.total + " Hosts gelesen";
      if (h.running && h.running.length && h.done < h.total) t += "; gerade: " + h.running.join(", ");
      return t;
    },
    progressEta() {
      const last = this.lastScanSeconds(), p = this.progress;
      if (!last || !p || !p.started_at) return "";
      const left = last - V.secondsSince(p.started_at);
      return left > 30 ? "Der letzte Scan dauerte " + V.duration(last) + "." : "";
    },

    scanning() { return !!(this.data && this.data.last_scan && this.data.last_scan.status === "running"); },
    // Busy cursor + aria-busy, solange ein Scan läuft
    scanCursor(on) {
      document.body.classList.toggle("is-scanning", !!on);
      const main = document.querySelector("main.page");
      if (main) main.setAttribute("aria-busy", on ? "true" : "false");
    },
    scanDot() {
      const s = this.data && this.data.last_scan;
      if (!s) return "idle";
      if (s.status === "failed" || V.hoursSince(s.completed_at || s.started_at) > 26) return "bad";
      return s.status === "running" ? "idle" : "";
    },
    scanText() {
      const s = this.data && this.data.last_scan;
      if (!s) return "Noch kein Scan";
      if (s.status === "running") return "Scan läuft seit " + V.ago(s.started_at).replace("vor ", "");
      if (s.status === "failed") return "Letzter Scan fehlgeschlagen " + V.ago(s.started_at);
      return "Scan " + V.ago(s.completed_at || s.started_at);
    },
    syncDot(s) {
      if (s.status === "error" || V.hoursSince(s.last_success_at) > 26) return "bad";
      return s.status === "skipped" ? "idle" : "";
    },
    syncText(s) {
      const name = { osv: "OSV", ghsa: "GitHub Advisories", nvd: "NVD", debian: "Debian Tracker", ubuntu: "Ubuntu" }[s.source] || s.source;
      if (s.status === "skipped") return name + ": nicht nötig";
      if (s.status === "running") return name + ": Abgleich läuft";
      if (s.status === "error") return name + ": Fehler beim Abgleich";
      return name + " " + V.ago(s.last_success_at);
    },

    trend() {
      const t = this.data && this.data.trend;
      return t && t.length >= 2 ? V.trendPaths(t, 600, 150) : null;
    },

    async scan() {
      this.busy = true;
      try {
        await V.api("/api/scans/trigger", { method: "POST" });
        const last = this.lastScanSeconds();
        V.toast("Scan gestartet." + (last ? " Der letzte dauerte " + V.duration(last) + "." : ""));
        await this.load();
      } catch (e) {
        if (!e.cancelled) V.toast("Scan nicht gestartet: " + e.message, true);
      } finally { this.busy = false; }
    },
    async sync() {
      this.busy = true;
      try {
        await V.api("/api/cves/sync", { method: "POST" });
        V.toast("Abgleich gestartet. Die Zahlen aktualisieren sich in etwa 30 Sekunden.");
        setTimeout(() => this.load(), 30000);
      } catch (e) {
        if (!e.cancelled) V.toast("Abgleich nicht gestartet: " + e.message, true);
      } finally { this.busy = false; }
    },
  }));
});
