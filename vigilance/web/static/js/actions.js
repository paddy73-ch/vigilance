// Remediation dialog: preview (simulation) -> execute -> follow the runs.
// Open with: window.dispatchEvent(new CustomEvent("open-actions", { detail: { kind, hostIds, title } }))
document.addEventListener("alpine:init", () => {
  const KIND_LABEL = { suggested: "Vorschläge umsetzen", pkg_upgrade: "Pakete aktualisieren", full_upgrade: "Vollständiges Upgrade", kernel_cleanup: "Kernel aufräumen",
    ssh_off: "SSH-Dienst abschalten", ssh_on: "SSH-Dienst einschalten",
    ssh_harden: "SSH-Anmeldung absichern", ssh_unharden: "SSH-Anmeldung wiederherstellen",
    autoupdates_on: "Automatische Sicherheitsupdates einschalten", autoupdates_off: "Automatische Sicherheitsupdates zurücknehmen" };
  const STATUS = { queued: "Wartet", running: "Läuft", ok: "Fertig", failed: "Fehler", skipped: "Übersprungen", interrupted: "Abgebrochen" };

  Alpine.data("actionDialog", () => ({
    visible: false,
    phase: "preview", // preview | running | done
    busyEnd: null,
    excluded: [],
    noSnap: [],
    kind: "suggested",
    hostIds: null,
    packages: null,
    title: "",
    preview: null,
    runs: [],
    batchId: null,
    error: null,
    starting: false,
    confirmHost: false,
    snapshot: true,
    openLog: {},
    timer: null,

    async open(detail) {
      Object.assign(this, { visible: true, phase: "preview", kind: detail.kind, hostIds: detail.hostIds || null, packages: detail.packages || null,
        title: detail.title || "", preview: null, runs: [], batchId: null, error: null, openLog: {}, confirmHost: false,
        snapshot: true, excluded: [] });
      try {
        this.preview = await V.api("/api/actions/preview", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: this.kind, host_ids: this.hostIds, packages: this.packages || undefined }) });
        // hosts Proxmox cannot snapshot get a vzdump backup instead (see runner)
        this.noSnap = this.preview.hosts.filter((h) => h.snapshot_possible === false).map((h) => h.host_id);
        this.excluded = [];
      } catch (e) {
        if (e.cancelled) { this.visible = false; return; }
        this.error = "Vorschau nicht möglich: " + e.message;
      }
    },
    close() {
      if (this.phase === "running") { V.toast("Die Aktion läuft im Hintergrund weiter. Verlauf unter Verwaltung, Aktionen."); }
      clearTimeout(this.timer);
      this.endBusy();
      this.visible = false;
      if (this.phase !== "preview") window.dispatchEvent(new CustomEvent("vigilance-changed"));
    },
    // "Rückgängig" on a finished run: open the preview of the opposite action for that host
    undo(r) {
      if (!r.undo_kind || !r.host_id) return;
      clearTimeout(this.timer);
      this.endBusy();
      window.dispatchEvent(new CustomEvent("vigilance-changed"));
      this.open({ kind: r.undo_kind, hostIds: [r.host_id], title: r.host });
    },
    undoTitle(r) { return "Rückgängig: " + KIND_LABEL[r.undo_kind] + " auf " + r.host + " (mit Vorschau)"; },
    endBusy() { if (this.busyEnd) { this.busyEnd(); this.busyEnd = null; } },
    kindLabel() {
      if (this.kind === "full_upgrade" && this.hasNode()) return "dist-upgrade auf dem Proxmox-Host";
      return KIND_LABEL[this.kind];
    },
    hasGuest() { return !!(this.preview && this.runnable().some((h) => h.type === "lxc" || h.type === "qemu")); },
    hasVM() { return !!(this.preview && this.runnable().some((h) => h.type === "qemu")); },
    hasNode() { return !!(this.preview && this.preview.hosts.some((h) => h.type === "node")); },
    intro() {
      if (this.kind === "ssh_off") return "Stoppt den SSH-Server im Container und schaltet ihn beim Start ab. Vigilance braucht ihn im pct-Modus nicht; du kommst mit „pct enter <ID>“ auf dem Proxmox-Host weiter hinein. Rückgängig mit „Rückgängig“ unter Verwaltung › Aktionen oder „SSH-Dienst einschalten“ auf der Seite des Hosts.";
      if (this.kind === "ssh_harden") return "Erlaubt die SSH-Anmeldung nur noch mit Schlüssel: Passwort, Tastatur-Abfrage und leere Passwörter aus, root mit Passwort aus (root mit Schlüssel bleibt). Vigilance schreibt dafür eine eigene Datei in /etc/ssh/sshd_config.d/ und prüft sie vor dem Neuladen. Wer sich bisher mit Passwort anmeldet, braucht vorher einen Schlüssel. Rückgängig mit „Rückgängig“ unter Verwaltung › Aktionen oder „SSH-Anmeldung wiederherstellen“ auf der Seite des Hosts.";
      if (this.kind === "autoupdates_on") return "Installiert unattended-upgrades und schaltet es ein: Paketlisten und Sicherheitsupdates täglich, nur aus den Sicherheitsquellen der Distribution. Neustarts macht der Host nicht. Rückgängig mit „Rückgängig“ unter Verwaltung › Aktionen.";
      if (this.kind === "autoupdates_off") return "Entfernt die Datei von Vigilance aus /etc/apt/apt.conf.d/; das Paket unattended-upgrades bleibt installiert.";
      if (this.kind === "ssh_unharden") return "Entfernt die Datei von Vigilance aus /etc/ssh/sshd_config.d/; danach gelten wieder die eigenen SSH-Einstellungen des Hosts.";
      if (this.kind === "ssh_on") return "Schaltet die zuvor abgeschalteten SSH-Einheiten wieder ein und prüft, dass Port 22 lauscht.";
      if (this.kind === "kernel_cleanup") return "Entfernt die Kernel-Pakete im Container und was dadurch unbenutzt wird (purge --autoremove). Der Container läuft weiter mit dem Kernel des Proxmox-Hosts.";
      if (this.kind === "pkg_upgrade") return "Aktualisiert nur die gewählten Pakete (apt-get install --only-upgrade), nach apt-get update. Abhängigkeiten, die dafür nötig sind, kommen mit.";
      if (this.kind === "full_upgrade") return "apt-get update und " + (this.hasNode() ? "apt-get dist-upgrade" : "apt-get full-upgrade") + ". Geänderte Konfigurationsdateien bleiben, wie sie sind.";
      return "Nur die Vorschläge von Vigilance: Updates mit Fix in den Paketquellen und Altpakete, deren Risikoprüfung unbedenklich ist.";
    },
    parallelText() {
      const n = (this.preview && this.preview.parallel) || 1;
      return "Bis zu " + n + " Hosts laufen gleichzeitig. Ein Host mit apt-cacher-ng kommt zuerst und allein dran, weil die anderen ihre Pakete darüber laden können.";
    },
    statusLabel(s) { return STATUS[s] || s; },
    statusClass(s) { return { ok: "tag-ok", failed: "tag-crit", running: "tag-upgrade", interrupted: "tag-crit" }[s] || ""; },
    runnable() { return this.preview ? this.preview.hosts.filter((h) => !h.blocked && h.commands.length) : []; },
    // hosts the user unticked in the preview (only offered with more than one host)
    chosen() { return this.runnable().filter((h) => !this.excluded.includes(h.host_id)); },
    snapshotChanged() {},
    noSnapshot(h) { return this.snapshot && h.snapshot_possible === false; },
    backupText(h) {
      const where = this.preview && this.preview.backup_storage ? "auf " + this.preview.backup_storage : "auf den Standardspeicher aus /etc/vzdump.conf";
      return "Kein Snapshot möglich: " + h.snapshot_reason + ". Vigilance legt stattdessen eine Sicherung mit vzdump an (" + where +
        "); das dauert länger, je nach Modus hält Proxmox den Container dabei kurz an.";
    },
    toggleHost(id, on) { this.excluded = on ? this.excluded.filter((x) => x !== id) : [...this.excluded, id]; },
    idle() { return this.preview ? this.preview.hosts.filter((h) => !h.blocked && !h.commands.length) : []; },
    blocked() { return this.preview ? this.preview.hosts.filter((h) => h.blocked) : []; },
    changeText(h) {
      if (h.note) return h.note;
      if (h.simulation_error) return "Simulation fehlgeschlagen";
      const c = h.changes;
      if (!c) return "";
      const parts = [];
      if (c.upgrade.length) parts.push(V.plural(c.upgrade.length, "Update", "Updates"));
      if (c.install.length) parts.push(c.install.length + " neu");
      if (c.remove.length) parts.push(c.remove.length + " entfernt");
      return parts.length ? parts.join(", ") : "apt würde nach den aktuellen Paketlisten nichts ändern";
    },
    async run() {
      this.starting = true;
      try {
        const r = await V.api("/api/actions", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: this.kind, host_ids: this.chosen().map((h) => h.host_id), packages: this.packages || undefined, confirm_host: this.confirmHost,
                                 snapshot: this.snapshot }) });
        this.batchId = r.batch_id;
        this.phase = "running";
        this.busyEnd = V.busyStart();  // busy pointer while the hosts are changed (after 2 s)
        this.poll();
      } catch (e) {
        if (!e.cancelled) this.error = "Nicht gestartet: " + e.message;
      } finally { this.starting = false; }
    },
    async poll() {
      try {
        const r = await V.api("/api/actions?batch_id=" + encodeURIComponent(this.batchId));
        this.runs = r.runs;
        const active = r.runs.some((x) => x.status === "queued" || x.status === "running");
        if (!active) { this.phase = "done"; this.endBusy(); return; }
      } catch (e) { /* keep polling */ }
      this.timer = setTimeout(() => this.poll(), 2500);
    },
    summary() {
      const n = (s) => this.runs.filter((r) => r.status === s).length;
      if (this.phase === "running") return "Läuft: " + n("ok") + " von " + this.runs.filter((r) => r.status !== "skipped").length + " fertig";
      const parts = [V.plural(n("ok"), "Host fertig", "Hosts fertig")];
      if (n("failed")) parts.push(n("failed") + " mit Fehler");
      return parts.join(", ") + ". Ein neuer Scan läuft, die Befunde aktualisieren sich in ein paar Minuten.";
    },
  }));

  Alpine.data("actionsHistory", () => ({
    runs: null, open: {}, busy: false,
    async init() { await this.load(); },
    async load() {
      try {
        const r = await V.api("/api/actions?limit=100");
        this.runs = r.runs;
        this.busy = r.busy;
        if (r.busy) setTimeout(() => this.load(), 4000);
      } catch (e) { V.toast("Verlauf nicht geladen: " + e.message, true); }
    },
    async toggle(run) {
      if (this.open[run.id]) { delete this.open[run.id]; return; }
      this.open[run.id] = { output: null };
      try { this.open[run.id] = await V.api("/api/actions/" + run.id); } catch (e) { delete this.open[run.id]; }
    },
    kindLabel(k) { return KIND_LABEL[k] || k; },
    statusLabel(s) { return STATUS[s] || s; },
    statusClass(s) { return { ok: "tag-ok", failed: "tag-crit", running: "tag-upgrade", interrupted: "tag-crit" }[s] || ""; },
    // undo = the opposite action, through the same dialog (preview, then execute)
    undo(r) { window.dispatchEvent(new CustomEvent("open-actions", { detail: { kind: r.undo_kind, hostIds: [r.host_id], title: r.host } })); },
    undoTitle(r) { return "Führt „" + KIND_LABEL[r.undo_kind] + "“ auf " + r.host + " aus; vorher siehst du, was passiert."; },
    noUndoText(r) {
      if (r.status !== "ok" || !["suggested", "pkg_upgrade", "full_upgrade", "kernel_cleanup"].includes(r.kind)) return "";
      return "Paket-Änderungen lassen sich nicht per Knopf rückgängig machen" + (r.snapshot ? "; zurück über den Snapshot bzw. die Sicherung in Proxmox." : ".");
    },
  }));
});
