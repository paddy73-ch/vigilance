document.addEventListener("alpine:init", () => {
  Alpine.data("hostPage", (id) => ({
    sshText(x) {
      if (x.listening === null) return "Ob SSH lauscht, ist unbekannt (noch kein Scan mit Einsatzprüfung).";
      if (!x.listening) return "Der SSH-Server lauscht nicht (Port 22). Zugang über „pct enter“ auf dem Proxmox-Host.";
      return x.pct
        ? "Der SSH-Server lauscht auf Port 22. Vigilance braucht ihn nicht (Zugang über pct). Wenn du selbst nicht per SSH hineingehst, kannst du ihn abschalten; „pct enter <ID>“ auf dem Proxmox-Host bleibt."
        : "Der SSH-Server lauscht auf Port 22. Vigilance greift per SSH zu; abschalten geht erst, wenn dieser Knoten auf pct umgestellt ist.";
    },
    h: null,
    error: null,
    open: {},
    suggested: null, // true/false once checked
    picked: [],      // "Weitere Updates": packages ticked for "Pakete aktualisieren"
    pickAll(on) { this.picked = on ? this.h.pending_updates.map((u) => u.package) : []; },
    fw: null,        // newest firewall change by Vigilance on this host that is still in force
    fwBusy: false, fwConflict: null,
    async init() {
      await this.load();
      // content renders after the fetch, so the browser cannot jump to a #anchor by itself
      if (location.hash) this.$nextTick(() => { const el = document.getElementById(location.hash.slice(1)); if (el) el.scrollIntoView(); });
    },
    async load() {
      try { this.h = await V.api("/api/hosts/" + id); this.picked = this.picked.filter((p) => this.h.pending_updates.some((u) => u.package === p)); document.title = this.h.name + " – Vigilance"; }
      catch (e) { this.error = e.message; }
      try { this.suggested = (await V.api("/api/actions/available?host_id=" + id)).suggested.length > 0; }
      catch (e) { this.suggested = false; }
      await this.loadFw();
    },
    async loadFw() {
      try {
        const all = (await V.api("/api/firewall/changes")).changes;  // newest first
        this.fw = all.find((c) => c.inventory_id === id && (c.status === "confirmed" || c.status === "pending")) || null;
      } catch (e) { this.fw = null; }
    },
    fwText(c) {
      const rules = ((c.plan || {}).allow || []).map((a) => a.proto + "/" + a.port + " nur aus " + (a.sources || []).join(", ")).join("; ");
      const state = c.status === "pending" ? "in Probezeit, noch nicht bestätigt" : "aktiv";
      return "#" + c.id + " vom " + V.date(c.created_at) + " (" + state + "): " + rules + ".";
    },
    async fwRevert(force = false) {
      const c = this.fw;
      if (!c) return;
      this.fwBusy = true;
      try {
        await V.api("/api/firewall/changes/" + c.id + "/revert" + (force ? "?force=true" : ""), { method: "POST" });
        V.toast("#" + c.id + " zurückgenommen.");
        this.fwConflict = null;
      } catch (e) {
        if (e.status === 409 && e.data && e.data.detail && e.data.detail.conflicts) this.fwConflict = e.data.detail.conflicts;
        else if (!e.cancelled) V.toast("Nicht zurückgenommen: " + e.message, true);
      }
      this.fwBusy = false;
      await this.loadFw();
    },
    async fwConfirm() {
      if (!this.fw) return;
      try { await V.api("/api/firewall/changes/" + this.fw.id + "/confirm", { method: "POST" }); V.toast("Behalten."); }
      catch (e) { if (!e.cancelled) V.toast(e.message, true); }
      await this.loadFw();
    },
    async setBuild(needed) {
      try {
        const r = await V.api("/api/hosts/" + id + "/build-tools", { method: "PUT", headers: { "Content-Type": "application/json" },
                                                                    body: JSON.stringify({ needed }) });
        this.h.build_tools = r.build_tools;
        V.toast(needed === false ? "In den Vorschlägen." : (needed ? "Als nötig markiert." : "Frage zurückgesetzt."));
        try { this.suggested = (await V.api("/api/actions/available?host_id=" + id)).suggested.length > 0; } catch (e) { /* bleibt */ }
      } catch (e) {
        if (!e.cancelled) V.toast("Nicht gespeichert: " + e.message, true);
      }
    },
    key(g) { return g.package + "|" + g.installed_version; },
    isOpen(g) { return !!this.open[this.key(g)]; },
    toggle(g) { this.open[this.key(g)] = !this.open[this.key(g)]; },
    folds() {
      const h = this.h;
      const count = (list) => list.reduce((a, g) => a + g.count, 0);
      return [
        { key: "without_fix", list: h.without_fix_list, title: "Offen ohne Fix (" + V.plural(count(h.without_fix_list), "Lücke", "Lücken") + ")", empty: "Keine." },
        { key: "suppressed", list: h.suppressed_list, title: "Ausnahmen (" + count(h.suppressed_list) + ")", empty: "Keine Ausnahmen für diesen Host." },
        { key: "not_affected", list: h.not_affected_list || [], title: "Nicht betroffen (" + count(h.not_affected_list || []) + ")", empty: "Keine. Hier stehen Befunde, die laut Sicherheitsdaten nur andere Systeme als Linux betreffen, und Kernel-Lücken bei Paketen, die nur Kernel-Header enthalten." },
        { key: "fixed", list: h.fixed_list, title: "Behoben in den letzten 30 Tagen (" + count(h.fixed_list) + ")", empty: "In den letzten 30 Tagen wurde nichts behoben." },
      ];
    },
    hint(key, g) {
      if (key === "without_fix") {
        const unimportant = g.advisories.filter((a) => a.urgency === "unimportant").length;
        return unimportant === g.count ? "Debian: unwichtig" : (unimportant ? unimportant + " davon laut Debian unwichtig" : "");
      }
      if (key === "fixed") return "behoben " + V.day(g.advisories[0].resolved_at);
      if (key === "not_affected") return g.advisories[0].not_affected_reason || "";
      const hinted = g.advisories.filter((a) => a.os_hint);
      if (hinted.length) return hinted.length + " laut Meldung nur " + [...new Set(hinted.map((a) => a.os_hint))].join(", ");
      return "";
    },
  }));
});
