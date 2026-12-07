document.addEventListener("alpine:init", () => {
  Alpine.data("vulnDrawer", () => ({
    visible: false,
    leaving: false,
    opener: null,
    leaveTimer: null,
    item: null,
    showForm: false,
    saving: false,
    form: { reason: "", scope: "", until: "" },

    async open(id) {
      clearTimeout(this.leaveTimer);
      if (!this.visible) this.opener = document.activeElement;
      this.leaving = false;
      this.visible = true;
      this.$nextTick(() => { if (this.$refs.closeBtn) this.$refs.closeBtn.focus({ preventScroll: true }); });
      this.item = null;
      this.showForm = false;
      this.form = { reason: "", scope: "", until: "" };
      try {
        this.item = await V.api("/api/vulnerabilities/" + encodeURIComponent(id));
      } catch (e) {
        V.toast("Details nicht geladen: " + e.message, true);
        this.visible = false;
        this.leaving = false;
      }
    },
    // Schliessen auf demselben Weg, auf dem der Drawer kam (nach rechts), dann Fokus zurück zum Auslöser.
    close() {
      if (!this.visible || this.leaving) return;
      const reduced = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
      this.leaving = true;
      this.leaveTimer = setTimeout(() => {
        this.visible = false;
        this.leaving = false;
        const back = this.opener;
        this.opener = null;
        if (back && back.isConnected && typeof back.focus === "function") back.focus({ preventScroll: true });
      }, reduced ? 0 : 220);
    },
    hosts() {
      const seen = new Map();
      (this.item ? this.item.affected : []).forEach((a) => seen.set(a.host_id, { id: a.host_id, name: a.host }));
      return [...seen.values()];
    },
    remedies() {
      const list = this.item ? this.item.affected.filter((a) => a.remedy).map((a) => ({ host_id: a.host_id, host: a.host, ...a.remedy })) : [];
      return V.groupRemedies(list);
    },
    host(url) { try { return new URL(url).host; } catch (e) { return ""; } },
    statusLabel(s) { return { open: "offen", fixed: "behoben", suppressed: "Ausnahme", not_affected: "nicht betroffen" }[s] || s; },
    exceptionForOs() {
      this.form.reason = "Betrifft laut Meldung nur " + this.item.os_hint + ". Die Hosts laufen unter Linux.";
      this.showForm = true;
    },

    async createException() {
      this.saving = true;
      try {
        const body = { cve_id: this.item.id, reason: this.form.reason, inventory_id: this.form.scope ? Number(this.form.scope) : null,
                       expires_at: this.form.until ? this.form.until + "T23:59:59" : null };
        const r = await V.api("/api/exceptions", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
        V.toast("Ausnahme gespeichert. " + V.plural(r.changed_findings, "Befund", "Befunde") + " ausgeblendet.");
        await this.open(this.item.cve_entry_id);
        window.dispatchEvent(new CustomEvent("vigilance-changed"));
      } catch (e) {
        if (!e.cancelled) V.toast("Ausnahme nicht gespeichert: " + e.message, true);
      } finally { this.saving = false; }
    },
  }));
});
