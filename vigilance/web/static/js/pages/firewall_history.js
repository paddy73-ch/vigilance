document.addEventListener("alpine:init", () => {
  Alpine.data("firewallHistory", () => ({
    changes: null, open: {}, busy: false, conflict: null,
    async init() { await this.load(); },
    async load() {
      try { this.changes = (await V.api("/api/firewall/changes")).changes; }
      catch (e) { V.toast("Änderungen nicht geladen: " + e.message, true); this.changes = []; }
    },
    summary() {
      if (!this.changes) return "";
      const active = this.changes.filter((c) => c.status === "confirmed").length;
      const pending = this.changes.filter((c) => c.status === "pending").length;
      return V.plural(active, "aktive Änderung", "aktive Änderungen") + (pending ? ", " + pending + " wartet auf Bestätigung" : "");
    },
    statusLabel(c) {
      return { pending: "wartet auf Bestätigung", confirmed: "aktiv (behalten)", reverted: "zurückgenommen", failed: "Fehler" }[c.status] || c.status;
    },
    statusClass(s) { return { pending: "tag-remove", confirmed: "tag-ok", failed: "tag-crit" }[s] || ""; },
    beforeText(c) {
      const o = c.options_before || {};
      const fw = Number(o.enable || 0) ? "Firewall war an (Eingang " + (o.policy_in || "DROP") + ")" : "Firewall war aus";
      return "Vorher: " + fw + ", " + V.plural(c.rules_before, "Regel", "Regeln")
        + (c.nets_changed.length ? "; firewall=1 an " + c.nets_changed.join(", ") + " gesetzt" : "") + ".";
    },
    async confirm(c) {
      try { await V.api("/api/firewall/changes/" + c.id + "/confirm", { method: "POST" }); V.toast("Behalten"); }
      catch (e) { V.toast(e.message, true); }
      await this.load();
    },
    async revert(c, force = false) {
      this.busy = true;
      try {
        await V.api("/api/firewall/changes/" + c.id + "/revert" + (force ? "?force=true" : ""), { method: "POST" });
        V.toast("#" + c.id + " zurückgenommen");
        this.conflict = null;
      } catch (e) {
        if (e.status === 409 && e.data && e.data.detail && e.data.detail.conflicts) {
          this.conflict = { change: c, details: e.data.detail.conflicts };
        } else { V.toast(e.message, true); }
      }
      this.busy = false;
      await this.load();
    },
  }));
});
