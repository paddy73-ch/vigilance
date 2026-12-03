document.addEventListener("alpine:init", () => {
  Alpine.data("routerCard", () => ({
    r: null, busy: false,
    get s() { return this.r && this.r.state; },
    async init() { try { this.r = await V.api("/api/router"); } catch (e) { this.r = null; } },
    title() {
      const s = this.s;
      if (!s || !s.supported) return this.r && this.r.config.host ? this.r.config.host : "";
      return s.model + ", Firmware " + (s.firmware_raw || s.firmware || "?");
    },
    svcName(x) {
      if (x.process === "-" && x.port === this.s.wireguard.port) return "WireGuard-Server";
      if (x.process === "charon") return "IPsec-VPN (charon, z. B. Instant Guard)";
      return x.process;
    },
    openNote() {
      const s = this.s;
      return (s.firewall.enabled ? "Weiterleitungen des Routers und Dienste des Routers, die seine Firewall von aussen zulässt."
        : "Die Firewall des Routers ist aus: Weiterleitungen und alle Dienste des Routers auf allen oder der öffentlichen Adresse.")
        + " Hinter einer Weiterleitung entscheidet die Firewall des Ziels, was ankommt.";
    },
    checkedText() { return this.s && this.s.checked_at ? "geprüft " + V.ago(this.s.checked_at) : "noch nicht geprüft"; },
    sshText() {
      const s = this.s;
      const where = { "0": "SSH aus", "1": "SSH aus LAN und Internet", "2": "SSH nur im LAN" }[s.ssh.mode] || "SSH: " + s.ssh.mode;
      return where + (s.ssh.mode !== "0" && s.ssh.password ? ", Passwort erlaubt" : "");
    },
    upnpText() {
      const u = this.s.upnp;
      if (!u.enabled) return "UPnP aus";
      return "UPnP an" + (u.secure ? " (sicherer Modus)" : "") + ", " + V.plural(u.mappings.length, "offene Zuordnung", "offene Zuordnungen");
    },
    async checkNow() {
      this.busy = true;
      try { const res = await V.api("/api/router/check", { method: "POST" }); this.r.state = res.state; this.r.open = res.open; }
      catch (e) { V.toast(e.message, true); }
      this.busy = false;
    },
  }));
});
