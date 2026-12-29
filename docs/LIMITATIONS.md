# Grenzen von Vigilance

Vigilance zeigt, welche bekannten Sicherheitslücken die installierten Pakete betreffen und wie sie sich
beheben lassen. Diese Seite beschreibt, was Vigilance dabei **nicht** sieht oder nur ungenau beurteilen
kann. Ein leerer Bereich in Vigilance heisst deshalb nicht „sicher“, sondern „keine bekannte Lücke in den
geprüften Daten“.

## Was gescannt wird

- **LXC-Container** auf dem Proxmox-Host, als root: über den Proxmox-Host mit `sudo pct exec`
  (Standard) oder direkt per SSH, einstellbar pro Node. Mit `pct` braucht es in den Containern weder
  Schlüssel noch sshd noch IP; dafür darf `vigilance-scan` auf dem Host `pct exec` als root ausführen, also
  in jedem Container des Nodes alles. Das ist so viel, wie der Schlüssel in jedem Container bei SSH ohnehin
  erlaubt. In einem privilegierten Container ist root dort aber nah an root auf dem Host. Gestoppte
  Container werden nicht gescannt, ihre Angaben stammen vom letzten erfolgreichen Scan.
- **Der Proxmox-Host selbst**, wenn `scan_host: true` gesetzt ist, als Benutzer `vigilance-scan` ohne
  Root-Rechte.
- **VMs** (QEMU) nur, wenn sie für den Scan aktiviert sind: per Rechtsklick (oder ⋯) in der Hostliste
  oder in `config.yaml` unter `vms:` beim Node; die Wahl in der Oberfläche gilt vor `config.yaml`. Sie
  werden wie Container gescannt und behandelt: per SSH als root mit dem Schlüssel von Vigilance, nur mit
  apt (Debian, Ubuntu). Die IP kommt aus der Aktivierung, aus `config.yaml` oder vom QEMU Guest Agent;
  dafür braucht der Proxmox-Token das Recht `VM.GuestAgent.Audit`. Nicht aktivierte VMs stehen in der
  Hostliste unter „Läuft, nicht gescannt“ bzw. „Gestoppt“; in der Übersicht zählen sie nicht mit.
- **Nicht gescannt werden** Windows-VMs (auch wenn eingetragen) und Home Assistant OS: Beide haben kein
  apt, und Home Assistant OS lässt sich nicht wie ein Debian-System aktualisieren. Windows erkennt
  Vigilance am Betriebssystemtyp der VM. Home Assistant OS hat in Proxmox den allgemeinen Typ „l26“; bei
  laufender VM fragt Vigilance den Guest Agent (Recht `VM.GuestAgent.Audit`), sonst sucht es „haos“ oder
  „Home Assistant OS“ in Name und Beschreibung. Eine HAOS-VM mit anderem Namen, ohne Guest Agent oder
  ohne dieses Recht wird deshalb nicht erkannt; aktivierst du sie, scheitert der Scan an SSH.
- Erfasst werden die Pakete des Paketmanagers (dpkg, apk, rpm). **Nicht erfasst** werden:
  - die Software in Docker-Containern und -Images: Die Host-Seite zeigt Alter, Nutzung und „latest“-Tags der
    Images. Lücken darin findet nur Trivy, und nur wenn `VIGILANCE_TRIVY_ENABLED=true` gesetzt ist (kritisch und hoch,
    nur laufende Images, ausserhalb der Befunde-Listen und der Benachrichtigungen)
  - Sprachpakete ausserhalb des Paketmanagers: pip in virtuellen Umgebungen, npm, Go- und Rust-Programme,
    selbst kompilierte Software unter `/usr/local` oder `/opt`
  - Snap, Flatpak, AppImage
  - Firmware und Microcode, die nicht als Paket installiert sind

## Woher die Sicherheitsdaten kommen

| Pakete | Quelle | Genauigkeit |
|---|---|---|
| Debian- und Ubuntu-Pakete aus den offiziellen Paketquellen | OSV mit dem Debian-/Ubuntu-Release des Hosts (z. B. `Debian:13`) | gut: Debian hat die Version für genau dieses Release bewertet |
| `tailscale`, `crowdsec`, `containerd.io` aus Herstellerquellen | OSV/GitHub über das Go-Modul | gut für Versionen; das Betriebssystem fehlt meist (siehe unten) |
| `tailscale` zusätzlich | Tailscale Security Bulletins (RSS) | mittel: Versionen und Plattformen werden aus dem Text gelesen |
| Proxmox-Builds von Debian-Paketen (apparmor, corosync, ceph, grub …) | Debian-Daten unter gleichem Namen | ungenau: installiert ist der Build von Proxmox, nicht die Debian-Version |
| Proxmox VE selbst (Version von `pve-manager`) | NVD, nach CPE `proxmox:virtual_environment` | mittel: NVD kennt nicht jede Proxmox-Meldung; erscheint nur auf der Host-Seite des Proxmox-Hosts, nicht in den Befunden |
| Übrige Proxmox-Pakete (`proxmox-*`, `libpve-*`), der Proxmox-Kernel, `docker-ce` und weitere Herstellerpakete | keine | **nicht geprüft**; das Host-Detail listet sie unter „Pakete aus fremden Paketquellen“ |

`docker-ce` ist bewusst keinem Go-Modul zugeordnet: Unter `github.com/docker/docker` haben die Meldungen
keine Fix-Version (jede Version gälte als betroffen), und die Versionen von Docker 29 lassen sich nicht
verlässlich auf `github.com/moby/moby/v2` abbilden.

NVD, der Debian Security Tracker und Ubuntu sind standardmässig ausgeschaltet. OSV enthält die Debian-
und Ubuntu-Daten bereits; NVD kennt keine Paketversionen der Distributionen und würde nach Namen raten.

Unter Verwaltung, Quellen lässt sich jede Quelle ein- und ausschalten; die Wahl dort gilt vor
`config.yaml`. Ausschalten blendet die Befunde der Quelle sofort aus (sie zählen nirgends mehr mit),
löscht sie aber nicht. Einschalten holt sie mit ihrem früheren Status zurück und gleicht die Quelle neu
ab. Ohne OSV fehlen fast alle Befunde zu Debian-Paketen. Eine Lücke, die mehrere Quellen melden, bleibt
sichtbar, solange eine davon eingeschaltet ist.

## Ob eine Lücke im Einzelfall zutrifft

- **Konfiguration und Nutzung:** Die Befunde beruhen darauf, dass eine betroffene Version installiert
  ist. Die Seite Bedrohung zeigt zusätzlich, ob ein laufender Prozess das Paket geladen hat und ob er auf
  einem Port lauscht. Ob die betroffene Funktion genutzt wird oder eine Firewall den Port sperrt, sieht
  Vigilance nicht. Beispiel: Ein Tailscale-Bulletin zu Serve, SSH oder Funnel wird gemeldet, auch wenn diese
  Funktion auf dem Host nicht aktiv ist.
- **Betriebssystem:** Alle gescannten Hosts laufen unter Linux. Meldungen, die laut Daten nur andere
  Systeme betreffen, stehen unter „Nicht betroffen“. Das klappt nur, wenn die Daten das Betriebssystem
  strukturiert angeben (Go-Datenbank, Feld `goos`, bei Tailscale die Zeile „Affected platforms“). Steht es
  nur im Text, zeigt Vigilance „laut Meldung nur …“ und blendet nichts selbst aus.
- **Kernel-Header:** Debian führt jede Kernel-Lücke beim Quellpaket `linux`. Daraus stammen auch
  `linux-libc-dev` (kommt mit gcc bzw. build-essential), `linux-headers-*` und `linux-kbuild-*`, die keinen
  Kernel enthalten. Sind auf einem Host nur solche Pakete aus `linux` installiert, stehen die Kernel-Lücken
  unter „Nicht betroffen“ („nur Kernel-Header, kein Kernel“). Den Kernel von Proxmox
  (`proxmox-kernel-*`) prüft Vigilance nicht, er steht nicht in den Debian-Daten.
- **Schwere:** Vigilance übernimmt die Bewertung aus den Daten (CVSS, sonst Debian-Dringlichkeit) und
  passt sie nicht an deine Umgebung an. Viele neue Meldungen haben noch keine Bewertung („Ohne Bewertung“).
- **„Debian: unwichtig“** ist die Einschätzung des Debian-Sicherheitsteams, nicht von Vigilance.

## Bedrohung (KEV, EPSS, Einsatz)

- **KEV** listet nur Lücken, bei denen CISA Angriffe belegt hat; fehlt eine Lücke dort, heisst das nicht,
  dass sie nicht angegriffen wird. Der Katalog richtet sich nach US-Behörden und deckt vor allem Produkte
  von Herstellern ab, weniger einzelne Linux-Bibliotheken.
- **EPSS** ist eine Schätzung (Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen), keine
  Gewissheit. Neue CVEs haben oft noch keinen Wert.
- **Im Einsatz** ist eine Momentaufnahme beim Scan: Ein Paket, das gerade kein Prozess geladen hat, kann
  später gestartet werden (Cron, Timer, manuell). Programme in Skriptsprachen zählen über ihren
  Interpreter (z. B. `python3.13`), nicht über die einzelnen Module.
- **Firewall:** Ausgewertet wird nur die Proxmox-Firewall (Regeln von oben nach unten, erste passende
  gilt). IP-Sets, Aliase, Sicherheitsgruppen und unbekannte Makros werden angezeigt, aber nicht aufgelöst;
  Die Firewall im Host liest Vigilance aus nftables (auch iptables-nft und ufw), aber nur einfache Regeln
  (Protokoll, Port, Quelle, Verbindungsstatus, accept/drop/reject); Sprünge in eigene Ketten, benannte
  Sets u. ä. stehen als „nicht ausgewertet“. Reines iptables-legacy und die Firewall im Router werden
  nicht gelesen. Für den Proxmox-Host und den Datacenter-Schalter braucht das Token Sys.Audit.
- **Internet:** Die Portweiterleitungen des Routers trägt man von Hand ein; Vigilance prüft nicht, ob sie
  stimmen. Von Zoraxy werden Routen, Ziele und Zugriffsregeln gelesen, nicht aber virtuelle Verzeichnisse,
  Weiterleitungen auf andere Proxys oder IPv6 ohne Weiterleitung. Ziele mit Docker-Namen (z. B.
  `authelia:9091`) zeigen auf den Zoraxy-Host, ohne Port. Länderlisten schränken ein, schützen aber nicht.
- **Einschränken:** Vigilance schreibt nur Regeln in die Proxmox-Firewall von Gästen, nie in die des Hosts
  oder des Datacenters. Die Prüfung danach läuft vom Proxmox-Host aus und nur für Ports, die der Host
  weiter erreichen darf; eine Regel „nur Zoraxy“ kann Vigilance nicht selbst prüfen. Die Probezeit von
  5 Minuten hängt am Scheduler von Vigilance: Ist Vigilance in dieser Zeit gestoppt, wird nach dem Start
  zurückgenommen.
- **Router:** Nur Asuswrt (nvram, iptables, netstat). Der Zugang per Schlüssel ist ein Admin-Zugang.
  Lücken der Firmware kommen aus NVD; viele ASUS-Meldungen sind dort keinem Modell zugeordnet. Ob ein
  Dienst auf der öffentlichen Adresse wirklich von aussen erreichbar ist, hängt auch von Geräten des
  Providers vor dem Router ab.
- Prozesse in Docker-Containern werden nicht zugeordnet; Befunde aus Docker-Images stehen als „unbekannt“.
- Ohne root (z. B. der Proxmox-Host, gescannt als `vigilance-scan`) sieht der Scan fremde Prozesse nicht;
  diese Hosts stehen als „unbekannt“, ausser die sudo-Regel für `/usr/local/sbin/vigilance-exposure` ist
  eingerichtet (README, „Threat ranking“).
- **Workarounds** zeigt Vigilance nur, wenn eine Meldung einen Abschnitt dafür hat (meist GitHub
  Advisories). Debian-Meldungen haben keinen. Die übrigen Hinweise (Update, Port sperren, unbenutztes Paket
  entfernen) leitet die Seite aus den Befunden ab.

## Tailscale Security Bulletins

- Abgefragt nur, wenn auf einem Host ein Paket `tailscale` installiert ist.
- Fix-Versionen werden mit festen Formulierungen aus dem Text gelesen. Bulletins, bei denen das nicht
  gelingt, erzeugen keinen Befund und werden auf der Seite „Quellen“ genannt.
- Bulletins zum Koordinationsserver, zum Kubernetes-Operator, zu libtailscale, DERP oder
  proxy-to-grafana erzeugen keinen Befund für das Paket `tailscale`.
- Tailscale veröffentlicht nicht jede behobene Lücke als Bulletin (zum Beispiel keine Updates von
  Abhängigkeiten). Diese fehlen.

## Proxmox Security Advisories

- Quelle: der Feed von proxmoxcve.com (Drittseite, nicht Proxmox selbst, ohne CVE-Nummern; die PSA-Nummer ist die ID).
- Abgefragt nur, wenn auf einem Host ein Proxmox-Paket (`pve-*`, `proxmox-*`, `pmg-*`, `qemu-server` ...) installiert ist.
- Bekannt ist nur die Version mit dem Fix, nicht der Beginn des Problems. Vigilance meldet ein Paket nur, wenn seine
  Hauptversion zur Fix-Version passt (`qemu-server 8.x` gegen den Fix `9.2.25` wird nicht gemeldet). Hosts auf einer
  älteren Serie fehlen deshalb.
- Kernel-Meldungen nennen Kernel-Images, keine Pakete der Hosts: gespeichert, aber ohne Befund.
- `pve-manager` prüft zusätzlich die NVD-Abfrage der Proxmox-Seite; beide Quellen können dieselbe Lücke melden.

## Lösungsvorschläge

- **Updates:** Der Scan liest `apt list --upgradable`. In Containern lädt er die Paketlisten vorher mit
  bei jedem Scan mit `apt-get update` neu (nur die Listen, kein Paket wird geändert).
  Schlägt das fehl (z. B. Paketquelle nicht erreichbar), gelten die alten Listen. Auf dem Proxmox-Host
  (Scan-Benutzer ohne root) und in VMs bleiben die Listen, wie sie sind: Ist die Liste dort alt, kann ein
  Fix fehlen, der schon verfügbar wäre. Das Alter der Listen wird angezeigt. Es ist die letzte Änderung
  der Listendateien; hat sich auf dem Server seither nichts geändert, kann das letzte `apt update` jünger
  sein als angezeigt, aber nie älter.
- Bietet die Paketquelle zwar eine neuere Version an, die aber noch unter der Fix-Version liegt, schlägt
  Vigilance kein Update vor („Paketquelle bietet nur eine Version unter dem Fix“).
- **„Fix nicht in den Paketquellen“** heisst: Die konfigurierten Quellen bieten die Fix-Version nicht an
  (z. B. `intel-microcode` auf pve, weil `non-free-firmware` fehlt). Das Ändern der Paketquellen schlägt
  Vigilance nicht selbst vor.
- **Altpakete** sind ältere Versionen neben einer neueren desselben Quellpakets. Das erkennt Vigilance an
  den Versionen, nicht an der Herkunft. Auch ein absichtlich behaltener älterer Kernel ist ein Altpaket;
  dazu erscheint ein Hinweis.

## Risikoprüfung vor dem Entfernen

- Simuliert `apt-get -s purge` pro Paket und zeigt, was apt zusätzlich entfernen würde.
- Sucht laufende Prozesse, die eine Bibliothek des Pakets geladen haben. Prozesse in Docker-Containern
  werden dabei ausgelassen (anderer Mount-Namespace). Ohne Root (Proxmox-Host) sind Prozesse anderer
  Benutzer nicht sichtbar; die Oberfläche sagt das.
- Sucht nur unter `/usr/local` und `/opt` nach Programmen, die die Bibliothek verwenden, nur ELF-Dateien,
  höchstens 5000 Dateien pro Verzeichnis. Programme an anderen Orten werden nicht gefunden.
- Das Ergebnis stammt vom letzten Scan. Was sich seither geändert hat, ist nicht berücksichtigt.

## Aktionen (Befehle ausführen)

- Auf laufenden LXC-Containern und eingetragenen VMs mit Debian oder Ubuntu, als root. „Alle“ auf der
  Seite Hosts umfasst beide, nie den Proxmox-Host.
- In einer VM wird ein neuer Kernel erst nach einem Neustart der VM aktiv; Vigilance startet sie nicht neu.
  „Kernel aufräumen“ gibt es nur für Container, eine VM braucht ihren Kernel.
- Der Proxmox-Host nur einzeln (nie zusammen mit „alle Container“), nur mit ausdrücklicher Bestätigung
  und nur, wenn du eine sudo-Regel für `apt-get` angelegt hast. Diese Regel gibt dem Scan-Benutzer
  faktisch Root-Rechte auf dem Host, denn apt-get kann über seine Optionen beliebige Befehle starten.
  Auf dem Host läuft apt losgelöst von der SSH-Verbindung; Vigilance fragt den Fortschritt ab.
  Einen neuen Kernel aktiviert erst ein Neustart von pve, den Vigilance nicht ausführt. Startet
  Vigilance während der Ausführung neu, erscheint die Aktion als „Abgebrochen“, obwohl apt auf dem
  Host weiterlaufen kann; das Ergebnis zeigt dann der nächste Scan.

  Die sudo-Regel legst du auf pve mit `visudo -f /etc/sudoers.d/vigilance-scan` an:

  ```
  Defaults:vigilance-scan env_keep += "DEBIAN_FRONTEND NEEDRESTART_MODE NEEDRESTART_SUSPEND APT_LISTCHANGES_FRONTEND LC_ALL"
  vigilance-scan ALL=(root) NOPASSWD: /usr/bin/apt-get
  ```
- **Gelöschte Container und VMs** verschwinden beim nächsten Scan samt ihren Befunden, auch aus „Behoben
  in 7 Tagen“. Löschst du den letzten Container oder die letzte VM eines Nodes, bleibt der Eintrag stehen:
  Eine leere Liste von Proxmox nimmt Vigilance nicht ernst, weil ein Token ohne Rechte genauso aussieht.
- **Schlüssel selbst eintragen** (Schalter unter Verwaltung › Einstellungen, aus als Standard): Lehnt ein
  laufender Container den Schlüssel von Vigilance ab, ruft Vigilance auf dem Proxmox-Host
  `sudo -n /usr/local/sbin/vigilance-install-key <CT-ID>` auf und scannt danach weiter. Das Skript
  enthält den Schlüssel fest, andere Schlüssel lassen sich damit nicht eintragen; es braucht eine eigene
  sudo-Regel (README). Damit kommt Vigilance als root in jeden laufenden Container des Nodes, auch in
  solche, die du ihm nicht freigegeben hast. Für VMs gibt es das nicht. Neue Container erkennt
  Vigilance erst beim nächsten Scan, nicht schon beim Start des Containers.
- **Snapshot vor Änderungen** (Schalter im Dialog, standardmässig an): nur für Container und VMs, nicht für
  den Proxmox-Host. Vigilance legt ihn an und räumt alte eigene auf, ein Rollback machst du in Proxmox.
  Container mit Mountpoints auf Speicher ohne Snapshots (z. B. NFS, Bind-Mounts) lassen sich nicht
  sichern; dann bleibt der Host unverändert, bis du den Schalter ausschaltest. Ein Snapshot liegt auf
  demselben Speicher wie der Gast und ersetzt kein Backup.
- „Vorschläge umsetzen“ installiert nur Fixes, die in den Paketquellen liegen, und entfernt nur
  Altpakete mit Risikoprüfung „unbedenklich“.
- Geänderte Konfigurationsdateien bleiben, wie sie sind (`--force-confold`). Neue Standardwerte des
  Pakets werden dadurch nicht übernommen.
- Vigilance startet keine Dienste neu und startet keinen Container neu. Bibliotheken, die laufende
  Programme noch geladen haben, bleiben bis zum Neustart des Programms aktiv.
- Die Vorschau simuliert mit den vorhandenen Paketlisten; bei der Ausführung lädt `apt-get update` sie
  neu. Das tatsächliche Ergebnis kann deshalb leicht abweichen.
- In einem Batch laufen bis zu 4 Container gleichzeitig. Ein Container mit apt-cacher-ng kommt zuerst
  und allein dran. Vigilance erkennt den Cache nur am installierten Paket `apt-cacher-ng`; einen
  anderen Proxy oder Cache (zum Beispiel squid) beachtet es dabei nicht.

## Benachrichtigungen

- Gotify-Meldungen gehen an neue Befunde ab der eingestellten Schwere. Den Link in der Meldung gibt es
  nur, wenn `VIGILANCE_PUBLIC_URL` gesetzt ist (Adresse der Oberfläche, wie der Browser sie aufruft).
- Gotify lässt sich unter Verwaltung, Einstellungen einrichten. Einmal dort gespeichert, gelten diese
  Werte vor `VIGILANCE_GOTIFY_*` und `config.yaml`.
- Der App-Token liegt dann unverschlüsselt in der Datenbank, also auch in deren Sicherungen (der Deploy
  legt vor jedem Update einen Dump unter `/tmp` im Container ab). Die Oberfläche und die API zeigen ihn
  nie an. Wer die Datenbank lesen kann, kann über Gotify Nachrichten in deinem Namen senden, mehr nicht.
- Eine Testnachricht an eine andere Adresse als die gespeicherte geht nur mit neu eingegebenem Token;
  der gespeicherte Token wird nicht an fremde Server geschickt.
- Gemeldet werden nur neue Befunde. Wird eine ausgeschaltete Quelle wieder eingeschaltet, kommen ihre
  zurückgeholten Befunde ohne Meldung zurück.

## Zugriff

- Lesen geht ohne Anmeldung, für Änderungen und Aktionen braucht es den API-Token. Wer die Oberfläche
  erreicht, sieht also alle Hosts, Pakete und Lücken. Schütze den Zugang über das Netz, zum Beispiel
  mit Reverse-Proxy und Firewall, und rufe Vigilance über HTTPS auf, damit der Token verschlüsselt
  übertragen wird.

## Kernel im Container

- Ein LXC-Container lädt nie einen eigenen Kernel. Kernel-Pakete darin erkennt Vigilance und bietet
  „Kernel aufräumen“ an (`apt-get purge --autoremove` mit allen Kernel-Paketen samt Resten).
- `apt autoremove` allein entfernt sie nicht vollständig: apt schützt den neuesten und den vorherigen
  Kernel vor dem automatischen Entfernen, und Reste mit Status „rc“ bleiben ohne `--purge` liegen.
- „Vorschläge umsetzen“ räumt Kernel nur mit auf, wenn die Simulation ausschliesslich Kernel-Pakete und
  deren Abhängigkeiten (initramfs-tools, klibc, busybox …) entfernt. Würde mehr wegfallen (zum Beispiel
  das Meta-Paket `wireguard`), ist es ein eigener Schritt mit Vorschau.

## Zeitverzug

- Scan und CVE-Abgleich laufen in den eingestellten Abständen (Verwaltung, Einstellungen). Eine neue
  Meldung erscheint frühestens beim nächsten Abgleich, eine Paketänderung beim nächsten Scan.
- OSV übernimmt Meldungen aus seinen Quellen mit eigener Verzögerung.
