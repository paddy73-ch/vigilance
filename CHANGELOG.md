# Changelog

Alle nennenswerten Änderungen an Vigilance. Die Einträge bis 0.12.0 stammen aus den Pull Requests des
ursprünglichen, privaten Repositorys; dessen Geschichte wurde vor der Veröffentlichung bereinigt.

## Unveröffentlicht

### Geändert
- **Verwaltung:** Der Tab „Einstellungen" steht jetzt an erster Stelle.

### Neu
- **Nach einer Aktion werden nur die betroffenen Hosts neu gelesen:** Wenn Vorschläge umgesetzt wurden (Updates,
  SSH, Auto-Updates usw.), liest Vigilance danach nur die Hosts erneut, auf denen etwas geändert wurde, statt alle.
  Das gilt auch, wenn eine VM in den Scan aufgenommen wird. Router, Trivy und die Proxmox-VE-Prüfung entfallen dabei
  (Letztere läuft, wenn der Proxmox-Host selbst dabei ist). CVE-Abgleich und Zuordnung der Funde laufen wie sonst.
  Im Scan-Protokoll trägt ein solcher Lauf die Marke „nur betroffene Hosts“ und zählt nicht als letzter vollständiger
  Scan in der Übersicht. „Jetzt scannen“ liest weiterhin alle Hosts.
- **Quelle „Proxmox Security Advisories“:** Vigilance liest den Feed von proxmoxcve.com und meldet Pakete wie
  `pve-qemu-kvm`, `qemu-server`, `pmg-api`, `proxmox-backup-server` oder `spiceterm`, die älter sind als die Version mit
  dem Fix. Bisher prüfte Vigilance bei Proxmox nur `pve-manager` (über NVD). Der Feed ist keine offizielle
  Proxmox-Quelle und hat keine CVE-Nummern. Kernel-Meldungen werden gespeichert, erzeugen aber keinen Befund.
  Abgefragt nur, wenn auf einem Host ein Proxmox-Paket installiert ist; abschaltbar auf der Seite „Quellen“.

### Behoben
- **Neue JavaScript- und CSS-Dateien erreichen den Browser nach einem Deploy:** Die Versionsnummer im Dateinamen
  änderte sich nur bei einem Release, deshalb zeigte der Browser nach Updates mit gleicher Version zum Teil alte Dateien
  (zum Beispiel UTC-Zeit statt Ortszeit auf der Docker-Seite). Jetzt hängt ein Hash der Dateien dran.
### Behoben
- **Tabelle auf der Seite „Docker“ und bei den Docker-Images eines Hosts:** Die Tabellen hatten keinen Stil (keine Linien,
  keine Abstände, Spalten klebten aneinander). Sie sehen jetzt aus wie die übrigen Tabellen, mit rechtsbündigen Zahlen.
  Die Zeit der letzten Trivy-Prüfung steht in Ortszeit statt UTC.
### Neu
- **Seite „Docker“:** Alle Docker-Images aller Hosts in einer Liste mit Alter, Nutzung und dem Trivy-Ergebnis
  (kritisch, hoch, davon mit Fix), sortiert nach den schwersten Lücken. Filter für Host, laufende Images und Images mit Lücken.
### Geändert
- **Trivy zeigt den Fortschritt pro Image:** Im Scan-Fortschritt steht jetzt, welches Image gerade geprüft wird
  („docker-all: Image 3 von 13“). Trivy läuft dafür pro Image in einem eigenen Aufruf; fehlt bei einem Image das Ergebnis,
  steht der Grund dort, und die übrigen Images bleiben unberührt.
- **Trivy schreibt ins Log:** Pro Lauf stehen Host, Image, Dauer und Ergebnis oder Fehler im Container-Log, bei einem
  übersprungenen Host der Grund (24-Stunden-Regel).
### Geändert
- **„Jetzt scannen“ prüft auch mit Trivy neu:** Ein manueller Scan überspringt die 24-Stunden-Regel von Trivy nicht mehr.
  Der geplante Scan prüft weiterhin höchstens einmal am Tag.
### Behoben
- **Trivy: grosse Images (Home Assistant, ESPHome) blieben ohne Ergebnis:** Der vollständige JSON-Bericht war zu gross
  und wurde abgeschnitten. Trivy liefert jetzt per Vorlage nur noch die nötigen Felder.
### Neu
- **Trivy zuerst auf einzelnen Hosts probieren:** `VIGILANCE_TRIVY_HOSTS=name1,name2` beschränkt die Trivy-Prüfung
  auf die genannten Hosts (Namen wie in Vigilance). Leer heisst alle Docker-Hosts.
### Neu
- **Trivy-Spalte zeigt „davon mit Fix“:** Neben der Zahl kritischer und hoher Lücken eines Images steht, wie viele
  davon schon eine behobene Version haben (Image aktualisieren genügt).
- **Lücken in Docker-Images mit Trivy (abgeschaltet, mit `VIGILANCE_TRIVY_ENABLED=true` einschalten):** Nach einem
  Scan startet Vigilance auf jedem Host mit laufenden Docker-Containern einmal das Trivy-Image
  (`docker run`, Docker-Socket, nur lesen; fest auf Version 0.69.3 mit Digest, weil im März 2026 Trivy-Versionen und „latest“ kurz manipuliert waren) und prüft die laufenden Images auf kritische und hohe Lücken, höchstens
  alle 24 Stunden oder wenn sich die Images ändern. Die Treffer stehen auf der Host-Seite unter „Docker-Images“
  (Anzahl und eine Auswahl mit Fix-Version). Sie gehören nicht zu den Befunden und lösen keine Meldung aus. Die
  Datenbank von Trivy liegt im Docker-Volume `vigilance-trivy-cache` und wird beim ersten Lauf aus dem Internet geladen.
### Neu
- **Docker-Images auf der Host-Seite:** Hat ein Container oder eine VM Docker, liest der Scan die Images (nur
  lesen) und zeigt sie unter „Docker-Images“: Alter, ob ein laufender Container sie nutzt, und ob sie „latest“
  nutzen. Laufende Images über 180 Tage und ungepinnte stehen als Zähler im Kopf. Auf Sicherheitslücken werden die
  Images nicht geprüft; das bleibt ein eigener Schritt.
### Neu
- **Bekannte Lücken von Proxmox VE selbst:** Nach jedem Scan fragt Vigilance NVD nach dem Produkt
  `proxmox:virtual_environment` und gleicht die Version von `pve-manager` mit den Versionsbereichen ab. Treffer
  stehen auf der Host-Seite des Proxmox-Hosts („Proxmox VE: bekannte Lücken“), mit Schweregrad und Hinweis auf
  CISA KEV. Nicht erfasst bleiben der Proxmox-Kernel und Proxmox Backup Server; NVD kennt nicht jede Meldung.
  Braucht die NVD-Quelle (Verwaltung › Quellen).
### Neu
- **Automatische Sicherheitsupdates prüfen und einschalten:** Der Scan liest pro Container und VM, ob
  `unattended-upgrades` installiert und eingeschaltet ist. Fehlt es, zeigt die Host-Seite „Automatische
  Sicherheitsupdates“ mit dem Knopf „Einschalten“ (mit Snapshot wie sonst, auf dem Proxmox-Host gesperrt). Vigilance
  installiert das Paket und schreibt eine eigene Datei in `/etc/apt/apt.conf.d/`; eingespielt werden nur die
  Sicherheitsquellen. „Rückgängig“ entfernt die Datei wieder.
- **Wochenbericht per Gotify:** Montag 07:00 UTC (08:00 Schweizer Winterzeit) eine kurze Zusammenfassung: offene
  Befunde nach Schweregrad und wie viele davon einen Fix haben, neu und behoben in den letzten 7 Tagen und welche
  Hosts auf einen Neustart warten. Nur wenn Gotify eingeschaltet ist.
- **Sicherungen wegkopieren und prüfen:** `scripts/backup-pull.sh [Ordner]` holt die Datenbanksicherungen aus dem
  Container auf deinen Rechner oder einen NAS-Mount (nur Kopieren, im Container wird nichts gelöscht).
  `scripts/backup-verify.sh` spielt die neueste Sicherung in eine Wegwerf-Datenbank ein, vergleicht die
  Tabellenzahl mit der laufenden Datenbank und räumt wieder auf.
- **Vigilance meldet, wenn es selbst stockt:** Stündlich prüft es, ob der letzte erfolgreiche Scan älter als
  36 Stunden ist oder eine eingeschaltete Quelle seit 3 Tagen fehlschlägt, und schickt dann eine Gotify-Meldung
  (dasselbe Problem höchstens einmal am Tag).
- **Sicherung wird geprüft:** Nach jedem Dump liest `pg_restore --list` das Inhaltsverzeichnis. Ist der Dump
  beschädigt, wird er gelöscht und eine Gotify-Meldung geschickt.
### Neu
- **Tägliche Sicherung der Vigilance-Datenbank:** Um 03:30 UTC (04:30/05:30 Schweizer Zeit) schreibt Vigilance einen
  Dump (`pg_dump -Fc`, bei SQLite eine Kopie) nach `/app/data/backups` und behält die letzten 14. Schlägt es
  fehl, kommt eine Gotify-Meldung. Zurückspielen: `pg_restore -c -d vigilance <Datei>`. Die Dateien liegen auf
  demselben Rechner wie die Datenbank; für eine echte Sicherung den Ordner zusätzlich wegkopieren.
### Neu
- **„Neustart nötig“ auf der Host-Seite:** Der Scan prüft jetzt, ob installierte Updates erst nach einem Neustart
  wirken: Hinweis des Paketsystems (`/var/run/reboot-required`) oder ein neuerer Kernel als der laufende (VMs und
  Proxmox-Host). Auf Containern und VMs nennt die Seite zusätzlich Prozesse, die noch ersetzte Bibliotheken
  nutzen („Dienste neu starten“). Vigilance startet nichts selbst neu. Setzt einen Scan mit root-Rechten voraus.
### Neu
- **Offene Ports zulassen:** Bei „Ports ohne Einschränkung“ gibt es neben jedem Vorschlag „Zulassen …“. Du
  schreibst dazu, warum der Port offen sein soll. Vigilance schlägt ihn dann nicht mehr zum Einschränken vor und
  zeigt die Begründung in der Zeile; „Zulassung aufheben“ bringt den Vorschlag zurück.

### Neu
- **Anmelden mit einem OpenID-Connect-Dienst (z. B. Pocket ID):** Im Dialog von „Bearbeiten“ steht „Mit Pocket ID
  anmelden“. Wer in der erlaubten Gruppe ist, kann danach Änderungen machen, 12 Stunden lang, ohne Token. Aktiv wird es
  erst mit Issuer, Client-ID und -Secret, `VIGILANCE_OIDC_REQUIRED_GROUPS`, `VIGILANCE_PUBLIC_URL` und einem
  geänderten `VIGILANCE_SECRET_KEY`. Der
  API-Token funktioniert weiter und bleibt der Rückweg. Änderungen mit der Sitzung müssen von dieser Seite
  kommen (Schutz vor fremden Seiten). Einrichtung im README.

### Neu
- **Proxmox-Host auf der Übersicht:** Hat pve Vorschläge, steht neben „Vorschläge umsetzen“ ein eigener Knopf
  „Vorschläge für pve umsetzen“. Er öffnet denselben Dialog wie auf der Host-Seite, mit Simulation und
  ausdrücklicher Bestätigung; der Host wird weiterhin nie zusammen mit Containern geändert. Der Hinweis mit
  Link zur Host-Seite entfällt.

### Geändert
- **Übersicht nennt den Proxmox-Host:** „Vorschläge umsetzen“ rechnet den Proxmox-Host bewusst nicht ein
  (er wird nur einzeln und mit Bestätigung geändert). Hat er Vorschläge, steht jetzt am Knopf ein Hinweis mit
  Link zur Host-Seite, statt nur „nichts zu tun“.

### Neu
- **Weitere Updates einzeln aktualisieren:** Updates, zu denen es keinen Befund gibt (auf dem Proxmox-Host vor
  allem `pve-*` und `proxmox-*`), standen bisher nur im Gesamt-Upgrade (dist-upgrade). Die Seite des Hosts
  zeigt sie jetzt unter „Weitere Updates“ mit installierter und verfügbarer Version. Du wählst Pakete aus und
  startest „Pakete aktualisieren“: mit Simulation vorher, auf dem Proxmox-Host mit ausdrücklicher Bestätigung
  und über die sudo-Regel für apt-get, in Containern und VMs mit Snapshot wie sonst.

## 0.37.1 – 2026-12-08

### Geändert
- **Knöpfe in Tabellenzeilen einheitlich:** Unter Verwaltung › Firewall-Änderungen standen „Rückgängig“ und
  „Details“ bei langen Regeln übereinander. Jetzt stehen sie wie unter Verwaltung › Aktionen nebeneinander in
  einer Zeile, „Details“ rechts; ebenso im Aktionsdialog.

## 0.37.0 – 2026-12-08

### Neu
- **Rückgängig für Aktionen**, wie bei den Firewall-Änderungen: Unter Verwaltung › Aktionen und im
  Aktionsdialog nach dem Ausführen steht bei „SSH-Dienst abschalten/einschalten“ und „SSH-Anmeldung
  absichern/wiederherstellen“ ein Knopf „Rückgängig“. Er öffnet die Gegenaktion für denselben Host, mit
  derselben Vorschau wie sonst. Er erscheint nur bei der neuesten erfolgreichen dieser Aktionen eines Hosts;
  eine zurückgenommene trägt „rückgängig gemacht“.
- Updates, Upgrades und „Kernel aufräumen“ bekommen keinen solchen Knopf: ein Downgrade ist kein sicherer
  Weg zurück. Dafür gibt es weiterhin den Snapshot bzw. die Sicherung in Proxmox; die Details sagen das.

## 0.36.2 – 2026-12-08

### Behoben
- **NVD-Abgleich bremste den Scan:** NVD wird nach einem erfolgreichen Abgleich erst nach 24 Stunden wieder
  gefragt (Einstellung `cve_sync.nvd.interval_hours`); die gespeicherten NVD-Einträge werden in der
  Zwischenzeit weiter verwendet. Nach einem Fehler gibt es den nächsten Versuch nach einer Stunde. Der Knopf
  „CVE-Daten abgleichen“ für NVD läuft immer.
- Zeitbudget: Ein Abgleich von nur den Änderungen bricht nach 5 Minuten ab, ein vollständiger Durchlauf nach
  25 Minuten (Wartezeiten bei NVD-Rate-Limits). Der Scan hängt dann nicht mehr daran; der nächste Versuch
  beginnt von vorn.
- Im Scan-Protokoll steht beim NVD-Schritt, ob nur Änderungen oder ein vollständiger Durchlauf geholt wurden;
  das Log zeigt Seite für Seite den Fortschritt.

## 0.36.1 – 2026-12-08

### Behoben
- **Compiler ohne Meta-Paket:** Die Frage „Werden diese Werkzeuge noch gebraucht?“ erschien nur, wenn
  `build-essential`, `gcc`, `g++`, `clang` oder `dkms` installiert war. Versionierte Compiler wie `gcc-14`
  oder `gcc-12`, die ein Setup-Skript als Build-Abhängigkeit ohne das Paket `gcc` installiert (z. B. im
  Vaultwarden-Container), blieben unbemerkt. Der Scan erkennt jetzt auch `gcc-NN`, `g++-NN` und `clang-NN`,
  sofern das zugehörige Meta-Paket nicht schon erfasst ist.

## 0.36.0 – 2026-12-07

### Schneller
- **NVD lädt nur noch Änderungen:** Seit 0.31.2 (3. Dezember) holte jeder Scan die ganze NVD, rund
  170 Seiten zu je 2000 CVEs, und filterte sie danach auf die installierten Pakete. Das machte etwa vier von
  fünf Minuten eines Scans aus, mit Wartezeiten bei NVD-Rate-Limits auch über zehn Minuten. Jetzt fragt der
  Abgleich NVD nur nach CVEs, die seit dem letzten erfolgreichen Abgleich geändert wurden (meist eine Seite).
  Ein vollständiger Durchlauf läuft weiterhin einmal pro Woche und sobald ein Paket auftaucht, nach dem der
  letzte vollständige Durchlauf nicht gefiltert hat. Lehnt NVD das Zeitfenster ab (z. B. weil die Uhr vorgeht),
  folgt ein vollständiger Durchlauf.
- Die CVE-Quellen (OSV, Debian, Ubuntu, GitHub Advisories, Tailscale, NVD) laden gleichzeitig; gespeichert wird
  weiterhin nacheinander.
- Der Proxmox-Host wird zusammen mit den Containern und VMs gelesen, nicht mehr danach.

### Neu
- **Fortschritt des Scans** in der Übersicht: welcher Schritt läuft, wie lange schon, wie viele Hosts gelesen
  sind und welche gerade.
- Tooltip auf „Jetzt scannen“ mit der Dauer des letzten Scans.
- **Verwaltung › Scan-Protokoll:** Start, Dauer, Status und Ergebnis jedes Scans, mit der Dauer der einzelnen
  Schritte. Zusätzlich im Log: `Scan #N finished in … s (hosts … s, osv … s, nvd … s, …)` und die drei
  langsamsten Hosts.

### Behoben
- Scans, die ein Neustart unterbrochen hat, blieben für immer „läuft“. Sie werden beim Start als
  abgebrochen markiert (Migration 011 räumt die alten auf).

### Geändert
- **Rückmeldung und Bewegung nach Apples Design-Prinzipien:** Knöpfe, Chips und Kacheln reagieren beim
  Drücken (leichtes Einsinken), nicht erst nach dem Loslassen. Hover-Effekte gelten nur noch mit Maus und
  bleiben auf dem Handy nicht hängen. Der Detail-Drawer gleitet von rechts herein und dorthin zurück; der
  Fokus springt beim Öffnen auf „Schliessen“ und danach zurück zum Auslöser. Dialoge und Meldungen blenden
  weich ein, Meldungen auch wieder aus; Fehlermeldungen werden Screenreadern sofort vorgelesen.
  Hell/Dunkel wechselt mit weicher Überblendung, wo der Browser das kann. Bei „Bewegung reduzieren“ entfällt
  alles davon.
- **iPhone:** Die untere Navigation und die Meldungen liegen über dem Home-Balken, kein grauer Tipp-Blitz mehr.
- **Schriftgrössen in rem:** Eine grössere Schrift im Browser oder System wirkt jetzt auch in Vigilance.
  Grosse Überschriften etwas enger, kleine Beschriftungen etwas weiter gesetzt.
- **Hoher Kontrast:** Mit „Kontrast erhöhen“ werden Linien und Rahmen kräftiger.

## 0.35.0 – 2026-12-07

### Neu
- **SSH-Anmeldung absichern:** Der Scan liest in Containern und VMs mit `sshd -T`, wie der SSH-Server die
  Anmeldung erlaubt (nur mit root; Schlüssel und Benutzer werden nie gelesen). Als Mangel gilt
  `PasswordAuthentication yes`, `KbdInteractiveAuthentication yes` (mit PAM), `PermitEmptyPasswords yes` und
  `PermitRootLogin yes`. `prohibit-password`/`without-password` (root nur mit Schlüssel, Debian-Standard)
  gilt nicht als Mangel. Gemeldet wird nur, wenn der SSH-Server ausserhalb von Loopback lauscht.
- Neuer Knopf „SSH-Anmeldung absichern“ in der Übersicht, auf der Seite Bedrohung und beim Host. Er schreibt
  `/etc/ssh/sshd_config.d/00-vigilance.conf` (Passwort, Tastatur-Abfrage und leere Passwörter aus;
  `PermitRootLogin yes` wird zu `prohibit-password`), prüft mit `sshd -t`, lädt den SSH-Server neu und
  kontrolliert mit `sshd -T`, dass die Einstellung greift; sonst nimmt er die Datei wieder weg.
  „SSH-Anmeldung wiederherstellen“ entfernt die Datei. Nie auf dem Proxmox-Host.

## 0.34.9 – 2026-12-07

### Behoben
- **„Übersicht nicht geladen: this.busy is not a function“:** Die Übersicht hatte ein Status-Feld `busy`
  und eine gleichnamige Methode für den Scan-Cursor. Nach einem Klick auf „Scan starten“ oder
  „CVE-Daten abgleichen“ war die Methode durch `true`/`false` überschrieben, und das nächste Laden
  brach ab. Die Methode heisst jetzt `scanCursor()`.

## 0.34.8 – 2026-12-07

### Behoben
- **„Vorschläge umsetzen: nichts zu tun“, obwohl ein Sicherheitsupdate bereitstand:** Der Scan las
  `apt list --upgradable` aus den Paketlisten des Containers, ohne sie neu zu laden. War die DSA neuer als
  das letzte `apt update` im Container (ffmpeg 7:7.1.6-0+deb13u1 auf website-editor, libde265
  1.1.3-0+deb13u1 auf vaultwarden), galt der Fix als „nicht in den Paketquellen“: Die Übersicht meldete
  „lässt sich jetzt beheben“, der Knopf plante aber nichts. Der Scan lädt die Paketlisten in Containern jetzt
  bei jedem Scan mit `apt-get update` neu. Proxmox-Host und VMs bleiben unverändert.

## 0.34.7 – 2026-12-04

### Behoben
- **Einschränkung für gestoppte Container immer wieder vorgeschlagen:** „Ports ohne Einschränkung“ beruht auf
  den Firewall-Daten des letzten Scans. Ein gestoppter Container wird nicht gescannt, darum blieb der Vorschlag
  nach dem Setzen stehen und wurde mehrfach angewandt (netalertx: #27, #28, #29 mit denselben Regeln). Ports,
  die eine bestätigte Vigilance-Änderung schon einschränkt, schlägt Vigilance jetzt nicht mehr vor, solange
  seither kein Scan die Firewall gelesen hat. Findet ein späterer Scan den Port trotzdem offen (Regeln von Hand
  entfernt), erscheint der Vorschlag wieder.
- Die Prüfung nach dem Setzen meldet bei gestoppten Gästen „nicht geprüft (Gast läuft nicht)“ statt
  „Prüfung fehlgeschlagen“.

## 0.34.6 – 2026-12-04

### Behoben
- **Router: unvollständige Liste der von aussen erreichbaren Ports:** Das Feld zeigte nur die Dienste des
  Routers selbst (bei dir udp/51821), nicht die Weiterleitungen an Hosts im LAN. Es heisst jetzt „Aus dem
  Internet erreichbar“ und nennt alle: Weiterleitungen mit Ziel und Hostname (z. B. tcp/80 und tcp/443 →
  entry-stack, udp/51822 → wireguard) und die Dienste des Routers (udp/51821 WireGuard-Server), je einmal.

## 0.34.5 – 2026-12-03

### Neu
- **Firewall-Änderung auf der Host-Seite zurücknehmen:** Hat Vigilance die Firewall eines Containers oder einer
  VM geändert, zeigt die Host-Seite die neueste noch gültige Änderung (Ports, erlaubte Quellen, Datum) mit
  „Zurücknehmen“, in der Probezeit auch „Behalten“. Wurde seither von Hand etwas geändert, fragt Vigilance wie auf
  der Seite Firewall-Änderungen nach. Ältere Änderungen bleiben unter Verwaltung › Firewall-Änderungen.

## 0.34.4 – 2026-12-03

### Geändert
- **„Ports einschränken“ aus der Übersicht führt zurück:** Wurden die Einschränkungen gesetzt, springt Vigilance
  zurück in die Übersicht, sobald jede Änderung der Probezeit bestätigt („Behalten“) oder zurückgenommen ist.
  Bricht man die Prüfung ab, bleibt man auf der Seite Bedrohung, um die Auswahl anzupassen.

## 0.34.3 – 2026-12-03

### Geändert
- **Übersicht: Knöpfe warten auf den nächsten Scan:** Nach „Ports einschränken“, „SSH-Dienst abschalten“,
  „Kernel entfernen“ oder „Vorschläge umsetzen“ bleibt der Knopf ausgegraut („erledigt, wartet auf den
  nächsten Scan“), bis ein Scan fertig ist, der nach der Änderung begonnen hat. Vorher zeigen die Zahlen noch
  den alten Stand. Fehlgeschlagene Läufe, bei denen nichts geändert wurde, sperren nichts.

## 0.34.2 – 2026-12-03

### Geändert
- **„Ports einschränken“ auf der Übersicht handelt gleich:** Der Knopf führt nicht mehr nur zur Seite
  Bedrohung, sondern wählt dort alle Vorschläge aus und öffnet sofort die Prüfung („Einschränken auf N
  Hosts“). Dort lässt sich wie bisher abbrechen; einzelne Ports abwählen geht in der Tabelle.

### Behoben
- **vzdump-Sicherung: „Parameter verification failed“:** Proxmox nimmt eine Notiz zur Sicherung nur zusammen
  mit einem Speicher an. Ist in Vigilance kein Speicher eingetragen (Standard aus `/etc/vzdump.conf`), schickt
  Vigilance keine Notiz mehr; dann gilt auch die Notiz aus `vzdump.conf`. Fehlermeldungen von Proxmox nennen
  jetzt den beanstandeten Parameter.

## 0.34.1 – 2026-12-03

### Behoben
- **„Vorschläge umsetzen“ auf der Übersicht ohne gestoppte Container:** Der Knopf zählte nur laufende Hosts,
  obwohl Vigilance gestoppte Container seit 0.34.0 für Updates startet. Jetzt sind sie dabei. „Vorschläge auf
  allen Containern“ auf der Seite Hosts bleibt bei den laufenden.

## 0.34.0 – 2026-12-03

### Neu
- **Updates für gestoppte Container:** „Vorschläge umsetzen“ und „Vollständiges Upgrade“ gehen jetzt auch bei
  gestoppten Containern (Zugang „Über den Proxmox-Host (pct)“). Vigilance startet den Container, spielt die
  Updates ein, scannt ihn, solange er läuft, und fährt ihn danach wieder herunter (sauber, nach 120 s hart).
  Ein Container, der nur ab und zu läuft, bleibt so aktuell. Eine Simulation ist im gestoppten Zustand nicht
  möglich; die Vorschau sagt das. Der Proxmox-Token braucht dafür zusätzlich VM.PowerMgmt. VMs werden nie
  gestartet.

## 0.33.4 – 2026-12-03

### Geändert
- **Host-Balken auf der Übersicht:** Der graue Teil „nur laut Debian unwichtige Lücken“ steht jetzt ganz
  rechts, nach den kritischen Lücken, im Balken und in der Legende.
- **Übersicht: alle Vorschläge rechts in der Kachel:** Neben der Zusammenfassung stehen die Knöpfe
  „Vorschläge umsetzen“, „Kernel entfernen“, „SSH-Dienst abschalten“ und „Ports einschränken“, je mit einer
  Zeile, was sie betreffen. Was gerade nichts zu tun hat, ist ausgegraut („nichts zu tun“). Das eigene Feld
  „Überflüssige Kernel-Pakete“ entfällt; die Vorschau des Knopfs zeigt weiterhin alles.

### Behoben
- **„2 per Update auf 0 Hosts“:** Die Zahl der Befunde zählte gestoppte Hosts mit, die Zahl der Hosts nicht.
  Jetzt zählen beide gleich, und gestoppte Hosts werden genannt („gestoppt: netalertx“).
- **Gestoppte Hosts: falsche Meldung „Der Fix ist nicht in den Paketquellen“:** Die Paketlisten eines
  gestoppten Hosts stammen vom letzten Scan, als er lief. Vigilance wertet sie nicht mehr aus, sondern
  schreibt „Gestoppt: netalertx. Ob der Fix dort in den Paketquellen ist, prüft der nächste Scan, sobald der
  Host läuft.“

## 0.33.3 – 2026-12-03

### Behoben
- **„Snapshot fehlgeschlagen: snapshot feature is not available“ erst beim Ausführen:** Die Vorschau fragt
  Proxmox jetzt für jeden Container und jede VM, ob ein Snapshot möglich ist (nur lesend), und nennt den
  Grund, wenn nicht (z. B. ein Bind-Mount, also ein Verzeichnis des Proxmox-Hosts im Container).

### Neu
- **Sicherung mit vzdump statt Snapshot:** Lässt Proxmox keinen Snapshot zu, legt „Vorher Snapshot anlegen“
  eine Sicherung mit vzdump an. Den Speicher legst du unter Verwaltung › Einstellungen fest (leer = Standard
  aus `/etc/vzdump.conf`); Modus und Kompression kommen immer von dort. Vigilance löscht keine Sicherungen.
  Der Proxmox-Token braucht dafür zusätzlich VM.Backup und Datastore.AllocateSpace.

## 0.33.2 – 2026-12-03

### Behoben
- **„SSH-Dienst auf N Containern abschalten“ tat nichts:** Die Bedrohungs-Seite hatte den Aktions-Dialog
  nicht eingebunden; der Klick blieb ohne Wirkung. Der Hinweis steht jetzt als eigenes, auffälliges Feld
  über „Ports ohne Einschränkung“, mit den Namen der Container.

### Neu
- **Aktions-Dialog: einzelne Hosts abwählen:** Bei mehreren Hosts hat jeder in der Vorschau ein Häkchen;
  ausgeführt wird nur auf den angehakten. Lange Befehle sind zugeklappt („Befehle anzeigen“).

## 0.33.1 – 2026-12-03

### Neu
- **SSH-Dienst auf allen Containern auf einmal abschalten:** Über der Tabelle „Ports ohne Einschränkung“
  steht ein Knopf für alle Container im pct-Modus, in denen SSH lauscht. Er öffnet den bekannten
  Aktions-Dialog (mit Vorschau und optionalen Snapshots) für alle zusammen.

- **Wartezeiger bei längeren Vorgängen:** Dauert etwas, das du angestossen hast, länger als 2 Sekunden
  (Laden einer Seite, Speichern, eine laufende Aktion im Aktions-Dialog), zeigt der Mauszeiger „wird
  bearbeitet“ (Pfeil mit Kreisel). Die Seite bleibt bedienbar; Hintergrund-Aktualisierungen ändern ihn nicht.

### Behoben
- **Bedrohungs-Seite nach „SSH-Dienst abschalten“ veraltet:** Bisher zeigte sie den Port erst, wenn der
  anschliessende Scan aller Hosts den Container erreicht hatte (mehrere Minuten). Jetzt liest Vigilance die
  lauschenden Ports des Containers gleich nach der Aktion neu, und die Seite lädt beim Schliessen des Dialogs
  auch die Tabelle „Ports ohne Einschränkung“ neu.

## 0.33.0 – 2026-12-03

### Geändert
- **NVD nicht mehr gegen Debian-, Ubuntu- und Alpine-Pakete:** NVD kennt nur Upstream-Versionen. Die
  Distributionen spielen Korrekturen ein, ohne die Upstream-Version zu ändern (z. B. curl 8.14.1-2+deb13u7
  enthält Korrekturen, die NVD erst ab 8.19.0 sieht). Für solche Pakete liefert OSV schon die Daten der
  Distribution; NVD-Treffer darauf gelten jetzt als „nicht betroffen“ (Grund wird angezeigt). NVD bleibt für
  die Router-Firmware und Programme ohne Distributionsdaten. Ist OSV ausgeschaltet, gelten die NVD-Treffer
  wieder.
- **Port 22 in Containern im pct-Modus:** Vigilance schlägt dafür keine Firewall-Regel mehr vor („nur LAN
  und VPN“), sondern verweist auf „SSH-Dienst abschalten“ auf der Host-Seite. Wer selbst per SSH hineingeht,
  kann mit „Einschränken…“ weiterhin auf LAN und VPN begrenzen. VMs und Knoten im SSH-Modus wie bisher.

## 0.32.1 – 2026-12-03

### Behoben
- **Vigilance startete während des NVD-Abgleichs neu (Speicher):** Der Abgleich hielt alle Einträge eines
  vollen NVD-Durchlaufs (mehrere hunderttausend) im Speicher und filterte erst danach auf die installierten
  Pakete. Das überschritt das Speicherlimit des Containers (1 GB); der Kernel beendete den Server. Jetzt wird
  jede Seite sofort gefiltert, im Speicher bleiben nur die passenden Einträge.

## 0.32.0 – 2026-12-03

### Neu
- **NVD-API-Schlüssel in der Oberfläche:** Verwaltung › Quellen hat ein Feld für den Schlüssel. Vigilance
  fragt NVD vor dem Speichern einmal damit an und speichert einen abgelehnten Schlüssel nicht. Der Schlüssel
  liegt in der Datenbank, wird nie wieder angezeigt und gilt vor `VIGILANCE_NVD_API_KEY`; „Entfernen“ fällt
  auf den Wert aus der `.env` zurück.

### Behoben
- **NVD „429 Too Many Requests“:** Ohne gültigen API-Schlüssel erlaubt NVD 5 Anfragen pro 30 Sekunden.
  Vigilance holte die Seiten ohne Pause und brach beim ersten 429 ab. Jetzt wartet es zwischen zwei
  Anfragen 6 Sekunden (mit Schlüssel 1 Sekunde), wartet ein 429/403/503 ab (`Retry-After`, sonst 30 s und
  mehr) und fragt dieselbe Seite erneut. Die Firmware-Abfrage für den Router teilt sich dieses Tempo mit dem
  Abgleich. NVD läuft jetzt als letzte Quelle, damit Debian, Ubuntu, KEV und EPSS nicht darauf warten.

## 0.31.1 – 2026-12-03

### Neu
- **Version und Änderungsprotokoll in der Oberfläche:** Unten auf jeder Seite steht die installierte Version;
  der Link führt zur neuen Seite Verwaltung › Änderungsprotokoll, die diese Datei (`CHANGELOG.md`) anzeigt.

## 0.31.0 – 2026-12-03

### Neu
- **SSH-Dienst im Container abschalten:** Auf der Host-Seite zeigt das Feld „SSH im Container“, ob der
  SSH-Server auf Port 22 lauscht. Greift Vigilance über den Proxmox-Host (`pct`) zu, kann man ihn mit
  „SSH-Dienst abschalten“ stilllegen (`systemctl disable --now`, vorher Snapshot) und mit
  „SSH-Dienst einschalten“ wieder zurückholen. Das Paket bleibt installiert. Bei VMs und im SSH-Modus ist
  die Aktion gesperrt, weil Vigilance SSH dort selbst braucht.

### Behoben
- **Ports auf dem Zoraxy-Host selbst:** Leitet Zoraxy auf den eigenen Host weiter (z. B. die Zoraxy-Oberfläche
  auf Port 8000), schlägt Vigilance nicht mehr „nur Zoraxy“ vor. Dieser Verkehr läuft über Loopback bzw. die
  Docker-Bridge und nie über die Proxmox-Firewall; die Regel hätte nur den Direktzugriff per IP gesperrt.
  Solche Ports erscheinen jetzt als „bleibt offen“; im Dialog „Einschränken…“ wird Zoraxy dort nicht angeboten.

### Geändert
- Veraltete Hinweise auf Ansible in den Kommentaren entfernt; Vigilance verteilt seinen Schlüssel nicht
  und braucht im `pct`-Modus keinen.

## 0.30.1 – 2026-12-02

### Behoben
- **Einschränken bei Gästen ohne `firewall=1`:** Proxmox verlangt zum Ändern der Netzwerkkarte eines
  Containers neben `VM.Config.Network` auch `SDN.Use` auf der Bridge (`/sdn/zones/localnetwork/vmbr0`).
  Vigilance prüft das jetzt vorher: Vorschau und Aktivieren sagen, was fehlt, und ändern nichts.
- Beim automatischen Zurücknehmen nach einem Fehler blieb nur „Fehler beim Setzen“ stehen; jetzt
  steht der eigentliche Grund in der Meldung.

## 0.30.0 – 2026-12-02

### Neu
- **Verwaltung → Firewall-Änderungen:** alle Regeln, die Vigilance gesetzt hat, mit Zeit, Host, Ports,
  Quellen, Status, wer, Ergebnis der Prüfung und Zustand vorher; „Rückgängig“ auch nach „Behalten“.
- **Rückgängig mit Konfliktschutz:** Vigilance merkt sich den Zustand direkt nach der Änderung. Wurden
  Firewall-Optionen oder Netzwerkkarte seither von Hand geändert, fragt es nach und entfernt auf Wunsch
  nur seine eigenen Regeln, ohne die Optionen zu überschreiben. Die automatische Rücknahme nach der
  Probezeit entfernt in diesem Fall ebenfalls nur die eigenen Regeln.

## 0.29.0 – 2026-12-02

### Neu
- **Ports ohne Einschränkung:** Abschnitt auf der Bedrohungsseite mit allen offenen Ports von Containern
  und VMs (nicht nur mit Befund) und einem Vorschlag, wer zugreifen darf (Zoraxy, LAN, VPN). Auswählen,
  Quellen anpassen, Vorschau je Host, in einem Durchgang aktivieren; je Host eine Änderung mit Probezeit.

### Geändert
- **NVD** ist standardmässig an, weil Vigilance damit auch die Lücken der Router-Firmware prüft; die
  Quellenseite sagt das. Ist NVD aus, steht das in der Router-Karte statt einer leeren Liste.
- Lehnt NVD den konfigurierten API-Schlüssel ab (Antwort 404), lädt Vigilance ohne Schlüssel weiter und
  zeigt den Hinweis auf der Quellenseite. Vorher lieferte die Quelle so 0 Einträge.

## 0.28.2 – 2026-12-02

### Behoben
- **Router:** Asuswrt lässt die Eingangs-Policy auf ACCEPT und sperrt mit `-A INPUT -j DROP` am Ende.
  Vigilance wertet jetzt die Regeln aus (INPUT, PTCSRVWAN, WGSI) und zeigt nur die Ports als aus dem
  Internet erreichbar, die vor dem DROP erlaubt sind (am RT-AX88U: IPsec 500/4500, WireGuard 51821).
- **Router, UPnP:** Der Schalter in der Oberfläche gilt je WAN (`wan0_upnp_enable`); das globale
  `upnp_enable` kann ein Überbleibsel sein. Massgeblich ist jetzt, ob `miniupnpd` läuft.
- Dienste, die auf IPv4 und IPv6 lauschen, stehen nur einmal in der Liste.

## 0.28.1 – 2026-12-02

### Behoben
- **Einschränken:** Die Prüfung vom Proxmox-Host meldete sich als `ssh_user` (root) statt mit dem
  Scan-Benutzer (`host_user`, vigilance-scan) an und scheiterte; trotzdem stand „erreichbar“ in der Meldung.
  Jetzt wird mit dem Scan-Benutzer geprüft, und die Meldung sagt nur, was tatsächlich geprüft wurde.

## 0.28.0 – 2026-12-01

### Neu
- **Router (Asuswrt):** Vigilance liest nach jedem Scan per SSH Modell, Firmware, Firewall-Status,
  Weiterleitungen, UPnP, SSH-/Web-Zugang und die Dienste des Routers auf der öffentlichen Adresse; dazu
  Lücken der Firmware aus NVD (mit KEV). Anzeige als eigener Eintrag „Router“ auf Hosts und Bedrohung,
  Einstellungen unter Verwaltung → Einstellungen. Nur lesend; der Schlüssel ist aber ein Admin-Zugang.

## 0.27.0 – 2026-12-01

### Neu
- **Port einschränken:** Auf der Bedrohungsseite gibt es bei Ports von Gästen ohne Einschränkung den Knopf
  „Einschränken…“. Vigilance setzt in der Proxmox-Firewall des Gasts Regeln nur für diesen Port (erlaubte
  Quellen, sonst gesperrt), mit Vorschau, Prüfung vom Proxmox-Host und 5 Minuten Probezeit: ohne
  „Behalten“ wird automatisch zurückgenommen. „Rückgängig“ entfernt nur die eigenen Regeln.
- Ist die Firewall des Gasts aus, schaltet Vigilance sie mit Eingang ACCEPT ein; andere Ports ändern sich nicht.

### Datenbank
- Migration `010_firewall_changes`.

### Rechte
- Der Proxmox-Token braucht dafür `VM.Config.Network`.

## 0.26.1 – 2026-12-01

### Behoben
- **Scan hing auf dem Proxmox-Host:** Vigilance las die Ausgabe eines SSH-Befehls erst nach dessen Ende.
  Mehr als etwa 2 MB Ausgabe (auf pve: die nftables-Regeln der Proxmox-Firewall, 5,7 MB) blockierten so
  beide Seiten. Die Ausgabe wird jetzt laufend gelesen.
- Die Einsatzprüfung gibt nftables nur noch je Tabelle aus und lässt die Tabellen der Proxmox-Firewall weg
  (die liest Vigilance über die API). `exposure_check.sh` auf dem Proxmox-Host neu installieren.

## 0.26.0 – 2026-12-01

### Neu
- **Aus dem Internet erreichbar:** Portweiterleitungen des Routers unter Einstellungen von Hand eintragen;
  die Einsatzprüfung liest Routen und Zugriffsregeln von Zoraxy (keine Zugangsdaten). Die Bedrohungsseite
  listet alle Zugänge aus dem Internet mit Ziel, erlaubten Quellen (LAN/VPN, Länder, einzelne Adressen) und
  Anmeldung, markiert die betroffenen Ports und stuft Pakete, die aus dem Internet erreichbar sind, höher ein.

### Hinweis
- `exposure_check.sh` hat sich erneut geändert (Zoraxy); auf dem Proxmox-Host mit sudo-Regel neu installieren.

## 0.25.0 – 2026-12-01

### Neu
- **Firewall im Host:** Die Einsatzprüfung liest jetzt auch `nft -j list ruleset` (nftables, iptables-nft,
  ufw). Die Bedrohungsseite wertet je Port beide Ebenen aus, Proxmox-Firewall und Firewall im Host; die
  strengere zählt, der Tooltip zeigt beide.
- **Docker:** Von Docker veröffentlichte Ports werden markiert, mit dem Hinweis, dass Regeln der
  Eingangs-Kette (auch ufw) dafür nicht greifen, nur `DOCKER-USER`.
- Das Token braucht für die Firewall des Proxmox-Hosts Sys.Audit (README).

### Hinweis
- `exposure_check.sh` hat sich geändert: Auf einem Proxmox-Host mit sudo-Regel
  `/usr/local/sbin/vigilance-exposure` neu installieren (README, „Threat ranking“).

## 0.24.0 – 2026-12-01

### Neu
- **Bedrohung, Ports genauer:** je lauschendem Port die Adresse (alle Adressen, eine IP oder nur lokal,
  mit der IP des Hosts) und der Prozess.
- **Proxmox-Firewall als umgesetzte Massnahme:** Der Scan liest die Firewall-Regeln der Gäste (und, mit
  Sys.Audit, des Hosts und des Datacenters) und zeigt je Port: offen für alle, nur von bestimmten
  Quellen erlaubt (mit Regel und Kommentar), gesperrt oder keine Firewall aktiv. Auf der Seite stehen
  sie unter „Schon umgesetzt“; Ports ohne Einschränkung unter „Was noch geht“. Sind alle Netz-Ports eines
  Pakets gesperrt, gilt es nicht mehr als „lauscht im Netz“.

## 0.23.3 – 2026-12-01

### Geändert
- Hostbalken: ganze Reihenfolge umgedreht, von harmlos links nach kritisch rechts (Grün, Aufräumen,
  unwichtig, ohne Bewertung, niedrig, mittel, hoch, kritisch). Legende in derselben Reihenfolge.

## 0.23.2 – 2026-12-01

### Neu
- **Einsatzprüfung auf dem Proxmox-Host:** Das Prüfskript liegt jetzt als Datei
  `vigilance/discovery/exposure_check.sh` vor. Ist es auf dem Host als `/usr/local/sbin/vigilance-exposure`
  installiert und per sudo (ohne Argumente) erlaubt, nutzt der Scan als `vigilance-scan` diese Kopie mit
  root-Rechten; sonst bleibt der Host „unbekannt“. Anleitung im README.

## 0.23.1 – 2026-12-01

### Geändert
- Hostbalken in der Übersicht: Grün (Pakete ohne bekannte Lücke) steht jetzt links, danach die Lücken
  von kritisch bis niedrig und am rechten Ende das Aufräumen. Die Legende folgt derselben Reihenfolge.

## 0.23.0 – 2026-12-01

### Neu
- **Seite Bedrohung** (`/threats`, im Menü „Bedrohung“): ordnet die offenen Lücken nach realem Risiko in
  vier Stufen (Akut, Hoch, Mittel, Gering), mit Begründung, betroffenen Hosts, ob das Paket dort im
  Einsatz ist, dem Workaround aus der Meldung (falls vorhanden) und den nächsten Schritten.
- **Quellen CISA KEV und FIRST EPSS**: angegriffene Lücken und die Wahrscheinlichkeit einer Ausnutzung;
  unter Quellen schaltbar, standardmässig an. Sie bringen keine Befunde, nur die Einstufung.
- **Einsatzprüfung beim Scan** (nur lesend): welche Pakete laufende Prozesse geladen haben und welche
  davon auf einem Port lauschen (`/proc/*/maps`, `dpkg-query -S`, `ss`). Prozesse in Docker-Containern
  werden übersprungen.
- Lücken, die Debian als unwichtig einstuft, gelten als gering; bei CISA gelistete sinken nur um eine
  Stufe.

### Datenbank
- Migration `009_threat_intel`: Tabellen `kev_entries` und `epss_scores`.

### Dokumentation
- README auf den Stand von 0.20.3 gebracht: Zugang über `pct exec`, Architekturbild, paralleler Scan,
  gelöschte Gäste, Windows/HAOS, Snapshot vor Aktionen, Aufräumen (alte Header, Compiler) samt violettem
  Balkenende, Zeitplan, Hostliste; Schlüssel für parallele Scans korrigiert (`discovery.ssh.parallel_jobs`).

## 0.22.0 – 2026-12-01

### Geändert
- **Hostbalken in der Übersicht zeigen den ganzen Host:** Jedes installierte Paket (Quellpaket oder
  Docker-Image) zählt einmal, nach seiner schwersten offenen Lücke: rot, orange, gelb, blau für kritisch
  bis niedrig, voll wenn ein Update oder Entfernen sie behebt, gestreift wenn es noch keinen Fix gibt;
  grau für Lücken ohne Bewertung und für Pakete mit nur laut Debian unwichtigen Lücken; violett für
  entfernbare Pakete (alte Kernel-Header, Kernel im Container, Compiler nach „Nein“); rosa für Compiler mit
  offener Frage; grün für Pakete ohne bekannte Lücke. Bisher hiess grün „nichts zu beheben“, auch bei
  Hunderten Lücken ohne Fix. Jedes vorhandene Stück ist mindestens 4 px breit, die genauen Zahlen stehen
  im Tooltip, die Farben in einer Legende unter den Karten (nur die vorkommenden). `GET /api/hosts`
  liefert dafür `bar` pro Host.

## 0.21.4 – 2026-11-28

### Neu
- **Gotify nennt den Fix:** Jede Meldung enthält eine Zeile `**ToDo:** ja – Fix vorhanden` bzw.
  `nein – kein Fix verfügbar`; der Titel bekommt bei einem Fix ein „– ToDo“. Im Digest steht pro
  Befund „Fix vorhanden“ oder „kein Fix“.
- **Busy-Zeiger beim Scan:** Läuft ein Scan, zeigt die Übersicht den Fortschritts-Zeiger des Systems
  (`cursor: progress`) und `aria-busy` am Hauptbereich.

## 0.21.3 – 2026-11-28

### Geändert
- `theme_color` im Manifest ist jetzt `#0d1419`: Die Systemleiste (Menü/Home/Zurück) der installierten
  Android-App ist damit dunkel statt weiß.

## 0.21.2 – 2026-11-27

### Entfernt
- Der Vollbild-Knopf in der Leiste ist wieder weg (nur `display: standalone` der installierten App).

## 0.21.1 – 2026-11-27

### Geändert
- Die installierte App startet wieder als `standalone` (eigenes Fenster mit Titelleiste) statt
  `fullscreen`; `display_override` ist entfernt. Vollbild gibt es weiterhin über den Knopf oben rechts
  (Fullscreen API).

## 0.21.0 – 2026-11-27

### Neu
- **Als App installierbar (PWA):** Vigilance lässt sich in Chrome/Edge als eigenständiges Fenster
  installieren und startet dann ohne Browser-Leiste. Dafür gibt es ein Web-App-Manifest
  (`/manifest.webmanifest`), passende Icons (192/512, maskierbares 512) und einen Service Worker
  (`/sw.js`), der die Oberfläche offline verfügbar hält; API-Aufrufe laufen immer über das Netz und
  werden nie zwischengespeichert. Die Statusleiste folgt dem Hell/Dunkel-Modus.
- **Vollbild:** Das Manifest startet die installierte App als `fullscreen` (Fallback `standalone` über
  `display_override`). Zusätzlich schaltet ein neuer Knopf oben rechts (neben Hell/Dunkel) per Fullscreen
  API ins Vollbild und zurück (Esc beendet); ohne Browser-`fullscreenEnabled` wird er ausgeblendet.
- **Titel:** Der Fenster-/Tab-Titel ist auf allen Seiten schlicht `Vigilance` (die Seiten tragen keinen
  eigenen Titel mehr).

## 0.20.3 – 2026-11-26

### Behoben
- Übersicht: Eine Hostkarte mit langem Namen (z. B. `proxmox-datacenter-manager`) wurde breiter als ihre
  Spalte, samt Balken, und „CT 125“ brach um. Jetzt wird der Name mit „…“ gekürzt (voller Name als
  Tooltip), die Kennung bricht nie um.

## 0.20.2 – 2026-11-26

### Geändert
- Hostkarten in der Übersicht: Etwas zum Aufräumen färbt nicht mehr den ganzen Balken violett. Der Balken
  bleibt grün (bzw. in den Schwere-Farben der behebbaren Befunde) und bekommt am Ende ein violettes Fünftel.

## 0.20.1 – 2026-11-26

### Neu
- **Aufräumen in der Übersicht:** Die Hostkarten zeigen, was es neben Lücken aufzuräumen gibt: alte
  Kernel-Header, Kernel-Pakete im Container und Compiler mit offener Frage („Compiler: noch nötig?“) oder
  mit „Nein“ („Compiler entfernen“). Hat ein Host sonst nichts zu beheben, ist sein Balken violett statt
  grün; sonst bleiben die Schwere-Farben und das Aufräumen steht in der Zeile darunter. Oben steht, wie
  viele Hosts etwas zum Aufräumen haben. `GET /api/hosts` liefert dafür `cleanup` pro Host.

## 0.20.0 – 2026-11-26

### Neu
- **Snapshot vor Änderungen:** Im Dialog von „Vorschläge umsetzen“, „Vollständiges Upgrade“ und „Kernel
  aufräumen“ steht der Schalter „Vorher Snapshot anlegen“, standardmässig an. Direkt bevor Vigilance
  einen Container oder eine VM ändert, legt es über die Proxmox-API den Snapshot
  `vigilance-JJJJMMTT-HHMMSS` an und wartet darauf. Klappt das nicht, bleibt der Host unverändert und der
  Lauf zeigt den Grund. Pro Host bleibt der neueste Snapshot von Vigilance; ältere löscht es, eigene
  Snapshots nie. Verlauf und Dialog nennen den Snapshot; zurück geht es in Proxmox mit „Rollback“. Den
  Proxmox-Host selbst kann Proxmox nicht als Snapshot sichern. Braucht das Recht `VM.Snapshot`
  (Migration 008).

## 0.19.0 – 2026-11-26

### Neu
- **Compiler und Build-Werkzeuge:** Der Scan erkennt `build-essential`, `gcc`, `g++`, `clang` und `dkms`
  samt DKMS-Modulen und simuliert das Entfernen. Die Hostseite fragt „Werden diese Werkzeuge noch
  gebraucht?“. Erst bei „Nein“ kommen sie in „Vorschläge umsetzen“, mit `--autoremove`. Würde das Fremdes
  mitnehmen, nur weil es als „automatisch installiert“ markiert ist (auf pve: `sudo`), behält der Befehl
  es mit `name+` und markiert es dabei als manuell installiert. Hängt etwas von den Werkzeugen ab, gibt es
  keinen Vorschlag, mit Grund. Die Antwort gilt pro Host und lässt sich zurücksetzen.
- **Header ohne Kernel:** Header-Pakete von Kernels, die nicht mehr installiert sind (z. B.
  `proxmox-headers-6.2…` nach dem Wechsel auf 7.0), stehen immer in den Vorschlägen.

## 0.18.2 – 2026-11-26

### Behoben
- **Kernel-Lücken auf `linux-libc-dev`:** Debian führt jede Kernel-Lücke beim Quellpaket `linux`, aus dem
  auch `linux-libc-dev` stammt (Header-Dateien zum Kompilieren, kommt mit gcc). Vigilance zeigte deshalb
  auf pve und einigen Containern je über 300 offene, teils kritische Lücken, obwohl dort kein Debian-Kernel
  installiert ist. Sind auf einem Host aus `linux` nur Header- oder Build-Pakete installiert
  (`linux-libc-dev`, `linux-headers-*`, `linux-kbuild-*`), stehen diese Befunde jetzt unter „Nicht
  betroffen“ mit dem Grund „nur Kernel-Header, kein Kernel“. Ist daneben ein Debian-Kernel installiert,
  bleiben sie offen.
- Der Filter „Anderes OS“ und der Abschnitt „Anderes Betriebssystem“ heissen jetzt „Nicht betroffen“, weil
  dort beide Gründe stehen.

## 0.18.1 – 2026-11-26

### Neu
- **Home Assistant OS wird erkannt** und lässt sich wie Windows nicht für den Scan aktivieren: Der
  Menüpunkt ist ausgegraut, ein (i) erklärt den Grund, als System steht „Home Assistant OS“. Erkannt über
  den Guest Agent einer laufenden VM (Recht `VM.GuestAgent.Audit`), sonst über „haos“ oder „Home
  Assistant OS“ in Name oder Beschreibung. Eine VM namens „homeassistant“ gilt nicht als HAOS, weil
  Home Assistant auch auf Debian laufen kann.

## 0.18.0 – 2026-11-26

### Neu
- **Container über den Proxmox-Host abfragen (`pct exec`):** Vigilance meldet sich als `vigilance-scan`
  auf dem Host an und führt Scan, Prüfungen, eigene Checks und Aktionen mit `sudo pct exec <id> -- …`
  aus. In den Containern braucht es dann weder Schlüssel noch sshd noch IP; auch Container mit DHCP ohne
  gemeldete Adresse werden gescannt. Einstellbar pro Node unter Verwaltung › Einstellungen › Proxmox und
  SSH („Zugang zu den Containern“) oder mit `container_access` in `config.yaml`. Standard für neue
  Installationen ist `pct`; bestehende behalten SSH (Migration 007), bis man umschaltet. Die nötige
  sudo-Regel steht im README. Fehlt sie, steht das beim Container. VMs bleiben bei SSH.
- **Hosts werden parallel gescannt:** Bisher kam ein Container nach dem anderen dran. Jetzt liest
  Vigilance bis zu `ssh.parallel_jobs` Container und VMs gleichzeitig und speichert danach der Reihe nach.
  Über `pct` sind es höchstens 8 gleichzeitig pro Node, weil sshd standardmässig 10 Sitzungen pro
  Verbindung erlaubt.

## 0.17.3 – 2026-11-26

### Behoben
- In Proxmox gelöschte Container und VMs (`pct destroy`, `qm destroy`) blieben in Vigilance stehen. Jetzt
  entfernt der nächste Scan sie samt Paketen, Befunden, hostbezogenen Ausnahmen und der Scan-Einstellung
  der VM; der Verlauf der Aktionen bleibt, ohne Verweis auf den Host. Meldet Proxmox gar keine Container
  bzw. VMs, obwohl Vigilance welche kennt, wird nichts entfernt (Token ohne VM.Audit liefert eine leere
  Liste statt eines Fehlers).

## 0.17.2 – 2026-11-26

### Neu
- Windows-VMs haben in der Hostliste und auf ihrer Hostseite ein (i) neben dem Namen. Es erklärt, warum
  Vigilance sie nicht scannt: kein Paketverwalter wie dpkg, apk oder rpm, und Microsoft veröffentlicht
  Lücken pro Windows-Build und Update (KB), nicht pro Paket. Als System steht „Windows“.

### Dokumentation
- README mit Screenshots (Übersicht, Host, offene CVEs mit Fix), hell und dunkel je nach Einstellung
  von GitHub. Aufgenommen mit einer Demo-Kopie: Namen und Adressen geändert, Befunde echt.

## 0.17.1 – 2026-11-26

### Geändert
- Einstellungen: „Meldungen bei neuen Befunden senden“, „Sammelmeldung statt einzelner Meldungen“ und
  „Schlüssel in neue Container selbst eintragen“ sind Schiebeschalter wie bei den CVE-Quellen statt
  Häkchen.

## 0.17.0 – 2026-11-26

### Neu
- **CVE-Abgleich „Nach Scan“:** Im Zeitplan des CVE-Abgleichs gibt es neben „Alle … Stunden“ und „Feste
  Uhrzeiten“ die Wahl „Nach Scan“. Der Abgleich hat dann keine eigenen Läufe mehr und startet, sobald ein
  Scan beendet ist, ob geplant oder von Hand gestartet. Im Feld steht „Nach jedem Scan“, darunter der
  nächste Scan. Schlägt ein Scan fehl, entfällt der Abgleich bis zum nächsten Scan.

## 0.16.0 – 2026-11-26

### Neu
- **Zeitplan mit Uhr:** Neben „Scan alle … Stunden“ und „CVE-Abgleich alle … Stunden“ öffnet ein
  Uhrsymbol den Zeitplan. Dort wählst du statt eines Intervalls feste Uhrzeiten, bis zu zwölf pro Tag, auf
  einer analogen Uhr wie bei Android: zuerst die Stunde (innen 00 und 13–23), dann die Minute; Pfeiltasten
  gehen auch. Wochentage lassen sich abwählen. Es gilt die Zeitzone des Browsers. Unter den Feldern steht
  der nächste Lauf.

### Behoben
- Mit `full_scan_on_start: false` lief der regelmässige Scan nie: Der Auftrag wurde pausiert angelegt.
- `deploy.sh` räumt nach einem erfolgreichen Deployment das alte, nicht mehr getaggte Image weg. Bisher
  blieb pro Deployment eines liegen, bis die Disk von CT 123 voll war und der Build abbrach.

## 0.15.0 – 2026-11-26

### Neu
- **Schlüssel in neue Container selbst eintragen:** Schalter unter Verwaltung › Einstellungen › Proxmox
  und SSH (aus als Standard). Lehnt ein laufender Container den Schlüssel von Vigilance ab, trägt der
  Proxmox-Host ihn über `scripts/vigilance-install-key` ein, und der Scan geht weiter. Das Skript hat den
  Schlüssel fest eingebaut und läuft über eine eigene sudo-Regel für `vigilance-scan`. Fehlt die Regel,
  steht das beim Host.

## 0.14.1 – 2026-11-26

### Behoben
- „Jetzt scannen“ in der Übersicht startete keinen Scan, sondern meldete `Field required`: Der Endpunkt
  `POST /api/scans/trigger` verlangte einen JSON-Body. Der Body ist jetzt optional.
- Scheitert die SSH-Verbindung, nennt Vigilance den Grund statt pauschal „Failed to connect“: Schlüssel
  nicht eingetragen, keine Verbindung, keine Antwort, Host-Schlüssel unbekannt oder geändert.

## 0.14.0 – 2026-11-25

### Neu
- **VMs per Rechtsklick für den Scan aktivieren:** In der Hostliste öffnet ein Rechtsklick auf eine VM
  (oder ihr ⋯-Button) ein Menü mit „Für den Scan aktivieren …“ bzw. „Scan deaktivieren“. Beim Aktivieren
  lässt sich eine IP angeben (sonst der Guest Agent); der Dialog zeigt den Befehl, um den Schlüssel von
  Vigilance in der VM einzutragen, und danach startet ein Scan. Die Wahl liegt in der Datenbank und gilt
  vor `vms:` in `config.yaml`. Windows-VMs lassen sich nicht aktivieren.
- Laufende VMs, die nicht gescannt werden, stehen in einer eigenen Gruppe „Läuft, nicht gescannt“; die
  Übersicht zählt sie nicht als Problem.

## 0.13.1 – 2026-11-25

### Neu
- Hosts: Die Spalte „Host“ ist aufgeteilt in Name, Typ (CT, VM, Host) und Nr. Alle Spalten lassen sich
  per Klick auf den Titel sortieren (auf, ab, zurück zu „dringendste zuerst“); die Sortierung steht in der
  Adresse. Auf dem Handy gibt es dafür eine Auswahlliste.
- Unter „Gestoppt“ stehen alle gestoppten Hosts, auch VMs, die nicht für den Scan eingetragen sind (mit
  Hinweis). Der Scan erfasst dafür Name und Zustand aller VMs; gescannt werden weiterhin nur die unter
  `vms:` eingetragenen.

## 0.13.0 – 2026-11-25

### Neu
- **Protokoll der Behebungen** (`/vulnerabilities/fixed`): „behoben in 7 Tagen“ in der Übersicht führt
  dorthin. Ein Eintrag je Paket, Host und Tag, gegliedert nach Tag, mit Zeitraum- und Hostfilter. „Wie“
  liest Vigilance aus dem heutigen Stand des Pakets: Update (vorher und heute installierte Version),
  Paket entfernt oder Meldung trifft nicht mehr zu. Die Meldungen öffnen die Detailansicht.

### Behoben
- Die Seite Aktionen sagte noch, der Proxmox-Host werde nie verändert, und nannte Hosts „Container“.

## 0.12.1 – 2026-11-25

### Behoben
Gefunden in automatischen Reviews der bisherigen Pull Requests, jeweils mit einem Test, der ohne die
Korrektur fehlschlägt:
- „Vorschläge umsetzen“ schlug ein Update auch vor, wenn die Paketquelle nur eine Version unter der
  Fix-Version anbot; die Lücke wäre offen geblieben.
- Antwortete auf einem Host ein Paketmanager und ein anderer nicht, galten die Pakete des stummen als
  entfernt und ihre Befunde als behoben.
- Ein Ablaufdatum mit Zeitzone wurde bei Ausnahmen ohne Umrechnung nach UTC gespeichert.
- Eine Ausnahme auf einer DSA-Meldung galt nicht für die `DEBIAN-CVE`-Meldung derselben CVE, und die
  Detailansicht zeigte nur die Hosts der angeklickten Meldung.
- `vigilance scan-now` meldete einen fehlgeschlagenen Scan als abgeschlossen.
- Alte Links `/cves?cve_id=…` verloren die gesuchte Meldung.
- Das Alter der Paketlisten zeigte nach jeder Installation „gerade aktualisiert“ (`pkgcache.bin`); jetzt
  zählt die letzte Änderung der Listendateien.
- Der Status „alle“ in der Schwachstellen-API enthielt Befunde ausgeschalteter Quellen.

### Geändert
- Interne Adressen in Tests, Beispielen und Doku durch die Dokumentations-Netze 192.0.2.0/24 und
  198.51.100.0/24 (RFC 5737) ersetzt.
- `deploy.sh` liest das Ziel aus `~/.config/vigilance/deploy.env` oder der Umgebung statt aus dem Skript.
- README überarbeitet: Er beschrieb noch einen fest eingebauten SSH-Schlüssel mit automatischer
  Verteilung, Webhooks und eine MIT-Lizenz, die es alle nicht gibt; Aktionen, VMs, Proxmox-Host und
  Quellen-Schalter fehlten.
- `ansible/` durch `scripts/distribute-ssh-key.sh` ersetzt. Das alte Skript trug einen fest eingetragenen,
  nicht mehr gültigen Schlüssel ein; die Playbooks nutzten einen gelöschten Token.
- `docs/SECURITY-ROTATION.md` entfernt (internes Protokoll einer abgeschlossenen Rotation).
- Ungültige Ruff-Regel `PER` aus `pyproject.toml` entfernt; `ruff check` lief deshalb gar nicht.

## 0.12.0 – 2026-11-24

### Neu
- **VMs wie Container:** VMs, die in `config.yaml` beim Node unter `vms:` stehen, werden per SSH gescannt
  und lassen sich mit „Vorschläge umsetzen“ und „Vollständiges Upgrade“ aktualisieren.
  - Die IP kommt aus `config.yaml` oder vom QEMU Guest Agent. Fehlt dem Proxmox-Token das Recht
    `VM.GuestAgent.Audit` oder antwortet der Agent nicht, nennt die Host-Ansicht den Grund.
  - Windows-VMs werden mit Hinweis übersprungen. Nicht eingetragene VMs erscheinen nirgends.
  - „Alle“ auf der Seite Hosts umfasst Container und eingetragene VMs, nie den Proxmox-Host.
  - „Kernel aufräumen“ gibt es in VMs nicht; der Dialog weist darauf hin, dass ein neuer Kernel erst nach
    einem Neustart der VM aktiv wird.

## 0.11.0 – 2026-11-24

### Neu
- **Gotify unter Verwaltung › Einstellungen:** aktiv, Adresse, App-Token, Mindest-Schwere, Sammelmeldung.
  Gespeicherte Werte gelten vor `.env` und `config.yaml`. Der Token wird nie angezeigt und bei einer
  Testnachricht nicht an eine andere als die gespeicherte Adresse geschickt.
- **CVE-Quellen ein- und ausschalten** (Verwaltung › Quellen). Ausschalten blendet die Befunde der Quelle
  aus und merkt sich ihren Status; Einschalten holt sie zurück und gleicht die Quelle neu ab.
- **„Grenzen“ oben rechts als Umschalter:** Ein zweiter Klick führt zur vorherigen Seite und Scrollposition
  zurück.

### Geändert
- Ist Gotify aus oder unvollständig, versucht Vigilance nicht mehr zu melden.
- `docs/LIMITATIONS.md`: Quellen schalten, Speicherort des Gotify-Tokens, neuer Abschnitt „Zugriff“.

## 0.10.2 – 2026-11-24

### Neu
- In der Übersicht führen „Altpaket entfernen“ und „Update“ zum betroffenen Host oder zur Hostliste,
  gefiltert auf die betroffenen Hosts.
- Zurück-Pfeil in der Host-Ansicht.

## 0.10.1 – 2026-11-24

### Geändert
- „Vorschläge umsetzen“ ist deaktiviert, wenn es nichts umzusetzen gibt. Geprüft wird mit denselben
  Regeln wie bei der Ausführung (`GET /api/actions/available`).

## 0.10.0 – 2026-11-24

### Neu
- Die Übersicht zeigt Container mit überflüssigen Kernel-Paketen; ein Klick öffnet die Vorschau zum
  Entfernen.
- Aktionen für mehrere Hosts laufen parallel (bis zu 4). Ein Host mit `apt-cacher-ng` kommt zuerst und
  allein dran.
- GitHub Actions: Unit-Tests auf SQLite und PostgreSQL, Browser-Tests.
- `VIGILANCE_PUBLIC_URL` für Links in Benachrichtigungen.

### Behoben
- Gotify-Meldungen zu einzelnen neuen Befunden brachen ab (Nachladen im async-Code, falsches Feld für die
  Fix-Version, Link auf die Proxmox-URL statt auf Vigilance).

## 0.9.1 – 2026-11-24

### Neu
- Neues Logo und Favicons.
- Schalter für hellen und dunklen Modus; ohne Wahl folgt Vigilance dem System.

### Behoben
- Ein Browser-Test las die Detailansicht, bevor sie geladen war, und schlug zeitweise fehl.

## 0.9.0 – 2026-11-24

### Neu
- **Aktionen auf dem Proxmox-Host:** „Vorschläge umsetzen“ und `dist-upgrade`, nur einzeln, nur nach
  ausdrücklicher Bestätigung und nur mit einer sudo-Regel für `apt-get`. apt läuft auf dem Host losgelöst
  von der SSH-Verbindung; Vigilance fragt das Ergebnis ab.
- **Kernel im Container:** Der Scan findet Kernel-Pakete in Containern (die dort nie geladen werden) und
  simuliert ihr Entfernen. Eigener Schritt „Kernel aufräumen“; „Vorschläge umsetzen“ nimmt ihn nur mit,
  wenn nichts ausser Kernel-Paketen wegfällt.
- Link „Grenzen“ in der Kopfzeile und in der Fusszeile.

### Behoben
- „Kopieren“ funktioniert auch ohne HTTPS.

## 0.8.1 – 2026-11-24

### Neu
- `docs/LIMITATIONS.md`, angezeigt unter Verwaltung › Grenzen: was Vigilance nicht sieht oder nur ungenau
  beurteilt.
- (i)-Hinweise, zum Beispiel bei Tailscale-Befunden zur betroffenen Funktion.

## 0.8.0 – 2026-11-24

### Neu
- **Tailscale Security Bulletins** als Quelle, nur abgefragt, wenn `tailscale` installiert ist. Fix-Versionen
  und Plattformen werden aus dem Text gelesen; Bulletins zu anderen Produkten erzeugen keinen Befund.
- Pakete aus fremden Paketquellen werden unterschieden in „Geprüft“ (über ein Go-Modul), „Nur
  Debian-Daten“ (z. B. Proxmox-Builds von Debian-Paketen) und „Keine Sicherheitsdaten“.

## 0.7.0 – 2026-11-24

### Neu
- **Betriebssystem einer Meldung:** Nennt die Go-Datenbank betroffene Systeme ohne Linux, steht der Befund
  unter „Anderes OS“. Steht ein anderes System nur im Text, zeigt Vigilance einen Hinweis und blendet
  nichts selbst aus.

## 0.6.0 – 2026-11-24

### Neu
- Herkunft jedes Pakets (Paketquelle) im Host-Detail.
- `tailscale`, `crowdsec` und `containerd.io` aus Herstellerquellen werden über ihr Go-Modul geprüft.
  `docker-ce` bleibt bewusst ohne Zuordnung (keine verlässlichen Fix-Versionen).

### Behoben
- Das Alter der Paketlisten zeigte den Zeitstempel des Debian-Servers statt des letzten `apt update`.

## 0.5.0 – 2026-11-24

### Neu
- **Aktionen:** Updates und das Entfernen von Altpaketen aus Vigilance heraus ausführen, mit Vorschau per
  Simulation, Ausführung im Hintergrund und Verlauf (Befehle, Ausgabe, Exit-Code).
- Der Scan erfasst, welche Fixes in den Paketquellen verfügbar sind (`apt list --upgradable`).

## 0.4.0 – 2026-11-24

### Neu
- Optionaler Scan des Proxmox-Hosts mit eigenem Benutzer ohne Root-Rechte.
- Die Risikoprüfung erkennt den laufenden Kernel und sagt, wenn sie ohne Root nicht alles prüfen konnte.

## 0.3.0 – 2026-11-24

### Neu
- **Lösungsvorschlag** zu jedem Befund mit Fix: Befehl für Update oder Entfernen, mit dem installierten
  Nachfolger.
- **Risikoprüfung vor dem Entfernen** (nur lesend): was apt zusätzlich entfernen würde, laufende Prozesse
  mit geladener Bibliothek, Programme unter `/usr/local` und `/opt`, ob die Version wieder installierbar
  ist.
- Eine Zeile pro Lücke: Advisories zur selben CVE (z. B. `DEBIAN-CVE-…` und `DSA-…`) werden zusammengeführt.

### Geändert
- Altpakete heissen nach dem installierten Paket (z. B. `libapt-pkg6.0`), nicht nach dem Quellpaket.

### Behoben
- Die apt-Simulation schrieb trotz `-s` die Datei `eipp.log` neu; jetzt ändert die Risikoprüfung nichts mehr.

## 0.2.0 – 2026-11-24

### Neu
- **Neue Oberfläche** mit vier Bereichen: Übersicht, Hosts, Schwachstellen, Verwaltung. Eigenes CSS ohne
  CDN, strenge Content-Security-Policy, Handy-Layout.
- Altpakete nach einem Release-Upgrade werden erkannt und als „Entfernen“ vorgeschlagen.
- Gestoppte Container und Container ohne IP werden mit Grund erfasst; Container mit DHCP bekommen ihre IP
  über die Proxmox-API.
- Nicht mehr installierte Pakete werden erkannt, ihre Befunde gelten als behoben.

## 0.1.0 – 2026-11-21 bis 2026-11-24

### Neu
- Erste Version: Inventar über die Proxmox-API, Paket-Scan per SSH, Abgleich mit CVE-Quellen,
  Benachrichtigung über Gotify.
- CVE-Daten werden nur für die gefundenen Pakete und passend zum Release abgefragt (OSV mit `Debian:13`
  usw.); Ablauf Scan → Abgleich → Auswertung. Debian-Versionsvergleich nach dpkg-Regeln, CVSS-Berechnung.
- Befunde, die nicht mehr zutreffen, gelten als behoben statt gelöscht zu werden.

### Sicherheit
- Änderungen nur mit API-Token; der `Remote-User`-Header gilt nur von eingetragenen Proxys.
- Der SSH-Schlüssel wird pro Installation erzeugt; ein fest eingebauter Schlüssel wurde entfernt.
