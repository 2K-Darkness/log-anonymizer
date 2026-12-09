# log-anonymizer

Lokales PowerShell-Tool zum Anonymisieren von **Audiocodes SBC-Syslogs**, **PCAP-/PCAPNG-Mitschnitten** sowie **HTML-/Base64-Diagnoseberichten** unter Windows, bevor diese mit einer KI oder in Wireshark analysiert werden.

## Dateien

- `log-anonymizer-DropHere.cmd` — **Drag & Drop Starter** für den Windows Explorer (für `.log`, `.txt`, `.pcap`, `.pcapng`, `.cap`, `.html`).
- `log-anonymizer.ps1` — Das eigentliche PowerShell-Script (kompatibel mit Windows PowerShell 5.1 & PowerShell 7+).

## Automatische Formaterkennung

Das Script erkennt anhand der Datei-Signatur und des Inhalts **automatisch**, welches Format vorliegt:

- **Text-Syslog**: Maskiert IPv4/IPv6, FQDNs, Hostnames, Rufnummern, SIP-User/Display-Namen, E-Mails, MACs, Auth-/Zertifikatsdaten, Trunk-/Kunden-Header, WebRTC-ICE-/SDP-Daten und Schlagwörter als `ANON_<KATEGORIE>_<NNN>`.
- **HTML-/Base64-Diagnoseberichte (`.html`)**:
  - Dekodiert automatisch eingebettete Base64-Report-Payloads, anonymisiert den gesamten Inhalt (IPs, FQDNs, E-Mails, Benutzernamen, Rufnummern/Extensions, Diagnose-IDs, WebRTC-ICE-Credentials, Schlagwörter) und kodiert den Bericht wieder zurück in `<Name>_anonymized.html`.
  - Die äußere HTML-Hülle (Lade-URLs für CSS/JS/WASM des Report-Viewers) bleibt unverändert, damit die anonymisierte Datei im Browser weiterhin geöffnet werden kann. Der Viewer-Host ist dadurch in der Hülle sichtbar; im Bericht selbst wird er anonymisiert.
  - Erzeugt zusätzlich ein bereinigtes Klartext-Log (`<Name>_anonymized.txt`), das direkt für die KI-Analyse verwendet werden kann.
- **PCAP / PCAPNG (Wireshark-kompatibel)**:
  - Maskiert MAC-Adressen (`02:00:00:00:xx:xx`), IPv4 (`198.51.100.x` / `203.0.113.x` / `192.0.2.x` nach RFC 5737), IPv6 (`2001:db8:a909::x` nach RFC 3849) sowie FQDNs (`fqdn-001.anon.invalid`) und Hostnames (`host-001`) konsistent in **L2/L3/L4-Headern, ARP** und **Klartext-Payloads (SIP/SDP, Syslog-over-UDP, HTTP)**.
  - Aktualisiert automatisch IPv4/IPv6/UDP-Längen, IPv4/UDP/TCP-Checksummen, TCP-Seq/Ack-Offsets und SIP `Content-Length`, damit die anonymisierte Datei **fehlerfrei wieder in Wireshark geöffnet** werden kann.
  - Entfernt etwaige PCAPNG *Name Resolution Blocks (NRB)*, damit keine DNS-Auflösungen aus dem Wireshark-Cache geleakt werden.
  - RTP-/SRTP-Audio und TLS-Binärpakete bleiben unverändert (nur deren IP/MAC-Header werden anonymisiert).
- **Unbekannte Binärdateien**: Falls kein unterstütztes Binär- oder Textformat erkannt wird, warnt das Script und fragt interaktiv nach.

## Verwendung

### Variante 1: Drag & Drop (empfohlen)
1. Ziehe eine oder mehrere Dateien (`.log`, `.txt`, `.pcap`, `.pcapng`, `.html`) direkt im Windows Explorer auf `log-anonymizer-DropHere.cmd`.
2. Das Script fragt anschließend interaktiv nach:
   - **Zusätzlichen Schlagwörtern** (z. B. Firmenname, Projektname, Standort, kommagetrennt).
     - Die Suche ist **nicht case-sensitive**.
     - Mögliche **Abkürzungen und Schreibvarianten** (Umlaut-Varianten, Trennzeichen-Varianten, Einzelwörter, Initialen/Akronyme) werden automatisch abgeleitet und direkt mitersetzt.
     - Technische SIP-/SBC-Begriffe (`SIP`, `SBC`, `TLS`, `ACK`, `OK`, `RTP`, `SDP`, …) stehen auf einer Schutzliste und bleiben erhalten.
   - **Microsoft (Teams) Adressen**: Abfrage `[j/N]`, ob globale Teams-Adressen (`pstnhub.microsoft.com`, `teams.microsoft.com`, `teams.cloud.microsoft`, `52.112.0.0/14`, `52.120.0.0/14`, …) anonymisiert werden sollen oder für die Analyse lesbar bleiben (`Enter/N` = lesbar lassen, `J` = anonymisieren). Kundenspezifische Domains (`*.onmicrosoft.com`) werden dabei **immer** anonymisiert.
   - **Ausgabe-Ordner**: Abfrage eines optionalen Ordnernamens (`<yyyy-MM-dd>_<Name>`); bei einfacher Bestätigung mit `Enter` wird automatisch ein Ordner mit Datum und Uhrzeit (`<yyyy-MM-dd>_<HH-mm-ss>`) angelegt.
3. Nach Abschluss erscheint eine Summary in der Konsole.

### Variante 2: PowerShell / CLI
```powershell
.\log-anonymizer.ps1 -Path "C:\Logs\sbc_trace.pcapng" -Keywords "Beispiel GmbH","Standort Nord"
```

Optionale Parameter:
- `-Mode Auto|Syslog|Pcap` — Modus manuell vorgeben (Standard: `Auto`).
- `-OutputDir "<Ordner>"` — Abweichendes Basis-Zielverzeichnis für die Ausgabedateien.
- `-OutputName "<Name>"` — Fester Suffix-Name für den Datums-Unterordner (`<yyyy-MM-dd>_<Name>`) ohne Rückfrage.
- `-NoSubfolder` — Dateien direkt im Zielverzeichnis ablegen, ohne Datums-Unterordner anzulegen.
- `-PreserveMicrosoftDomains` — Globale Microsoft Teams / SIP-Infrastruktur-Adressen (z. B. `pstnhub.microsoft.com`, `52.112.0.0/14`) ohne Rückfrage lesbar lassen (`*.onmicrosoft.com` wird weiterhin anonymisiert).
- `-AnonymizeMicrosoftAddresses` — Microsoft Teams Adressen ohne Rückfrage ebenfalls anonymisieren.
- `-NonInteractive` — Keine Rückfragen stellen.
- `-Version` — Gibt die Script-Version aus und beendet das Script.

## Erzeugte Ausgabedateien

Im neu angelegten Datums-Unterordner (`<yyyy-MM-dd>_<HH-mm-ss>` bzw. `<yyyy-MM-dd>_<Name>`) entstehen folgende Dateien (Originaldatei bleibt unverändert):
1. `<Name>_anonymized.<ext>` — Anonymisiertes Log, PCAP/PCAPNG bzw. anonymisierte HTML-Datei
2. `<Name>_anonymized.txt` — *(nur bei HTML-Diagnoseberichten)* Dekodiertes, bereinigtes Klartext-Log für die KI-Analyse
3. `<Name>_mapping.csv` — Semikolon-CSV (UTF-8 mit BOM) zum direkten Öffnen in Excel
4. `<Name>_report.md` — Übersichtlicher Markdown-Report mit Script-Version, Summary, Kategorie-Statistik, antizipierten Abkürzungen und bündiger Mapping-Tabelle

## Versionierung & GitHub

- Änderungen werden nach [Semantic Versioning](https://semver.org/) im [CHANGELOG.md](CHANGELOG.md) geführt (aktuell `v1.5.0`), die verwendete Version steht in jeder Konsolen-Summary und jedem `*_report.md`.
- Die `.gitignore` schließt automatisch alle Log-, PCAP-/PCAPNG-, HTML-, Anonymisierungs-, Mapping- und Report-Dateien aus, damit beim Push auf GitHub keine sensiblen Daten im Repository landen.
