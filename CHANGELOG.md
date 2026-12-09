# Changelog

Alle relevanten Änderungen an diesem Projekt werden hier nach [Semantic Versioning](https://semver.org/) dokumentiert.

## [1.5.0] - 2026-12-09
### Hinzugefügt
- Automatischer Datums-Ausgabeordner für jeden Anonymisierungs-Lauf mit abschließender Abfrage des Ordnernamens (`<yyyy-MM-dd>_<Name>` bzw. `<yyyy-MM-dd>_<HH-mm-ss>` bei einfacher Bestätigung mit Enter).
- Neue CLI-Parameter `-OutputName` und `-NoSubfolder`.

## [1.4.2] - 2026-12-09
### Behoben
- Anonymisierte HTML-Diagnoseberichte waren nicht mehr lesbar, weil auch die Lade-URLs des Report-Viewers (CSS/JS/WASM) in der äußeren HTML-Hülle als `ANON_FQDN_...` maskiert wurden. Die Hülle wird jetzt unverändert übernommen; anonymisiert wird nur der eingebettete Base64-Bericht.

## [1.4.1] - 2026-12-09
### Hinzugefügt
- Zusätzliche Maskierung für strukturierte SBC-Display-Name-Felder (`DisplayName`, `SrcDisplayName`, `DstDisplayName`, `CallingName`, `CalledName`, `CallerName`, `CalleeName`).

### Behoben
- E-Mail-Local-Parts (z. B. `vorname.nachname@...`) werden in Pass 1 nicht mehr fälschlich als Hostname erkannt, sodass Autoren- und Benutzer-Display-Namen in HTML-Diagnoseberichten vollständig als `ANON_NAME_...` maskiert werden.
- Numeric-Link-IDs in HTML-Ankern (`devicePage.html?deviceId=...`) werden vor den Gerätenamen als `ANON_ID_...` erfasst.

## [1.4.0] - 2026-12-09
### Hinzugefügt
- Automatische Erkennung und Anonymisierung von HTML-/Base64-Diagnoseberichten (`.html` mit eingebettetem Report): dekodiert den Base64-Payload, anonymisiert alle enthaltenen Sensitivdaten (Benutzer-/Anzeigenamen, E-Mails, FQDNs, IPs, Extensions, Diagnose-IDs, WebRTC-ICE-/SDP-Merkmale), schreibt `<Name>_anonymized.html` und zusätzlich ein direkt KI-lesbares Klartext-Log `<Name>_anonymized.txt`.
- `.gitignore` schließt nun auch `*.html` und `*.htm` aus.

### Geändert
- `RxFqdn` erkennt FQDNs nun auch direkt nach Unterstrichen (z. B. `<id>_domain.tld`).
- Beispieltexte und Kommentare vollständig neutralisiert (keine konkreten Firmen- oder Produktnamen in Doku/Kommentaren).

## [1.3.0] - 2026-12-09
### Hinzugefügt
- Semantische Versionierung (`$Script:ScriptVersion`), `-Version`-Schalter sowie Anzeige der Script-Version in Summary und `*_report.md`.
- `CHANGELOG.md` und `.gitignore` (Schutz gegen versehentliches Committen sensibler Log-/PCAP-/Mapping-Dateien).

### Geändert
- Projekt in **log-anonymizer** umbenannt (`log-anonymizer.ps1`, `log-anonymizer-DropHere.cmd`).
- `Export-MarkdownReport` formatiert alle Markdown-Tabellen (`Format-MarkdownTable`) mit gleichmäßiger Spaltenbreite und rechtsbündigen Zahlenspalten, sodass Werte auch in reinen Text-Editoren bündig unter ihren Überschriften stehen.

## [1.2.0] - 2026-12-08
### Hinzugefügt
- Interaktive Abfrage, ob globale Microsoft-Teams-Adressen (`pstnhub.microsoft.com`, `teams.microsoft.com`, `teams.cloud.microsoft`, `52.112.0.0/14`, `52.120.0.0/14`, Teams-IPv6-Netze) lesbar bleiben oder anonymisiert werden (`-PreserveMicrosoftDomains` / `-AnonymizeMicrosoftAddresses`).
- Kundenspezifische Domains (`*.onmicrosoft.com`) bleiben unabhängig davon immer geschützt und werden anonymisiert.

## [1.1.0] - 2026-12-08
### Hinzugefügt
- Automatische Format-Erkennung anhand binärer Magic Bytes (`Text-Syslog`, `PCAP`, `PCAPNG`) sowie `-Mode Auto|Syslog|Pcap`.
- Native PCAP/PCAPNG-Anonymisierung in PowerShell (Ethernet/VLAN/SLL/SLL2/Raw-IP, ARP, IPv4, IPv6, UDP, TCP) inkl. Neuberechnung von Längen, IPv4/UDP/TCP-Checksummen, TCP-Seq/Ack-Offsets, SIP `Content-Length` und Entfernung von PCAPNG Name Resolution Blocks (NRB) für volle Wireshark-Kompatibilität.
- Fixes für SDP `o=`-Zeilen (keine Verwechslung mit RDN `O=`) und `REGISTER sip:<domain>` ohne `@`.

## [1.0.0] - 2026-12-08
### Hinzugefügt
- Erstveröffentlichung des Log-Anonymizers inkl. Windows Drag-&-Drop-Starter.
- Konsistente Maskierung von IPv4/IPv6, FQDNs, Hostnames, Rufnummern, SIP-Userparts, Display-Namen, E-Mail-Adressen, MACs, Auth-/Secrets, Zertifikaten und Trunk-/Kunden-Headern.
- Case-insensitive Schlagwort-Suche inkl. automatisch antizipierter Abkürzungen & Varianten mit Schutzliste für SIP/SBC-Begriffe.
- Ausgabe von `<Name>_anonymized.<ext>`, `<Name>_mapping.csv` (UTF-8 BOM, Semikolon) und `<Name>_report.md`.
