# Capybara Vuln Check

<p align="center">
  <img src="docs/capybara-popup.png" alt="Kompakte Beispielansicht des Capybara Vuln Check Popups" width="460">
</p>

Eine passive Firefox-Erweiterung, die auf eigenen oder ausdrücklich autorisiert
geprüften Websites Update- und Sicherheits-Hinweise liefert: erkannte
Produkt-/Versions-Kombinationen werden über CPE mit der NVD abgeglichen,
ergänzt um OSV, einen kuratierten Advisory-Katalog sowie CISA KEV und FIRST
EPSS. Es werden keine zusätzlichen Verbindungen zur Website aufgebaut, nichts
gescannt und nichts gesendet. Die CVE-/Versionsangaben im Screenshot sind
Beispieldaten.

## Funktionen

- **Passiv**: ausgewählte Response-Header der Hauptseite, bereits geladene
  DOM-Ressourcen und (optional) TLS-Metadaten des ohnehin laufenden Requests.
  Kein Crawling, keine aktiven Schwachstellenprüfungen, keine Ports, keine
  Exploits.
- **Technologieerkennung** aus Server-Bannern, Generator-Meta und Asset-URLs:
  nginx, Apache, IIS, Tomcat, PHP, OpenSSL, Node.js, Caddy, Lighttpd,
  OpenResty, LiteSpeed, Varnish, Envoy, Traefik, Gunicorn, uWSGI, Jetty,
  WordPress (inkl. Plugins), Drupal, Joomla, JCE, jQuery, Bootstrap, Lodash,
  AngularJS und mehr.
- **CVE-Abgleich live**: NVD per CPE (paginiert bis 500 Einträge pro Produkt,
  darüber gekennzeichnet), OSV für npm-Komponenten und ein kuratierter
  Advisory-Katalog für WordPress-Plugins, JCE und PHP. Produkte ohne erkennbare
  Version werden als unbestätigte Wildcard-Kandidaten abgefragt.
- **Priorisierung**: Triage aus CVSS, EPSS-Score, CISA-KEV-Status und
  Angriffsvektor sowie NVD-Referenzen mit Exploit-Tag; diese Referenzen werden
  innerhalb gleicher Prioritätsstufen vorgezogen. Exploit-Hinweise sind kein
  Beleg für verfügbare oder funktionierende Exploits. KEV/EPSS werden live
  abgefragt (KEV-Feed 24 h lokal gecacht).
- **TLS-Zertifikate**: Ablauf, baldiges Ablaufdatum (innerhalb von 30 Tagen)
  und ein noch nicht gestarteter Gültigkeitszeitraum werden aus den von Firefox
  gelieferten Zertifikatsdaten erkannt.
- **Security-Posture**: CSP (inkl. Report-Only, unsichere Ausnahmen, base-uri),
  HSTS mit Preload-Prüfung, Clickjacking-, MIME-, Referrer- und
  Permissions-Policy, COOP/COEP/CORP, CORS-Konfiguration sowie Cookie-Attribute
  inkl. `__Host-`/`__Secure-`-Präfixregeln.
- **DOM-Analyse**: Drittanbieter-Ressourcen je Ursprung, fehlende
  Subresource-Integrity, Frames ohne sandbox, Mixed Content, Passwortformulare,
  sensible Felder per GET oder HTTP-Ziel, Hinweise auf Datei-/Pfad-Eingaben,
  mögliche DOM-XSS-Quelle/Sink-Muster und message-Handler ohne erkennbaren
  Zugriff auf `event.origin`. Diese Muster sind manuelle Prüfhilfen, keine
  Exploit-Nachweise.
- **Geheimnis-Scan**: passiver Musterabgleich im gerenderten DOM auf AWS-,
  Google-, Stripe-Live-, GitHub-, SendGrid- und Slack-Token, Bearer-Token und
  JWTs. Nur Typ, Anzahl und maskierte Vorschau (`AKIA…`); der vollständige Wert
  verlässt die Seite nie.
- **Clientseitige Anti-Patterns**: postMessage-Aufrufe mit Wildcard-Ziel,
  Inline-Skripte ohne Nonce, sensible Schlüsselnamen in localStorage/
  sessionStorage (nur Namen, nie Werte), Development-/Debug-Builds und
  Source-Map-Hinweise im gerenderten Quelltext.
- **Opt-in-Verifikation**: auf ausdrückliche Zustimmung (Checkbox im Popup)
  führt der Scan bis zu 6 Head-/GET-Anfragen an die geprüfte Site aus —
  security.txt unter `/.well-known/` und die Prüfung, ob referenzierte
  Source-Maps tatsächlich öffentlich ausgeliefert werden.
- **Berichte & Verlauf**: JSON-/CSV-Export, Druck/PDF über den Browser,
  lokaler Verlauf (30 Snapshots pro Ursprung, nicht synchronisiert, löschbar),
  lokale Filter sowie ein Coverage-Bericht, der pro Lauf dokumentiert, welche
  Quellen vollständig ausgewertet wurden.
- **SBOM-Import**: CycloneDX- und SPDX-JSON bis 5 MiB / 20.000 Komponenten.

## Projektstruktur

```text
manifest.json             Firefox-Einstiegspunkt
assets/icons/             Erweiterungssymbole
src/
  background.js             Header-Erfassung beim Seitenreload
  popup.html                Popup-Einstiegspunkt
  popup/scripts/            Erkennung, NVD/OSV, Abdeckung, Filter, UI und Orchestrierung
  styles/                   Popup-Styles
tests/                      Offline-Tests ohne Netzwerkzugriff
```

Die Erweiterung hat absichtlich keinen Build-Schritt: Firefox lädt die Dateien
direkt über `manifest.json` und `src/popup.html`.

## Installation zum Testen

1. Öffne `about:debugging` in Firefox.
2. Wähle **Dieser Firefox** und **Temporäres Add-on laden**.
3. Wähle die Datei `manifest.json` aus diesem Verzeichnis.
4. Öffne eine eigene oder ausdrücklich autorisierte Website und klicke auf das
   Capybara-Symbol.
5. Bestätige im Popup, dass du zur Prüfung berechtigt bist, und starte den
   Scan. Beim ersten Scan fragt Firefox optional nach Host-Zugriff, der
   „Scripting“-Berechtigung für die passive DOM-Analyse und bei HTTPS nach
   den TLS-Metadaten. Die Seite wird zur Header-Erfassung einmal neu geladen.

Nach Änderungen an `manifest.json` muss das Add-on unter `about:debugging`
entfernt und erneut geladen werden.

## Grenzen und Datenschutz

- Alles sind **Hinweise, kein Beweis**: ein NVD-CPE-Treffer zeigt nicht, dass
  das System verwundbar ist; ein leerer Befund beweist keine Sicherheit.
  CVSS bewertet die Schwachstelle allgemein, nicht die Website-Konfiguration.
  Ohne die Opt-in-Checkbox werden keine Anfragen an die Website gesendet.
- Übertragen werden nur: das CPE an die NVD, Paketname/Ökosystem/Version an
  OSV und CVE-IDs an KEV/EPSS. Keine Website-URL, kein Hostname, keine
  Cookie- oder Formularwerte. NVD-Anfragen laufen nacheinander mit 6,2 s
  Abstand; NVD kann drosseln oder vorübergehend nicht erreichbar sein.
- Versionsangaben aus Bannern, Asset-URLs (`ver`-Parameter) und SBOMs sind
  ausdrücklich unbestätigt. Bei Distributionspaketen (Debian, Ubuntu …) können
  Fixes zurückportiert sein; der Upstream-Vergleich löst dann falsche Alarme
  aus, Distributions-Advisories bleiben maßgeblich.
- Der kuratierte Advisory-Katalog ist klein, manuell gepflegt und keine
  vollständige CVE-Datenbank; unbekannte Plugin-Versionen verlangen manuelle
  Prüfung.
- CSP- und Policy-Hinweise sind keine Konfigurationsempfehlung — Richtlinien
  müssen vor Durchsetzung an die Website angepasst und getestet werden.
- Bei fehlgeschlagenem TLS-Handshake liefert Firefox möglicherweise kein
  `onHeadersReceived`-Ereignis; solche Fehler können nicht zuverlässig
  klassifiziert werden. TLS-Metadaten verlassen den Browser nicht, sind aber
  in JSON-/CSV-Exporten enthalten.
- `webRequestBlocking` (nur TLS-Scan) und `scripting` (nur passive
  Seitenanalyse) sind optionale Berechtigungen, die erst beim Scan-Start
  angefragt und auf den aktiven Tab beschränkt werden.

## Roadmap — offene Feature-Ideen

Kandidaten aus vergleichbaren Tools ([Security-Headers-Inspector],
[Prizm], [SPA-Pentest-Praxis]):

- **Source-Map-Verifikation über Response-Header** der Subressourcen
  (`SourceMap`/`X-SourceMap`) — bräuchte zusätzliche Requests je Ressource.

[Security-Headers-Inspector]: https://github.com/DiogoF-Hub/Security-Headers-Inspector
[Prizm]: https://github.com/fevra-dev/Prizm
[SPA-Pentest-Praxis]: https://www.precursorsecurity.com/services/offensive-security/penetration-testing/single-page-application-spa

## Entwicklung und Tests

Die Tests laufen offline mit Node.js und greifen nicht auf Websites oder die
NVD zu:

```sh
npm test
```
