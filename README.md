# Capybara Vuln Check

<p align="center">
  <img src="docs/capybara-popup.png" alt="Kompakte Beispielansicht des Capybara Vuln Check Popups" width="460">
</p>

Eine passive Firefox-Erweiterung, die auf eigenen oder ausdrücklich autorisiert
geprüften Websites Update- und Sicherheits-Hinweise liefert: erkannte
Produkt-/Versions-Kombinationen werden über CPE mit der NVD abgeglichen,
ergänzt um OSV, einen kuratierten Advisory-Katalog sowie CISA KEV und FIRST
EPSS. Ohne Opt-in werden keine zusätzlichen Verbindungen zur Website aufgebaut.
Die CVE-/Versionsangaben im Screenshot sind Beispieldaten.

## Funktionen

- **Passiv**: ausgewählte Response-Header der Hauptseite, bereits geladene
  DOM-Ressourcen und (optional) TLS-Metadaten des ohnehin laufenden Requests.
  Ohne gesondertes Opt-in kein Crawling und keine zusätzlichen Website-
  Anfragen. Keine Payloads, Login-Versuche, Ports oder Exploit-Ausführung.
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
  Zugriff auf `event.origin`. Erkannte Same-Origin-API-, Auth- und
  Verwaltungsrouten aus bereits gerenderten Links, Formularen und Ressourcen
  werden als Recon-Hinweise ausgegeben; Query-/Fragmentdaten und dynamische
  Pfadsegmente werden nicht übernommen. Diese Muster sind manuelle Prüfhilfen,
  keine Exploit-Nachweise. Passwortformulare werden passiv nach Methode,
  HTTPS-Ziel, Passwort-Autocomplete und CSRF-ähnlichen Hidden-Fieldnamen
  zusammengefasst; Feldwerte werden nicht gelesen und Formulare nicht gesendet.
- **Geheimnis-Scan**: passiver Musterabgleich im gerenderten DOM auf AWS-,
  Google-, Stripe-Live-, GitHub-, SendGrid- und Slack-Token, Bearer-Token und
  JWTs. Nur Typ, Anzahl und maskierte Vorschau (`AKIA…`); der vollständige Wert
  verlässt die Seite nie. Bei JWTs werden ausgewählte Metadaten lokal auf
  `alg=none`, fehlende oder abgelaufene `exp`-Claims geprüft. Claims und
  Signaturen werden nicht verifiziert; Token- und Claim-Werte werden nicht
  exportiert.
- **Clientseitige Anti-Patterns**: postMessage-Aufrufe mit Wildcard-Ziel,
  Inline-Skripte ohne Nonce, sensible Schlüsselnamen in localStorage/
  sessionStorage (nur Namen, nie Werte), Development-/Debug-Builds und
  Source-Map-Hinweise im gerenderten Quelltext.
- **Opt-in Low-Impact-Prüfung**: vor jedem Scan muss die Berechtigung für den
  angezeigten Origin erneut bestätigt werden. Bei zusätzlichem Opt-in erfolgen
  maximal 10 feste HEAD-/GET-Prüfungen sowie ein anonymer Same-Origin-Crawl
  mit maximal 10 HTML-Seiten und Tiefe 2, insgesamt höchstens 20 Anfragen.
  Der Crawl liest pro Seite höchstens 128 KiB HTML; Query-Links, bekannte
  aktionsartige Pfade und Nicht-HTML-Dateien werden ausgelassen. Seiteninhalte
  werden nur lokal für Link- und Loginformular-Metadaten verarbeitet; das HTML
  wird weder gespeichert noch exportiert. Zusätzlich geprüft werden
  `security.txt`, `robots.txt` (begrenzte `Disallow`- und gleich-origin
  Sitemap-Hinweise), feste Pfade für `.env`, `.git/HEAD`, `backup.zip`,
  `swagger.json` und `openapi.json` sowie gleich-origin Source-Maps.
  Redirects werden nicht verfolgt, Cookies/Credentials nicht gesendet,
  Formulare nicht abgesendet und Payloads nicht verwendet. `security.txt` und
  `robots.txt` werden zur Auswertung auf jeweils maximal 4 KiB begrenzt. Aus
  `robots.txt` gefundene Pfade werden nicht weiter abgerufen; Sitemap-URLs
  werden nicht verfolgt. Nicht gleich-origin-konforme und
  URL-authentifizierte Source-Maps werden übersprungen. Treffer sind Kandidaten
  zur manuellen Verifikation, keine bestätigten Schwachstellen. Auch GET kann
  auf fehlkonfigurierten Anwendungen Nebenwirkungen auslösen; nur auf
  freigegebenen Systemen ausführen.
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
5. Bestätige für den angezeigten Origin erneut, dass du zur Prüfung berechtigt
   bist, und starte den Scan. Die Bestätigung gilt nur für diesen Scan. Beim
   ersten Scan fragt Firefox optional nach Host-Zugriff, der
   „Scripting“-Berechtigung für die passive DOM-Analyse und bei HTTPS nach
   den TLS-Metadaten. Die Seite wird zur Header-Erfassung einmal neu geladen.

Nach Änderungen an `manifest.json` muss das Add-on unter `about:debugging`
entfernt und erneut geladen werden.

## Grenzen und Datenschutz

- Alles sind **Hinweise, kein Beweis**: ein NVD-CPE-Treffer zeigt nicht, dass
  das System verwundbar ist; ein leerer Befund beweist keine Sicherheit.
  CVSS bewertet die Schwachstelle allgemein, nicht die Website-Konfiguration.
  Ohne die erneute Berechtigungsbestätigung und die separate Opt-in-Checkbox
  werden keine zusätzlichen Prüfpfad- oder Crawl-Anfragen an die Website
  gesendet.
- Übertragen werden nur: das CPE an die NVD, Paketname/Ökosystem/Version an
  OSV und CVE-IDs an KEV/EPSS. Keine Website-URL, kein Hostname, keine
  Cookie-, Formular- oder JWT-Claim-Werte. Passive Routen- und JWT-Metadaten-
  Hinweise werden lokal ermittelt; Routen sind gleich-origin, Query/Fragmente
  werden ausgelassen und dynamische Pfadsegmente redigiert. NVD-Anfragen laufen
  nacheinander mit 6,2 s Abstand; NVD kann drosseln oder vorübergehend nicht
  erreichbar sein.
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
- `webRequestBlocking` (TLS-Metadaten), `scripting` (passive Seitenanalyse)
  und der Host-Zugriff für die Opt-in-HTTP-Prüfung sind optionale Berechtigungen,
  die erst beim Scan-Start angefragt werden.

Die aktive HTTP-Prüfung läuft nur nach erneuter Bestätigung für den angezeigten
Origin und zusätzlichem Opt-in. Das Opt-in wird nach jedem Scan zurückgesetzt.
Alle Anfragen bleiben am bestätigten Origin; der Crawl sendet keine Cookies,
folgt keinen Redirects und übermittelt keine Formulare. Ohne diese Optionen
werden keine zusätzlichen Prüfpfad- oder Crawl-Anfragen an die Website
gesendet. Der normale Scan lädt die Seite zur passiven Header-Erfassung einmal
neu.

## Entwicklung und Tests

Die Tests laufen offline mit Node.js und greifen nicht auf Websites oder die
NVD zu:

```sh
npm test
```
