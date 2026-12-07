# BIX: die Stammdaten Ihres Unternehmens in einer Datei

Max Hester. Kurzübersicht. Draft 1, 05.12.2026. Lizenz: CC BY 4.0.

## Was es ist

BIX (Business Identity Exchange) ist eine kleine Datei mit dem, was ein anderes Unternehmen braucht, um Ihnen Rechnungen zu schreiben, Sie zu bezahlen und die richtige Stelle zu erreichen: rechtlicher Name, Anschrift, Steuernummern, Registereintrag, Bankverbindungen, die Adresse für E-Rechnungen, Ansprechstellen. Sie hängen sie an eine E-Mail an oder betten sie in eine PDF-Datei ein. Das Programm Ihres Partners liest sie ein. Sie können sie signieren, und Ihr Partner kann die Signatur gegen einen Schlüssel prüfen, den Ihre eigene Internet-Domain veröffentlicht.

## Warum

- **Niemand tippt Ihre Stammdaten mehr ab.** Heute werden sie von Hand aus E-Mail-Fußzeilen und PDF-Dateien übertragen. Eine E-Rechnung braucht sie genau.
- **„Unsere Bankverbindung hat sich geändert“ ist der Satz des Betrügers.** Ein Programm, das Ihre frühere Datei aufbewahrt hat, erkennt, ob eine neue Datei mit anderem Konto vom selben Unterzeichner kommt. Wenn nicht, meldet es: anhalten und unter einer schon bekannten Nummer telefonisch bestätigen lassen.

## So funktioniert es, in drei Schritten

1. **Sie erstellen die Datei und signieren sie.** Der Signaturschlüssel entsteht auf Ihrem eigenen Rechner. Seine öffentliche Hälfte legen Sie auf Ihre Website, unter Ihrer eigenen Domain. Keine Zertifizierungsstelle, kein Konto, keine Gebühr.
2. **Ihr Partner prüft sie.** Das Programm ruft den Schlüssel einmal unter Ihrer Domain ab und meldet dann „Signed by muster-gmbh.example“. Es nennt die Domain, damit ein Mensch sie lesen kann.
3. **Ihr Partner bewahrt sie auf.** Trifft Ihre nächste Datei ein, hält das Programm sie gegen die aufbewahrte. Eine geänderte Bankverbindung vom selben Unterzeichner wird einem Menschen gezeigt. Eine geänderte Bankverbindung von jemand anderem wird angehalten.

## Was es nicht leistet

- Es beweist nicht, dass eine Domain dem Unternehmen gehört, das in der Datei steht. Eine täuschend ähnliche Domain ergibt eine gültige Datei. Jemand muss die Domain lesen.
- Es beweist nicht, dass eine Bankverbindung dem Unternehmen gehört. Keine Bank hat etwas bestätigt. Das ist Aufgabe der Empfängerüberprüfung der Banken (Verification of Payee). Nutzen Sie beides.
- Über einen Erstkontakt sagt es nicht mehr als den Namen der Domain. Der Schutz beginnt mit der zweiten Datei, in einem Programm, das die erste aufbewahrt hat.
- Es ersetzt weder den Anruf unter einer bekannten Nummer noch das Vier-Augen-Prinzip.

## Was neu ist und was nicht

Die Kryptografie und der Schlüssel unter der Domain sind nicht neu: Signierte E-Mail (DKIM) und W3C Verifiable Credentials nutzen dieselben Bausteine. Wir haben keinen Standard und kein Produkt gefunden, das diese Teile mit den Stammdaten eines Unternehmens und einer Regel für eine geänderte Bankverbindung verbindet.

## Wo Sie anfangen

BIX 1.0 ist Draft 1 vom 05.12.2026. Ein Medientyp ist noch nicht registriert. Das Format ist offen, und jeder darf es umsetzen. Spezifikation, Beispiele, ein kostenloses Kommandozeilenwerkzeug und Leitfäden: https://github.com/max-hester/bix. Fragen und Hinweise: Eröffnen Sie dort ein Issue.
