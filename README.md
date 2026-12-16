# KI-Sicherheitschip

Schutz für Krypto-Wallets auf dem Handy: ein KI-Wächter prüft jede Signaturanfrage lokal, bevor sie freigegeben wird, und signiert wird mit Post-Quanten-Kryptografie (ML-DSA, NIST FIPS 204). Die Software wird nur nach Vorauszahlung in PARUFYX freigeschaltet.

> **Stand: Prototyp.** Kein trainiertes KI-Modell, keine Anbindung an echte Wallets, kein Audit. Nicht mit echtem Geld einsetzen.

## Inhalt

| Ordner | Inhalt | Geprüft |
|---|---|---|
| `prototyp-python/` | Wächter (Regelwerk mit Punkten), ML-DSA-Signatur, Lizenzprüfung | 14 Tests laufen durch |
| `android-app/` | Android-Projekt in Kotlin; `core/` mit Wächter und Lizenz, `app/` mit Demo-Oberfläche und ML-DSA über Bouncy Castle | `core/`: 14 Tests laufen durch; `app/`: nicht gebaut |
| `contracts/` | Smart Contract `LicenseShop`: Lizenz kaufen gegen PARUFYX, mit Foundry-Tests | 19 Tests laufen durch (mit Test-Token), kein Audit |

Jeder Ordner hat eine eigene `README.md` mit Startanleitung und offenen Punkten.

## Ablauf

1. Nutzer zahlt in PARUFYX an den Contract (`contracts/`).
2. Ein Dienst des Anbieters stellt daraufhin die signierte Offline-Lizenz aus (noch nicht gebaut; Format siehe `licensing.py` und `License.kt`).
3. Die App (`android-app/`) prüft die Lizenz bei jedem Start und lässt den Wächter jede Signaturanfrage bewerten.

## Was noch fehlt

- Lizenz-Dienst (liest das Kaufereignis und stellt die Lizenz aus)
- Trainiertes lokales KI-Modell; die Schwellen im Regelwerk sind Annahmen
- Anbindung an echte Wallets (zum Beispiel über WalletConnect) und eine Simulation der Transaktion
- Schlüssel im geschützten Android-Speicher statt im Arbeitsspeicher
- Preis-Kopplung an den Euro-Wert von PARUFYX
- Nutzertest, rechtliche Prüfung (Token-Einstufung, Steuern, Abo-Regeln, Cyber Resilience Act) und Audit des Contracts
