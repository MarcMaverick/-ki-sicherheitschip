# -ki-sicherheitschip
KI-Wächter für Krypto-Wallets auf dem Handy: prüft jede Signaturanfrage lokal auf Betrug und signiert mit Post-Quanten-Kryptografie (ML-DSA). Freischaltung per Vorauszahlung in PARUFYX. Prototyp mit Python, Android (Kotlin) und Smart Contract.
crypto-wallet, post-quantum-cryptography, ml-dsa, android, kotlin, solidity, smart-contracts, security, fraud-detection, bnb-smart-chain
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
- # Python
__pycache__/
*.pyc

# Android / Gradle / Kotlin
.gradle/
build/
local.properties
*.iml
.idea/

# Foundry
contracts/lib/
contracts/out/
contracts/cache/

# Geheimnisse niemals einchecken
.env
*.key
*.pem
keystore*
*.jks
# KI-Wächter: Prototyp-Kern

Lauffähiger Kern für Schritt 2 des Umsetzungsplans, in Python. Er zeigt die Logik; die Android-App wird später darauf aufgebaut.

## Inhalt

| Datei | Aufgabe |
|---|---|
| `guardian.py` | Wächter: bewertet eine Signaturanfrage mit Punktesystem (freigeben unter 30, warnen ab 30, blockieren ab 70) |
| `signer.py` | Signiert mit ML-DSA-65 (NIST FIPS 204), aber nur nach der Entscheidung des Wächters |
| `licensing.py` | Lizenz an die Wallet gebunden, mit Ablaufdatum, vom Anbieter mit ML-DSA signiert |
| `test_prototyp.py` | 14 Tests: Betrugsfälle, harmlose Fälle, Signieren, Lizenz |

## Starten

```
pip install dilithium-py
python3 -m unittest -v test_prototyp
```

## Was der Prototyp kann

- Blockiert bekannte Drainer-Adressen, unbegrenzte Freigaben an neue Verträge, Phishing-Permits und Anfragen, bei denen die Webseite etwas anderes behauptet als die Simulation zeigt
- Lässt harmlose Überweisungen durch, auch an neue Empfänger bei kleinen Beträgen
- Signiert blockierte Anfragen nie, auch nicht nach Bestätigung des Nutzers; bei einer Warnung braucht es die Bestätigung
- Prüft Lizenzen: gültig, abgelaufen, falsche Wallet, manipuliertes Ablaufdatum

## Was noch NICHT gebaut ist

- **Kein trainiertes KI-Modell.** Der Wächter ist ein Regelwerk. `model_score` in `guardian.py` ist der Platz für ein lokales Modell (TFLite/ONNX), das du mit Betrugsdaten trainierst.
- **Keine Anbindung an echte Wallets.** Die Anfragen sind hier Python-Objekte. Echte Anfragen müssen aus WalletConnect o. Ä. ausgelesen werden, und die Simulation (`simulated_action`) muss eine eigene Komponente liefern.
- **Schlüssel im Arbeitsspeicher.** In der App gehört der Schlüssel in den Android Keystore/StrongBox.
- **Die ML-DSA-Bibliothek ist reines Python** und für Tests gedacht, nicht für den Produktivbetrieb. Für die App eine geprüfte Bibliothek wie liboqs oder Bouncy Castle nehmen.
- **Keine Zahlungsprüfung auf der Blockchain.** `issue_license` darf erst nach bestätigter Zahlung aufgerufen werden; diese Prüfung (Smart Contract oder Zahlungs-Listener) fehlt.
- **Die Schwellen und Punkte sind Annahmen.** Sie müssen mit den Messwerten aus dem Nutzertest (Schritt 3) eingestellt werden.

## Nächste Schritte

1. Android-Projekt anlegen und `guardian.py` in Kotlin nachbauen (die Tests als Vorlage nehmen)
2. Anfragen über WalletConnect auslesen
3. Trainingsdaten aus öffentlich bekannten Betrugsfällen sammeln und das lokale Modell anbinden
4. Schlüssel und ML-DSA in den geschützten Speicher bzw. eine geprüfte Bibliothek verlegen

"""Wächter: bewertet eine Signaturanfrage lokal, bevor der Tresor signiert.

Stand: Regelwerk mit Punktesystem. Das ist noch KEIN trainiertes KI-Modell.
`model_score` ist der Platz, an dem später ein lokales Modell (TFLite/ONNX)
eingehängt wird; bis dahin zählt nur das Regelwerk.
"""
from dataclasses import dataclass, field
from typing import Callable, Optional

UNLIMITED = 2**256 - 1  # übliche "unbegrenzte" Token-Freigabe

WARN_AB = 30
BLOCK_AB = 70


@dataclass
class SignRequest:
    kind: str                      # "transfer", "approve", "permit", "contract_call"
    to: str                        # Empfänger bzw. Spender/Vertrag
    value_eur: float = 0.0         # Wert der Transaktion
    approve_amount: int = 0        # bei approve/permit
    contract_age_days: Optional[int] = None  # Alter des Vertrags, falls bekannt
    contract_verified: bool = True  # Quellcode des Vertrags veröffentlicht?
    claimed_action: str = ""       # was die Webseite behauptet, z. B. "claim"
    simulated_action: str = ""     # was die Simulation zeigt, z. B. "transfer"
    from_phishing_site: bool = False


@dataclass
class WalletContext:
    known_recipients: set = field(default_factory=set)
    drainer_addresses: set = field(default_factory=set)
    typical_value_eur: float = 100.0  # üblicher Betrag des Nutzers


@dataclass
class Verdict:
    decision: str                  # "allow" | "warn" | "block"
    score: int
    reasons: list


def assess(req: SignRequest, ctx: WalletContext,
           model_score: Optional[Callable[[SignRequest], int]] = None) -> Verdict:
    score = 0
    reasons = []

    def add(points: int, text: str):
        nonlocal score
        score += points
        reasons.append(f"+{points}: {text}")

    if req.to.lower() in {a.lower() for a in ctx.drainer_addresses}:
        add(100, "Empfänger steht auf der Liste bekannter Drainer-Adressen")

    if req.from_phishing_site:
        add(50, "Anfrage kommt von einer als Phishing markierten Webseite")

    if req.kind in ("approve", "permit") and req.approve_amount >= UNLIMITED:
        add(45, "unbegrenzte Token-Freigabe")

    if req.claimed_action and req.simulated_action and \
            req.claimed_action != req.simulated_action:
        add(60, f"Webseite sagt '{req.claimed_action}', Simulation zeigt "
                f"'{req.simulated_action}'")

    if req.contract_age_days is not None and req.contract_age_days < 3:
        add(25, "Vertrag ist jünger als 3 Tage")

    if not req.contract_verified and req.kind != "transfer":
        add(20, "Quellcode des Vertrags nicht veröffentlicht")

    if req.kind == "transfer" and req.to.lower() not in \
            {a.lower() for a in ctx.known_recipients}:
        add(10, "neuer Empfänger")

    if req.value_eur > 5 * max(ctx.typical_value_eur, 1.0):
        add(20, "Betrag deutlich über dem üblichen Betrag")

    if model_score is not None:
        add(max(0, min(model_score(req), 40)), "lokales KI-Modell")

    if score >= BLOCK_AB:
        decision = "block"
    elif score >= WARN_AB:
        decision = "warn"
    else:
        decision = "allow"
    return Verdict(decision, score, reasons)
    """Signieren mit ML-DSA-65 (NIST FIPS 204), aber nur nach der Wächter-Entscheidung.

ACHTUNG Prototyp: Der private Schlüssel liegt hier im Arbeitsspeicher. In der
Android-App gehört er in den geschützten Speicher (Keystore/StrongBox).
Die Bibliothek `dilithium-py` ist reines Python und für Tests gedacht, nicht
für den Produktivbetrieb.
"""
from dilithium_py.ml_dsa import ML_DSA_65

from guardian import SignRequest, WalletContext, Verdict, assess


class Refused(Exception):
    pass


class GuardedSigner:
    def __init__(self):
        self.public_key, self._secret_key = ML_DSA_65.keygen()

    def sign(self, message: bytes, req: SignRequest, ctx: WalletContext,
             user_confirmed: bool = False) -> tuple:
        verdict = assess(req, ctx)
        if verdict.decision == "block":
            raise Refused(f"blockiert (Score {verdict.score}): "
                          + "; ".join(verdict.reasons))
        if verdict.decision == "warn" and not user_confirmed:
            raise Refused(f"Warnung, Bestätigung des Nutzers fehlt (Score "
                          f"{verdict.score}): " + "; ".join(verdict.reasons))
        return ML_DSA_65.sign(self._secret_key, message), verdict


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    return ML_DSA_65.verify(public_key, message, signature)
    """Lizenz: an die Wallet-Adresse gebunden, mit Ablaufdatum, vom Anbieter signiert.

Ablauf: Zahlung wird geprüft -> issue_license() -> App ruft check_license()
bei jedem Start auf. Die Zahlungsprüfung auf der Blockchain ist hier NICHT
gebaut; `issue_license` darf erst nach bestätigter Zahlung aufgerufen werden.
"""
import json
import time
from dilithium_py.ml_dsa import ML_DSA_65

TIERS = ("basis", "plus", "pro")


def new_vendor_keys():
    return ML_DSA_65.keygen()  # (öffentlich, geheim); geheimer Schlüssel bleibt beim Anbieter


def issue_license(vendor_secret_key: bytes, wallet: str, tier: str,
                  days: int, now: float = None) -> dict:
    if tier not in TIERS:
        raise ValueError("unbekannte Stufe")
    now = time.time() if now is None else now
    payload = {"wallet": wallet.lower(), "tier": tier,
               "expires": int(now + days * 86400)}
    blob = json.dumps(payload, sort_keys=True).encode()
    return {"payload": payload, "signature": ML_DSA_65.sign(vendor_secret_key, blob)}


def check_license(vendor_public_key: bytes, lic: dict, wallet: str,
                  now: float = None) -> tuple:
    """Gibt (gültig, Grund) zurück."""
    now = time.time() if now is None else now
    blob = json.dumps(lic["payload"], sort_keys=True).encode()
    if not ML_DSA_65.verify(vendor_public_key, blob, lic["signature"]):
        return False, "Signatur der Lizenz ungültig"
    if lic["payload"]["wallet"] != wallet.lower():
        return False, "Lizenz gehört zu einer anderen Wallet"
    if lic["payload"]["expires"] < now:
        return False, "Lizenz abgelaufen"
    return True, "gültig"
    import unittest

from guardian import SignRequest, WalletContext, assess, UNLIMITED
from signer import GuardedSigner, Refused, verify
import licensing

CTX = WalletContext(
    known_recipients={"0xFreund"},
    drainer_addresses={"0xDrainer"},
    typical_value_eur=100.0,
)


class WaechterBetrug(unittest.TestCase):
    def test_bekannter_drainer_wird_blockiert(self):
        v = assess(SignRequest("transfer", "0xDrainer", 50), CTX)
        self.assertEqual(v.decision, "block")

    def test_unbegrenzte_freigabe_an_neuen_vertrag_wird_blockiert(self):
        v = assess(SignRequest("approve", "0xNeu", approve_amount=UNLIMITED,
                               contract_age_days=1, contract_verified=False), CTX)
        self.assertEqual(v.decision, "block")

    def test_claim_der_in_wahrheit_ueberweisung_ist(self):
        v = assess(SignRequest("contract_call", "0xX", 800,
                               claimed_action="claim",
                               simulated_action="transfer"), CTX)
        self.assertIn(v.decision, ("warn", "block"))

    def test_permit_von_phishing_seite(self):
        v = assess(SignRequest("permit", "0xX", approve_amount=UNLIMITED,
                               from_phishing_site=True), CTX)
        self.assertEqual(v.decision, "block")


class WaechterHarmlos(unittest.TestCase):
    def test_ueberweisung_an_bekannten_empfaenger(self):
        v = assess(SignRequest("transfer", "0xFreund", 40), CTX)
        self.assertEqual(v.decision, "allow")

    def test_neuer_empfaenger_kleiner_betrag_ist_kein_alarm(self):
        v = assess(SignRequest("transfer", "0xNeuerFreund", 40), CTX)
        self.assertEqual(v.decision, "allow")

    def test_begrenzte_freigabe_an_etablierten_vertrag(self):
        v = assess(SignRequest("approve", "0xDex", approve_amount=1000,
                               contract_age_days=900), CTX)
        self.assertEqual(v.decision, "allow")


class Signieren(unittest.TestCase):
    def test_harmlos_wird_signiert_und_verifiziert(self):
        s = GuardedSigner()
        msg = b"tx-1"
        sig, _ = s.sign(msg, SignRequest("transfer", "0xFreund", 40), CTX)
        self.assertTrue(verify(s.public_key, msg, sig))
        self.assertFalse(verify(s.public_key, b"tx-2", sig))

    def test_blockierte_anfrage_wird_nie_signiert_auch_nicht_bestaetigt(self):
        s = GuardedSigner()
        with self.assertRaises(Refused):
            s.sign(b"x", SignRequest("transfer", "0xDrainer", 5), CTX,
                   user_confirmed=True)

    def test_warnung_braucht_bestaetigung(self):
        s = GuardedSigner()
        req = SignRequest("transfer", "0xNeu", 900)  # neu (+10), hoher Betrag (+20)
        self.assertEqual(assess(req, CTX).decision, "warn")
        with self.assertRaises(Refused):
            s.sign(b"x", req, CTX)
        sig, _ = s.sign(b"x", req, CTX, user_confirmed=True)
        self.assertTrue(verify(s.public_key, b"x", sig))


class Lizenz(unittest.TestCase):
    def setUp(self):
        self.vpk, self.vsk = licensing.new_vendor_keys()
        self.lic = licensing.issue_license(self.vsk, "0xAbC", "plus", 30, now=1000)

    def test_gueltig(self):
        ok, _ = licensing.check_license(self.vpk, self.lic, "0xabc", now=2000)
        self.assertTrue(ok)

    def test_abgelaufen(self):
        ok, grund = licensing.check_license(self.vpk, self.lic, "0xabc",
                                            now=1000 + 31 * 86400)
        self.assertFalse(ok)
        self.assertIn("abgelaufen", grund)

    def test_andere_wallet(self):
        ok, _ = licensing.check_license(self.vpk, self.lic, "0xFremd", now=2000)
        self.assertFalse(ok)

    def test_manipuliertes_ablaufdatum(self):
        self.lic["payload"]["expires"] += 10**7
        ok, grund = licensing.check_license(self.vpk, self.lic, "0xabc", now=2000)
        self.assertFalse(ok)
        self.assertIn("Signatur", grund)


if __name__ == "__main__":
    unittest.main(verbosity=2)
    # KI-Wächter: Android-Prototyp

Android-Projekt (Kotlin), das den Python-Prototyp nachbaut. Zwei Module:

| Modul | Inhalt | Status |
|---|---|---|
| `core/` | Wächter (`Guardian.kt`) und Lizenzprüfung (`License.kt`), reine Kotlin-Logik ohne Android | **getestet**: 14 Tests laufen durch |
| `app/` | Android-App: Demo-Oberfläche (`MainActivity.kt`) und ML-DSA über Bouncy Castle (`PqcSigner.kt`) | **nicht gebaut und nicht getestet** |

## Logik prüfen (ohne Android)

Mit dem Kotlin-Compiler ([Download](https://kotlinlang.org/docs/command-line.html)):

```
KOTLINC=/pfad/zu/kotlinc/bin/kotlinc ./run_core_tests.sh
```

Erwartet: `14 bestanden, 0 fehlgeschlagen`.

## App bauen und aufs Handy bringen

1. Android Studio installieren und diesen Ordner (`KiWaechterApp`) öffnen. Es lädt die Abhängigkeiten und legt den Gradle-Wrapper selbst an.
2. Handy per USB anschließen (Entwickleroptionen und USB-Debugging aktivieren) oder einen Emulator starten.
3. Auf "Run" klicken. Die App zeigt acht Beispielanfragen mit der Bewertung des Wächters.

Beim ersten Bauen können Kleinigkeiten auftreten, die hier nicht prüfbar waren: Versionen der Gradle-Plugins und von Bouncy Castle (`app/build.gradle.kts`, `build.gradle.kts`) und die Klassennamen in `PqcSigner.kt`.

## Was noch fehlt

- **Kein trainiertes KI-Modell.** Der Wächter ist ein Regelwerk mit Punkten (warnen ab 30, blockieren ab 70). Die Schwellen sind Annahmen und müssen mit den Messwerten aus dem Nutzertest eingestellt werden. `modelScore` in `Guardian.kt` ist der Platz für ein lokales Modell.
- **Keine Anbindung an echte Wallets.** Die Anfragen in der App sind feste Beispiele. Echte Anfragen müssen über WalletConnect o. Ä. ausgelesen werden, und die Simulation (`simulatedAction`) braucht eine eigene Komponente.
- **Schlüssel im Arbeitsspeicher.** Der private Schlüssel gehört verschlüsselt in den Android Keystore.
- **Lizenz nur als Logik.** Die App prüft noch keine echte Lizenz: Es fehlen der öffentliche Anbieter-Schlüssel (`VendorKey`), das Einlesen einer Lizenz und die Zahlungsprüfung auf der Blockchain.
- **Kein Internetzugriff in der App.** Das ist Absicht, ändert sich aber, sobald Simulation oder Lizenz-Download dazukommen.
- **Noch kein Release.** Für eine Weitergabe braucht die App einen Signaturschlüssel für Android und eine Prüfung der Rechtspunkte aus dem Umsetzungsplan.
- pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "KiWaechter"
include(":core", ":app")
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.1.0" apply false
    id("org.jetbrains.kotlin.jvm") version "2.1.0" apply false
}
org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8
kotlin.code.style=official
android.nonTransitiveRClass=true
#!/usr/bin/env bash
# Prüft die reine Kotlin-Logik (Wächter + Lizenz) ohne Android.
# Braucht nur den Kotlin-Compiler: https://kotlinlang.org/docs/command-line.html
# Aufruf: KOTLINC=/pfad/zu/kotlinc/bin/kotlinc ./run_core_tests.sh   (oder kotlinc im PATH)
set -euo pipefail
cd "$(dirname "$0")"
KOTLINC="${KOTLINC:-kotlinc}"
OUT="$(mktemp -d)"
"$KOTLINC" -d "$OUT" core/src/main/kotlin/de/kiwaechter/core/*.kt core/src/test/kotlin/*.kt
STDLIB="$(dirname "$KOTLINC")/../lib/kotlin-stdlib.jar"
java -cp "$OUT:$STDLIB" de.kiwaechter.core.CoreTestsKt
plugins {
    id("org.jetbrains.kotlin.jvm")
}

kotlin {
    jvmToolchain(17)
}

// Führt die Kern-Tests aus: ./gradlew :core:coreTests
tasks.register<JavaExec>("coreTests") {
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("de.kiwaechter.core.CoreTestsKt")
}
package de.kiwaechter.core

import java.math.BigInteger

/**
 * Wächter: bewertet eine Signaturanfrage lokal, bevor signiert wird.
 *
 * Stand: Regelwerk mit Punktesystem, 1:1 vom Python-Prototyp übernommen.
 * Das ist noch KEIN trainiertes KI-Modell. [modelScore] ist der Platz, an dem
 * später ein lokales Modell (TFLite/ONNX) eingehängt wird.
 */

val UNLIMITED: BigInteger = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)

const val WARN_AB = 30
const val BLOCK_AB = 70

enum class Decision { ALLOW, WARN, BLOCK }

enum class Kind { TRANSFER, APPROVE, PERMIT, CONTRACT_CALL }

data class SignRequest(
    val kind: Kind,
    val to: String,
    val valueEur: Double = 0.0,
    val approveAmount: BigInteger = BigInteger.ZERO,
    val contractAgeDays: Int? = null,
    val contractVerified: Boolean = true,
    val claimedAction: String = "",
    val simulatedAction: String = "",
    val fromPhishingSite: Boolean = false,
)

data class WalletContext(
    val knownRecipients: Set<String> = emptySet(),
    val drainerAddresses: Set<String> = emptySet(),
    val typicalValueEur: Double = 100.0,
)

data class Verdict(val decision: Decision, val score: Int, val reasons: List<String>)

fun assess(
    req: SignRequest,
    ctx: WalletContext,
    modelScore: ((SignRequest) -> Int)? = null,
): Verdict {
    var score = 0
    val reasons = mutableListOf<String>()

    fun add(points: Int, text: String) {
        score += points
        reasons += "+$points: $text"
    }

    val drainers = ctx.drainerAddresses.map { it.lowercase() }.toSet()
    val known = ctx.knownRecipients.map { it.lowercase() }.toSet()
    val to = req.to.lowercase()

    if (to in drainers) add(100, "Empfänger steht auf der Liste bekannter Drainer-Adressen")

    if (req.fromPhishingSite) add(50, "Anfrage kommt von einer als Phishing markierten Webseite")

    if ((req.kind == Kind.APPROVE || req.kind == Kind.PERMIT) && req.approveAmount >= UNLIMITED) {
        add(45, "unbegrenzte Token-Freigabe")
    }

    if (req.claimedAction.isNotEmpty() && req.simulatedAction.isNotEmpty() &&
        req.claimedAction != req.simulatedAction
    ) {
        add(60, "Webseite sagt '${req.claimedAction}', Simulation zeigt '${req.simulatedAction}'")
    }

    val age = req.contractAgeDays
    if (age != null && age < 3) add(25, "Vertrag ist jünger als 3 Tage")

    if (!req.contractVerified && req.kind != Kind.TRANSFER) {
        add(20, "Quellcode des Vertrags nicht veröffentlicht")
    }

    if (req.kind == Kind.TRANSFER && to !in known) add(10, "neuer Empfänger")

    if (req.valueEur > 5 * maxOf(ctx.typicalValueEur, 1.0)) {
        add(20, "Betrag deutlich über dem üblichen Betrag")
    }

    if (modelScore != null) {
        add(modelScore(req).coerceIn(0, 40), "lokales KI-Modell")
    }

    val decision = when {
        score >= BLOCK_AB -> Decision.BLOCK
        score >= WARN_AB -> Decision.WARN
        else -> Decision.ALLOW
    }
    return Verdict(decision, score, reasons)
}
package de.kiwaechter.core

/**
 * Lizenz: an die Wallet-Adresse gebunden, mit Ablaufdatum, vom Anbieter signiert.
 *
 * Die Prüfung der Signatur steckt hinter [SignatureVerifier]. In der App ist das
 * ML-DSA über Bouncy Castle (siehe app/PqcSigner.kt), in den Tests eine Attrappe.
 */

interface SignatureVerifier {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

data class LicensePayload(val wallet: String, val tier: String, val expires: Long)

class License(val payload: LicensePayload, val signature: ByteArray)

data class LicenseResult(val valid: Boolean, val reason: String)

/**
 * Die Bytes, die der Anbieter signiert. Das Format muss EXAKT dem Python-Prototyp
 * entsprechen (json.dumps mit sort_keys=True), sonst passt die Signatur nicht.
 */
fun canonicalBytes(p: LicensePayload): ByteArray =
    """{"expires": ${p.expires}, "tier": "${p.tier}", "wallet": "${p.wallet.lowercase()}"}"""
        .toByteArray(Charsets.UTF_8)

fun checkLicense(
    vendorPublicKey: ByteArray,
    lic: License,
    wallet: String,
    nowSeconds: Long,
    verifier: SignatureVerifier,
): LicenseResult {
    if (!verifier.verify(vendorPublicKey, canonicalBytes(lic.payload), lic.signature)) {
        return LicenseResult(false, "Signatur der Lizenz ungültig")
    }
    if (lic.payload.wallet.lowercase() != wallet.lowercase()) {
        return LicenseResult(false, "Lizenz gehört zu einer anderen Wallet")
    }
    if (lic.payload.expires < nowSeconds) {
        return LicenseResult(false, "Lizenz abgelaufen")
    }
    return LicenseResult(true, "gültig")
}package de.kiwaechter.core

import java.math.BigInteger
import java.security.MessageDigest
import kotlin.system.exitProcess

// Einfacher Test-Läufer ohne Zusatzbibliotheken, spiegelt test_prototyp.py.

private var failed = 0
private var passed = 0

private fun test(name: String, block: () -> Unit) {
    try {
        block()
        passed++
        println("ok      $name")
    } catch (e: Throwable) {
        failed++
        println("FEHLER  $name: ${e.message}")
    }
}

private fun check(cond: Boolean, msg: String) {
    if (!cond) throw AssertionError(msg)
}

private fun expect(expected: Decision, actual: Verdict) =
    check(actual.decision == expected, "erwartet $expected, war ${actual.decision} (Score ${actual.score})")

// Attrappe für ML-DSA: "Signatur" = SHA-256(Schlüssel + Nachricht). Nur zum Testen der Lizenz-Logik.
private object FakeCrypto : SignatureVerifier {
    fun sign(key: ByteArray, msg: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(key + msg)

    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray) =
        sign(publicKey, message).contentEquals(signature)
}

private val CTX = WalletContext(
    knownRecipients = setOf("0xFreund"),
    drainerAddresses = setOf("0xDrainer"),
    typicalValueEur = 100.0,
)

private val VENDOR_KEY = "vendor".toByteArray()

private fun issue(wallet: String, tier: String, expires: Long): License {
    val p = LicensePayload(wallet.lowercase(), tier, expires)
    return License(p, FakeCrypto.sign(VENDOR_KEY, canonicalBytes(p)))
}

fun main() {
    // --- Betrugsfälle ---
    test("bekannter Drainer wird blockiert") {
        expect(Decision.BLOCK, assess(SignRequest(Kind.TRANSFER, "0xDrainer", 50.0), CTX))
    }
    test("unbegrenzte Freigabe an neuen Vertrag wird blockiert") {
        expect(
            Decision.BLOCK,
            assess(
                SignRequest(
                    Kind.APPROVE, "0xNeu", approveAmount = UNLIMITED,
                    contractAgeDays = 1, contractVerified = false,
                ),
                CTX,
            ),
        )
    }
    test("Claim, der in Wahrheit eine Überweisung ist") {
        val v = assess(
            SignRequest(
                Kind.CONTRACT_CALL, "0xX", 800.0,
                claimedAction = "claim", simulatedAction = "transfer",
            ),
            CTX,
        )
        check(v.decision != Decision.ALLOW, "darf nicht freigegeben werden")
    }
    test("Permit von Phishing-Seite wird blockiert") {
        expect(
            Decision.BLOCK,
            assess(SignRequest(Kind.PERMIT, "0xX", approveAmount = UNLIMITED, fromPhishingSite = true), CTX),
        )
    }

    // --- Harmlose Fälle ---
    test("Überweisung an bekannten Empfänger") {
        expect(Decision.ALLOW, assess(SignRequest(Kind.TRANSFER, "0xFreund", 40.0), CTX))
    }
    test("neuer Empfänger, kleiner Betrag ist kein Alarm") {
        expect(Decision.ALLOW, assess(SignRequest(Kind.TRANSFER, "0xNeuerFreund", 40.0), CTX))
    }
    test("begrenzte Freigabe an etablierten Vertrag") {
        expect(
            Decision.ALLOW,
            assess(SignRequest(Kind.APPROVE, "0xDex", approveAmount = BigInteger.valueOf(1000), contractAgeDays = 900), CTX),
        )
    }
    test("Warnung bei neuem Empfänger und hohem Betrag") {
        expect(Decision.WARN, assess(SignRequest(Kind.TRANSFER, "0xNeu", 900.0), CTX))
    }
    test("Groß-/Kleinschreibung der Drainer-Adresse ist egal") {
        expect(Decision.BLOCK, assess(SignRequest(Kind.TRANSFER, "0xDRAINER", 5.0), CTX))
    }

    // --- Lizenz ---
    test("Lizenz-Format stimmt mit dem Python-Prototyp überein") {
        val bytes = String(canonicalBytes(LicensePayload("0xAbC", "plus", 87400)), Charsets.UTF_8)
        check(bytes == """{"expires": 87400, "tier": "plus", "wallet": "0xabc"}""", "war: $bytes")
    }
    test("Lizenz gültig") {
        val r = checkLicense(VENDOR_KEY, issue("0xAbC", "plus", 5000), "0xabc", 2000, FakeCrypto)
        check(r.valid, r.reason)
    }
    test("Lizenz abgelaufen") {
        val r = checkLicense(VENDOR_KEY, issue("0xAbC", "plus", 1000), "0xabc", 2000, FakeCrypto)
        check(!r.valid && r.reason.contains("abgelaufen"), r.reason)
    }
    test("Lizenz einer anderen Wallet") {
        val r = checkLicense(VENDOR_KEY, issue("0xAbC", "plus", 5000), "0xFremd", 2000, FakeCrypto)
        check(!r.valid && r.reason.contains("anderen Wallet"), r.reason)
    }
    test("manipuliertes Ablaufdatum") {
        val lic = issue("0xAbC", "plus", 1000)
        val faked = License(lic.payload.copy(expires = 99999999), lic.signature)
        val r = checkLicense(VENDOR_KEY, faked, "0xabc", 2000, FakeCrypto)
        check(!r.valid && r.reason.contains("Signatur"), r.reason)
    }

    println("\n$passed bestanden, $failed fehlgeschlagen")
    if (failed > 0) exitProcess(1)
}
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "de.kiwaechter.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "de.kiwaechter.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1-prototyp"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":core"))
    // ML-DSA (NIST FIPS 204). Version beim ersten Bauen prüfen und ggf. aktualisieren.
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
}
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <!-- Bewusst keine Internet-Berechtigung: Die Prüfung läuft komplett lokal. -->

    <application
        android:allowBackup="false"
        android:label="KI-Wächter"
        android:theme="@android:style/Theme.DeviceDefault.Light">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>

</manifest>
package de.kiwaechter.app

import de.kiwaechter.core.SignatureVerifier
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.SecureRandom

/**
 * ML-DSA-65 (NIST FIPS 204) über Bouncy Castle.
 *
 * NICHT GETESTET: Diese Datei konnte in der Entwicklungsumgebung nicht gebaut
 * werden (kein Zugriff auf die Maven-Server). Beim ersten Bauen in Android
 * Studio müssen Klassennamen und Version von Bouncy Castle geprüft werden.
 *
 * Der private Schlüssel liegt hier im Arbeitsspeicher. Für die echte App gehört
 * er verschlüsselt in den Android Keystore (Master-Key in StrongBox, falls
 * vorhanden), denn der Keystore selbst kann ML-DSA nicht direkt.
 */
class PqcSigner {
    private val params = MLDSAParameters.ml_dsa_65
    private val privateKey: MLDSAPrivateKeyParameters
    val publicKey: ByteArray

    init {
        val gen = MLDSAKeyPairGenerator()
        gen.init(MLDSAKeyGenerationParameters(SecureRandom(), params))
        val pair = gen.generateKeyPair()
        privateKey = pair.private as MLDSAPrivateKeyParameters
        publicKey = (pair.public as MLDSAPublicKeyParameters).encoded
    }

    fun sign(message: ByteArray): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, privateKey as AsymmetricKeyParameter)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }
}

/** Prüft Signaturen, zum Beispiel die Lizenz des Anbieters. */
class BcMlDsaVerifier : SignatureVerifier {
    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val pub = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey)
        val signer = MLDSASigner()
        signer.init(false, pub)
        signer.update(message, 0, message.size)
        return signer.verifySignature(signature)
    }
}
package de.kiwaechter.app

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import de.kiwaechter.core.Decision
import de.kiwaechter.core.Kind
import de.kiwaechter.core.SignRequest
import de.kiwaechter.core.UNLIMITED
import de.kiwaechter.core.WalletContext
import de.kiwaechter.core.assess
import java.math.BigInteger

/**
 * Demo-Oberfläche: zeigt, wie der Wächter typische Anfragen bewertet.
 * Noch ohne echte Wallet-Anbindung. Die Beispiele spiegeln die Tests.
 */
class MainActivity : Activity() {

    private data class Szenario(val titel: String, val anfrage: SignRequest)

    private val ctx = WalletContext(
        knownRecipients = setOf("0xFreund"),
        drainerAddresses = setOf("0xDrainer"),
        typicalValueEur = 100.0,
    )

    private val szenarien = listOf(
        Szenario("Überweisung 40 € an bekannten Freund",
            SignRequest(Kind.TRANSFER, "0xFreund", 40.0)),
        Szenario("Überweisung 40 € an neuen Empfänger",
            SignRequest(Kind.TRANSFER, "0xNeuerFreund", 40.0)),
        Szenario("Überweisung 900 € an neuen Empfänger",
            SignRequest(Kind.TRANSFER, "0xNeu", 900.0)),
        Szenario("Begrenzte Freigabe an etablierte Börse",
            SignRequest(Kind.APPROVE, "0xDex", approveAmount = BigInteger.valueOf(1000), contractAgeDays = 900)),
        Szenario("\"Claim\", der in Wahrheit eine Überweisung ist",
            SignRequest(Kind.CONTRACT_CALL, "0xX", 800.0, claimedAction = "claim", simulatedAction = "transfer")),
        Szenario("Unbegrenzte Freigabe an neuen, ungeprüften Vertrag",
            SignRequest(Kind.APPROVE, "0xNeu", approveAmount = UNLIMITED, contractAgeDays = 1, contractVerified = false)),
        Szenario("Permit von Phishing-Seite",
            SignRequest(Kind.PERMIT, "0xX", approveAmount = UNLIMITED, fromPhishingSite = true)),
        Szenario("Überweisung an bekannte Drainer-Adresse",
            SignRequest(Kind.TRANSFER, "0xDrainer", 50.0)),
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val liste = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(24), dp(16), dp(24))
        }

        liste.addView(text("KI-Wächter (Prototyp)", 22f, bold = true))
        liste.addView(text(
            "Demo-Modus: So bewertet der Wächter typische Signaturanfragen. " +
                "Die Lizenzprüfung ist noch nicht mit einem echten Anbieter-Schlüssel verbunden.",
            14f, color = Color.DKGRAY,
        ))

        for (s in szenarien) {
            val v = assess(s.anfrage, ctx)
            val (label, farbe) = when (v.decision) {
                Decision.ALLOW -> "FREIGEGEBEN" to Color.rgb(0x1B, 0x7F, 0x3B)
                Decision.WARN -> "WARNUNG" to Color.rgb(0xB2, 0x6A, 0x00)
                Decision.BLOCK -> "BLOCKIERT" to Color.rgb(0xB0, 0x1E, 0x1E)
            }
            liste.addView(text(s.titel, 16f, bold = true).apply { setPadding(0, dp(20), 0, 0) })
            liste.addView(text("$label (Score ${v.score})", 15f, color = farbe, bold = true))
            for (grund in v.reasons) liste.addView(text(grund, 13f, color = Color.DKGRAY))
        }

        setContentView(ScrollView(this).apply { addView(liste) })
    }

    private fun text(t: String, size: Float, color: Int = Color.BLACK, bold: Boolean = false) =
        TextView(this).apply {
            text = t
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
}
# LicenseShop: Lizenzen gegen PARUFYX

Smart Contract für den Verkauf der KI-Wächter-Lizenz gegen Zahlung in PARUFYX.

> **STAND: Entwurf, getestet, aber ohne Audit.** Der Contract kompiliert (Solc 0.8.28) und 19 Tests laufen durch (Foundry 1.5.1). Die Tests nutzen ein einfaches Test-Token, nicht PARUFYX selbst. Nicht mit echtem Geld einsetzen, bevor ein unabhängiges Audit vorliegt und du den Kauf einmal mit dem echten PARUFYX auf einem Testnetz durchgespielt hast.

## Ablauf

1. Nutzer erteilt dem Contract eine Freigabe (`approve`) für PARUFYX.
2. Nutzer ruft `buy(stufe, perioden, maxKosten)` auf. Die Token gehen direkt an die Kasse (`treasury`).
3. Der Contract speichert Stufe und Ablaufdatum der zahlenden Wallet und sendet das Event `LicenseBought`.
4. Ein Dienst des Anbieters liest das Event und stellt die signierte Offline-Lizenz für die App aus (Format wie in `licensing.py` und `License.kt`). **Dieser Dienst ist noch nicht gebaut.**

Die App braucht dadurch keinen Internetzugriff für die Lizenzprüfung: Sie prüft nur die signierte Lizenz auf dem Handy.

## Festlegungen in Version 1

| Thema | Regel |
|---|---|
| Laufzeit | eine Periode = 30 Tage, höchstens 12 Perioden im Voraus bezahlbar |
| Stufen | Basis, Plus, Pro, jeweils eigener Preis pro Periode |
| Verlängerung | gleiche Stufe verlängert ab dem alten Ablaufdatum |
| Stufenwechsel | erst nach Ablauf der laufenden Lizenz |
| Preis | in PARUFYX, vom Besitzer gesetzt, der 20-%-Rabatt ist schon eingerechnet |
| Preisschutz | `maxKosten` lässt den Kauf scheitern, wenn der Preis inzwischen gestiegen ist |
| Rückerstattung | keine |
| Notbremse | `pause()` stoppt neue Käufe, bestehende Lizenzen bleiben gültig |
| Besitzerwechsel | in zwei Schritten (vorschlagen, dann annehmen), schützt vor Tippfehlern |

## Offene Entscheidungen für dich

- **Preise in PARUFYX:** Dein Token hat eine Bonding Curve, sein Wert in Euro schwankt. Der Besitzer muss die Preise per `setPrice` regelmäßig anpassen, sonst wird die Lizenz zu teuer oder zu billig. Eine automatische Kopplung an einen Euro-Preis (Preis-Orakel) ist nicht gebaut und müsste geprüft werden.
- **Stufenwechsel und Rückerstattung:** Soll es Upgrades mitten in der Laufzeit oder Rückerstattungen geben? Beides ist hier bewusst nicht enthalten.
- **Rechtliche Prüfung:** Siehe Schritt 4 im Umsetzungsplan (Token-Einstufung, Steuern, Abo-Regeln).

## Tests ausführen (am Computer, mit [Foundry](https://book.getfoundry.sh/getting-started/installation))

```
forge install OpenZeppelin/openzeppelin-contracts@v5.1.0 foundry-rs/forge-std
forge test -vv
```

Danach zuerst auf einem Testnetz der BNB Smart Chain bereitstellen, nicht im Hauptnetz. Alternativ lässt sich `src/LicenseShop.sol` auch in Remix öffnen (die OpenZeppelin-Importe löst Remix selbst auf).

## Bereitstellung (Konstruktor)

`LicenseShop(token, treasury, owner)`: PARUFYX-Adresse, Kassen-Wallet, Besitzer. Danach `setPrice` für jede Stufe aufrufen, sonst ist nichts käuflich. Für Besitzer und Kasse empfiehlt sich ein Multisig statt einer einzelnen Wallet.
[profile.default]
src = "src"
test = "test"
libs = ["lib"]
solc_version = "0.8.28"
optimizer = true
optimizer_runs = 200
# "paris" läuft auf allen gängigen EVM-Chains; auf BNB Smart Chain später prüfen, ob eine neuere Version geht.
evm_version = "paris"
@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/
forge-std/=lib/forge-std/src/
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title LicenseShop
 * @notice Verkauft Lizenzen für die KI-Wächter-App gegen Zahlung in PARUFYX.
 *         Die Lizenz gehört zur zahlenden Wallet und hat ein Ablaufdatum.
 *
 * STAND: Entwurf. Kompiliert (Solc 0.8.28) und mit 19 Foundry-Tests gegen ein
 *        Test-Token geprüft, aber KEIN Audit. Nicht mit echtem Geld einsetzen,
 *        bevor ein unabhängiges Audit vorliegt.
 *
 * Ablauf:
 *  1. Nutzer gibt dem Contract eine Freigabe (approve) für PARUFYX.
 *  2. Nutzer ruft buy(tier, periods, maxCost) auf; die Token gehen an die Kasse (treasury).
 *  3. Der Contract speichert Stufe und Ablaufdatum und sendet das Event LicenseBought.
 *  4. Ein Dienst des Anbieters (noch nicht gebaut) liest das Event und stellt die
 *     signierte Offline-Lizenz für die App aus (siehe licensing.py / License.kt).
 */
contract LicenseShop is Ownable2Step, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum Tier {
        None,
        Basis,
        Plus,
        Pro
    }

    struct License {
        Tier tier;
        uint64 expires;
    }

    /// Eine Laufzeit-Einheit (Abo-Periode).
    uint64 public constant PERIOD = 30 days;
    /// So weit im Voraus darf eine Lizenz höchstens bezahlt sein.
    uint32 public constant MAX_PERIODS = 12;

    /// Das Zahlungs-Token (PARUFYX). Danach nicht mehr änderbar.
    IERC20 public immutable token;
    /// Empfänger der Zahlungen.
    address public treasury;

    /// Preis pro Periode in kleinsten Token-Einheiten. Der 20-%-Rabatt ist hier schon
    /// eingerechnet; 0 bedeutet: Stufe ist nicht käuflich.
    mapping(Tier => uint256) public pricePerPeriod;

    mapping(address => License) private _licenses;

    event LicenseBought(address indexed wallet, Tier tier, uint32 periods, uint64 expires, uint256 paid);
    event PriceSet(Tier indexed tier, uint256 pricePerPeriod);
    event TreasurySet(address indexed treasury);

    error InvalidTier();
    error InvalidPeriods();
    error NotForSale();
    error TierChangeWhileActive();
    error TooFarAhead();
    error CostAboveMax(uint256 cost, uint256 maxCost);
    error ZeroAddress();

    constructor(IERC20 token_, address treasury_, address owner_) Ownable(owner_) {
        if (address(token_) == address(0) || treasury_ == address(0)) revert ZeroAddress();
        token = token_;
        treasury = treasury_;
        emit TreasurySet(treasury_);
    }

    // ---------------------------------------------------------------- Kauf

    /**
     * @param tier     gewünschte Stufe (Basis, Plus, Pro)
     * @param periods  Anzahl 30-Tage-Perioden (1 bis MAX_PERIODS)
     * @param maxCost  Höchstbetrag, den der Nutzer zu zahlen bereit ist. Schützt davor,
     *                 dass der Preis zwischen Absenden und Ausführung steigt.
     */
    function buy(Tier tier, uint32 periods, uint256 maxCost) external whenNotPaused nonReentrant {
        if (tier == Tier.None) revert InvalidTier();
        if (periods == 0 || periods > MAX_PERIODS) revert InvalidPeriods();

        uint256 price = pricePerPeriod[tier];
        if (price == 0) revert NotForSale();

        uint256 cost = price * periods;
        if (cost > maxCost) revert CostAboveMax(cost, maxCost);

        License memory current = _licenses[msg.sender];
        bool active = current.expires > block.timestamp;

        // Stufenwechsel erst nach Ablauf (Version 1, bewusst einfach gehalten).
        if (active && current.tier != tier) revert TierChangeWhileActive();

        uint256 start = active ? current.expires : block.timestamp;
        uint256 newExpires = start + uint256(PERIOD) * periods;
        if (newExpires > block.timestamp + uint256(PERIOD) * MAX_PERIODS) revert TooFarAhead();

        // Erst Zustand ändern, dann Token bewegen.
        _licenses[msg.sender] = License({tier: tier, expires: uint64(newExpires)});
        token.safeTransferFrom(msg.sender, treasury, cost);

        emit LicenseBought(msg.sender, tier, periods, uint64(newExpires), cost);
    }

    // ------------------------------------------------------------- Abfragen

    function licenseOf(address wallet) external view returns (Tier tier, uint64 expires, bool active) {
        License memory l = _licenses[wallet];
        return (l.tier, l.expires, l.expires > block.timestamp);
    }

    function isActive(address wallet) external view returns (bool) {
        return _licenses[wallet].expires > block.timestamp;
    }

    // ------------------------------------------------------------ Verwaltung

    /// Preis pro Periode setzen (kleinste Token-Einheiten, inkl. Rabatt). 0 = nicht käuflich.
    function setPrice(Tier tier, uint256 price) external onlyOwner {
        if (tier == Tier.None) revert InvalidTier();
        pricePerPeriod[tier] = price;
        emit PriceSet(tier, price);
    }

    function setTreasury(address newTreasury) external onlyOwner {
        if (newTreasury == address(0)) revert ZeroAddress();
        treasury = newTreasury;
        emit TreasurySet(newTreasury);
    }

    /// Notbremse: stoppt neue Käufe. Bereits gekaufte Lizenzen bleiben gültig.
    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }
}
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {LicenseShop} from "../src/LicenseShop.sol";

// Einfaches Test-Token, steht stellvertretend für PARUFYX.
contract MockToken is ERC20 {
    constructor() ERC20("Mock", "MOCK") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

// STAND: 19 Tests laufen durch (Foundry 1.5.1, Solc 0.8.28), gegen ein Test-Token statt PARUFYX.
contract LicenseShopTest is Test {
    LicenseShop shop;
    MockToken token;

    address owner = makeAddr("owner");
    address treasury = makeAddr("treasury");
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    uint256 constant P_BASIS = 100e18;
    uint256 constant P_PLUS = 300e18;
    uint256 constant P_PRO = 800e18;
    uint64 constant PERIOD = 30 days;

    function setUp() public {
        vm.warp(1_800_000_000);
        token = new MockToken();
        shop = new LicenseShop(IERC20(address(token)), treasury, owner);

        vm.startPrank(owner);
        shop.setPrice(LicenseShop.Tier.Basis, P_BASIS);
        shop.setPrice(LicenseShop.Tier.Plus, P_PLUS);
        shop.setPrice(LicenseShop.Tier.Pro, P_PRO);
        vm.stopPrank();

        token.mint(alice, 100_000e18);
        vm.prank(alice);
        token.approve(address(shop), type(uint256).max);
    }

    // --- Kauf ---

    function test_buyOnePeriod() public {
        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);

        (LicenseShop.Tier tier, uint64 expires, bool active) = shop.licenseOf(alice);
        assertEq(uint8(tier), uint8(LicenseShop.Tier.Basis));
        assertEq(expires, uint64(block.timestamp) + PERIOD);
        assertTrue(active);
        assertEq(token.balanceOf(treasury), P_BASIS);
        assertEq(token.balanceOf(alice), 100_000e18 - P_BASIS);
    }

    function test_extendAddsToCurrentExpiry() public {
        vm.startPrank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        (, uint64 first,) = shop.licenseOf(alice);

        vm.warp(block.timestamp + 10 days);
        shop.buy(LicenseShop.Tier.Basis, 2, 2 * P_BASIS);
        vm.stopPrank();

        (, uint64 second,) = shop.licenseOf(alice);
        assertEq(second, first + 2 * PERIOD); // verlängert ab dem alten Ablaufdatum
    }

    function test_licenseExpires() public {
        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        assertTrue(shop.isActive(alice));

        vm.warp(block.timestamp + PERIOD + 1);
        assertFalse(shop.isActive(alice));
    }

    function test_buyAfterExpiryStartsFromNow() public {
        vm.startPrank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        vm.warp(block.timestamp + 100 days);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        vm.stopPrank();

        (, uint64 expires,) = shop.licenseOf(alice);
        assertEq(expires, uint64(block.timestamp) + PERIOD);
    }

    function test_tierChangeWhileActiveReverts() public {
        vm.startPrank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        vm.expectRevert(LicenseShop.TierChangeWhileActive.selector);
        shop.buy(LicenseShop.Tier.Pro, 1, P_PRO);
        vm.stopPrank();
    }

    function test_tierChangeAfterExpiryWorks() public {
        vm.startPrank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        vm.warp(block.timestamp + PERIOD + 1);
        shop.buy(LicenseShop.Tier.Pro, 1, P_PRO);
        vm.stopPrank();

        (LicenseShop.Tier tier,,) = shop.licenseOf(alice);
        assertEq(uint8(tier), uint8(LicenseShop.Tier.Pro));
    }

    // --- Schutz vor Fehlern und Missbrauch ---

    function test_maxCostProtectsAgainstPriceIncrease() public {
        vm.prank(owner);
        shop.setPrice(LicenseShop.Tier.Basis, 150e18); // Preis steigt vor der Ausführung

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LicenseShop.CostAboveMax.selector, 150e18, P_BASIS));
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
    }

    function test_tooFarAheadReverts() public {
        vm.startPrank(alice);
        shop.buy(LicenseShop.Tier.Basis, 12, 12 * P_BASIS);
        vm.expectRevert(LicenseShop.TooFarAhead.selector);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        vm.stopPrank();
    }

    function test_moreThanMaxPeriodsReverts() public {
        vm.prank(alice);
        vm.expectRevert(LicenseShop.InvalidPeriods.selector);
        shop.buy(LicenseShop.Tier.Basis, 13, 13 * P_BASIS);
    }

    function test_zeroPeriodsReverts() public {
        vm.prank(alice);
        vm.expectRevert(LicenseShop.InvalidPeriods.selector);
        shop.buy(LicenseShop.Tier.Basis, 0, 0);
    }

    function test_tierNoneReverts() public {
        vm.prank(alice);
        vm.expectRevert(LicenseShop.InvalidTier.selector);
        shop.buy(LicenseShop.Tier.None, 1, type(uint256).max);
    }

    function test_priceZeroMeansNotForSale() public {
        vm.prank(owner);
        shop.setPrice(LicenseShop.Tier.Plus, 0);

        vm.prank(alice);
        vm.expectRevert(LicenseShop.NotForSale.selector);
        shop.buy(LicenseShop.Tier.Plus, 1, type(uint256).max);
    }

    function test_withoutAllowanceReverts() public {
        token.mint(bob, 1_000e18); // bob hat Token, aber keine Freigabe erteilt
        vm.prank(bob);
        vm.expectRevert();
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);

        assertFalse(shop.isActive(bob)); // keine Lizenz ohne Zahlung
    }

    // --- Verwaltung ---

    function test_pauseStopsPurchasesButKeepsLicenses() public {
        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);

        vm.prank(owner);
        shop.pause();

        assertTrue(shop.isActive(alice));
        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);

        vm.prank(owner);
        shop.unpause();
        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
    }

    function test_onlyOwnerCanAdminister() public {
        bytes memory err = abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice);

        vm.startPrank(alice);
        vm.expectRevert(err);
        shop.setPrice(LicenseShop.Tier.Basis, 1);
        vm.expectRevert(err);
        shop.setTreasury(alice);
        vm.expectRevert(err);
        shop.pause();
        vm.stopPrank();
    }

    function test_treasuryCannotBeZero() public {
        vm.prank(owner);
        vm.expectRevert(LicenseShop.ZeroAddress.selector);
        shop.setTreasury(address(0));
    }

    function test_changedTreasuryReceivesPayments() public {
        address newTreasury = makeAddr("newTreasury");
        vm.prank(owner);
        shop.setTreasury(newTreasury);

        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Basis, 1, P_BASIS);
        assertEq(token.balanceOf(newTreasury), P_BASIS);
        assertEq(token.balanceOf(treasury), 0);
    }

    function test_ownershipTransferIsTwoStep() public {
        vm.prank(owner);
        shop.transferOwnership(bob);
        assertEq(shop.owner(), owner); // noch nicht übergeben

        vm.prank(bob);
        shop.acceptOwnership();
        assertEq(shop.owner(), bob);
    }

    // --- Zufallstests ---

    function testFuzz_costAndExpiry(uint32 periods) public {
        periods = uint32(bound(periods, 1, 12));
        vm.prank(alice);
        shop.buy(LicenseShop.Tier.Plus, periods, P_PLUS * periods);

        (, uint64 expires,) = shop.licenseOf(alice);
        assertEq(expires, uint64(block.timestamp) + PERIOD * periods);
        assertEq(token.balanceOf(treasury), P_PLUS * periods);
    }
}
