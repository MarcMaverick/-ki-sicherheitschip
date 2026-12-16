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
}
package de.kiwaechter.core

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
