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
