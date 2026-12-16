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
