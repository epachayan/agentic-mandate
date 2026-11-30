import json
import pathlib
import time

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mandate_orchestrator import canon
from mandate_orchestrator.graph import rules
from mandate_orchestrator.security.tokens import NotLinked, TokenService
from mandate_orchestrator.security.vault import Keyring, VaultError

VECTORS = json.loads((pathlib.Path(__file__).resolve().parents[3] / "contracts/testdata/intent-vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("v", VECTORS["canonicalization"], ids=lambda v: v["name"])
def test_canonicalization_vectors(v):
    assert canon.canonicalize(v["input"]) == v["canonical"]
    assert canon.hash_map(v["input"]) == v["intent_hash"]


@pytest.mark.parametrize("v", VECTORS["valid"], ids=lambda v: v["name"])
def test_valid_vectors(v):
    assert canon.Intent.parse(v["input"]).hash() == v["intent_hash"]


@pytest.mark.parametrize("v", VECTORS["invalid"], ids=lambda v: v["name"])
def test_invalid_vectors(v):
    with pytest.raises(canon.InvalidIntent):
        canon.Intent.parse(v["input"])


@pytest.mark.parametrize("text,want", [("Rs. 1,450.00", "1450.00"), ("₹ 12,34,567.5", "1234567.50"), ("INR 99", "99.00"),
                                       ("1450.00 or 1500.00", None), ("about a thousand", None), ("Rs. 0.00", None),
                                       ("1,45,0.00", None), (None, None),
                                       ("-1450 INR", None), ("-Rs. 1,450.00", None), ("Rs. -1,450.00", None),
                                       ("Rs. 1450.009", None)])
def test_normalize_amount(text, want):
    assert rules.normalize_amount(text) == want


def test_amount_must_be_printed():
    assert rules.amount_appears_in("1450.00", "Your bill is Rs.1,450.00 due soon")
    assert not rules.amount_appears_in("14500.00", "Your bill is Rs.1,450.00 due soon")


@pytest.mark.parametrize("amount,text", [
    ("2026.00", "Your bill for Oct 2026 is Rs. 1,450.00. Due 20 Nov."),   # a year
    ("20.00", "Your bill for Oct 2026 is Rs. 1,450.00. Due 20 Nov."),     # a day of the month
    ("7712345.00", "Consumer no: 7712345. Amount due: Rs. 1,450.00"),    # an account number
    ("2026.00", "Thank you for staying with us in yours 2026"),          # "rs" inside a word
    ("1450.00", "Amount due: EUR 1,450.00"),                              # another currency
])
def test_amount_must_be_printed_as_money(amount, text):
    assert not rules.amount_appears_in(amount, text)


@pytest.mark.parametrize("text", [
    "Rs. 1450.009",         # more decimals than money has: not 1450.00
    "Rs. 1450.0099",
    "Rs. 1450.001",
    "1450.009 INR",
    "-1450 INR",            # a credit or refund, not a payable amount
    "-Rs. 1,450.00",
    "-\u20b91,450.00",
    "Rs. -1,450.00",
    "\u22121450 INR",        # U+2212 minus sign
    "Rs. 21450.00",         # the amount is a suffix of a longer number
    "21,450.00 INR",
])
def test_amount_token_must_be_a_whole_positive_number(text):
    assert not rules.amount_appears_in("1450.00", f"Amount due: {text} by 20 Nov")


@pytest.mark.parametrize("text", ["Rs. 1,450.00.", "Rs. 1,450.00, due 20 Nov", "(Rs. 1,450.00)", "Rs.1450/-"])
def test_amount_token_boundaries_allow_ordinary_punctuation(text):
    assert rules.amount_appears_in("1450.00", f"Amount due: {text}")


@pytest.mark.parametrize("text", ["Rs. 1,450.00", "Rs.1450", "₹ 1,450.00", "INR 1450.00", "1,450.00 INR", "1450 rupees"])
def test_amount_next_to_a_rupee_mark_counts(text):
    assert rules.amount_appears_in("1450.00", f"Amount due: {text} by 20 Nov")


@pytest.mark.parametrize("text,want", [("Rs. 1,450.00", "INR"), ("₹ 99", "INR"), ("1,450.00 INR", "INR"),
                                       ("EUR 1,450.00", None), ("$12.00", None), ("1,450.00", None), ("", None), (None, None)])
def test_currency_is_read_from_the_amount_text(text, want):
    assert rules.currency_of(text) == want


@pytest.mark.parametrize("text", [
    "- 1450 INR", "- Rs. 1450", "− ₹ 1450", "Rs. 1450abc",
    "Rs. 14,50", "Rs. 1,,450", "Rs. 1,450,00", "USD 1450 INR",
    "₹1450 USD", "EUR Rs. 1450", "$ 1450 INR", "Rs. 1450.009",
    "1450.001 INR", "Rs. 1450-", "Rs. 1450.00.009",
])
def test_money_parser_rejects_invalid_tokens_consistently(text):
    assert rules.normalize_amount(text) is None
    assert rules.currency_of(text) is None
    # Compare all plausible partial numeric values, not just 1450.
    for amount in ("1.00", "14.00", "50.00", "450.00", "1450.00", "145000.00"):
        assert not rules.amount_appears_in(amount, f"Amount due: {text}")


@pytest.mark.parametrize("text,amount", [
    ("Rs.1450/-", "1450.00"), ("₹ 12,34,567.5", "1234567.50"),
    ("INR 1,234,567.50", "1234567.50"), ("1450 rupees", "1450.00"),
    ("(Rs. 1450)", "1450.00"), ("₹1450.00", "1450.00"),
])
def test_money_parser_accepts_valid_formats_consistently(text, amount):
    assert rules.normalize_amount(text) == amount
    assert rules.currency_of(text) == "INR"
    assert rules.amount_appears_in(amount, f"Amount due: {text}, due 20 Nov")


def test_bare_amount_does_not_establish_currency():
    assert rules.normalize_amount("1450.00") == "1450.00"
    assert rules.currency_of("1450.00") is None
    assert not rules.amount_appears_in("1450.00", "Amount due: 1450.00")


BESCOM = {"payee_id": "payee-bescom", "display_name": "BESCOM", "aliases": ["bescom", "bangalore electricity"]}


@pytest.mark.parametrize("sender,want", [
    ("BESCOM Billing <bills@bescom.example>", False),     # suffix not allowed by default (ADR D34)
    ("ebill@mail.bescom.co.in", True),
    ("BESCOM <ebill@bescom.in>", True),
    ("noreply@bangaloreelectricity.in", True),            # an alias written as one word
    ("Me <me@gmail.com>", False),                         # a bill the user forwarded
    ("billing@bescom-billing.example", False),            # look-alike domain
    ("x@bescom.attacker.example", False),                 # payee name as a subdomain
    ("x@bescom.co.in.attacker.com", False),               # allowed suffix inside another domain
    ("billing@bescom.xyz", False),                        # payee name under another suffix
    ("billing@bescom.co.uk", False),
    ("pay@notices.bescom.top", False),
    ("x@co.in", False),                                   # a bare suffix registers nothing
    ("BESCOM", False),                                    # no address at all
])
def test_sender_must_be_the_payees_domain(sender, want):
    assert rules.sender_matches(sender, BESCOM) is want


def test_sender_suffixes_are_configuration():
    assert rules.parse_suffixes(" in, .CO.IN ,,example ") == ("in", "co.in", "example")
    assert rules.sender_matches("bills@bescom.example", BESCOM, ("example",)) is True
    assert rules.sender_matches("ebill@mail.bescom.co.in", BESCOM, ("in",)) is False  # label "co", not "bescom"
    assert rules.sender_matches("ebill@mail.bescom.co.in", BESCOM, ()) is False        # empty list: always ask


def test_payee_matching_refuses_ties_and_strangers():
    payees = [{"payee_id": "a", "display_name": "BESCOM", "aliases": ["bescom"]},
              {"payee_id": "b", "display_name": "Airtel Broadband", "aliases": ["airtel"]}]
    assert rules.match_payee("BESCOM", "bills@bescom.example", payees).payee["payee_id"] == "a"
    assert rules.match_payee("Some Utility", "x@unknown.example", payees) is None
    tie = [*payees, {"payee_id": "c", "display_name": "BESCOM", "aliases": ["bescom"]}]
    assert rules.match_payee("BESCOM", "bills@bescom.example", tie) is None


def test_reference_and_format():
    assert len(rules.reference("A" * 50, "Oct 2026")) <= 35
    assert rules.reference("BESCOM\n<script>", "Oct") == "BESCOM script Oct"
    assert rules.format_inr("1234567.50") == "₹12,34,567.50" and rules.format_inr("450.00") == "₹450.00"
    assert rules.safe_search_term("bescom OR from:me\n") == "bescom OR from me"


def test_vault_binds_owner_and_rotates():
    k1 = Keyring({"k1": b"\x01" * 32}, "k1")
    sealed = k1.seal("rt", "user-a")
    assert k1.open(sealed, "user-a") == "rt"
    with pytest.raises(VaultError):
        k1.open(sealed, "user-b")
    k2 = Keyring({"k1": b"\x01" * 32, "k2": b"\x02" * 32}, "k2")
    assert k2.open(sealed, "user-a") == "rt" and k2.seal("x", "u").startswith("v1.k2.")


class _FakeDB:
    def __init__(self, sealed):
        self.sealed = sealed

    def refresh_token_lock(self, subject):
        import contextlib

        db = self

        @contextlib.asynccontextmanager
        async def cm():
            yield db
        return cm()


@pytest.fixture
def patched_db(monkeypatch):
    from mandate_orchestrator import db as dbmod

    async def read(conn, subject):
        return conn.sealed.get(subject)

    async def write(conn, subject, sealed, key_id):
        conn.sealed[subject] = sealed
    monkeypatch.setattr(dbmod.Database, "read_sealed", staticmethod(read))
    monkeypatch.setattr(dbmod.Database, "write_sealed", staticmethod(write))


@respx.mock
async def test_token_service_refresh_rotation_and_exchange(patched_db):
    kr = Keyring({"k1": b"\x07" * 32}, "k1")
    db = _FakeDB({"u1": kr.seal("rt-1", "u1")})
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    forms = []

    def token(request):
        form = dict(httpx.QueryParams(request.content.decode()))
        forms.append(form)
        a = jwt.decode(form["client_assertion"], key.public_key(), algorithms=["ES256"], audience="https://idp/realms/mandate")
        assert a["iss"] == a["sub"] == "mandate-agent" and a["exp"] - a["iat"] <= 60
        if form["grant_type"] == "refresh_token":
            assert form["refresh_token"] == "rt-1"
            return httpx.Response(200, json={"access_token": "base", "refresh_token": "rt-2", "expires_in": 300})
        assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange" and form["subject_token"] == "base"
        return httpx.Response(200, json={"access_token": f"x-{form['audience']}-{form['scope']}", "expires_in": 300})
    respx.post("https://idp/token").mock(side_effect=token)
    async with httpx.AsyncClient() as http:
        ts = TokenService(http=http, db=db, keyring=kr, token_endpoint="https://idp/token", client_id="mandate-agent",
                          client_auth="private_key_jwt", client_key_pem=pem, client_key_id="k", assertion_audience="https://idp/realms/mandate")
        assert await ts.user_token("u1", "bank-agent", "payments:initiate") == "x-bank-agent-payments:initiate"
        assert await ts.user_token("u1", "bank-agent", "payments:initiate") == "x-bank-agent-payments:initiate"  # cached
        assert await ts.user_token("u1", "gateway", "mail:read") == "x-gateway-mail:read"  # base token reused
    assert [f["grant_type"] for f in forms].count("refresh_token") == 1
    assert kr.open(db.sealed["u1"], "u1") == "rt-2"  # rotated refresh token persisted, sealed


@respx.mock
async def test_revoked_refresh_token_means_not_linked(patched_db):
    kr = Keyring({"k1": b"\x07" * 32}, "k1")
    respx.post("https://idp/token").mock(return_value=httpx.Response(400, json={"error": "invalid_grant"}))
    async with httpx.AsyncClient() as http:
        ts = TokenService(http=http, db=_FakeDB({"u1": kr.seal("rt", "u1")}), keyring=kr, token_endpoint="https://idp/token",
                          client_id="mandate-agent", client_auth="client_secret_basic", client_secret="s")
        with pytest.raises(NotLinked):
            await ts.user_token("u1", "gateway", "notify:send")
        with pytest.raises(NotLinked):
            await ts.user_token("nobody", "gateway", "notify:send")
    _ = time
