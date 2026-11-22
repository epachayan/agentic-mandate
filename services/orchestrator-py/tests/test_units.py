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
                                       ("1,45,0.00", None), (None, None)])
def test_normalize_amount(text, want):
    assert rules.normalize_amount(text) == want


def test_amount_must_be_printed():
    assert rules.amount_appears_in("1450.00", "Your bill is Rs.1,450.00 due soon")
    assert not rules.amount_appears_in("14500.00", "Your bill is Rs.1,450.00 due soon")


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
