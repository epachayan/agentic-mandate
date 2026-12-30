"""The state a run carries through the graph, and the dependencies every node receives."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NotRequired, TypedDict

from ..clients.services import Bank, Gateway, TrustAuthority
from ..llm import Brain
from ..security.tokens import TokenService
from .rules import AUTOPAY_SENDER_SUFFIXES

# Payment statuses after which nothing changes.
TERMINAL = {"settled", "failed", "rejected"}
# The bank has not said what happened (ADR D35): the user is told so, and the run keeps waiting.
UNRESOLVED = "unresolved"


class RunState(TypedDict):
    run_id: str
    subject: str
    wa_id: str
    text: str
    intent_kind: NotRequired[str]
    biller_hint: NotRequired[str | None]
    bill: NotRequired[dict]
    payee: NotRequired[dict]
    mandate_id: NotRequired[str]
    intent: NotRequired[dict]
    intent_hash: NotRequired[str]
    evaluation: NotRequired[dict]
    approval: NotRequired[dict]
    payment: NotRequired[dict]
    outcome: NotRequired[str]
    reply: NotRequired[str]
    delegation: NotRequired[dict]  # serials, headers and expiry of this run's agent certificates


@dataclass
class Deps:
    tokens: TokenService
    gateway: Gateway
    bank: Bank
    brain: Brain
    approval_ttl: int = 900
    lookback_days: int = 45
    # Public suffixes under which a payee's own domain may skip the approval prompt (ADR D34).
    sender_suffixes: tuple[str, ...] = AUTOPAY_SENDER_SUFFIXES
    # Agent Trust Layer (contracts/delegation.md). trust=None or mode "off": no certificates, no header.
    trust: TrustAuthority | None = None
    delegation_mode: str = "off"
    run_ttl: int = 1800
    payment_ttl: int = 600
    run_currency: str = "INR"
    run_max_amount_minor: int = 10_000_000
    renew_margin: int = 300
    payment_margin: int = 60
    now: Callable[[], float] = field(default=time.time)
