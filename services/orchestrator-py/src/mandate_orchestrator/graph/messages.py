"""User-facing replies that more than one node sends."""

from __future__ import annotations

TRUST_DOWN = ("I can't act on this right now because I couldn't get the authority to do it safely. "
              "Nothing was paid; please try again shortly.")


def outcome_unknown(amount: str, payee: str) -> str:
    """The payment may or may not have gone through (ADR D35). Never says that money did or did not move."""
    return (f"I don't know yet whether your payment of {amount} to {payee} went through: the bank hasn't confirmed it. "
            "Please don't pay this bill again for now. I'll message you when the bank confirms what happened.")
