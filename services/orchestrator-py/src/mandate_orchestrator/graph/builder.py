"""The pay-a-bill workflow as a LangGraph state machine.

    understand ─▶ find_bill ─▶ choose_payee ─▶ evaluate ─┬─▶ request_approval ─▶ await_approval ─┐
        │             │              │            │       │                                     │
        └──── reply ◀─┴──────────────┴────────────┘       └──────────────▶ submit_payment ◀─────┘
                                                                              │
                                                    notify_result ◀─ await_settlement (loops while pending)

Durability: every step is checkpointed before the next starts (durability="sync"), so a crash
resumes at the last completed node. Nodes that call other services use idempotency keys derived
from the run id, so a re-executed node never acts twice. The two await_* nodes only call
interrupt(); they are resumed by events (approval.decided, payment.status_changed).
"""

from __future__ import annotations

from typing import Any

from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy

from ..clients.base import Transient
from .nodes import (
    await_approval,
    await_settlement,
    choose_payee,
    evaluate,
    find_bill,
    notify_result,
    notify_unresolved,
    reply,
    request_approval,
    submit_payment,
    understand,
)
from .state import Deps, RunState


def build(checkpointer: Any) -> Any:
    g = StateGraph(RunState, context_schema=Deps)
    retry = RetryPolicy(max_attempts=3, initial_interval=0.5, backoff_factor=2.0, retry_on=(Transient,))
    for name, fn, dest in [
        ("understand", understand, ("find_bill", "reply")),
        ("find_bill", find_bill, ("choose_payee", "reply")),
        ("choose_payee", choose_payee, ("evaluate", "reply")),
        ("evaluate", evaluate, ("submit_payment", "request_approval", "reply")),
        ("await_approval", await_approval, ("submit_payment", "reply")),
        ("submit_payment", submit_payment, ("await_settlement", "notify_result", "notify_unresolved", "request_approval", "reply")),
        ("await_settlement", await_settlement, ("await_settlement", "notify_result", "notify_unresolved")),
        ("notify_unresolved", notify_unresolved, ("await_settlement",)),
    ]:
        g.add_node(name, fn, retry_policy=retry, destinations=dest)  # type: ignore[call-overload]  # a loop over differently typed nodes
    g.add_node("request_approval", request_approval, retry_policy=retry)
    g.add_node("notify_result", notify_result, retry_policy=retry)
    g.add_node("reply", reply, retry_policy=retry)
    g.add_edge(START, "understand")
    g.add_edge("request_approval", "await_approval")
    g.add_edge("notify_result", END)
    g.add_edge("reply", END)
    return g.compile(checkpointer=checkpointer)
