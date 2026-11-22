"""e2e only: a Keycloak client the journey uses to act as a compromised orchestrator.

The probe signs the dev user in with the password grant and gets a base token whose audience
includes mandate-agent (the agent-audience scope). The journey then exchanges it with the agent's
own e2e secret (RFC 8693), exactly as the orchestrator does, and calls the trust authority and the
bank with the orchestrator's SVID. Never created outside tests/e2e/run.sh.
"""

from __future__ import annotations

import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "deploy" / "keycloak"))
from configure import REALM, Admin, ensure_client


def main() -> int:
    a = Admin(os.environ["KC_URL"], os.environ["KC_ADMIN"], os.environ["KC_ADMIN_PASSWORD"])
    cid = ensure_client(a, "e2e-probe", {"enabled": True, "publicClient": True, "protocol": "openid-connect", "standardFlowEnabled": False,
                                         "directAccessGrantsEnabled": True, "implicitFlowEnabled": False, "fullScopeAllowed": False})
    by_name = {s["name"]: s["id"] for s in a.get(f"/{REALM}/client-scopes")}
    defaults = {s["name"] for s in a.get(f"/{REALM}/clients/{cid}/default-client-scopes")}
    for name in ("openid", "basic", "email", "profile", "phone", "agent-audience"):
        if name in by_name and name not in defaults:
            a.put(f"/{REALM}/clients/{cid}/default-client-scopes/{by_name[name]}", {})
    return 0


if __name__ == "__main__":
    sys.exit(main())
