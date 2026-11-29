"""Reproduce release regression mutations in a disposable copy, never the working tree."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "services/bank-agent-cs/tests/Mandate.Bank.Tests"


def run(root: Path, test_filter: str, *, failure: str | None = None, restore: bool = False) -> None:
    """Require a real baseline pass or a failure naming the intended regression."""
    command = ["dotnet", "run", *([] if restore else ["--no-restore"]), "--project", PROJECT, "--", test_filter]
    print("COMMAND:", " ".join(command), flush=True)
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    print(result.stdout.encode("ascii", errors="backslashreplace").decode("ascii"), end="")
    print(result.stderr.encode("ascii", errors="backslashreplace").decode("ascii"), end="")
    print("EXIT:", result.returncode, flush=True)
    if failure is None:
        if result.returncode != 0 or "0 failed" not in result.stdout or "0 passed" in result.stdout:
            raise RuntimeError("baseline/restored suite did not pass")
    elif result.returncode == 0 or failure not in result.stdout or "FAIL " not in result.stdout:
        raise RuntimeError("mutation was not killed by the expected test")


def main() -> None:
    """Run the UTF-16 boundary and approval-consumption mutations with restoration checks; with
    MANDATE_TEST_PG set, also mutate the Postgres constraint and its mapping."""
    os.environ["GOWORK"] = "off"
    with tempfile.TemporaryDirectory(prefix="mandate-publication-") as directory:
        root = Path(directory)
        shutil.copytree(ROOT / "services/bank-agent-cs", root / "services/bank-agent-cs", ignore=shutil.ignore_patterns("bin", "obj"))
        shutil.copytree(ROOT / "contracts", root / "contracts")
        display = root / "services/bank-agent-cs/src/Mandate.Bank.Domain/ApprovalDisplay.cs"
        original = display.read_text(encoding="utf-8")
        run(root, "Sanitising_matches_the_shared_vectors", restore=True)
        marker = "return sb.ToString();"
        assert original.count(marker) == 1
        try:
            display.write_text(original.replace(marker, "var text = sb.ToString();\n        return text.Length <= max ? text : text[..max];"), encoding="utf-8")
            print("MUTATION: incorrectly truncate the sanitised result at max UTF-16 code units", flush=True)
            run(root, "Sanitising_matches_the_shared_vectors", failure="supplementary_character_at_60_code_point_boundary")
        finally:
            display.write_text(original, encoding="utf-8")
        run(root, "Sanitising_matches_the_shared_vectors")

        fake = root / f"{PROJECT}/Fakes.cs"
        original = fake.read_text(encoding="utf-8")
        marker = "p.ApprovalJti is not null && !_jtis.Add(p.ApprovalJti)"
        assert original.count(marker) == 1
        run(root, "Approval_consumption_is_independent_of_equal_intent_hashes")
        try:
            fake.write_text(original.replace(marker, "p.ApprovalJti is not null && !_jtis.Add(p.ApprovalJti) && p.Id.Length == 0"), encoding="utf-8")
            print("MUTATION: bypass the in-memory store's approval-jti consumption refusal", flush=True)
            run(root, "Approval_consumption_is_independent_of_equal_intent_hashes", failure="new key cannot reuse approval despite identical intent hash")
        finally:
            fake.write_text(original, encoding="utf-8")
        run(root, "Approval_consumption_is_independent_of_equal_intent_hashes")

        if not os.environ.get("MANDATE_TEST_PG"):
            print("POSTGRES MUTATIONS NOT RUN: set MANDATE_TEST_PG to an empty database to mutate the real control.")
            print("Both fake-level mutations killed; both restored baselines passed. Production sources untouched.")
            return
        postgres_mutations(root)
    print("All four mutations killed; every restored baseline passed. Production sources untouched.")


def postgres_mutations(root: Path) -> None:
    """Mutate the production single-use control itself: the UNIQUE column and its error mapping."""
    test = "Postgres_end_to_end_with_service_and_settlement"
    infra = root / "services/bank-agent-cs/src/Mandate.Bank.Infrastructure"
    mutations = [
        (infra / "Migrations/0001_init.sql", "approval_jti     text UNIQUE,", "approval_jti     text,",
         "drop the approval_jti UNIQUE constraint", "approval jti unique in Postgres"),
        (infra / "PostgresStore.cs", 'ex.ConstraintName == "payments_approval_jti_key"', 'ex.ConstraintName == "no_such_constraint"',
         "stop mapping the approval_jti violation to approval_already_used", "payments_approval_jti_key"),
    ]
    run(root, test)
    for path, marker, replacement, what, failure in mutations:
        original = path.read_text(encoding="utf-8")
        assert original.count(marker) == 1, f"marker not unique in {path.name}"
        try:
            path.write_text(original.replace(marker, replacement), encoding="utf-8")
            print("MUTATION:", what, flush=True)
            run(root, test, failure=failure)
        finally:
            path.write_text(original, encoding="utf-8")
        run(root, test)


if __name__ == "__main__":
    main()
