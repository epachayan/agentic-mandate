"""Rewrites the archived prompt descriptor after a deliberate prompt change (ADR D36):

    python -m tests.write_prompt_descriptor
"""

import json
from pathlib import Path

import mandate_orchestrator
from mandate_orchestrator.llm import prompt_descriptor, prompt_hash

if __name__ == "__main__":
    target = Path(mandate_orchestrator.__file__).parent / "prompt_descriptor.json"
    target.write_text(json.dumps(prompt_descriptor(), indent=2, sort_keys=True) + "\n", encoding="ascii", newline="\n")
    print(prompt_hash())
