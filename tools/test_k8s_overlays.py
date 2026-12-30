"""Overlays must be able to reach the pods they configure (deploy/k8s).

Kustomize renames a generated ConfigMap and rewrites the references to it, but only within one namespace. The production
overlay had none, so its settings went to the default namespace under names no pod asked for (found 2026-12-30).

    python -m unittest tools/test_k8s_overlays.py
"""

from __future__ import annotations

import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

K8S = Path(__file__).resolve().parents[1] / "deploy" / "k8s"


def load(folder: Path) -> dict[str, Any]:
    return yaml.safe_load((folder / "kustomization.yaml").read_text(encoding="utf-8"))


def config_refs(node: Any) -> Iterator[str]:
    """Every ConfigMap a manifest takes environment variables from."""
    if isinstance(node, dict):
        if isinstance(ref := node.get("configMapRef"), dict):
            yield ref["name"]
        for value in node.values():
            yield from config_refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from config_refs(value)


class OverlayTest(unittest.TestCase):
    def test_each_overlay_reaches_the_pods_of_the_base(self) -> None:
        base = load(K8S / "base")
        wanted = {name for file in base["resources"] for doc in yaml.safe_load_all((K8S / "base" / file).read_text(encoding="utf-8"))
                  for name in config_refs(doc)}
        overlays = [p for p in (K8S / "overlays").iterdir() if p.is_dir()]
        self.assertTrue(overlays and "bank-agent-config" in wanted)
        for folder in overlays:
            overlay = load(folder)
            with self.subTest(folder.name):
                self.assertEqual(overlay.get("namespace"), base["namespace"])
                generated = {g["name"] for k in (base, overlay) for g in k.get("configMapGenerator", [])}
                self.assertEqual(wanted - generated, set(), "settings that pods ask for and nothing generates")


if __name__ == "__main__":
    unittest.main()
