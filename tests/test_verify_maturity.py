"""Testes de contrato para o verificador de maturidade (`scripts/verify_maturity.py`)."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from scripts import verify_maturity

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
MATURITY_MD = REPO_ROOT / "arkhe-jules" / "docs" / "MATURITY.md"

EXPECTED_CRATES = [
    "core",
    "kernel",
    "journal",
    "wormgraph",
    "worker",
    "client",
    "router",
    "cli",
    "cost",
]
VALID_STATES = {"THEOREM", "LEMMA", "INSPECTED", "CONJECTURE", "PENDING", "N/A"}


class TestVerifyMaturity(unittest.TestCase):
    def test_parse_real_maturity_md_non_empty(self) -> None:
        claims = verify_maturity.parse_maturity_table(MATURITY_MD)
        self.assertTrue(claims, "parse_maturity_table não extraiu nenhuma crate de MATURITY.md")

        extracted_crates = [short_name for short_name, _ in claims]
        self.assertEqual(extracted_crates, EXPECTED_CRATES)

        workspace_crates = verify_maturity.load_workspace_crates(REPO_ROOT)
        for short_name, state in claims:
            self.assertIn(state, VALID_STATES)
            crate_name = (
                short_name if short_name.startswith("arkhe-jules-") else f"arkhe-jules-{short_name}"
            )
            self.assertIn(crate_name, workspace_crates)

    def test_rejects_backtick_wrapped_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            maturity_file = pathlib.Path(tmp) / "MATURITY.md"
            maturity_file.write_text(
                "| Componente | Estado | Observação |\n"
                "|:---|:---:|:---|\n"
                "| `kernel` | `THEOREM` | Estado inválido com crases |\n",
                encoding="utf-8",
            )
            self.assertEqual(verify_maturity.parse_maturity_table(maturity_file), [])


if __name__ == "__main__":
    unittest.main()
