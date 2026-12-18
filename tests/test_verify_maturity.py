"""Testes de contrato e regressão para o verificador de maturidade (`scripts/verify_maturity.py`)."""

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

    def test_parse_maturity_table_supports_plain_and_backticked_states(self) -> None:
        sample = "\n".join(
            [
                "| Componente | Estado | Observação |",
                "|:---|:---:|:---|",
                "| `core` | `LEMMA` | Estado com crases |",
                "| `kernel` | THEOREM | Estado sem crases |",
                "| `tee` | `N/A` | Estado com barra e crases |",
                "| `legacy` | N/A | Estado com barra sem crases |",
                "| `broken_open` | `LEMMA | Crase desbalanceada na abertura |",
                "| `broken_close` | LEMMA` | Crase desbalanceada no fechamento |",
                "| Journal Durável (PostgreSQL) | `PENDING` | Texto livre sem crases na 1a coluna |",
                "| `JournalConfirmation` com status fixo `New` | `PENDING` | Texto extra na 1a coluna |",
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            maturity_file = pathlib.Path(tmp) / "MATURITY.md"
            maturity_file.write_text(sample, encoding="utf-8")

            claims = verify_maturity.parse_maturity_table(maturity_file)

        self.assertEqual(
            claims,
            [
                ("core", "LEMMA"),
                ("kernel", "THEOREM"),
                ("tee", "N/A"),
                ("legacy", "N/A"),
            ],
        )

    def test_parse_maturity_table_returns_empty_when_no_component_rows(self) -> None:
        sample = "\n".join(
            [
                "| Item | Estado |",
                "|:---|:---:|",
                "| Pendência sem crate | `PENDING` |",
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            maturity_file = pathlib.Path(tmp) / "MATURITY.md"
            maturity_file.write_text(sample, encoding="utf-8")

            claims = verify_maturity.parse_maturity_table(maturity_file)

        self.assertEqual(claims, [])


if __name__ == "__main__":
    unittest.main()
