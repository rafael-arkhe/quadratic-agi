"""Testes unitários de regressão para `scripts/verify_maturity.py`."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from scripts import verify_maturity

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestVerifyMaturity(unittest.TestCase):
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

    def test_parse_real_maturity_md_accepts_backticked_states(self) -> None:
        maturity_file = REPO_ROOT / "arkhe-jules" / "docs" / "MATURITY.md"
        claims = verify_maturity.parse_maturity_table(maturity_file)

        self.assertEqual(
            claims,
            [
                ("core", "LEMMA"),
                ("kernel", "THEOREM"),
                ("journal", "LEMMA"),
                ("wormgraph", "THEOREM"),
                ("worker", "LEMMA"),
                ("client", "LEMMA"),
                ("router", "THEOREM"),
                ("cli", "THEOREM"),
                ("cost", "LEMMA"),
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
