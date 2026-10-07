"""
Exposição Bitcoin à ameaça quântica.

Classificação baseada em Glassnode (2026):
  - Estrutural: P2PK, multisig legacy, P2TR — chave pública visível on-chain.
  - Operacional: P2PKH, P2WPKH — chave pública exposta por reutilização
    de endereço ou gasto parcial.

Referências:
  - Glassnode (Maio 2026): 6.04M BTC (30.2%) expostos
  - Chaincode Labs (Maio 2025): 20–50% em risco
  - CoinShares (Fev 2026): ~10,200 BTC em risco material
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class ExposureBucket:
    name: str
    btc: float
    fraction: float
    exposure_type: str  # "structural" | "operational" | "none"
    source: str
    falsifiers: List[str] = field(default_factory=list)


@dataclass
class ExposureModel:
    """
    Modelo de exposição com três estimativas independentes.

    Cada estimativa é um verificador. Discorda entre si — a
    discordância é o sinal, não o ruído.
    """
    total_supply: float = 19_900_000.0

    glassnode: ExposureBucket = field(default_factory=lambda: ExposureBucket(
        name="glassnode_2026",
        btc=6_040_000.0,
        fraction=0.302,
        exposure_type="mixed",
        source="Glassnode (Maio 2026)",
        falsifiers=["onchain_pubkey_scan", "address_reuse_analysis"],
    ))
    chaincode: ExposureBucket = field(default_factory=lambda: ExposureBucket(
        name="chaincode_2025",
        btc=4_000_000.0,  # intervalo 20-50%, ponto médio
        fraction=0.20,
        exposure_type="mixed",
        source="Chaincode Labs (Maio 2025)",
        falsifiers=["script_type_census"],
    ))
    coinshares: ExposureBucket = field(default_factory=lambda: ExposureBucket(
        name="coinshares_2026",
        btc=10_200.0,
        fraction=0.0005,
        exposure_type="structural_only",
        source="CoinShares (Fev 2026)",
        falsifiers=["p2pk_utxo_scan", "multisig_analysis"],
    ))

    satoshi_patoshi: ExposureBucket = field(default_factory=lambda: ExposureBucket(
        name="satoshi_patoshi_cluster",
        btc=1_096_000.0,
        fraction=0.055,
        exposure_type="structural",
        source="Arkham Intelligence (2026) via Patoshi Pattern",
        falsifiers=[
            "patoshi_signature_verification",
            "nonce_pattern_reanalysis",
            "spent_output_attribution",
        ],
    ))
    satoshi_genesis: ExposureBucket = field(default_factory=lambda: ExposureBucket(
        name="satoshi_genesis_50btc",
        btc=50.0,
        fraction=0.0000025,
        exposure_type="structurally_unspendable",
        source="Bitcoin protocol (2009)",
        falsifiers=[],
    ))

    structural_btc: float = 1_920_000.0
    operational_btc: float = 4_120_000.0

    def report(self) -> dict:
        return {
            "total_supply": self.total_supply,
            "estimates": {
                "glassnode": {
                    "btc": self.glassnode.btc,
                    "fraction": self.glassnode.fraction,
                    "type": self.glassnode.exposure_type,
                    "falsifiers": self.glassnode.falsifiers,
                },
                "chaincode": {
                    "btc": self.chaincode.btc,
                    "fraction": self.chaincode.fraction,
                    "type": self.chaincode.exposure_type,
                    "falsifiers": self.chaincode.falsifiers,
                },
                "coinshares": {
                    "btc": self.coinshares.btc,
                    "fraction": self.coinshares.fraction,
                    "type": self.coinshares.exposure_type,
                    "falsifiers": self.coinshares.falsifiers,
                },
            },
            "satoshi_cluster": {
                "patoshi": {
                    "btc": self.satoshi_patoshi.btc,
                    "falsifiers": self.satoshi_patoshi.falsifiers,
                },
                "genesis": {
                    "btc": self.satoshi_genesis.btc,
                    "falsifiers": self.satoshi_genesis.falsifiers,
                }
            },
            "structural_btc": self.structural_btc,
            "operational_btc": self.operational_btc,
            "disagreement_ratio": self.glassnode.btc / max(self.coinshares.btc, 1),
        }
