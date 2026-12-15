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

from .epistemic import Assumption, VerificationStatus
from .verifier import AssumptionVerifier, Falsifier

__all__ = [
    "Assumption",
    "ExposureBucket",
    "ExposureModel",
    "VerificationStatus",
]


@dataclass
class ExposureBucket:
    name: str
    btc: float
    fraction: float
    exposure_type: str  # "structural" | "operational" | "none"
    source: str
    falsifiers: list[str] = field(default_factory=list)
    status: VerificationStatus = VerificationStatus.CONJECTURE

    def __post_init__(self) -> None:
        if isinstance(self.status, str) and not isinstance(self.status, VerificationStatus):
            self.status = VerificationStatus(self.status)

    def to_assumption(self) -> Assumption:
        return Assumption(
            name=self.name,
            claim=f"Estimativa de exposição ({self.exposure_type}): {self.btc:.0f} BTC",
            value=self.btc,
            unit="BTC",
            status=self.status,
            falsifiers=list(self.falsifiers),
            source=self.source,
        )


@dataclass
class ExposureModel:
    """
    Modelo de exposição com três estimativas independentes.

    Cada estimativa é uma suposição verificável. Falsificadores locais
    validam consistência interna; análises on-chain externas permanecem
    explicitamente não executáveis localmente (estado PARTIAL/CONJECTURE).
    """

    total_supply: float = 19_900_000.0

    glassnode: ExposureBucket = field(
        default_factory=lambda: ExposureBucket(
            name="glassnode_2026",
            btc=6_040_000.0,
            fraction=0.302,
            exposure_type="mixed",
            source="Glassnode (Maio 2026)",
            falsifiers=[
                "glassnode_fraction_consistency",
                "onchain_pubkey_scan",
                "address_reuse_analysis",
            ],
        )
    )
    chaincode: ExposureBucket = field(
        default_factory=lambda: ExposureBucket(
            name="chaincode_2025",
            btc=6_965_000.0,  # intervalo 20-50%, ponto médio (35% de 19.9M BTC)
            fraction=0.35,
            exposure_type="mixed",
            source="Chaincode Labs (Maio 2025)",
            falsifiers=[
                "chaincode_range_consistency",
                "script_type_census",
            ],
        )
    )
    coinshares: ExposureBucket = field(
        default_factory=lambda: ExposureBucket(
            name="coinshares_2026",
            btc=10_200.0,
            fraction=0.0005,
            exposure_type="structural_only",
            source="CoinShares (Fev 2026)",
            falsifiers=[
                "coinshares_fraction_consistency",
                "p2pk_utxo_scan",
                "multisig_analysis",
            ],
        )
    )

    satoshi_patoshi: ExposureBucket = field(
        default_factory=lambda: ExposureBucket(
            name="satoshi_patoshi_cluster",
            btc=1_096_000.0,
            fraction=0.055,
            exposure_type="structural",
            source="Arkham Intelligence (2026) via Patoshi Pattern",
            falsifiers=[
                "patoshi_supply_bounds",
                "patoshi_signature_verification",
                "nonce_pattern_reanalysis",
                "spent_output_attribution",
            ],
        )
    )
    satoshi_genesis: ExposureBucket = field(
        default_factory=lambda: ExposureBucket(
            name="satoshi_genesis_50btc",
            btc=50.0,
            fraction=0.0000025,
            exposure_type="structurally_unspendable",
            source="Bitcoin protocol (2009)",
            falsifiers=[],
        )
    )

    structural_btc: float = 1_920_000.0
    operational_btc: float = 4_120_000.0

    def __post_init__(self) -> None:
        self.verify()

    def buckets(self) -> list[ExposureBucket]:
        return [
            self.glassnode,
            self.chaincode,
            self.coinshares,
            self.satoshi_patoshi,
            self.satoshi_genesis,
        ]

    def assumptions(self) -> list[Assumption]:
        return [b.to_assumption() for b in self.buckets()]

    def build_verifier(
        self,
        verifier: AssumptionVerifier | None = None,
        prefix: str = "",
    ) -> AssumptionVerifier:
        """Regista as suposições de exposição e falsificadores locais executáveis."""
        v = verifier if verifier is not None else AssumptionVerifier()

        def _key(name: str) -> str:
            return f"{prefix}{name}" if prefix else name

        for bucket in self.buckets():
            v.declare_assumption(_key(bucket.name), bucket.falsifiers)

        if "glassnode_fraction_consistency" in self.glassnode.falsifiers:
            v.register(
                Falsifier(
                    name="glassnode_fraction_consistency",
                    assumption=_key(self.glassnode.name),
                    fn=lambda: (
                        self.total_supply > 0
                        and 0 < self.glassnode.btc <= self.total_supply
                        and abs((self.glassnode.btc / self.total_supply) - self.glassnode.fraction)
                        < 0.005
                        and abs((self.structural_btc + self.operational_btc) - self.glassnode.btc)
                        < 1e-6
                    ),
                    description="Consistência entre BTC exposto, fracção da oferta e soma estrutural+operacional",
                )
            )

        if "chaincode_range_consistency" in self.chaincode.falsifiers:
            v.register(
                Falsifier(
                    name="chaincode_range_consistency",
                    assumption=_key(self.chaincode.name),
                    fn=lambda: (
                        self.total_supply > 0
                        and 0.20 <= self.chaincode.fraction <= 0.50
                        and abs((self.chaincode.btc / self.total_supply) - self.chaincode.fraction)
                        < 0.005
                    ),
                    description="Consistência com o intervalo 20–50% da Chaincode Labs (2025)",
                )
            )

        if "coinshares_fraction_consistency" in self.coinshares.falsifiers:
            v.register(
                Falsifier(
                    name="coinshares_fraction_consistency",
                    assumption=_key(self.coinshares.name),
                    fn=lambda: (
                        self.total_supply > 0
                        and 0 < self.coinshares.btc <= self.structural_btc
                        and abs(
                            (self.coinshares.btc / self.total_supply) - self.coinshares.fraction
                        )
                        < 0.0005
                    ),
                    description="Consistência da estimativa CoinShares com oferta total e limite estrutural",
                )
            )

        if "patoshi_supply_bounds" in self.satoshi_patoshi.falsifiers:
            v.register(
                Falsifier(
                    name="patoshi_supply_bounds",
                    assumption=_key(self.satoshi_patoshi.name),
                    fn=lambda: (
                        self.total_supply > 0
                        and 0 < self.satoshi_patoshi.btc <= self.structural_btc
                        and abs(
                            (self.satoshi_patoshi.btc / self.total_supply)
                            - self.satoshi_patoshi.fraction
                        )
                        < 0.002
                    ),
                    description="Consistência do cluster Patoshi com exposição estrutural e fracção da oferta",
                )
            )

        return v

    def verify(self) -> AssumptionVerifier:
        """Executa falsificadores locais e actualiza o estado de cada bucket."""
        v = self.build_verifier()
        v.run_all()
        for bucket in self.buckets():
            bucket.status = v.status(bucket.name)
        return v

    def report(self) -> dict:
        self.verify()
        return {
            "total_supply": self.total_supply,
            "estimates": {
                "glassnode": {
                    "btc": self.glassnode.btc,
                    "fraction": self.glassnode.fraction,
                    "type": self.glassnode.exposure_type,
                    "status": self.glassnode.status.value,
                    "falsifiers": self.glassnode.falsifiers,
                },
                "chaincode": {
                    "btc": self.chaincode.btc,
                    "fraction": self.chaincode.fraction,
                    "type": self.chaincode.exposure_type,
                    "status": self.chaincode.status.value,
                    "falsifiers": self.chaincode.falsifiers,
                },
                "coinshares": {
                    "btc": self.coinshares.btc,
                    "fraction": self.coinshares.fraction,
                    "type": self.coinshares.exposure_type,
                    "status": self.coinshares.status.value,
                    "falsifiers": self.coinshares.falsifiers,
                },
            },
            "satoshi_cluster": {
                "patoshi": {
                    "btc": self.satoshi_patoshi.btc,
                    "status": self.satoshi_patoshi.status.value,
                    "falsifiers": self.satoshi_patoshi.falsifiers,
                },
                "genesis": {
                    "btc": self.satoshi_genesis.btc,
                    "status": self.satoshi_genesis.status.value,
                    "falsifiers": self.satoshi_genesis.falsifiers,
                },
            },
            "assumptions": {
                a.name: {
                    "value": a.value,
                    "unit": a.unit,
                    "status": a.status.value,
                    "falsifiers": a.falsifiers,
                    "source": a.source,
                }
                for a in self.assumptions()
            },
            "structural_btc": self.structural_btc,
            "operational_btc": self.operational_btc,
            "disagreement_ratio": self.glassnode.btc / max(self.coinshares.btc, 1),
        }
