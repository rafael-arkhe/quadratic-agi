# q-agi

Atestação verificável de suposições sobre a ameaça quântica.

## O que faz

q-agi aplica a disciplina do `quadratic-agi` ao Q-Day: cada afirmação
sobre prazos, recursos ou exposição é tratada como um verificador que
precisa de falsificadores executáveis antes de ser usada para decidir.

## Uso

```bash
# Modelo de recursos Shor para ECDSA
q-agi threat

# Exposição Bitcoin
q-agi exposure

# Executar falsificadores e emitir atestação verificável
q-agi verify --attestation-out attestation.json

# Avaliar uma atestação serializada
q-agi gate --attestation-file attestation.json
```

## Princípio

O Q-Day não é um evento observado — é uma estimativa. A estimativa é
uma colecção de suposições. q-agi não prevê o Q-Day; declara quais
suposições foram falsificadas e quais são conjectura.

## Estrutura

- `core/quantum_threat.py`: modelo de recursos Shor.
- `core/exposure.py`: exposição Bitcoin.
- `core/verifier.py`: framework de falsificadores.
- `train/attestation.py`: contrato de atestação.
- `cli.py`: interface de linha de comando.

## Referências

- Gidney & Ekerå (2019/2021): estimativas de qubits
- Google Quantum AI (2026): <500k qubits físicos
- Glassnode (2026): 6.04M BTC expostos
- Chaincode Labs (2025): 20–50% em risco
- CoinShares (2026): ~10,200 BTC em risco material
