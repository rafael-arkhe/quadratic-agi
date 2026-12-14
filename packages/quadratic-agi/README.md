# quadratic-agi

Auditoria formal CP-SAT de funções quadráticas h: {±1}^k → {-1, 0, 1} e verificadores algébricos puros (sem dependência de `agi-core` ou sidecars Unix).

> **Nota de escopo**: Os módulos históricos de treino RLVR/self-play foram movidos para `archive/quadratic-agi/`. Para o runtime cognitivo Python canônico, consulte [`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime).

## Instalação

```bash
uv sync
```

Dependência opcional (equivalência AGL exata para k ≥ 5):
```bash
pip install -e ".[dev,boolcrypt]"
```

> **Governança RSI (`governance` / `arkhe_ann_py`)**: A autoridade canônica de verificação criptográfica RSI reside no wheel Rust PyO3 distribuído a partir de [`rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p/crates/l4-governance/arkhe-ann-py). Quando `arkhe_ann_py` não estiver instalado localmente, configure `ARKHE_RUNTIME_DIR` apontando para o diretório `cognition/arkhe-runtime` do `arkhe-chain` para delegar a verificação via IPC isolado (`arkhe_runtime.bridge_worker`).

## Uso

### Linha de comando

```bash
# Auditoria para k=3 e k=4
quadratic-agi audit --k 3 4

# Exportar resultados para JSON
quadratic-agi audit --k 4 --json results.json

# Portão de governança RSI via ponte cognitiva (requer ARKHE_RUNTIME_DIR)
quadratic-agi gate --bundle evidence.json --checkpoint-digest <hex>

# Referência Gillot–Langevin 2023
quadratic-agi gl
```

### Python

```python
from quadratic_agi.core.quadratic_audit_v7 import audit

r = audit(4)
print(r["total"], r["escapes_agl"])
```

## Testes

```bash
# Suite rápida (fast + slow, exclui very_slow)
pytest

# Incluir o teste k=5 (~18 min)
pytest --run-very-slow

# Apenas very_slow
pytest --run-very-slow -m very_slow

# Apenas fast (excluir slow e very_slow)
pytest -m "not slow"
```

## Resultados validados

| k | total  | affine | degree 2 | escapes coset | escapes AGL |
|:-:|-------:|-------:|---------:|--------------:|------------:|
| 3 |   1107 |     33 |     1074 |             — |           — |
| 4 |  13699 |     51 |    13648 |         13256 |        4512 |
| 5 | 115009 |     73 |   114936 |             — |           — |

O bound derivativo `|a_i| + Σ|a_ij| ≤ 4` está integrado no enumerador
e é verificado em todas as soluções não-afins (`bound_violations == 0`).

## Estrutura

- `core/`: núcleo algébrico (enumeração CP-SAT, Arf, AGL, grafos).
- `env/`: gerador de tarefas e verificadores.
- `train/`: atestação de verificadores para RLVR.
