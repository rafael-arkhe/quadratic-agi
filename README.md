# Quadratic AGI

Ambiente verificável de álgebra computacional para treinar raciocínio algébrico especializado.

O núcleo é o script `quadratic_audit_v7.py`, que:
- enumera funções quadráticas \(h:\{\pm1\}^k \to \{-1,0,1\}\);
- calcula formas canónicas AGL para \(k \le 4\);
- testa equivalência afim com BoolCrypt para \(k \ge 5\);
- calcula invariante de Arf e posto sobre \(\mathbb F_2\);
- classifica o grafo de dependências;
- detecta escapes coset/AGL.

## Instalação

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Dependências opcionais:
- `boolcrypt` para \(k \ge 5\): `pip install boolcrypt`
- `ortools` é obrigatório para enumeração CP-SAT.

## Uso rápido

Auditoria:
```bash
quadratic-agi audit --k 4
```

Gerar tarefas:
```bash
quadratic-agi generate --kind classify_graph --k 4 --n 5
```

Treino RLVR simulado:
```bash
quadratic-agi train --episodes 100 --output traces.jsonl
```

Referência Gillot–Langevin:
```bash
quadratic-agi gl
```

## Estrutura

- `core/`: lógica algébrica pura.
- `env/`: tarefas, verificadores e ambiente tipo Gym.
- `train/`: políticas, RLVR, self-play e dataset.
- `scripts/`: atalhos executáveis.
