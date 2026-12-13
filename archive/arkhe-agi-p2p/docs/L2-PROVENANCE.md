# Camada 2: Proveniência da Inferência

## AFiR como Padrão
- Pós-quântico com ML-DSA-65 (FIPS 204).
- TEE-free: apenas ~0.785 ms de overhead, recibos compactos (~384 bytes).
- Verificável offline sem necessidade de contactar servidores remotos.

## IETF SPICE Inference Chain
- Estrutura Merkle append-only acumulando passos computacionais e gerando `inference_root`.
- ZKML opcional para casos de alto risco (custo elevado ~1000x).
- TEE quotes para aceleração em data centers (~7% overhead).
