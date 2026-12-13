# ADR-001: AFiR como Mecanismo Padrão de Proveniência em L2

## Contexto
A proveniência de inferência em redes P2P tradicionalmente requer ZKML (computacionalmente proibitivo para mobile, ~1000x overhead) ou TEE (dependência estrita do fabricante como Intel/AMD).

## Decisão
Adotar o perfil AFiR (ML-DSA-65, FIPS 204) como padrão. Ele é TEE-free, introduz apenas ~0.785 ms de overhead por fragmento e gera assinaturas ML-DSA-65 de 3309 bytes em recibos estruturalmente compatíveis com o IETF SPICE.

## Consequências
- Verificação rápida e viável em dispositivos móveis.
- O AFiR prova que a inferência foi executada por uma instância autenticada, cabendo a L3 a consistência temporal e medição de software.
