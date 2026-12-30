# Changelog — Quadratic AGI

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Versionamento Semântico](https://semver.org/lang/pt-BR/spec/v2.0.0.html).

---

## [Não publicado]

### Adicionado
- Arquivo `CHANGELOG.md` canônico em `pt-BR` na raiz do repositório `quadratic-agi`.
- Promoção de `.github/workflows/agi-core-release.yml` para a guarda *fail-closed* de branch padrão (`allowed_branch: create-quadratic-agi-repo-10910192364603196741`) e validação obrigatória de entrada em `CHANGELOG.md` (`require_changelog_entry: true`) via `reusable-release-publish.yml`.

### Segurança
- Correção de vulnerabilidades de cadeia de suprimentos (`rustls-webpki` e `cryptography`), alinhamento da toolchain Rust 1.100.1 no CI e endurecimento do Dependabot.
