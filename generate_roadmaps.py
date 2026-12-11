import os
import re
import unicodedata

ai_roadmap_raw = """
├── 01 Fundamentos de Linux e Sistemas
│ ├── Linux, Bash, Python e Git
│ ├── Processos, Memória, CPU e Noções de GPU
│ └── Redes, DNS, TLS e Balanceamento de Carga
│
├── 02 Fundamentos de IA e LLMs
│ ├── LLMs, Transformers, Tokens e Embeddings
│ ├── Treinamento vs Inferência
│ └── Tamanhos de Modelo, Janelas de Contexto e Requisitos de GPU
│
├── 03 Infraestrutura de GPU
│ ├── GPUs NVIDIA, CUDA e Drivers de GPU
│ ├── VRAM, Utilização de GPU e Largura de Banda de Memória
│ └── Monitoramento de GPU, Agendamento e Planejamento de Capacidade
│
├── 04 Contêineres para Cargas de Trabalho de IA
│ ├── Docker, Imagens de Contêiner e Registros
│ ├── NVIDIA Container Toolkit
│ └── Contêineres com GPU e Configuração de Runtime
│
├── 05 Kubernetes para IA
│ ├── Nós de GPU, Device Plugins e Requisições de Recursos
│ ├── Node Pools, Taints, Tolerations e Agendamento
│ └── Kueue, KubeRay e Cargas de Trabalho Distribuídas de IA
│
├── 06 Infraestrutura de IA em Nuvem
│ ├── Instâncias de GPU na AWS, Azure e GCP
│ ├── VPCs, IAM, Redes Privadas e Armazenamento
│ └── Clusters de GPU, Autoescalonamento e Alta Disponibilidade
│
├── 07 Serving e Inferência de LLMs
│ ├── Implantação de Modelos com vLLM ou NVIDIA Triton
│ ├── APIs, Batching, Streaming e Endpoints de Modelos
│ └── Escalonamento, Balanceamento de Carga e Health Checks
│
├── 08 Infraestrutura de IA como Código
│ ├── Terraform para Infraestrutura de GPU
│ ├── Ansible para Configuração de Hosts e GPUs
│ └── Módulos Reutilizáveis, Segredos e Gestão de Ambientes
│
├── 09 CI/CD para Sistemas de IA
│ ├── GitHub Actions, Jenkins e GitOps
│ ├── Implantação Automatizada de Modelos e Builds de Imagens
│ └── Versionamento, Rollbacks e Estratégias de Release
│
├── 10 Engenharia de Plataforma de IA
│ ├── Ambientes de IA de Autoatendimento
│ ├── APIs de Modelos, Portais de Desenvolvedores e Serviços Compartilhados
│ └── Multi-Tenancy, Cotas de Recursos e Isolamento
│
├── 11 Observabilidade de IA e SRE
│ ├── Prometheus, Grafana e OpenTelemetry
│ ├── Métricas de GPU, Latência, Vazão e Uso de Tokens
│ └── SLOs, Alertas, Resposta a Incidentes e Planejamento de Capacidade
│
├── 12 Segurança de IA e FinOps
│ ├── IAM, Segredos, Políticas de Rede e Acesso a Modelos
│ ├── Segurança de Contêineres, Cadeia de Suprimentos e Proteção de Dados
│ └── Otimização de Custos de GPU, Cotas e Scale-to-Zero
│
└── 13 Projetos Práticos
├── Implantar uma API de LLM usando Docker e vLLM
├── Executar Cargas de Trabalho de GPU no Kubernetes
├── Construir um Pipeline CI/CD de Infraestrutura de IA
└── Implantar uma Plataforma de IA Monitorada, Segura e Otimizada em Custos
"""

git_roadmap_raw = """
├── 01. FUNDAMENTOS DO GIT
│   ├── O que é o Git?
│   ├── Por que o Controle de Versão Importa
│   ├── Git vs GitHub vs GitLab
│   ├── Controle de Versão Distribuído
│   ├── Instalando o Git
│   ├── Configurando o Git
│   ├── Níveis de Configuração do Git
│   ├── Ajuda e Documentação do Git
│   └── Entendendo Repositórios Git
│
├── 02. BÁSICO DO GIT
│   ├── git init
│   ├── git clone
│   ├── git status
│   ├── git add
│   ├── git commit
│   ├── git log
│   ├── git diff
│   ├── git show
│   └── O Fluxo de Trabalho do Git
│
├── 03. RASTREANDO ALTERAÇÕES
│   ├── Diretório de Trabalho
│   ├── Área de Stage (Staging Area)
│   ├── Repositório Git
│   ├── Rastreando Arquivos
│   ├── Arquivos Não Rastreados
│   ├── Arquivos Modificados
│   ├── Alterações em Stage
│   ├── Ignorando Arquivos com .gitignore
│   └── Visualizando o Histórico de Arquivos
│
├── 04. COMMITS E HISTÓRICO
│   ├── Escrevendo Boas Mensagens de Commit
│   ├── Commits Atômicos
│   ├── Hashes de Commit
│   ├── Visualizando o Histórico de Commits
│   ├── git commit --amend
│   ├── git reset
│   ├── git revert
│   ├── git restore
│   └── Recuperando Alterações Perdidas
│
├── 05. BRANCHING (RAMIFICAÇÃO)
│   ├── O que são Branches?
│   ├── git branch
│   ├── git switch
│   ├── git checkout
│   ├── Criando Branches
│   ├── Renomeando Branches
│   ├── Excluindo Branches
│   ├── HEAD e Referências
│   └── Estado Detached HEAD
│
├── 06. MERGE E CONFLITOS
│   ├── git merge
│   ├── Merges Fast-Forward
│   ├── Merges de Três Vias (Three-Way)
│   ├── Conflitos de Merge
│   ├── Resolvendo Conflitos
│   ├── Estratégias de Merge
│   ├── Abortando um Merge
│   ├── Merge vs Rebase
│   └── Mantendo Branches Sincronizadas
│
├── 07. REPOSITÓRIOS REMOTOS
│   ├── O que são Repositórios Remotos?
│   ├── git remote
│   ├── git fetch
│   ├── git pull
│   ├── git push
│   ├── Adicionando Origens Remotas
│   ├── Branches Upstream
│   ├── Rastreando Branches Remotas
│   └── Lidando com Rejeições de Push
│
├── 08. GITHUB E COLABORAÇÃO
│   ├── Criando um Repositório no GitHub
│   ├── Conectando Repositórios Locais e Remotos
│   ├── Fazendo Fork de Repositórios
│   ├── Clonando Projetos
│   ├── Pull Requests
│   ├── Revisões de Código (Code Reviews)
│   ├── Issues e Discussões
│   ├── Resolvendo Feedback de Revisão
│   └── Contribuindo para Open Source
│
├── 09. REBASE E HISTÓRICO AVANÇADO
│   ├── git rebase
│   ├── Rebase Interativo
│   ├── Agrupando Commits (Squash)
│   ├── Reordenando Commits
│   ├── Editando Mensagens de Commit
│   ├── Selecionando Commits (Cherry-Pick)
│   ├── Rebase vs Merge
│   ├── Conflitos de Rebase
│   └── Reescrita Segura de Histórico
│
├── 10. STASH E ALTERAÇÕES TEMPORÁRIAS
│   ├── git stash
│   ├── git stash push
│   ├── git stash list
│   ├── git stash apply
│   ├── git stash pop
│   ├── Nomeando Stashes
│   ├── Guardando Arquivos Não Rastreados no Stash
│   ├── Gerenciando Múltiplos Stashes
│   └── Recuperando Alterações do Stash
│
├── 11. TAGS E RELEASES
│   ├── O que são Tags no Git?
│   ├── Tags Leves (Lightweight)
│   ├── Tags Anotadas (Annotated)
│   ├── git tag
│   ├── git push --tags
│   ├── Versionamento Semântico
│   ├── Criando Tags de Release
│   ├── Fazendo Checkout de Tags
│   └── Gestão de Releases
│
├── 12. INTERNOS DO GIT
│   ├── Objetos do Git
│   ├── Blobs
│   ├── Árvores (Trees)
│   ├── Commits
│   ├── Objetos de Tag Anotada
│   ├── O Diretório .git
│   ├── Banco de Dados de Objetos
│   ├── Referências e Reflogs
│   └── Armazenamento Endereçável por Conteúdo
│
├── 13. FERRAMENTAS AVANÇADAS DO GIT
│   ├── git reflog
│   ├── git bisect
│   ├── git blame
│   ├── git grep
│   ├── git clean
│   ├── git worktree
│   ├── git archive
│   ├── git fsck
│   └── git filter-repo
│
├── 14. FLUXOS DE TRABALHO NO GIT
│   ├── Fluxo Centralizado
│   ├── Fluxo de Feature Branch
│   ├── Git Flow
│   ├── Desenvolvimento Baseado em Trunk
│   ├── Fluxo de Forking
│   ├── Fluxo de Pull Request
│   ├── Branches de Release
│   ├── Branches de Hotfix
│   └── Escolhendo o Fluxo Certo
│
├── 15. SEGURANÇA NO GIT
│   ├── Autenticação SSH
│   ├── Autenticação HTTPS
│   ├── Tokens de Acesso Pessoal (PAT)
│   ├── Gerenciamento de Credenciais do Git
│   ├── Prevenindo Vazamento de Segredos
│   ├── Removendo Segredos Expostos
│   ├── Commits Assinados
│   ├── Verificação de Assinatura de Commits
│   └── Controles de Acesso a Repositórios
│
├── 16. AUTOMAÇÃO E CI/CD NO GIT
│   ├── Git Hooks
│   ├── Hooks de Pre-Commit
│   ├── Hooks de Mensagem de Commit
│   ├── GitHub Actions
│   ├── GitLab CI/CD
│   ├── Testes Automatizados
│   ├── Automação de Build
│   ├── Fluxos de Implantação
│   └── Pipelines Automatizados de Release
│
├── 17. PROJETOS GRANDES E MONOREPOS
│   ├── Monorepos em Git
│   ├── Gerenciando Repositórios Grandes
│   ├── Git LFS
│   ├── Submódulos Git
│   ├── Subárvores Git (Subtrees)
│   ├── Sparse Checkout
│   ├── Clones Rasos (Shallow Clones)
│   ├── Otimização de Repositórios
│   └── Colaboração em Monorepo
│
├── 18. COLABORAÇÃO EM EQUIPE E BOAS PRÁTICAS
│   ├── Convenções de Nomenclatura de Branches
│   ├── Convenções de Mensagens de Commit
│   ├── Conventional Commits
│   ├── Commits Pequenos e Focados
│   ├── Mantendo Pull Requests Pequenos
│   ├── Boas Práticas de Revisão de Código
│   ├── Resolvendo Conflitos de Colaboração
│   ├── Protegendo Branches Principais
│   └── Mantendo o Histórico Limpo
│
├── 19. SOLUÇÃO DE PROBLEMAS E RECUPERAÇÃO
│   ├── Desfazendo o Último Commit
│   ├── Recuperando Arquivos Excluídos
│   ├── Corrigindo Detached HEAD
│   ├── Resolvendo Conflitos de Merge
│   ├── Corrigindo Branches Divergentes
│   ├── Recuperando Commits Perdidos
│   ├── Corrigindo Erros de Autenticação
│   ├── Reparando Repositórios Corrompidos
│   └── Recuperando de Resets Incorretos
│
└── 20. PROJETOS PRÁTICOS DE GIT
├── Repositório Git Pessoal
├── Fluxo de Feature Branch
├── Simulação de Colaboração em Equipe
├── Contribuição Open Source
├── Laboratório de Resolução de Conflitos de Merge
├── Prática de Rebase Interativo
├── Ferramenta de Automação com Git Hooks
├── Pipeline CI/CD Baseado em Git
├── Projeto de Gestão de Monorepo
├── Fluxo Automatizado de Release
└── Fluxo Completo de Git em Equipe
"""

ROADMAP_TITLES = {
    "ai_infrastructure": "Infraestrutura de IA",
    "git_roadmap": "Roteiro de Git",
}


def sanitize_dirname(name):
    # Remove números/pontos iniciais, normaliza acentos e substitui caracteres inválidos por sublinhado
    name = re.sub(r"^[0-9\.\s]+", "", name)
    name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    name = re.sub(r"[^a-zA-Z0-9]", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    return name.lower()


def create_structure(base_dir, raw_text):
    os.makedirs(base_dir, exist_ok=True)
    title = ROADMAP_TITLES.get(base_dir, base_dir.replace("_", " ").title())
    with open(os.path.join(base_dir, "README.md"), "w", encoding="utf-8") as f:
        f.write(f"# {title}\n\n")

    current_module_dir = None

    for line in raw_text.strip().split("\n"):
        line = line.strip()
        if not line or line == "│":
            continue

        # Verifica se é um módulo de nível superior
        if "├──" in line and not line.startswith("│"):
            module_name = line.split("├──")[1].strip()
            if not module_name:
                continue
            dir_name = sanitize_dirname(module_name)
            current_module_dir = os.path.join(base_dir, dir_name)
            os.makedirs(current_module_dir, exist_ok=True)
            with open(os.path.join(current_module_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write(f"# {module_name}\n\n")

        elif "└──" in line and not line.startswith("│") and not line.startswith("├──"):
            module_name = line.split("└──")[1].strip()
            if not module_name:
                continue
            dir_name = sanitize_dirname(module_name)
            current_module_dir = os.path.join(base_dir, dir_name)
            os.makedirs(current_module_dir, exist_ok=True)
            with open(os.path.join(current_module_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write(f"# {module_name}\n\n")

        # Verifica se é um submódulo
        elif "├──" in line and (line.startswith("│") or line.startswith("├──")):
            if current_module_dir:
                sub_name = line.split("├──")[1].strip()
                if not sub_name:
                    continue
                sub_dir = os.path.join(current_module_dir, sanitize_dirname(sub_name))
                os.makedirs(sub_dir, exist_ok=True)
                with open(os.path.join(sub_dir, "README.md"), "w", encoding="utf-8") as f:
                    f.write(f"# {sub_name}\n\n")

        elif "└──" in line and (line.startswith("│") or line.startswith("├──")):
            if current_module_dir:
                sub_name = line.split("└──")[1].strip()
                if not sub_name:
                    continue
                sub_dir = os.path.join(current_module_dir, sanitize_dirname(sub_name))
                os.makedirs(sub_dir, exist_ok=True)
                with open(os.path.join(sub_dir, "README.md"), "w", encoding="utf-8") as f:
                    f.write(f"# {sub_name}\n\n")


if __name__ == "__main__":
    create_structure("ai_infrastructure", ai_roadmap_raw)
    create_structure("git_roadmap", git_roadmap_raw)
    print("Estrutura de diretórios gerada.")
