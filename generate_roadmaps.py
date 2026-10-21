import os
import re

ai_roadmap_raw = """
├── 01 Linux & Systems Fundamentals
│ ├── Linux, Bash, Python & Git
│ ├── Processes, Memory, CPU & GPU Basics
│ └── Networking, DNS, TLS & Load Balancing
│
├── 02 AI & LLM Fundamentals
│ ├── LLMs, Transformers, Tokens & Embeddings
│ ├── Training vs Inference
│ └── Model Sizes, Context Windows & GPU Requirements
│
├── 03 GPU Infrastructure
│ ├── NVIDIA GPUs, CUDA & GPU Drivers
│ ├── VRAM, GPU Utilization & Memory Bandwidth
│ └── GPU Monitoring, Scheduling & Capacity Planning
│
├── 04 Containers for AI Workloads
│ ├── Docker, Container Images & Registries
│ ├── NVIDIA Container Toolkit
│ └── GPU-Enabled Containers & Runtime Configuration
│
├── 05 Kubernetes for AI
│ ├── GPU Nodes, Device Plugins & Resource Requests
│ ├── Node Pools, Taints, Tolerations & Scheduling
│ └── Kueue, KubeRay & Distributed AI Workloads
│
├── 06 Cloud AI Infrastructure
│ ├── AWS, Azure & GCP GPU Instances
│ ├── VPCs, IAM, Private Networking & Storage
│ └── GPU Clusters, Autoscaling & High Availability
│
├── 07 LLM Serving & Inference
│ ├── Deploy Models with vLLM or NVIDIA Triton
│ ├── APIs, Batching, Streaming & Model Endpoints
│ └── Scaling, Load Balancing & Health Checks
│
├── 08 AI Infrastructure as Code
│ ├── Terraform for GPU Infrastructure
│ ├── Ansible for Host & GPU Configuration
│ └── Reusable Modules, Secrets & Environment Management
│
├── 09 CI/CD for AI Systems
│ ├── GitHub Actions, Jenkins & GitOps
│ ├── Automated Model Deployment & Image Builds
│ └── Versioning, Rollbacks & Release Strategies
│
├── 10 AI Platform Engineering
│ ├── Self-Service AI Environments
│ ├── Model APIs, Developer Portals & Shared Services
│ └── Multi-Tenancy, Resource Quotas & Isolation
│
├── 11 AI Observability & SRE
│ ├── Prometheus, Grafana & OpenTelemetry
│ ├── GPU Metrics, Latency, Throughput & Token Usage
│ └── SLOs, Alerting, Incident Response & Capacity Planning
│
├── 12 AI Security & FinOps
│ ├── IAM, Secrets, Network Policies & Model Access
│ ├── Container Security, Supply Chain & Data Protection
│ └── GPU Cost Optimization, Quotas & Scale-to-Zero
│
└── 13 Hands-On Projects
├── Deploy an LLM API using Docker and vLLM
├── Run GPU Workloads on Kubernetes
├── Build an AI Infrastructure CI/CD Pipeline
└── Deploy a Monitored, Secure & Cost-Optimized AI Platform
"""

git_roadmap_raw = """
├── 01. GIT FOUNDATIONS
│   ├── What Is Git?
│   ├── Why Version Control Matters
│   ├── Git vs GitHub vs GitLab
│   ├── Distributed Version Control
│   ├── Installing Git
│   ├── Configuring Git
│   ├── Git Configuration Levels
│   ├── Git Help & Documentation
│   └── Understanding Git Repositories
│
├── 02. GIT BASICS
│   ├── git init
│   ├── git clone
│   ├── git status
│   ├── git add
│   ├── git commit
│   ├── git log
│   ├── git diff
│   ├── git show
│   └── The Git Workflow
│
├── 03. TRACKING CHANGES
│   ├── Working Directory
│   ├── Staging Area
│   ├── Git Repository
│   ├── Tracking Files
│   ├── Untracked Files
│   ├── Modified Files
│   ├── Staged Changes
│   ├── Ignoring Files with .gitignore
│   └── Viewing File History
│
├── 04. COMMITS & HISTORY
│   ├── Writing Good Commit Messages
│   ├── Atomic Commits
│   ├── Commit Hashes
│   ├── Viewing Commit History
│   ├── git commit --amend
│   ├── git reset
│   ├── git revert
│   ├── git restore
│   └── Recovering Lost Changes
│
├── 05. BRANCHING
│   ├── What Are Branches?
│   ├── git branch
│   ├── git switch
│   ├── git checkout
│   ├── Creating Branches
│   ├── Renaming Branches
│   ├── Deleting Branches
│   ├── HEAD & References
│   └── Detached HEAD State
│
├── 06. MERGING & CONFLICTS
│   ├── git merge
│   ├── Fast-Forward Merges
│   ├── Three-Way Merges
│   ├── Merge Conflicts
│   ├── Resolving Conflicts
│   ├── Merge Strategies
│   ├── Aborting a Merge
│   ├── Merge vs Rebase
│   └── Keeping Branches in Sync
│
├── 07. REMOTE REPOSITORIES
│   ├── What Are Remote Repositories?
│   ├── git remote
│   ├── git fetch
│   ├── git pull
│   ├── git push
│   ├── Adding Remote Origins
│   ├── Upstream Branches
│   ├── Tracking Remote Branches
│   └── Handling Push Rejections
│
├── 08. GITHUB & COLLABORATION
│   ├── Creating a GitHub Repository
│   ├── Connecting Local & Remote Repositories
│   ├── Forking Repositories
│   ├── Cloning Projects
│   ├── Pull Requests
│   ├── Code Reviews
│   ├── Issues & Discussions
│   ├── Resolving Review Feedback
│   └── Contributing to Open Source
│
├── 09. REBASING & ADVANCED HISTORY
│   ├── git rebase
│   ├── Interactive Rebasing
│   ├── Squashing Commits
│   ├── Reordering Commits
│   ├── Editing Commit Messages
│   ├── Cherry-Picking Commits
│   ├── Rebasing vs Merging
│   ├── Rebase Conflicts
│   └── Safe History Rewriting
│
├── 10. STASHING & TEMPORARY CHANGES
│   ├── git stash
│   ├── git stash push
│   ├── git stash list
│   ├── git stash apply
│   ├── git stash pop
│   ├── Naming Stashes
│   ├── Stashing Untracked Files
│   ├── Managing Multiple Stashes
│   └── Recovering Stashed Changes
│
├── 11. TAGS & RELEASES
│   ├── What Are Git Tags?
│   ├── Lightweight Tags
│   ├── Annotated Tags
│   ├── git tag
│   ├── git push --tags
│   ├── Semantic Versioning
│   ├── Creating Release Tags
│   ├── Checking Out Tags
│   └── Release Management
│
├── 12. GIT INTERNALS
│   ├── Git Objects
│   ├── Blobs
│   ├── Trees
│   ├── Commits
│   ├── Annotated Tag Objects
│   ├── The .git Directory
│   ├── Object Database
│   ├── References & Reflogs
│   └── Content-Addressable Storage
│
├── 13. ADVANCED GIT TOOLS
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
├── 14. GIT WORKFLOWS
│   ├── Centralized Workflow
│   ├── Feature Branch Workflow
│   ├── Git Flow
│   ├── Trunk-Based Development
│   ├── Forking Workflow
│   ├── Pull Request Workflow
│   ├── Release Branches
│   ├── Hotfix Branches
│   └── Choosing the Right Workflow
│
├── 15. GIT SECURITY
│   ├── SSH Authentication
│   ├── HTTPS Authentication
│   ├── Personal Access Tokens
│   ├── Git Credential Management
│   ├── Preventing Secret Leaks
│   ├── Removing Exposed Secrets
│   ├── Signed Commits
│   ├── Commit Signature Verification
│   └── Repository Access Controls
│
├── 16. GIT AUTOMATION & CI/CD
│   ├── Git Hooks
│   ├── Pre-Commit Hooks
│   ├── Commit Message Hooks
│   ├── GitHub Actions
│   ├── GitLab CI/CD
│   ├── Automated Testing
│   ├── Build Automation
│   ├── Deployment Workflows
│   └── Automated Release Pipelines
│
├── 17. LARGE PROJECTS & MONOREPOS
│   ├── Git Monorepos
│   ├── Managing Large Repositories
│   ├── Git LFS
│   ├── Git Submodules
│   ├── Git Subtrees
│   ├── Sparse Checkout
│   ├── Shallow Clones
│   ├── Repository Optimization
│   └── Monorepo Collaboration
│
├── 18. TEAM COLLABORATION & BEST PRACTICES
│   ├── Branch Naming Conventions
│   ├── Commit Message Conventions
│   ├── Conventional Commits
│   ├── Small & Focused Commits
│   ├── Keeping Pull Requests Small
│   ├── Code Review Best Practices
│   ├── Resolving Collaboration Conflicts
│   ├── Protecting Main Branches
│   └── Maintaining Clean History
│
├── 19. TROUBLESHOOTING & RECOVERY
│   ├── Undoing the Last Commit
│   ├── Recovering Deleted Files
│   ├── Fixing Detached HEAD
│   ├── Resolving Merge Conflicts
│   ├── Fixing Diverged Branches
│   ├── Recovering Lost Commits
│   ├── Fixing Authentication Errors
│   ├── Repairing Corrupted Repositories
│   └── Recovering from Incorrect Resets
│
└── 20. PRACTICAL GIT PROJECTS
├── Personal Git Repository
├── Feature Branch Workflow
├── Team Collaboration Simulation
├── Open Source Contribution
├── Merge Conflict Resolution Lab
├── Interactive Rebase Practice
├── Git Hooks Automation Tool
├── Git-Based CI/CD Pipeline
├── Monorepo Management Project
├── Automated Release Workflow
└── Complete Team Git Workflow
"""

def sanitize_dirname(name):
    # Remove leading dots/numbers and space, replace invalid chars with underscores
    name = re.sub(r'^[0-9\.\s]+', '', name)
    name = re.sub(r'[^a-zA-Z0-9]', '_', name)
    name = re.sub(r'_+', '_', name).strip('_')
    return name.lower()

def create_structure(base_dir, raw_text):
    os.makedirs(base_dir, exist_ok=True)
    with open(os.path.join(base_dir, "README.md"), "w") as f:
        f.write(f"# {base_dir.replace('_', ' ').title()}\n\n")

    current_module_dir = None

    for line in raw_text.strip().split('\n'):
        line = line.strip()
        if not line or line == '│':
            continue

        # Check if it's a top level module
        if '├──' in line and not line.startswith('│'):
            module_name = line.split('├──')[1].strip()
            if not module_name:
                 continue
            dir_name = sanitize_dirname(module_name)
            current_module_dir = os.path.join(base_dir, dir_name)
            os.makedirs(current_module_dir, exist_ok=True)
            with open(os.path.join(current_module_dir, "README.md"), "w") as f:
                f.write(f"# {module_name}\n\n")

        elif '└──' in line and not line.startswith('│') and not line.startswith('├──'):
            module_name = line.split('└──')[1].strip()
            if not module_name:
                 continue
            dir_name = sanitize_dirname(module_name)
            current_module_dir = os.path.join(base_dir, dir_name)
            os.makedirs(current_module_dir, exist_ok=True)
            with open(os.path.join(current_module_dir, "README.md"), "w") as f:
                f.write(f"# {module_name}\n\n")

        # Check if it's a submodule
        elif '├──' in line and (line.startswith('│') or line.startswith('├──')):
            if current_module_dir:
                sub_name = line.split('├──')[1].strip()
                if not sub_name:
                     continue
                sub_dir = os.path.join(current_module_dir, sanitize_dirname(sub_name))
                os.makedirs(sub_dir, exist_ok=True)
                with open(os.path.join(sub_dir, "README.md"), "w") as f:
                    f.write(f"# {sub_name}\n\n")

        elif '└──' in line and (line.startswith('│') or line.startswith('├──')):
            if current_module_dir:
                sub_name = line.split('└──')[1].strip()
                if not sub_name:
                     continue
                sub_dir = os.path.join(current_module_dir, sanitize_dirname(sub_name))
                os.makedirs(sub_dir, exist_ok=True)
                with open(os.path.join(sub_dir, "README.md"), "w") as f:
                    f.write(f"# {sub_name}\n\n")

create_structure("ai_infrastructure", ai_roadmap_raw)
create_structure("git_roadmap", git_roadmap_raw)

print("Directory structure generated.")
