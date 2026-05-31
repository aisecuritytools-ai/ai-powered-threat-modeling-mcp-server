<p align="center">
  <img src="https://img.shields.io/badge/🛡️_AI_Powered-Threat_Modeling_MCP_Server-0066FF?style=for-the-badge&labelColor=000000" alt="AI Threat Modeling MCP Server"/>
</p>

<p align="center">
  <strong>Structured STRIDE threat analysis via Model Context Protocol — connect your AI coding assistant</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/MCP-Model_Context_Protocol-10B981?style=flat-square&logo=data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=&logoColor=white" alt="MCP"/>
  <img src="https://img.shields.io/badge/Pydantic-v2-E92063?style=flat-square&logo=pydantic&logoColor=white" alt="Pydantic"/>
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License"/>
</p>

<p align="center">
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-9-phase-workflow">9-Phase Workflow</a> •
  <a href="#-custom-organization-guidelines">Custom Guidelines</a> •
  <a href="docs/custom-guidelines.md">Docs</a> •
  <a href="#-enterprise-edition">Enterprise</a>
</p>

---

> 💡 **Free & open-source.** For the enterprise edition with 30+ advanced features, contact **ai.security.tools@gmail.com**

---

## What is this?

The **AI Threat Modeling MCP Server** is a [Model Context Protocol](https://modelcontextprotocol.io) server that gives your AI coding assistant structured threat modeling capabilities. Instead of asking your AI to "do a threat model" and getting unstructured text, this server provides **80+ specialized tools** that guide the AI through a rigorous 9-phase STRIDE methodology.

**How it works:**

1. You configure your AI IDE to connect to this MCP server
2. Your AI assistant gains access to threat modeling tools
3. You describe your system, and the AI conducts a structured analysis
4. The output is a complete, exportable threat model (JSON/Markdown)

The server enforces your organization's security guidelines — loaded from simple `.md` files that security teams can edit without touching code.

---

## ⚡ Quick Start

```bash
# Clone and install
git clone https://github.com/aisecuritytools-ai/ai-threat-modeling-mcp-server.git
cd ai-threat-modeling-mcp-server
pip install -e .

# Run (stdio mode for IDE integration)
threat-modeling-mcp-server

# Or with Docker
docker build -t ai-threat-modeling-mcp-server .
docker run -p 8080:8080 ai-threat-modeling-mcp-server --transport sse
```

### Configure Your IDE

**Claude Desktop** (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "threat-modeling": {
      "command": "threat-modeling-mcp-server"
    }
  }
}
```

**Kiro / VS Code** (`.kiro/settings/mcp.json`):
```json
{
  "mcpServers": {
    "threat-modeling": {
      "command": "threat-modeling-mcp-server"
    }
  }
}
```

**Docker (SSE transport)**:
```json
{
  "mcpServers": {
    "threat-modeling": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ai-threat-modeling-mcp-server"]
    }
  }
}
```

### Use

Tell your AI assistant:

> "I want to threat model our e-commerce API. It's a Node.js REST API deployed on AWS ECS, handling payment data and user PII. We need GDPR and PCI-DSS compliance."

The AI will use the MCP tools to guide you through all 9 phases.

---

## 🎯 Features

| Category | Tools | Description |
|----------|-------|-------------|
| 📋 **Planning** | `get_threat_modeling_plan` | Comprehensive 9-phase methodology guide |
| 🏢 **Business Context** | `set_business_context`, `validate_business_context_completeness` | Define scope, industry, compliance |
| 🏗️ **Architecture** | `add_component`, `add_connection`, `add_data_store` | Map system architecture |
| 👤 **Threat Actors** | `add_threat_actor`, `analyze_threat_actors` | Profile adversaries |
| 🔒 **Trust Boundaries** | `add_trust_zone`, `add_crossing_point` | Define security boundaries |
| 📊 **Data Flows** | `add_asset`, `add_flow` | Track sensitive data movement |
| ⚡ **Threats** | `add_threat`, `list_threats` | STRIDE-based threat identification |
| 🛡️ **Mitigations** | `add_mitigation`, `link_mitigation_to_threat` | Plan security controls |
| 📖 **Guidelines** | `get_organization_guidelines`, `validate_against_guidelines` | Enforce org policies |
| 🔄 **Workflow** | `get_phase_N_guidance`, `advance_phase` | Step-by-step orchestration |
| 📤 **Export** | `export_threat_model` | JSON export (Threat Composer compatible) |

---

## 📋 9-Phase Workflow

| Phase | Name | Description | Key Tools |
|-------|------|-------------|-----------|
| 1 | Business Context | Define scope, industry, compliance | `set_business_context`, `get_organization_guidelines` |
| 2 | Architecture | Map components, connections, data stores | `add_component`, `add_connection`, `add_data_store` |
| 3 | Threat Actors | Profile adversaries and capabilities | `add_threat_actor`, `analyze_threat_actors` |
| 4 | Trust Boundaries | Define zones and crossing points | `add_trust_zone`, `add_crossing_point` |
| 5 | Asset & Data Flows | Track sensitive data through system | `add_asset`, `add_flow` |
| 6 | Threat Identification | STRIDE analysis per component | `add_threat`, `get_organization_guidelines` |
| 7 | Mitigation Planning | Define controls and priorities | `add_mitigation`, `link_mitigation_to_threat` |
| 8 | Residual Risk | Assess remaining risk | `validate_against_guidelines`, `get_threat_model_progress` |
| 9 | Export | Generate deliverable | `export_threat_model` |

---

## 📋 Usage

### Running the Server

```bash
# stdio mode (for IDE integration)
threat-modeling-mcp-server

# SSE mode (for HTTP/cloud deployment)
threat-modeling-mcp-server --transport sse

# As Python module
python -m threat_modeling_mcp_server
```

### Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `MCP_TRANSPORT` | `stdio` | Transport type: `stdio` or `sse` |
| `MCP_HOST` | `0.0.0.0` | Host for SSE transport |
| `MCP_PORT` | `8080` | Port for SSE transport |
| `FASTMCP_LOG_LEVEL` | `WARNING` | Log level |

---

## 📖 Custom Organization Guidelines

The server ships with generic security guidelines. **Teams should customize these to match their organization's specific policies.**

### How It Works

Guidelines are loaded from `.md` files in `threat_modeling_mcp_server/guidelines/`:

```
threat_modeling_mcp_server/guidelines/
├── 01-principles.md          # Core security principles
├── 02-authnz.md              # Authentication & authorization
├── 03-data-protection.md     # Data protection & encryption
├── 04-network-security.md    # Network security controls
├── 05-logging-monitoring.md  # Logging & monitoring
├── 06-supply-chain.md        # Supply chain security
├── 07-regulatory.md          # Regulatory compliance
├── 08-threat-actors.md       # Known threat actors
├── 09-approved-tech-stack.md # Approved technologies
└── 10-enforcement-rules.md   # Mandatory enforcement rules
```

### Customizing

**Edit existing files** — Modify any `.md` file to match your policies:
```bash
vim threat_modeling_mcp_server/guidelines/02-authnz.md
```

**Add new guidelines** — Drop a new `.md` file in the directory:
```bash
echo "# API Security\n- Rate limit all endpoints" > \
  threat_modeling_mcp_server/guidelines/11-api-security.md
```

**Mount in Docker** — Override guidelines without rebuilding:
```bash
docker run -v /path/to/your/guidelines:/app/threat_modeling_mcp_server/guidelines \
  ai-threat-modeling-mcp-server
```

No code changes required. Edit `.md` files and restart the server.

See [docs/custom-guidelines.md](docs/custom-guidelines.md) for detailed documentation.

---

## 🏗️ Architecture

```
threat_modeling_mcp_server/
├── server.py                     # MCP server entry point
├── models/
│   ├── models.py                 # Core enums & business context
│   ├── architecture_models.py   # Component, Connection, DataStore
│   └── threat_models.py         # Threat, Mitigation, ThreatModel
├── tools/
│   ├── threat_model_plan.py     # 9-phase plan overview
│   ├── assumption_manager.py    # Assumption CRUD
│   ├── business_context.py      # Business context management
│   ├── architecture_analyzer.py # Architecture CRUD
│   ├── threat_actor_analyzer.py # Threat actor profiles
│   ├── trust_boundary_analyzer.py # Trust zones & crossings
│   ├── asset_flow_analyzer.py   # Assets & data flows
│   ├── threat_generator.py      # Threats & mitigations
│   ├── step_orchestrator.py     # Workflow guidance
│   ├── organization_guidelines.py # Org policy loader
│   └── data_model_types.py      # Enum reference
├── guidelines/                   # Customizable .md files (10 included)
├── validation/
│   └── enum_validator.py         # Case-insensitive validation
└── utils/
    ├── batch_utils.py            # Batch operations
    └── state_collector.py        # State export
```

**Design principles:**
- **Tools are the interface** — 80+ MCP tools organized by domain
- **State is in-memory** — fast, stateless per session
- **Guidelines are data** — `.md` files, not code
- **Enums are validated** — case-insensitive with helpful errors
- **Export is standard** — Threat Composer JSON compatible

---

## ⚙️ Supported AI Assistants

This MCP server works with **any MCP-compatible AI assistant**:

| AI Assistant | Configuration |
|-------------|---------------|
| **Claude** (Anthropic) | `claude_desktop_config.json` |
| **Kiro** (AWS) | `.kiro/settings/mcp.json` |
| **GitHub Copilot** | VS Code MCP extension |
| **Cursor** | MCP settings |
| **Any MCP Client** | Standard stdio/SSE transport |

The server is model-agnostic — it provides tools via the standard MCP protocol.

---

## 📚 Documentation

| Doc | Description |
|-----|-------------|
| [Custom Guidelines](docs/custom-guidelines.md) | How to customize organization guidelines |
| [Contributing](CONTRIBUTING.md) | How to contribute to the project |
| [License](LICENSE) | MIT License |

---

## 🗺️ Roadmap

- [x] Core STRIDE threat modeling workflow (9 phases)
- [x] 80+ MCP tools
- [x] Customizable organization guidelines (.md files)
- [x] JSON export (Threat Composer compatible)
- [x] Docker support
- [x] GitHub Actions CI/CD
- [ ] Threat model persistence (save/load)
- [ ] MITRE ATT&CK mapping
- [ ] Automated threat suggestions based on architecture
- [ ] PDF/HTML report generation
- [ ] Threat model versioning and diff
- [ ] CI/CD integration (threat model as code)
- [ ] Risk scoring with CVSS integration

---

## 💼 Enterprise Edition

The open-source version is a **fully functional** threat modeling MCP server. The Enterprise Edition adds production-grade capabilities for security teams:

| | Demo (This Repo) | Enterprise |
|---|:---:|:---:|
| STRIDE threat modeling | ✅ | ✅ |
| 9-phase guided workflow | ✅ | ✅ |
| 80+ MCP tools | ✅ | ✅ |
| Customizable guidelines (.md) | ✅ | ✅ |
| JSON export (Threat Composer) | ✅ | ✅ |
| Docker deployment | ✅ | ✅ |
| MCP stdio + SSE transport | ✅ | ✅ |
| Organization guidelines | ✅ Generic | ✅ Custom |
| Threat model persistence | — | ✅ |
| Multi-user collaboration | — | ✅ |
| Role-based access control | — | ✅ |
| SSO/SAML integration | — | ✅ |
| Threat library (1000+ threats) | — | ✅ |
| MITRE ATT&CK mapping | — | ✅ |
| Automated threat suggestions | — | ✅ |
| Architecture diagram generation | — | ✅ |
| PDF/HTML report generation | — | ✅ |
| Executive summary generation | — | ✅ |
| Compliance mapping (SOC2, ISO27001) | — | ✅ |
| Risk scoring (CVSS integration) | — | ✅ |
| Vulnerability scanner integration | — | ✅ |
| CI/CD pipeline integration | — | ✅ |
| Threat model versioning | — | ✅ |
| Diff and change tracking | — | ✅ |
| Approval workflows | — | ✅ |
| Jira/ServiceNow integration | — | ✅ |
| Slack/Teams notifications | — | ✅ |
| Custom threat taxonomies | — | ✅ |
| Multi-tenant support | — | ✅ |
| Audit trail and compliance logs | — | ✅ |
| SLA and priority support | — | ✅ |
| On-premise deployment | — | ✅ |
| Air-gapped environment support | — | ✅ |
| Custom integrations | — | ✅ |
| Training and onboarding | — | ✅ |

<p align="center">
  <br/>
  📧 <strong>ai.security.tools@gmail.com</strong><br/>
  Custom deployment • On-premise • Volume licensing • Integration support
</p>

---

<p align="center">
  <sub>MIT License • Built for security engineers, by security engineers</sub>
</p>
