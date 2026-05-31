# Custom Organization Guidelines

## Overview

The AI Threat Modeling MCP Server ships with generic security guidelines that
serve as a starting point. Teams should customize these to match their
organization's specific security policies, compliance requirements, and
technology standards.

## How Guidelines Work

Guidelines are loaded from `.md` files in the `threat_modeling_mcp_server/guidelines/`
directory. The server reads these files at runtime and provides them to the AI
assistant during threat modeling sessions.

## Directory Structure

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

## Customizing Guidelines

### Option 1: Edit Existing Files

Simply edit the `.md` files to match your organization's policies:

```bash
# Edit authentication requirements
vim threat_modeling_mcp_server/guidelines/02-authnz.md
```

### Option 2: Add New Guideline Files

Add new `.md` files to the guidelines directory. Files are loaded
alphabetically, so use numbering to control order:

```bash
# Add a new guideline section
touch threat_modeling_mcp_server/guidelines/11-api-security.md
```

### Option 3: Remove Irrelevant Guidelines

Delete guideline files that don't apply to your organization:

```bash
# Remove if not handling health data
rm threat_modeling_mcp_server/guidelines/07-regulatory.md
```

### Option 4: Mount Custom Guidelines (Docker)

When running in Docker, mount your custom guidelines directory:

```bash
docker run -v /path/to/your/guidelines:/app/threat_modeling_mcp_server/guidelines \
  ai-threat-modeling-mcp-server
```

## Writing Effective Guidelines

### Structure

Use clear markdown formatting:

```markdown
# Section Title

## Subsection

### Requirement Category
- Specific requirement 1
- Specific requirement 2
- Specific requirement 3
```

### Best Practices

1. **Be specific** — "Use AES-256" not "use strong encryption"
2. **Be actionable** — Include what to do, not just what to avoid
3. **Include rationale** — Explain why a control is needed
4. **Reference standards** — Link to compliance frameworks
5. **Prioritize** — Mark mandatory vs. recommended controls
6. **Keep current** — Review and update quarterly

### Example Custom Guideline

```markdown
# API Security Standards

## Rate Limiting
- All public APIs: 100 requests/minute per client
- Authentication endpoints: 10 requests/minute per IP
- Admin APIs: 30 requests/minute per user
- Implement exponential backoff responses

## API Versioning
- URL-based versioning (e.g., /v1/, /v2/)
- Deprecation notice: minimum 6 months
- Maximum 2 active versions at any time

## Request Validation
- OpenAPI schema validation on all endpoints
- Maximum request body size: 10MB
- Content-Type validation enforced
- Reject unexpected fields (strict mode)
```

## Using Guidelines During Threat Modeling

The AI assistant accesses guidelines through two tools:

1. **`get_organization_guidelines()`** — Returns all guidelines or a specific section
2. **`validate_against_guidelines()`** — Checks if the threat model covers mandatory controls

### When Guidelines Are Used

- **Phase 1 (Business Context):** Load guidelines to understand requirements
- **Phase 6 (Threat Identification):** Reference guidelines for mandatory controls
- **Phase 8 (Residual Risk):** Validate compliance with guidelines

## Deployment

After customizing guidelines, redeploy the server:

```bash
# Local
pip install -e .
threat-modeling-mcp-server

# Docker
docker build -t ai-threat-modeling-mcp-server .
docker run ai-threat-modeling-mcp-server
```

No code changes required — just edit the `.md` files and restart.
