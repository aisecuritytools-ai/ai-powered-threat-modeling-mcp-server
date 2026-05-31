# Contributing to AI Threat Modeling MCP Server

Thank you for your interest in contributing! This document provides guidelines
for contributing to the project.

## Getting Started

### Prerequisites

- Python 3.10+
- pip or uv package manager
- Git

### Setup

```bash
# Clone the repository
git clone https://github.com/ai-security-tools/ai-threat-modeling-mcp-server.git
cd ai-threat-modeling-mcp-server

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# Install in development mode
pip install -e .
pip install pytest pytest-asyncio ruff
```

### Running Tests

```bash
pytest tests/ -v
```

### Running the Server Locally

```bash
# stdio mode (for IDE integration)
threat-modeling-mcp-server

# SSE mode (for HTTP deployment)
threat-modeling-mcp-server --transport sse
```

## How to Contribute

### Reporting Issues

- Use GitHub Issues for bug reports and feature requests
- Include steps to reproduce for bugs
- Include expected vs. actual behavior

### Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Add tests for new functionality
5. Run tests (`pytest tests/ -v`)
6. Run linter (`ruff check .`)
7. Commit with clear messages
8. Push and create a Pull Request

### Code Style

- Follow PEP 8 conventions
- Use type hints for all function signatures
- Write docstrings for all public functions
- Use `ruff` for linting

### Adding New Tools

1. Create a new file in `threat_modeling_mcp_server/tools/`
2. Implement `register_tools(mcp)` function
3. Use `@mcp.tool()` decorator for each tool function
4. Make all tool functions `async`
5. Import and register in `server.py`
6. Add tests in `tests/`

### Adding Custom Guidelines

See [docs/custom-guidelines.md](docs/custom-guidelines.md) for details on
adding or modifying organization security guidelines.

## Project Structure

```
threat_modeling_mcp_server/
├── server.py              # Main MCP server
├── models/                # Pydantic data models
├── tools/                 # MCP tool implementations
├── guidelines/            # Security guideline .md files
├── validation/            # Input validation utilities
└── utils/                 # Shared utilities
```

## License

By contributing, you agree that your contributions will be licensed under
the MIT License.

## Contact

- Email: ai.security.tools@gmail.com
- Issues: GitHub Issues
