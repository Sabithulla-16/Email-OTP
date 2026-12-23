# Contributing to Valtry (Python SDK)

Thank you for contributing to Valtry!

## Development Setup

```bash
cd valtry-python
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
# Or with stdlib unittest (no extra deps required):
python -m unittest discover -s tests -v
```

## Security Rules
- Never log plaintext OTPs, passwords, SMTP credentials, database URLs with credentials, or API keys.
- All persistent storage must use SQL databases only (no Redis or NoSQL dependencies).
- Any custom SQL storage adapter must guarantee atomic OTP verification and consumption.
- All tests should preserve the existing Node.js implementation at the repository root.
