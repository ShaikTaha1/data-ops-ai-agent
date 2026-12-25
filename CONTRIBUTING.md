# Contributing

1. Fork the repository and create a feature branch from `main`.
2. Preserve strict separation between read-only and HITL-gated mutating tools.
3. Run the unit and adversarial security suite before opening a PR:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
4. Add or update an adversarial test in `tests/test_security_boundaries.py` for any new tool or parser.
