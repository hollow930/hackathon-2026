# CLAUDE.md

## Stack
- Python 3 + Flask
- Dependencies installed in a local `venv/` (git-ignored)

## Rules
- **Never commit `.env` or any API keys, tokens, or secrets.** Load them from environment variables (e.g. via `python-dotenv`), never hard-code them.
- Before committing, check `git status` / `git diff --cached` to make sure no secrets are staged.
- Keep `.gitignore` covering `.env`, `venv/` and `__pycache__/`.
