# Contributing to XEISAAS

Thanks for wanting to help. Keep changes small, explain the "why", and test before opening a PR.

## Development setup

```bash
git clone https://github.com/imxeos/xeisaas.git
cd xeisaas
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# run locally (creates config.json on first start)
PORT=8080 python3 app.py
```

Then open `http://127.0.0.1:8080` — login `admin` / `changeme`.

> The panel executes root-level commands. Run it inside a VM or a throwaway container while developing.

## Code style

- Single-file Flask app (`app.py`) with an inline template — keep it that way.
- 4-space Python indentation, no new dependencies without discussion.
- JavaScript lives in the same inline template; prefer small functions and no build step.
- Use `snake_case` for Python, `camelCase` for JS.
- Never commit `config.json`, tokens, hostnames, IPs or customer data.

## Tests

There is no full test suite yet. Before a PR:

```bash
python3 -m py_compile app.py
bash -n install.sh
```

And manually smoke-test: login, Overview, Terminal, Files upload, Settings → Backups.

## Pull requests

- One feature/fix per PR, conventional commit messages (`feat:`, `fix:`, `docs:`, `chore:`).
- Describe what changed and how you verified it.
- Link related issues.

## Security issues

Do **not** open a public issue for vulnerabilities — see [SECURITY.md](SECURITY.md).
