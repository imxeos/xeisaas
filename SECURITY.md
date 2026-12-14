# Security Policy

XEISAAS runs as **root** and exposes a shell through the browser. Treat every
installation as a privileged system.

## Reporting a vulnerability

Do not open a public GitHub issue. Contact the maintainer privately:

- GitHub: [@imxeos](https://github.com/imxeos) (security advisory in the repo)
- Include: affected version/commit, steps to reproduce, impact, and a PoC if possible.

You can expect an acknowledgement within 72 hours and a fix or mitigation plan
within 7 days for valid reports.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | ✅ |

## Hardening checklist for operators

- [ ] Panel bound to `127.0.0.1`, published only through nginx with TLS
- [ ] Strong password (`Settings → Change password`) and long random `secret`
- [ ] SSH and panel behind WireGuard / Tailscale / IP allowlist when possible
- [ ] `config.json` permissions `600`, never committed to git
- [ ] Keep the OS, Python dependencies and ttyd up to date
- [ ] Monitor `/var/log/auth.log` and the panel login throttling
- [ ] Backups stored off-server (the panel keeps them on the same disk)
