# Changelog

## [0.1.0] - 2026-12-14

Initial public release.

### Added
- Single-file Flask host panel with glassmorphism UI
- Overview with animated CPU / RAM / disk gauges and live performance chart
  (1-minute samples persisted to `perf_hist.json`)
- Hardware specs card: vCPU count (model in tooltip), total RAM, total storage
  and live network speed (↓/↑ per second, computed from API byte counters)
- Embedded ttyd terminal on a persistent `tmux` session, with drag-select
  auto-copy and `Ctrl+V` paste
- Files browser/editor with drag & drop upload
- Services, Docker, Apps, Databases, Cron, Processes, Logs, Network, Storage tabs
- Backups: full-system and files-only `tar.gz` jobs with download/delete
- Settings: password change, appearance, server details
- Optional LXD tenants with per-tenant mini panels, SSH/web proxies,
  host agent and one-command reinstall
- systemd units, nginx sample and `install.sh`
