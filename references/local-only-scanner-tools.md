# Local-only scanner tool policy

Use this reference when extending the local web scanner with optional external binaries while preserving the user's privacy requirement: direct traffic to the authorized target is allowed; third-party vulnerability APIs, telemetry, update checks, OOB callbacks, and remote template downloads are not.

## nmap

- Good fit for optional local port/service discovery.
- Treat as local-only by default when scanning the authorized target host.
- Keep it opt-in, e.g. `--nmap-top-ports`, and cap scope to the target host(s).

## nikto

- Good fit for common web-server misconfiguration checks when installed locally.
- Do not run updater commands as part of a scan.
- Prefer distro/local database content; document if signatures are stale rather than fetching updates automatically.

## nuclei

- Powerful but higher-risk because value comes from templates and some templates may use OOB/interactsh or aggressive probes.
- Only allow with an already-local curated template directory supplied by the user or maintained locally.
- Never auto-download/update templates during a scan.
- Always run with flags that disable updates and interactsh/OOB behavior:

```bash
nuclei -duc -ni -t /path/to/local/templates -u https://target.example
```

## Crawler expectations

The local scanner should not stop at `/`. For SPAs/PWAs, crawl same-origin links and extract quoted same-origin URLs/paths from HTML and JS bundles. Keep crawl limits explicit (`--max-pages`) and same-origin unless the user authorizes extra hosts.

## Reporting expectations

- Report coverage: pages fetched, scripts inspected, optional tools invoked/skipped.
- Treat `raw/`, `scan-output/`, and `webscan-*` output directories as sensitive local artifacts; keep them gitignored.
- Redact secret-like values and provide path/finding type only.
- Distinguish `not installed/skipped` from `no finding`.
