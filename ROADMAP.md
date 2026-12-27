# Roadmap

## v0.2.0
- Optional feature-gated `gzip` support for auditing `.tar.gz`/`.tgz` streams while keeping default builds zero-dependency.
- ZIP64 extended information extra-field parsing for >4 GiB archive metadata.
- `.pathguardignore` policy file support for repository-scoped suppressions.

## v0.3.0
- Expanded secret signatures with entropy filtering and configurable line-level allowlist comments.
- Baseline diff mode (`--baseline report.sarif`) to report only newly introduced findings in pull requests.
