# Example `pathguard` CI Policy

Run `pathguard` against build artifacts and release archives before publishing:

```bash
# Fail CI on High or Critical findings in extracted workspace artifacts
pathguard scan --format sarif --fail-on high ./dist > pathguard.sarif

# Audit a release archive directly without extracting it
pathguard archive --format markdown --max-ratio 50 --fail-on medium ./release.zip
```

## Exit Code Reference

| Code | Meaning |
| --- | --- |
| `0` | Clean (no findings at or above `--fail-on`) |
| `1` | Non-critical findings at or above `--fail-on` |
| `2` | Critical finding detected |
| `3` | Usage or I/O error |
