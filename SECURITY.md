# Security

Please report a vulnerability privately through [GitHub's advisory form](https://github.com/Mustafa-elsherif/thaghra-cve/security/advisories/new), not in a public issue. You should hear back within a week.

## What is done

- **Pinned, checked inputs.** Every downloaded file has a pinned SHA-256 and is refused if it differs. Only https sources are read.
- **A model file that cannot run code.** Gzip JSON with a format tag, finite weights and an ordered table, checked on load; no pickle.
- **Bounded inputs.** Descriptions up to 20,000 characters, CWEs and CVSS vectors validated, scores between 0 and 10. The MCP server refuses unknown tools and arguments and reads no files and opens no connections.
- **The page.** A strict content security policy, no third-party requests, no storage.
- **The container.** Runs as a non-root user and needs no network.
- **The pipeline.** Actions pinned to full commits, no persisted checkout token, CodeQL for Python and JavaScript, `pip-audit`, and weekly Dependabot updates.

## What is out of scope

The model's judgement. A low score is not a security guarantee; see the [model card](docs/model_card.md).
