# Scripts Directory

This directory contains utility scripts for the py-net-scan project.

## Release Management Scripts

### `tag_release.ps1`
PowerShell script for tagging releases manually. 

**Usage:**
```powershell
.\scripts\tag_release.ps1 -Version "1.2.3"
```

### `generate_release_notes.py`
Generates release notes. It starts a chat on a Dispatch instance, giving it the
previous and new commit hashes for `lanscape` and `lanscape-ui`. The chat reads the
changes and writes the summary. If Dispatch is not configured or doesn't answer, the
notes are a plain list of commits.

**Requirements:**
- `requests` and `pydantic` Python packages
- `DISPATCH_URL`, `DISPATCH_TOKEN` and `DISPATCH_PROJECT_ID` environment variables
  (all optional; without them you get the commit list)
- A Dispatch mode with the id `release-notes` in that project

**Usage:**
```bash
# For first release (includes all commits)
python -m scripts.ci.generate_release_notes "1.0.0"

# For subsequent releases (commits since previous tag)
python -m scripts.ci.generate_release_notes "1.2.0" "releases/1.1.0"
```

## Automated Release Workflow

The project uses GitHub Actions to automatically:

1. **Tag releases** when commits to `main` start with semantic version (e.g., "1.2.3 Add new feature")
2. **Create GitHub releases** with AI-generated descriptions
3. **Publish to PyPI** automatically

### Required Secrets

Set these in your GitHub repository settings:

- `DISPATCH_URL` - Base URL of the Dispatch instance that writes release notes
- `DISPATCH_TOKEN` - Dispatch integration token limited to one project, with the `chats:create`, `chats:read` and `chats:write` scopes
- `PYPI_USERNAME` - Your PyPI username
- `PYPI_PASSWORD` - Your PyPI API token

And this repository variable:

- `DISPATCH_PROJECT_ID` - The Dispatch project the release notes chat runs in

### Workflow Files

- `.github/workflows/release-trigger-main-push.yml` - Main workflow that tags releases and orchestrates the release process
- `.github/workflows/release-create-github.yml` - Reusable workflow that creates GitHub releases with AI-generated descriptions  
- `.github/workflows/release-pypi-publish.yml` - Reusable workflow that publishes packages to PyPI