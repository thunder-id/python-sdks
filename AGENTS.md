# ThunderID Python SDK

Read the canonical [SDK development skill](https://github.com/thunder-id/thunderid/blob/main/.agent/skills/sdk-development/SKILL.md), [specification](https://github.com/thunder-id/thunderid/blob/main/docs-internals/sdk-development/spec.md), and [threat model](https://github.com/thunder-id/thunderid/blob/main/docs-internals/sdk-development/threat-model.md) before changing SDK code. Do not copy those documents into this repository.

The README banner is listed in `.github/banners.json` and rendered to `.github/assets/banners/` by the [repo-banner skill](https://github.com/thunder-id/thunderid/blob/main/.agent/skills/repo-banner/SKILL.md) in `thunder-id/thunderid`, from the design every ThunderID repository shares. Install it with `npx skills add thunder-id/thunderid --skill repo-banner` to change the banner. Do not edit the PNG by hand.

Design: https://github.com/thunder-id/thunderid/discussions/5877
Issue: https://github.com/thunder-id/thunderid/issues/2530

Use Python 3.11+, typed async APIs, and the canonical SDK operation names in snake_case. Keep credentials out of logs, exceptions, and object representations. Do not disable TLS or mandatory token checks. Unit tests must run offline. Tests and local runtime secrets belong in ignored reports/.

Run `uv sync --locked`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest`, and `uv build`. See tests/e2e/README.md for real-server tests. Report skipped checks honestly.

Do not commit or publish without a user request. All requested commits require signoff. No automatic release or production credentials in samples.

## Pull request labels

Every pull request carries one label that says what kind of change it is. The `🔎 PR Check / 🏷️ Check PR Labels` check fails without one, and the release notes and the CHANGELOG.md are grouped by it (see `.github/release.yml`). Pick the label from what someone using the SDK would notice:

| Label | Use it for | Release notes section |
|---|---|---|
| `Type/New Feature` | Something that wasn't there before: an operation, configuration key or option | 🚀 Features |
| `Type/Improvement` | Something that exists, made better: behaviour, performance, error messages, a dependency bump users notice | ✨ Improvements |
| `Type/Bug` | A fix for behaviour that was wrong | 🐛 Bug Fixes |
| `skip-changelog` | A change users never see: CI and release tooling, tests, agent instructions, and docs that live only in this repository | Left out |

- When a pull request is a breaking change, also add `breaking change`. It is listed under ⚠️ Breaking Changes.
- The label also sets the version bump. After a merge, the 🚀 Release workflow opens or updates the release pull request (`[Release] [GitHub Action] [<branch>] Release …`), from the automation bot's fork, with the next version and its CHANGELOG.md entry: `breaking change` is a major, `Type/New Feature` a minor, `Type/Bug` and `Type/Improvement` a patch, and `skip-changelog` releases nothing when it is the only one of these labels (a type label wins over it). A pull request with none of these is a patch. Merging the release pull request tags the version (`v0.1.1`), publishes it to PyPI and creates its GitHub release. Never change the version (`pyproject.toml` and `uv.lock`) or CHANGELOG.md by hand; the `🔎 Release Check` fails if you do. Changes only to CI, agent files, the tests, the docs release nothing (the `ignore` list in `.github/release.json`).
- A major release needs two approvals on its release pull request.
- Work for the next major (anything that only works with the next ThunderID major, or breaks the SDK) goes to the `next` branch: open the pull request against `next`. `next` is `main` plus that work. Every release run on `main` updates a `Sync main into next` pull request; merge it with a merge commit, not a squash. Releases from `next` are prereleases: `2.0.0a0`, then `a1` (PEP 440 has no `-next.N`). They are GitHub prereleases, never the latest release, and pip installs one only with `--pre` or the exact version. For the major itself, create the `1.x` maintenance branch from `main`, then merge `next` into `main`, and the release pull request on `main` releases the stable version.
- To fix an older release, create a maintenance branch with the 🌿 Create Maintenance Branch workflow: `1.x` for a major, or `1.20.x` for a minor. Fix it on `main` and add the `backport <branch>` label (for example `backport 1.x`), which opens the same change against that branch once merged (for a pull request already merged, add the label and run the 🍒 Backport workflow by hand with its number), or open the fix against the branch directly if it only applies there. The branch gets its own release pull request, which takes only the bumps the branch allows (patches and minors on `1.x`, patches on `1.20.x`).
- When a change mixes kinds, pick the label that matters most to someone upgrading.
- Add the label when raising the pull request (`gh pr create --label "Type/Bug"`), or later with `gh pr edit <number> --add-label "Type/Bug"`.

## README

Keep the README minimal, with these sections in this order and nothing else: the banner, a one-sentence
description, Installation, Quickstart, APIs (a link to the API reference in the docs), Contributing and License.
Guides, configuration and API details belong in the docs at [thunderid.dev](https://thunderid.dev), not in the README.
