---
name: changeset
description: Add a changeset file describing a user-facing change. Use when a branch changes behaviour, config, the Docker image or dependencies that ship, before opening its PR.
---

# Changeset

One file per change: `.changeset/<short-slug>.md`.

```md
---
bump: patch
---
Hold new IPs 50 ms by default instead of 100 ms.
```

- `bump`: `patch` (fix), `minor` (feature, or anything breaking while < 1.0), `major` (breaking, from 1.0).
- Body: one line, for someone running vestibule, not for reviewers. No gitmoji.
- Skip it for CI, tests, docs and refactors with no visible effect.
- Commit it with the change it describes.
