---
name: release
description: Prepare a vestibule release from pending changesets and open the release PR. Use when asked to release or cut a version.
---

# Release

1. `git fetch && git switch -c release/vX.Y.Z origin/main`. No files in `.changeset/` → nothing to release, stop.
2. New version = current `Cargo.toml` version bumped by the highest `bump` among the changesets.
3. Set it in `Cargo.toml` and the `image:` tag in `docker-compose.yml`, then `cargo update --workspace` to sync `Cargo.lock`.
4. Prepend to `CHANGELOG.md`, under the title, one changeset body per bullet, highest bump first:

   ```md
   ## vX.Y.Z (YYYY-MM-DD)

   - …
   ```

5. Delete the changesets, commit `🔖 (release): vX.Y.Z`, push, open the PR with that title and the new section as body.

Merging it is the release: `.github/workflows/release.yml` sees an untagged version on `main`, pushes the image to `ghcr.io/aussedatlo/vestibule`, then creates the `vX.Y.Z` tag and GitHub Release. Never tag by hand.
