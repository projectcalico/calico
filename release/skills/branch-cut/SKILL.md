---
name: release-branch-cut
description: >
  Cut a release branch with the `release branch cut` command: create the branch,
  apply the version-reference edits, tag it, and push. Use this skill when
  cutting a release branch, when a cut failed partway and needs a rerun, or when
  a version-bearing file has moved and the cut's edits need updating.
---

# Cutting a release branch

`release branch cut` creates the new release branch, applies its
version-reference edits, tags it, and pushes it. It then commits master's next
version, tags that commit with the next dev tag, and opens a PR for it.

Run `release branch cut --help` for the authoritative flag list; the flags are
defined in [`release/cmd/flags.go`](../../cmd/flags.go).
This skill covers intent and the recovery story, not a copy of the flag list —
prefer `--help` when the two disagree.

Three branch roles show up throughout:

- **main** — the default branch (master).
- **source** — the branch the cut is taken from. Same as main (master).
- **derived** — the new branch the cut produces.

## Cut a branch

1. From master, run `release branch cut`. The derived branch keeps master's
   version and dev tag. The bump PR sets master's chart values to the next
   version.
2. Get the bump PR approved and merged with a merge commit, which brings its dev
   tag to master.
3. Run `git checkout master && git pull --tags`, then
   `git tag --merged master 'vX.Y.0-*'` with master's new version. If it prints
   the dev tag, the cut is finished.
4. If it prints nothing, the PR was squashed. Run `release branch cut` once more
   to tag master with the next free dev tag.

Never run the cut again once the tag is on master. That run starts the next
release branch.

Options:

- **Preview:** `release branch cut --plan` lists the steps and changes nothing.
- **Skip a step:** `--skip <step-name>` (repeatable). `--help` lists the valid
  names; an unknown name is rejected.

## The steps and how a rerun works

The steps are the nodes `CutNodes` returns in
[`release/internal/branch/driver.go`](../../internal/branch/driver.go) — read
them there rather than trusting a copy here. A step runs only when the remote
lacks its effect, and each one checks its own result.

- **After a failure:** fix whatever the failed step reported, run
  `git switch -f master`, then run the same command again. Work that never
  reached the remote is rebuilt from master.
- **After a squashed bump PR:** master's chart values are one version ahead of
  its newest dev tag. The run then only tags master, and pushes only that tag.
- **When the previous release branch is missing:** master at `vX.Y+1.0` can't cut
  until `release-vX.Y` is on the remote. The cut never leaves master like this,
  since it pushes the branch before the bump. Cut the missing branch from the
  last commit before master's version changed:

  ```sh
  git push <remote> '<commit>:refs/heads/recut-vX.Y'
  git switch -c recut-vX.Y --track <remote>/recut-vX.Y
  release branch cut --remote <remote> --main-branch recut-vX.Y \
    --skip bump-version --skip tag-bump --skip push-bump --skip open-bump-pr
  ```

  When the dev tag is on the bump commit, `<commit>` is `vX.Y+1.0-0.dev^`. Delete
  `recut-vX.Y` from the remote once `release-vX.Y` is there.

Every run starts by checking for uncommitted changes, and that master is current
with its remote. The check never moves a branch. Any difference (behind, ahead, a
real divergence, or no branch on the remote) counts as not current. Master is
checked against its configured upstream (`.git/config`).

When master is not current the cut stops. Sync it, then re-run:
`git checkout master && git pull`.

## The edits

`ReleaseBranchEdits` in
[`release/internal/branch/cut.go`](../../internal/branch/cut.go) lists the edits.
The applier in
[`release/internal/branch/edits.go`](../../internal/branch/edits.go) makes them.
If an edit's file or line is gone, the cut logs it and carries on. Set
`Required: true` on an edit that must stop the cut instead.

To fix or add an edit when a version-bearing file changes:

- Edit `ReleaseBranchEdits`. An edit is
  `Edit{File, Pattern, Replacement, Required}`; `Pattern` is an anchored regexp
  against the file's line and `Replacement` is the new line. A pattern that does
  not match is skipped silently, so match the real line — check the file.
- Code generation lives in `PrepareReleaseBranch`, not the edit list.
- Chart values are not in the list. The derived branch already holds the version
  it releases.
