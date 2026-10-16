# gke-disk-image-builder (vendored)

Builds a GKE secondary-boot-disk image with container images already unpacked on
it. `toolchain/preload-disks/ci-cache/build-preload-disk.sh` is the only caller.

Vendored from [ai-on-gke/tools](https://github.com/ai-on-gke/tools) at
`462a06c810c00868514edadf8adfd149ea1d6943` (2026-07-22), Apache 2.0, © Google LLC.

## Why a fork and not a fetch

- **Upstream stopped.** `462a06c` is the tip of `main`, so a bug there is ours
  to fix either way.
- **It rots on its own.** Upstream hardcoded the dated image
  `debian-11-bullseye-v20230912` for the builder VM. That image is deprecated
  and the apt pool file its index names is gone, so `apt install containerd`
  returns 404.
- **It cannot be a Go dependency.** Its `go.mod` declares the
  `GoogleCloudPlatform/ai-on-gke` path. That directory was deleted from that
  repo, so `go get` reaches only an abandoned 2023 snapshot.

## Changes from upstream

| Where | Change | Why |
|---|---|---|
| `imager.go` | The builder boots the `debian-12` family, named by `builderSourceImage`. | A family tracks its newest member, so it cannot go stale. Bookworm and not trixie: its containerd 1.6 keeps the `ctr -n k8s.io snapshot view` behaviour `script/startup.sh` relies on. |
| `script/startup.sh`, `script/verify.sh` | Both run under `set -euo pipefail`. | Each reports success by printing a marker the caller matches on, so an unchecked failure publishes a bad disk. |
| `script/startup.sh` | The retry loop around `ctr snapshot view` handles its own failures. | Retrying is the point. |
| `script/startup.sh` | `grep` may match nothing when listing snapshot views. | A fresh builder has none. |
| `script/startup.sh` | `snapshots.metadata` is removed with `rm -f`. | A disk that was just formatted has none. |
| `script/startup.sh` | Layers are copied with `cp -a`. | It keeps the extended attributes holding file capabilities and overlayfs opaque markers. The checksums cover content only and cannot see them. |
| `script/verify.sh` | A layer whose snapshot directory is missing fails. | An empty hash would match the checksum recorded for a layer with no regular files. |
| Package | No `go.mod`. | It is a package of this repo's root module, so the root `go.mod` pins its dependencies. |
| `*.go` | `gofmt`'d. | This repo's formatter covers every `.go` file outside `./vendor/` and `./third_party/`. |

`make -C toolchain/preload-disks/ci-cache test` runs the upstream tests in the
golang image.

## Re-syncing

If upstream ever moves, diff against it and keep the changes above:

```sh
git clone --depth 1 https://github.com/ai-on-gke/tools /tmp/aiongke
diff -ru /tmp/aiongke/gke-disk-image-builder . \
  | grep -v '^Only in \.' | less
```
