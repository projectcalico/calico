# envoybinary

Our own build of [Envoy](https://github.com/envoyproxy/envoy), published as
`quay.io/calico/envoybinary` and `docker.io/calico/envoybinary`. We build it
ourselves so that:

- we can apply patches we need (`patches/`)
- we can fix CVEs when they come up
- the image is built only from upstream source plus our patches

It is an intermediate image: nothing runs it directly. `third_party/envoy-proxy`
copies the `envoy` binary out of it to build `envoy-proxy`, the data plane of
our Gateway API implementation. Calico Enterprise builds its own images from
the same tag.

## Tag

`<ENVOY_VERSION>-<input hash>`, for example `v1.39.6-1a2b3c4d5e`. The hash
covers the committed build inputs in this dir. `README.md`, `.gitignore`,
`ci/` and `hack/` are left out. The same inputs give the same tag in any repo or branch. A
merge run checks for that tag before it builds, and skips the build if the
image is already there.

```bash
make -C third_party/envoybinary echo-tag
```

The tag reads `HEAD`, so commit first. It warns if the dir has uncommitted
changes.

## Bumping Envoy or a patch

1. Change `ENVOY_VERSION` and `ENVOY_COMMIT` in `Makefile`, or edit `patches/`.
   Every patch must apply with `patch -F0`.
2. Open the PR. While it has `basic-ci`, only the patch check runs. Remove
   `basic-ci` to run the full two-arch build (about $4 on large VMs). It only
   proves the build works: a PR run never pushes.
3. Merge. The merge run builds again from the reviewed code and pushes to
   both registries. Building twice is deliberate: an image a
   PR built could come from a commit the reviewer never saw.
4. In a second PR, pin the tag from `echo-tag` as `ENVOYBINARY_IMAGE` in
   `third_party/envoy-proxy/Makefile`.

## Smoke tests

Every build, PR or merge, runs `ci/smoke.sh` on the build VM before anything is
pushed. It runs the new binary inside the base image the deliverables use, and
checks:

- the version and commit stamp, and that the binary matches the arch
- the image's default config validates, and a minimal listener serves
- the TPROXY patch: a client's connection, redirected by an iptables TPROXY
  rule, reaches its original destination only with `TIGERA_TPROXY=Enabled`.
  With it `Disabled` or unset, it must not, which proves the test sees the
  patch. The unset case also proves Envoy doesn't crash.

It needs sudo and must run on the arch it tests:
`make -C third_party/envoybinary smoke ARCH=amd64`.

`hack/test-*.sh` test the tag rules, the patch check and the CI script.
