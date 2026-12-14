# Runner container for `make ut-bpf-kernels`: lvh, QEMU and the tools to build the VM disks.
FROM quay.io/lvh-images/lvh:v0.0.35@sha256:0b64ad57300d1a4c95745cd48e65a51ffbd3a7353a6b4f015d8976e3538eec2b AS lvh

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# busybox-static supplies modprobe for the VM rootfs; CALICO_BUILD has no kmod.
# mke2fs needs libarchive to build a disk straight from a tarball.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        busybox-static e2fsprogs libarchive13t64 procps qemu-system-x86 qemu-utils && \
    rm -rf /var/lib/apt/lists/*

COPY --from=lvh /usr/bin/lvh /usr/bin/lvh

# libarchive fails on non-ASCII tar paths under the C locale.
ENV LANG=C.UTF-8
