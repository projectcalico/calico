FROM scratch

ARG ENVOY_ARCH

COPY envoy/distribution/docker/docker-entrypoint.sh /docker-entrypoint.sh
COPY envoy/configs/envoyproxy_io_proxy.yaml /etc/envoy/envoy.yaml
# hadolint ignore=DL3020
ADD envoy/build/envoy/${ENVOY_ARCH}/bin/release.tar.zst /usr/local/bin/
# hadolint ignore=DL3020
ADD etc/nsswitch.conf /etc/nsswitch.conf
