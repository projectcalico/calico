FROM scratch

ARG ENVOY_ARCH

COPY envoy/distribution/docker/docker-entrypoint.sh /docker-entrypoint.sh
COPY envoy/configs/envoyproxy_io_proxy.yaml /etc/envoy/envoy.yaml
COPY envoy/build/envoy/${ENVOY_ARCH}/bin/unpacked/ /usr/local/bin/
COPY etc/nsswitch.conf /etc/nsswitch.conf
