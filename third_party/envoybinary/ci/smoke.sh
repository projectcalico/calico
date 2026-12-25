#!/usr/bin/env bash
# Smoke-tests a freshly built envoybinary image on the machine that built it,
# so it must run on the image's own arch. Needs docker, and sudo for the TPROXY
# test. Run it through `make -C third_party/envoybinary smoke ARCH=<arch>`,
# which passes the variables below.
#
#   IMAGE          the local image to test, e.g. envoybinary:<tag>-amd64
#   ARCH           amd64 | arm64
#   ENVOY_VERSION  e.g. v1.39.6
#   ENVOY_COMMIT   the upstream commit the version is stamped with
#   CALICO_BASE    the base image the deliverables copy the binary into

set -euo pipefail

: "${IMAGE:?}" "${ARCH:?}" "${ENVOY_VERSION:?}" "${ENVOY_COMMIT:?}" "${CALICO_BASE:?}"

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cid=""
cleanup() {
	[[ -n $cid ]] && docker rm -f "$cid" >/dev/null 2>&1
	docker rm -f envoybinary-smoke-serve envoybinary-smoke-tproxy >/dev/null 2>&1 || true
	tproxy_teardown
	rm -rf "$work"
}
trap cleanup EXIT

step() { echo "---- smoke: $*"; }
fail() { echo "FAIL: smoke: $*" >&2; exit 1; }

wait_ready() {
	local i
	for i in $(seq 1 30); do
		[[ $(curl -fsS "http://127.0.0.1:$1/ready" 2>/dev/null) == LIVE ]] && return 0
		sleep 1
	done
	return 1
}

# A client netns sends to 198.51.100.10:80, which lives in a backend netns. The
# host routes between them and a TPROXY rule hands the client's connection to
# Envoy without NAT, the way L7 sees it. Upstream original_dst reaches the
# backend here too (conntrack, or its own transparent-socket fallback), so the
# Disabled and unset cases only prove that the patched path doesn't crash.
TP_ADDR=198.51.100.10
TP_MARKER=envoybinary-tproxy-backend
tproxy_setup() {
	sudo modprobe xt_TPROXY 2>/dev/null || true
	sudo ip netns add ebs-client
	sudo ip netns add ebs-backend
	sudo ip link add ebs-c type veth peer name ebs-c-in
	sudo ip link add ebs-b type veth peer name ebs-b-in
	sudo ip link set ebs-c-in netns ebs-client
	sudo ip link set ebs-b-in netns ebs-backend
	sudo ip addr add 10.199.1.1/24 dev ebs-c
	sudo ip addr add 10.199.2.1/24 dev ebs-b
	sudo ip link set ebs-c up
	sudo ip link set ebs-b up
	sudo ip -n ebs-client addr add 10.199.1.2/24 dev ebs-c-in
	sudo ip -n ebs-client link set ebs-c-in up
	sudo ip -n ebs-client link set lo up
	sudo ip -n ebs-client route add default via 10.199.1.1
	sudo ip -n ebs-backend addr add 10.199.2.2/24 dev ebs-b-in
	sudo ip -n ebs-backend addr add "$TP_ADDR/32" dev lo
	sudo ip -n ebs-backend link set ebs-b-in up
	sudo ip -n ebs-backend link set lo up
	sudo ip -n ebs-backend route add default via 10.199.2.1
	sudo sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.ebs-c.rp_filter=0
	sudo ip route add "$TP_ADDR/32" via 10.199.2.2
	sudo iptables -t mangle -A PREROUTING -i ebs-c -p tcp -d "$TP_ADDR" --dport 80 \
		-j TPROXY --on-port 16001 --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1
	sudo ip rule add fwmark 0x1/0x1 lookup 199
	sudo ip route add local 0.0.0.0/0 dev lo table 199
	mkdir -p "$work/www"
	echo "$TP_MARKER" >"$work/www/index.html"
	sudo ip netns exec ebs-backend python3 -m http.server 80 --bind "$TP_ADDR" --directory "$work/www" \
		>"$work/backend.log" 2>&1 &
	local i
	for i in $(seq 1 20); do
		sudo ip netns exec ebs-backend curl -fsS "http://$TP_ADDR/" >/dev/null 2>&1 && return 0
		sleep 0.5
	done
	cat "$work/backend.log" >&2
	fail "TPROXY backend never came up"
}

tproxy_teardown() {
	sudo ip netns pids ebs-backend 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
	sudo iptables -t mangle -D PREROUTING -i ebs-c -p tcp -d "$TP_ADDR" --dport 80 \
		-j TPROXY --on-port 16001 --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1 2>/dev/null || true
	sudo ip rule del fwmark 0x1/0x1 lookup 199 2>/dev/null || true
	sudo ip route del local 0.0.0.0/0 dev lo table 199 2>/dev/null || true
	sudo ip route del "$TP_ADDR/32" 2>/dev/null || true
	sudo ip link del ebs-c 2>/dev/null || true
	sudo ip link del ebs-b 2>/dev/null || true
	sudo ip netns del ebs-client 2>/dev/null || true
	sudo ip netns del ebs-backend 2>/dev/null || true
}

# tproxy_case <TIGERA_TPROXY value, empty for unset> <pass|any>
tproxy_case() {
	local value=$1 want=$2 env=() got
	[[ -n $value ]] && env=(-e "TIGERA_TPROXY=$value")
	cp "$here/smoke/tproxy.yaml" "$work/tproxy.yaml"
	docker run -d --name envoybinary-smoke-tproxy --network host --cap-add NET_ADMIN "${env[@]}" \
		-v "$work:/w:ro" --entrypoint /w/envoy "$CALICO_BASE" -c /w/tproxy.yaml --base-id 2 >/dev/null
	wait_ready 19902 || { docker logs envoybinary-smoke-tproxy >&2; fail "TPROXY envoy never became ready"; }
	got=$(sudo ip netns exec ebs-client curl -sS -m 5 "http://$TP_ADDR/" 2>&1 || true)
	if [[ $(docker inspect -f '{{.State.Running}}' envoybinary-smoke-tproxy) != true ]]; then
		docker logs envoybinary-smoke-tproxy >&2
		fail "envoy crashed with TIGERA_TPROXY='${value:-<unset>}'"
	fi
	docker rm -f envoybinary-smoke-tproxy >/dev/null
	case "$want:$got" in
		"pass:$TP_MARKER") echo "TIGERA_TPROXY='${value:-<unset>}': reached the backend, as expected" ;;
		pass:*) fail "TIGERA_TPROXY='${value:-<unset>}' did not reach the backend: $got" ;;
		"any:$TP_MARKER") echo "TIGERA_TPROXY='${value:-<unset>}': no crash, reached the backend" ;;
		any:*) echo "TIGERA_TPROXY='${value:-<unset>}': no crash, did not reach the backend: $got" ;;
	esac
}

# The binary runs from inside the deliverables' base image, never on the host,
# so every check sees the same libraries the shipped images do.
run_envoy() {
	docker run --rm -v "$work:/w:ro" --entrypoint /w/envoy "$CALICO_BASE" "$@"
}

step "extract the binary from $IMAGE"
cid=$(docker create --entrypoint /usr/local/bin/envoy "$IMAGE")
docker cp "$cid:/usr/local/bin/envoy" "$work/envoy"
docker cp "$cid:/etc/envoy/envoy.yaml" "$work/default.yaml"
# The image ships envoy without the exec bit; the deliverables add it with
# COPY --chmod=755, so do the same here.
chmod 0755 "$work/envoy"
docker rm -f "$cid" >/dev/null
cid=""

step "arch is $ARCH"
case $ARCH in
	amd64) want="x86-64" ;;
	arm64) want="aarch64" ;;
	*) fail "unknown arch $ARCH" ;;
esac
file "$work/envoy" | grep -q "$want" || fail "binary is not $want: $(file "$work/envoy")"

step "runs in $CALICO_BASE and reports ${ENVOY_VERSION#v} at $ENVOY_COMMIT"
version=$(run_envoy --version) || fail "envoy --version failed in $CALICO_BASE"
echo "$version"
grep -q "$ENVOY_COMMIT/${ENVOY_VERSION#v}/" <<<"$version" || fail "version stamp is not $ENVOY_COMMIT/${ENVOY_VERSION#v}"

step "the image's default config validates"
run_envoy --mode validate -c /w/default.yaml >/dev/null || fail "default config does not validate"

step "serves a request"
cp "$here/smoke/serve.yaml" "$work/serve.yaml"
docker run -d --name envoybinary-smoke-serve --network host -v "$work:/w:ro" \
	--entrypoint /w/envoy "$CALICO_BASE" -c /w/serve.yaml --base-id 1 >/dev/null
wait_ready 19901 || { docker logs envoybinary-smoke-serve >&2; fail "envoy never became ready"; }
body=$(curl -fsS http://127.0.0.1:18080/) || fail "listener did not answer"
[[ $body == envoybinary-smoke ]] || fail "listener answered '$body'"
docker rm -f envoybinary-smoke-serve >/dev/null

step "TPROXY: original_dst reaches the backend with TIGERA_TPROXY=Enabled, and no value crashes it"
tproxy_setup
tproxy_case Enabled pass
tproxy_case Disabled any
tproxy_case "" any

echo "PASS: smoke $IMAGE"
