# BPF unit tests across kernels

`make ut-bpf-kernels` boots each kernel in [`kernels.list`](kernels.list) as a
QEMU VM and runs Felix's BPF unit tests inside it. It runs the same
test binaries as `make ut-bpf`, but on kernels other than the host's.

It works the same on a laptop and on a dedicated VM. It needs only docker and
`/dev/kvm`. On a cloud VM, turn on nested virtualization; on GCE that means
an Intel machine type.

## Usage

```bash
make -C felix ut-bpf-kernels KERNELS=6.6,6.12 SUITE=load
make -C felix ut-bpf-kernels SUITE=full PARALLEL=4
```

| Knob | Meaning | Default |
|---|---|---|
| `KERNELS` | Comma list of names from `kernels.list`, or a pinned image `quay.io/lvh-images/kernel-images:<tag>@sha256:<digest>`, reported under its tag | every kernel listed for `SUITE` |
| `SUITE` | `load`: `TestPrecompiledBinariesAreLoadable` and `TestPolicyLoad*`. `full`: all of `ut-bpf` | `load` |
| `PARALLEL` | How many kernel VMs run at once | 1 |
| `VM_MEM`, `VM_CPU` | Size of each VM | 2G (load) or 3G (full), 2 CPUs |
| `DEADLINE` | Per-kernel time limit, in `timeout(1)` format | 20m (load), 30m (full) |
| `JITHARDEN=1`, `EXPECT_NETKIT=1` | Override the kernel list's flags | from `kernels.list` |
| `FOCUS` | Go `-test.run` regex; replaces the suite's own selection, as in `make ut-bpf` | the suite's tests |
| `MEMSAMPLE` | Seconds between samples of VM memory and BPF object counts, written to `mem.tsv` | off |

Each kernel writes its results to `felix/report/kernels/<kernel>/`: one JUnit
file per test binary, an outcome JUnit file, `console.log` and the raw
test2json output. The target prints a summary and fails if any kernel failed.

| Outcome | Meaning |
|---|---|
| `pass` | Every test passed |
| `hang-after-pass` | Every test passed, then the VM hung; counts as a pass |
| `fail` | A test failed, or no test ran |
| `timeout` | The tests did not finish by `DEADLINE` |
| `crash` | The VM stopped before the tests finished |
| `infra` | The kernel image could not be fetched, a jitharden kernel lacks `CONFIG_BPF_JIT_ALWAYS_ON=y`, or the kernel never reached `vm-init` |

On a run with only infra errors, `report` exits with 2, but make reports it as
a plain error.

## How it works

| Piece | Role |
|---|---|
| `ut-bpf-kernels` | Runs on the host. Builds the rootfs and extracts kernels into `.cache/`, then starts one runner container per kernel |
| `Dockerfile` | The runner container: [lvh](https://github.com/cilium/little-vm-helper) and QEMU |
| `launch-vm` | Runs in the runner container. Boots one kernel on a qcow2 overlay of the rootfs, enforces the deadline, records the outcome |
| `rootfs-init`, `vm-init` | The VM's init. Mount the felix tree over 9p and set up what a privileged docker container would have. Then run `../run-ut-bpf` and power off |
| `report` | Runs in `CALICO_BUILD`. Turns the raw test2json into JUnit and prints the summary |

The rootfs is the `CALICO_BUILD` image that `make ut-bpf` runs in, exported to
an ext4 disk. It is cached by image ID, so it follows `metadata.mk`. Kernels
come from `quay.io/lvh-images/kernel-images` and are pinned by digest, except
`bpf-next`: its tag is resolved to a digest at the start of each run, and
`vm.env` in its report records the digest that ran. The first run builds the
rootfs and pulls the kernels; later runs reuse them.

## Adding a kernel

Add a line to `kernels.list`: a name, the image `tag@sha256`, the suites
(`nightly` runs the full suite on scheduled runs only), whether
netkit must run, and whether to run with `bpf_jit_harden=2`. With netkit `yes`,
the netkit tests fail instead of skipping when the kernel lacks netkit. The last column
is a Go `-test.skip` regex of tests to exclude on that kernel, or `-`.
