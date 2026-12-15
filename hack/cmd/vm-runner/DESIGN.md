<!--
Copyright (c) 2026 Tigera, Inc. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
-->

# vm-runner

Runs a CI lane's jobs (Felix FV batches, node's kind test) on a pool of
reused GCE VMs: one process per lane owns a queue of jobs and a pool of VMs,
and each VM runs one job at a time, is cleaned, and takes the next. CI calls
it through [`.semaphore/vms/run-vm-runner`](../../../.semaphore/vms/run-vm-runner),
a drop-in for the bash fleet `run-tests-on-vms`; a lane picks it with
`VM_RUNNER=go`.

## Model

- **One scheduler goroutine owns all state**: the queue, attempt counts,
  caps, pool target and deadline. Attempts, setups, cleans and GCE
  operations run on their own goroutines and post closures back to it, so it
  needs no locks and, under the fakes and a fake clock, is deterministic.
  Every blocking call (SSH, polls, creates) lives in one of those
  goroutines, never in the scheduler.
- **A job is queue data, not a thread**: it can move between VMs on requeue.
- **The Orchestrator picks each VM's job; the VMManager only sizes the
  pool.** Jobs take idle VMs in queue order. A job short of room may give up
  an idle VM it can't use; only the first such job in a step may give up one
  a job behind it fits.
- **A running job's log is streamed over one open SSH session**, as well as
  polled: a VM that wedges seconds after its tests end (common for the BPF
  UTs) still delivers its summary line that way, which no new connection
  can reach.
- **Seams**: `Cloud` (GCE), `Remote` (commands and copies on a VM) and
  `ResultSource` (starting a job, its status, log and outputs), in
  `internal/cloud`, `internal/remote` and `internal/worker`. Tests drive the
  scheduler through fakes of all three;
  `realtest/` runs it against real GCE.
- **Setup runs once per VM.** A VM that fails it is retired without costing
  any job an attempt; repeated failures pause creates and shrink the pool,
  and if no VM has ever set up the lane gives up rather than churn VMs until
  the deadline.

## Invariants

- **Attempts.** Only a lost VM (preempted or unreachable) costs an attempt;
  a job whose tests finish is done, pass or fail, and a timeout is a finish
  (failed, reports kept, VM retired). After its second loss a job runs only
  on an on-demand VM, idle or created for it within the on-demand cap; a
  third loss ends it `lost`.
- **Reuse is safe only while the clean script says so.** Anything that leaves
  a VM's state in doubt — a timeout, a lost poll, a failed clean, or a job
  marked as dirtying its VM — retires it instead of reusing it.
- **VMs never outlive the lane.** Names are `<prefix>-<n>` and never reused;
  the run starts by deleting every `<prefix>-*` VM (a retried step) and ends
  by sweeping the prefix again, SIGTERM included, and every VM carries a GCE
  max-run-duration past the deadline as the backstop for a dead runner. So a
  prefix must be unique to the run. vm-runner's own sweeps match
  `<prefix>-<n>` exactly, but the CI epilogue's `clean-up-vms` matches any
  name starting with the prefix, so no lane's prefix may extend another's
  (`fv-1` would sweep `fv-10-3`).
- **Cost-first provisioning.** Spot in the home region, then spot in fallback
  regions, then on demand in the same order, walked from the top for every
  create. Creates are regional and accept a partial result, so a zone
  stockout is absorbed before any type or region fallback. Two caps bound
  live VMs: on demand, and total.
- **Deadline.** A job starts only while its timeout plus the collection
  margin still fits before `--deadline`; the rest end `not-run`.
- **Outputs keep the bash fleet's names and formats** — `test-NNN.log`,
  `-FAILED`/`-PREEMPTED` suffixes, `artifacts/<job id>/`, `FV-PREEMPT` and
  `FV-CAPACITY` lines, `fv-capacity.json` — because the epilogues,
  `publish-reports`, fv-tests-guru and log mining read them by name. A job
  with no real report gets a synthetic `<prefix>vm-runner_<outcome>_<NNN>.xml`, and
  its presence keeps the lane's pass out of the batch memo.
- **CI-agnostic.** It runs under Argo, Semaphore or neither. The CI state it
  reads only names things: the `--run-id` default and the batch memo's source.

## Boundaries

Felix knowledge stays out of the runner. The jobs file's schema is the public
`jobfile` package; `felix-jobs` and `felix-bpf-kernels-plan` write the file
(batch commands, the `ut` job, memo keys); the setup script
(`configure-test-vm`) and clean script (`felix/.semaphore/clean-fv-vm`) run
in the pod and reach the VM over SSH. The one piece of test-runner knowledge
in the runner is recognising Ginkgo's and gotestsum's final summary lines,
which decide a job whose VM was lost after its tests finished.
