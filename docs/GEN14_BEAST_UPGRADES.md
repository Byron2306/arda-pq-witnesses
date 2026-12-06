# Gen14 BEAST upgrades (branch `arda/gen14-beast-upgrades`)

Three userspace upgrades mapped from the BEAST work (§10 of
`~/arda-gen14-architecture-notes.md`). None of them changes the BPF object
(`arda_physical_lsm.o`, sha256 `d8026b59…`), any `.c` source, the flat
`artifact_root_sha256`, or what the GitHub / HF / Cloudflare witnesses sign or pin.

## 1. Canary admission with typed verdicts

`reviewed-runtime/backend/services/canary_admission.py`, CLI `tools/gen14_canary_admission.py`.

Before any selector write, every staged row is checked against the host: is the
file present and regular, does its sha256 match `workload_digest`, is fs-verity
enabled with the same algorithm and digest, has the inode/dev moved (when a
reference inventory is given), and do both allow maps have headroom
(`capacity - occupied - rows >= minimum_free_rows`). The result is one verdict,
following `crystal_lattice_spine.admit_composite`:

| verdict | when |
|---|---|
| ADMIT | every row is current and the headroom is OK |
| REVALIDATE | an explained drift: a package upgrade whose new bytes match dpkg md5sums, a digest pre-staged from a `.deb`, or a re-measured manifest. Also covers fs-verity being off on unchanged bytes (`enable_verity` only), or an inode/dev that moved under the same bytes. The exact paths and new digests are listed. |
| ESCALATE | the path can't be read, the map census is unavailable, the headroom is below the floor (the cure is a retire plan), or the bytes are the same but the verity parameters differ |
| REFUSE | an unexplained drift, a missing path, a symlink or non-regular file, a malformed manifest, or a map capacity below the reviewed minimum |

The verdicts combine fail-closed: REFUSE > ESCALATE > REVALIDATE > ADMIT.
`require_admit()` accepts ADMIT and nothing else.

**Commit path.** `tools/gen14_host_activation.py` now builds a `CanaryGate` from
the reviewed request's manifest, `minimum_free_rows` and `minimum_map_capacity`, and enforces it in two places:

* inside `live_snapshot()`, which `production_admission.activate` calls before
  the review is consumed, so a drifted host never burns a witness review;
* in `ProtectedWriter.apply`, immediately before `ProjectionCoordinator.apply`.
  The gate is mandatory (`canary_admission_gate_required`), and its verdict
  summary goes into the projection journal with the admission binding.

`projection_coordinator.py` and `projection_bpf.py` are unchanged, because they
are listed in `REVIEWED_SOURCE_FILES.json`. `canary_admission.py` is added to
the host package's runtime list.

**Live replay (designed, never run).** `canary_live_replay.py` stages the same
rows under a throwaway cgroup with its own scope id, then replays 137 positives
and 1 negative control (an unmeasured copy on another inode, which must be
denied). It retires the selector first (set to 0, never deleted), then the
exact owned keys, and checks that occupancy returned to the baseline. It
requires `--live-replay-i-have-root-and-bpf`, euid 0 and the pinned maps.
Without the flag and root it doesn't even stat `/sys/fs/bpf`. The only kernel
executor in the tree, `UnreviewedKernelExecutor`, refuses every call. The
orchestration is tested only with fakes.

**Use with `~/arda-gen13-prep/RUNBOOK.md`.** Run it unprivileged after step 3
(stage) and before step 8 (install the envelope) or 9A/9B (start ring0):

    python3 tools/gen14_canary_admission.py --manifest ~/arda-gen13-prep/out/r12-staged.json

ADMIT, or ESCALATE caused only by `map_census_unavailable` (an unprivileged
run can't read the maps), means the re-measured libraries still match.
REVALIDATE or REFUSE means stop: something changed after step 3.
Under root, add `--census-dump` to check the headroom as well.

## 2. Arm-style residency and retire

`reviewed-runtime/backend/services/projection_residency.py`, CLI `tools/gen14_residency_plan.py` (dry run only).

This follows D3.3's writer contract and BRACHIUM `retract()`. A lease binds
{owner, scope, generation, boot, expiry, exact owned keys}. Keys that were
present before the insert are never owned. A transition (release, expiry, or
the cgroup disappearing) makes a lease's rows retire candidates. The planner:

* never deletes a selector: a stale selector is quarantined to 0, read back,
  and its rows are collected in a later permitted transition;
* never touches rows of a scope's active generation;
* retires only exact owned keys, and reports unowned rows, unowned selectors
  and cross-boot intents as diagnostics;
* checks the invariant `predicted_after == baseline_unowned + rows of
  still-held leases`. A leak, such as a cross-boot intent, gives ESCALATE.

Each step is shaped like a coordinator `quarantine` or `collect` plan, so
execution, if it is ever approved, goes through the journal with a permit per
step. `verify_after()` compares a post-transition dump with the plan.

## 3. Merkle-DAG manifest root (opt-in v2)

`arda_quorum/manifest_dag.py`, CLI `tools/gen14_manifest_dag.py`.

* `artifact_dag_root_sha256`: a hash-consed Merkle tree over path components,
  using domain-separated and length-prefixed encoding. Identical subtrees are
  stored once.
* `bindings_v2()` returns the unchanged flat root alongside the DAG root and
  refuses if the given flat root differs. `proposal.validate_request` is untouched.
* `delta(old, new)` lists added, removed and changed leaves and prunes equal
  subtrees. Use it for gen12 to gen14, or for the current manifest against a
  re-measured one; it accepts artifacts or measured-manifest entries.
* `prove()` and `verify_proof()` give a sibling-list inclusion proof for one
  entry, checked by an independent verifier.
