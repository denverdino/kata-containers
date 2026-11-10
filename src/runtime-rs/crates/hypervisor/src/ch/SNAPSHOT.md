# Sandbox MEMORY snapshots

`SnapshotHypervisor` uses the native CH HTTP snapshot/restore API. It does not
enter the VM-template boot path. Loading starts an API-only VMM, sends
`resume=false`, and requires `vm.info` to report `Paused` before returning.
The Sandbox resumes the guest only while its workload cgroups remain frozen.
Agent reconnection and workload thaw remain Sandbox operations.

The pinned assets are Cloud Hypervisor v54.0 and virtiofsd v1.14.0, from
`versions.yaml`. A MEMORY manifest must verify both executable digests as well
as the shim, kernel, and read-only image. `vm_rootfs_driver=virtio-pmem` selects
one whole immutable boot image with `discard_writes=true` and a read-only DAX
root mount. Container block devices retain their separate driver setting.
`discard_writes` protects the host image through a private mapping; it does not
make the guest device hardware read-only or persist guest writes in a snapshot.
This profile is only for the trusted Kata boot root, not Actor PMEM volumes.

The native directory is opaque to the caller. CH writes `config.json`,
`state.json`, and `memory-ranges`. Restore builds a private view with rewritten
vsock and virtiofsd sockets, uses fresh TAP descriptors with the captured stable
NIC IDs, and binds the admitted image descriptor. Original snapshot files stay
unchanged. References to memory/state files use held file descriptors through
the shim's procfs, preserving sparse memory without copying it to stage a view.
After a successful paused `Copy` restore, the input descriptors and staging
view are released. The boot image stays pinned until the VMM exits. An unknown
restore outcome retains every input until confirmed process reap.

This adapter selects CH's `Copy` restore mode. CH's v54 implementation skips
sparse memory holes when the filesystem supports `SEEK_DATA`/`SEEK_HOLE`.
Its copy-on-write path requires anonymous guest RAM and falls back to copying
for shared RAM, which external virtio-fs requires. Changing the mode requires a
separate qualification against the external backend.

Each request has a separate Unix connection and an absolute deadline. On a
deadline, the transport shuts down that connection and joins its blocking
client. The transaction supervisor keeps the runtime lock and opened files
after a caller timeout. Source release requests monitor shutdown and succeeds
only after the monitor joins and reaps the child.

External filesystem requirements:

- Every captured filesystem must contain both `backend_state` and
  `vring_bases`; older daemons that omit `DEVICE_STATE` fail capture and load.
- virtiofsd v1.14.0 defaults to `--migration-mode=find-paths` and
  `--migration-on-error=abort`. These defaults permit a rebuilt private tree.
- Do not enable `--migration-verify-handles` for a rebuilt tree. That option
  requires the same source filesystem and inodes.
- Open but unlinked files cannot be migrated by path. The destination must
  reject them rather than turning them into guest I/O errors.
- MEMORY requires the exact daemon executable to report
  `snapshot-scoped-identity-v2`, including private-only storage. This profile
  uses `--thread-pool-size=0`; queue disable waits for serial handlers, which
  recheck enabled/ready state under the ring mutex before consuming requests.
  The candidate carries the patch against official v1.14.0 in Kata's asset build.
- ResourceManager passes a private control-directory FD to that existing daemon.
  Each held capture and restore publishes the resolved resource policy there.
  The control document remains outside the guest share and immutable payload.
- The scoped format binds the declared live resources and original non-directory
  identities. Directories rebind to current trees. A replaced/deleted retained
  live file becomes EIO, while a fresh lookup sees current data. Private errors
  and unexpected live IO errors fail the operation. Global `guest-error` is not
  the scoped error policy.
- Live files use direct IO and zero entry/attribute caching from their first
  lookup. Shared mmap of live direct-IO files is disabled. Linux still allows
  MAP_PRIVATE: resident/COW pages remain captured RAM; later reads and page
  faults that reach the backend use the retained identity and can return EIO
  (a mapped fault may surface as SIGBUS). Resident private pages do not promise
  observation of outside writes. Private archived-file mmap retains its ordinary
  cache profile. Private FIFO and whiteout (character device 0:0) metadata can
  be rebuilt; their host IO remains disabled. Private open-but-unlinked files,
  sockets and other host devices must fail capture before sealing. The real guest cache/storage/mmap oracle
  must qualify these exact limits before mixed-profile rollout.

Qualification must record a storage-preparation receipt, executable versions
and digests, exact configuration and argument lists, and these results:

1. `cargo test -p ch-config snapshot_api` and
   `cargo test -p hypervisor --features cloud-hypervisor snapshot_`.
2. A real VM capture and paused load, proving no workload execution before the
   Sandbox activation barrier.
3. Source PID absent after suspend acknowledgement; repeated release and a
   request deadline must not release resources before process reap.
4. Restored named open-file offsets, multiple tasks, tmpfs, private volumes,
   network identity, and rejection of private unlinked files before sealing.
   Stock assets reject mixed live resources. The scoped candidate additionally
   needs real current-CSI/regenerated data, warm-cache, retained-EIO and fresh
   lookup oracles across repeated restores.
5. SHA-256 verification at persistence/transport boundaries and sparse
   physical-byte measurements after capture, stage, and transfer.
6. Matched CH/Dragonball kernel and Agent logging, cold/restore readiness,
   capture wall time, stage timings, and resource-cleanup results.

Unit tests and process supervision are not evidence of a successful VM restore
or performance retention. Those require the real-VM qualification above.

Primary references: [CH v54 snapshot/restore](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v54.0/docs/snapshot_restore.md),
[CH shared-memory restore](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v54.0/vmm/src/memory_manager.rs),
[CH vhost-user state](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v54.0/virtio-devices/src/vhost_user/mod.rs),
[virtiofsd v1.14 migration options](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.14.0/src/main.rs),
and [virtiofsd migration semantics](https://gitlab.com/virtio-fs/virtiofsd/-/blob/v1.14.0/doc/migration.md).
