# `podmesh-meshfs-s3` (`v2.5.6`) — Sovereign S3 Gateway & Thin-Provisioned Quota Vault on MeshFS 4 MiB CAS

`podmesh-meshfs-s3` (`/usr/bin/meshfs-s3`) is the **Pure Rust S3-Compatible Object Storage & Quota Gateway** for the PodMesh and MeshFS ecosystem on Debian 13 (Trixie) and Proxmox VE 9.x.

> **AI-First Autonomous Deployment**: Read **[`AI_INSTALL_AND_CONFIG.md`](AI_INSTALL_AND_CONFIG.md)** for zero-touch APT installation, CSPRNG credential bootstrap, Unix socket IPC (`/var/lib/meshfs/s3.sock`), and S3 REST API contracts.

---

## Key Capabilities

1. **Universal Cross-Protocol Deduplication (`/var/lib/meshfs/chunks/`)**:
   - Shares the exact same 4 MiB BLAKE3 Content-Addressable Storage (CAS) chunk store as [`podmesh-meshfs`](https://github.com/xavdp-pro/podmesh-meshfs).
   - Objects uploaded via S3 are automatically deduplicated at 4 MiB block granularity against Proxmox VE VM disks, iSCSI LUNs, Kubernetes CSI volumes, Podman container volumes, and other S3 buckets.
2. **Thin-Provisioned Quotas & Shared Global Account Pools (`v2.5.5` / `v2.5.6`)**:
   - **Zero-Preallocation Thin Quotas**: Provision logical quotas (`5 GiB` to multi-`TiB`) that consume `0 bytes` on disk until objects are written, and resize upward or downward in `< 1 ms` without filesystem formatting or `fstrim`.
   - **Shared Global Account Quota Pool (`AccountQuota`)**: Bind multiple isolated application buckets (`account_id`) to a single shared customer/team storage pool while keeping strict per-bucket access isolation (`allowed_bucket` -> `HTTP 403` cross-bucket).
   - **$\mathcal{O}(1)$ Category Accounting & Vital Reserve**: Tracks real-time logical usage across categories (`recordings/`, `voicemail/`, `conversations/`, `meetings/`, `other`) and protects a configurable **vital reserve** (`voicemail_reserve_bytes`) so critical writes still succeed even when bulk uploads hit `HTTP 507 Insufficient Storage (<Code>QuotaExceeded</Code>)`.
   - **Bounded Streaming, Pinning & Overcommit Guard**: Pre-stream budget enforcement (`ingest_async_body_capped`) halts oversized streams before exhausting disk space; optional FIFO rotation (`fifo_evict`) evicts oldest unpinned objects while preserving `x-amz-meta-pinned: true` and WORM-locked manifests; `/_meshfs/admin/quota` reports live overcommit ratios and triggers a `75%` physical occupancy alert.
3. **$\mathcal{O}(1)$ Multipart Upload Completion**:
   - `CreateMultipartUpload`, `UploadPart`, and `CompleteMultipartUpload` assemble multi-gigabyte objects in `< 2 ms` by concatenating BLAKE3 chunk descriptor lists in the Merkle manifest without rewriting payload bytes on disk (with automatic 24h abandoned-part GC).
4. **Direct Chunk Slicing (`HTTP 206 Partial Content`) & P2P Self-Healing**:
   - `Range: bytes=start-end` requests read only the intersecting 4 MiB CAS chunks, verify BLAKE3 integrity on every read, and automatically heal degraded chunks from authenticated peers (`Authorization: Bearer`).
5. **Fail-Closed WORM Object Lock (`COMPLIANCE` / `GOVERNANCE`)**:
   - Enforces immutable retention (`x-amz-object-lock-retain-until-date`) serialized inside the manifest mutation lock, rejecting any `DELETE` or overwrite attempt with `HTTP 403 Forbidden (ObjectLocked)`.
6. **AWS SigV4, Scoped Tenant IAM & HMAC-SHA256 Presigned URLs**:
   - Supports full AWS SigV4 header/query signing, dynamic tenant provisioning (`POST /_meshfs/admin/provision-tenant`) persisted in `0600` `principals.json`, and time-bounded presigned URLs (`meshfs-s3 presign`).

---

## Signed Debian 13 (Trixie) APT Installation (`deb.xavdp.pro`)

OpenPGP signing key fingerprint: `870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update
sudo apt install -y podmesh-meshfs podmesh-meshfs-s3
```

---

## Repository Structure

- `src/main.rs` — Pure Rust `meshfs-s3` S3 REST server (`axum`), shared 4 MiB BLAKE3 CAS engine, Thin/Shared Quota engine, UDS control server, and CLI.
- `packaging/build-deb-meshfs-s3.sh` — Reproducible Debian 13 `.deb` builder (`podmesh-meshfs-s3_2.5.6_amd64.deb`).
- `AI_INSTALL_AND_CONFIG.md` — 100% headless AI-First installation and configuration specification.
- `INTENT.md`, `LAW.md`, `LINEAGE.md`, `AGENTS.md`, `DEDICATION.md`, `LICENSE`.

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
