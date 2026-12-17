//! Sealed workspace packing, decompression, unified diffing, and TOCTOU-safe host apply.
//!
//! Security guarantees:
//! - Default-deny secret filter excludes `.env`, `.env.*` (except `.env.example`,
//!   `.env.sample`, `.env.template`), private keys (`*.pem`, `*.key`, `id_rsa*`,
//!   `id_ed25519*`), `*.kubeconfig`, `.aws/`, `.ssh/`, `.gnupg/`, `private/`,
//!   `secrets/`, and raw `.git/` (preventing `.git/config` credential or hook leaks).
//! - Packing walks host directories with `ignore::WalkBuilder` respecting `.gitignore`
//!   and `.spookboxignore`, never following symlinks, and reading via a confined
//!   `cap_std::fs::Dir` handle.
//! - Unpacking bounds zstd decompression bytes (blocking zip bombs), rejects
//!   symlinks/hardlinks/device entries, absolute paths, `..` traversal, backslashes,
//!   and denied secret globs.
//! - Applying changes opens the host directory via `cap_std::fs::Dir::open_ambient_dir`
//!   (kernel-enforced `openat2(RESOLVE_BENEATH)` / `O_NOFOLLOW`), rejects symlinks
//!   on every target path, compares host SHA-256 digests against the recorded
//!   baseline manifest, and **fails closed** on any host conflict unless `--force`
//!   (`WorkspaceApplyMode::Force`) is explicitly passed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::Path;

use cap_std::fs::{Dir, OpenOptions};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use spookbox_protocol::{
    WorkspaceApplyMode, WorkspaceApplyResult, WorkspaceDiffEntry, WorkspaceDiffResponse,
    WorkspaceFileChangeKind,
};
use uuid::Uuid;

use crate::error::CoreError;

/// Default maximum files allowed in a single sealed workspace archive.
pub const DEFAULT_MAX_ARCHIVE_FILES: usize = 10_000;
/// Default maximum uncompressed size of any single file (16 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum total uncompressed bytes across a workspace archive (128 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

/// Safety limits applied during sealed workspace pack and unpack operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceLimits {
    /// Maximum number of regular files in an archive.
    pub max_files: usize,
    /// Maximum byte size of a single regular file.
    pub max_file_bytes: u64,
    /// Maximum combined uncompressed bytes across all files in an archive.
    pub max_total_bytes: u64,
}

impl Default for WorkspaceLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_ARCHIVE_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

impl WorkspaceLimits {
    /// Maximum compressed `tar.zst` byte size permitted when reading a workspace
    /// archive from a guest into host memory before unpacking.
    ///
    /// Permits up to `max_total_bytes` plus bounded tar/zstd header overhead so
    /// incompressible workspaces within `max_total_bytes` succeed while strictly
    /// capping host RAM allocation against oversized guest files.
    #[must_use]
    pub fn max_archive_transfer_bytes(&self) -> u64 {
        let header_overhead = u64::try_from(self.max_files)
            .unwrap_or(u64::MAX)
            .saturating_mul(1024)
            .saturating_add(64 * 1024);
        self.max_total_bytes.saturating_add(header_overhead)
    }
}

/// Hardcoded default-deny secret globs applied to all sealed workspace transfers.
const DEFAULT_DENY_GLOBS: &[&str] = &[
    ".env",
    "**/.env",
    ".env.*",
    "**/.env.*",
    "*.pem",
    "**/*.pem",
    "*.key",
    "**/*.key",
    "*.p12",
    "**/*.p12",
    "*.pfx",
    "**/*.pfx",
    "*.jks",
    "**/*.jks",
    "*.keystore",
    "**/*.keystore",
    "*.secret",
    "**/*.secret",
    "*.secrets",
    "**/*.secrets",
    "*.kubeconfig",
    "**/*.kubeconfig",
    "kubeconfig",
    "**/kubeconfig",
    "id_rsa",
    "**/id_rsa",
    "id_rsa.*",
    "**/id_rsa.*",
    "id_ed25519",
    "**/id_ed25519",
    "id_ed25519.*",
    "**/id_ed25519.*",
    "id_ecdsa",
    "**/id_ecdsa",
    "id_ecdsa.*",
    "**/id_ecdsa.*",
    ".aws",
    "**/.aws",
    ".aws/**",
    "**/.aws/**",
    ".ssh",
    "**/.ssh",
    ".ssh/**",
    "**/.ssh/**",
    ".gnupg",
    "**/.gnupg",
    ".gnupg/**",
    "**/.gnupg/**",
    ".npmrc",
    "**/.npmrc",
    ".pypirc",
    "**/.pypirc",
    ".netrc",
    "**/.netrc",
    "secrets",
    "**/secrets",
    "secrets/**",
    "**/secrets/**",
    "private",
    "**/private",
    "private/**",
    "**/private/**",
    "credentials.json",
    "**/credentials.json",
    "*credentials*.json",
    "**/*credentials*.json",
    "*service-account*.json",
    "**/*service-account*.json",
    ".git",
    "**/.git",
    ".git/**",
    "**/.git/**",
];

/// Explicit placeholder template files exempt from `.env.*` exclusion.
const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// Compiled default-deny secret path matcher.
#[derive(Debug, Clone)]
pub struct SecretPathFilter {
    deny_set: GlobSet,
}

impl SecretPathFilter {
    /// Compiles the default-deny secret glob matcher.
    pub fn default_policy() -> Result<Self, CoreError> {
        let mut builder = GlobSetBuilder::new();
        for pattern in DEFAULT_DENY_GLOBS {
            let glob = Glob::new(pattern).map_err(|err| {
                CoreError::InvalidConfig(format!("invalid deny glob '{pattern}': {err}"))
            })?;
            builder.add(glob);
        }
        let deny_set = builder.build().map_err(|err| {
            CoreError::InvalidConfig(format!("failed to compile secret deny globs: {err}"))
        })?;
        Ok(Self { deny_set })
    }

    /// Returns `true` if `rel_path` (normalized POSIX relative path) matches a
    /// denied secret path or raw `.git/` metadata.
    #[must_use]
    pub fn is_denied(&self, rel_path: &str) -> bool {
        let lower = rel_path.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
        if ALLOWED_ENV_TEMPLATES.contains(&file_name) {
            // Still deny if nested inside a forbidden directory like `private/.env.example`.
            let parent = lower.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            if parent.is_empty() {
                return false;
            }
            return self.deny_set.is_match(parent);
        }
        self.deny_set.is_match(&lower)
    }
}

/// Recorded baseline metadata for one file inside a sealed workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Lowercase SHA-256 hex digest of the file's raw bytes.
    pub sha256: String,
    /// File length in bytes.
    pub size: u64,
    /// Sanitized Unix permission bits (`0o644` or `0o755`).
    pub mode: u32,
}

/// Canonical baseline manifest recorded when a host directory is packed and uploaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    /// Overall canonical SHA-256 hex digest of all sorted entries.
    pub baseline_digest: String,
    /// Sorted map of normalized relative POSIX paths to baseline digests.
    pub entries: BTreeMap<String, ManifestEntry>,
}

impl WorkspaceManifest {
    /// Builds a [`WorkspaceManifest`] and computes its canonical SHA-256 `baseline_digest`.
    #[must_use]
    pub fn from_entries(entries: BTreeMap<String, ManifestEntry>) -> Self {
        let mut hasher = Sha256::new();
        for (path, entry) in &entries {
            hasher.update(path.as_bytes());
            hasher.update(b"\0");
            hasher.update(entry.sha256.as_bytes());
            hasher.update(b"\0");
            hasher.update(entry.size.to_string().as_bytes());
            hasher.update(b"\n");
        }
        let baseline_digest = hex::encode(hasher.finalize());
        Self {
            baseline_digest,
            entries,
        }
    }
}

/// Result of packing a host directory into a sealed `tar.zst` archive.
#[derive(Debug, Clone)]
pub struct PackedWorkspace {
    /// Compressed `tar.zst` payload ready for upload to the gateway or guest `/workspace`.
    pub archive_zst: Vec<u8>,
    /// Canonical SHA-256 baseline manifest for conflict detection during `diff`/`apply`.
    pub manifest: WorkspaceManifest,
    /// Raw baseline file bytes captured at pack time for accurate offline unified diffs.
    pub baseline_contents: BTreeMap<String, Vec<u8>>,
    /// Relative paths skipped because they matched the default-deny secret filter.
    pub skipped_secret_paths: Vec<String>,
}

/// Regular file extracted from a validated `tar.zst` archive or guest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedFile {
    /// Raw file bytes.
    pub bytes: Vec<u8>,
    /// Lowercase SHA-256 hex digest of `bytes`.
    pub sha256: String,
    /// Sanitized Unix permission bits (`0o644` or `0o755`).
    pub mode: u32,
}

impl UnpackedFile {
    /// Constructs an [`UnpackedFile`] by computing its SHA-256 digest and sanitizing mode bits.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>, raw_mode: u32) -> Self {
        let sha256 = sha256_hex(&bytes);
        let mode = sanitize_file_mode(raw_mode);
        Self {
            bytes,
            sha256,
            mode,
        }
    }
}

/// Validates and normalizes a workspace relative path against traversal, control
/// characters, absolute prefixes, backslashes, and default-deny secret globs.
pub fn validate_workspace_rel_path(
    raw: &str,
    filter: &SecretPathFilter,
) -> Result<String, CoreError> {
    if raw.is_empty() {
        return Err(CoreError::WorkspaceSecurity(
            "workspace entry path must not be empty".to_owned(),
        ));
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(CoreError::WorkspaceSecurity(format!(
            "workspace entry path contains control or NUL characters: {raw:?}"
        )));
    }
    if raw.contains('\\') {
        return Err(CoreError::WorkspaceSecurity(format!(
            "workspace entry path must use POSIX '/' separators: {raw}"
        )));
    }
    let stripped = raw.strip_prefix("./").unwrap_or(raw);
    if stripped.is_empty() || stripped.starts_with('/') {
        return Err(CoreError::WorkspaceSecurity(format!(
            "absolute workspace path rejected: {raw}"
        )));
    }
    let mut normalized_parts = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CoreError::WorkspaceSecurity(format!(
                "path traversal or empty component rejected: {raw}"
            )));
        }
        if segment.contains(':') {
            return Err(CoreError::WorkspaceSecurity(format!(
                "drive or colon-prefixed path component rejected: {raw}"
            )));
        }
        normalized_parts.push(segment);
    }
    let normalized = normalized_parts.join("/");
    if filter.is_denied(&normalized) {
        return Err(CoreError::WorkspaceSecurity(format!(
            "denied secret or git-metadata path rejected: {normalized}"
        )));
    }
    Ok(normalized)
}

/// Packs a host directory into a sealed `tar.zst` archive applying `.gitignore`,
/// `.spookboxignore`, and the hardcoded default-deny secret filter.
///
/// Symlinks are never followed and never included in the archive.
pub fn pack_sealed_workspace(
    host_root: &Path,
    limits: &WorkspaceLimits,
) -> Result<PackedWorkspace, CoreError> {
    let filter = SecretPathFilter::default_policy()?;
    let root_dir = Dir::open_ambient_dir(host_root, cap_std::ambient_authority())?;

    let mut walker = WalkBuilder::new(host_root);
    walker
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .parents(false)
        .require_git(false)
        .add_custom_ignore_filename(".spookboxignore");

    let mut rel_paths = Vec::new();
    let mut skipped_secret_paths = Vec::new();

    for entry_res in walker.build() {
        let entry = entry_res.map_err(|err| {
            CoreError::WorkspaceSecurity(format!("failed to walk workspace: {err}"))
        })?;
        let path = entry.path();
        if path == host_root {
            continue;
        }
        let Ok(rel_os) = path.strip_prefix(host_root) else {
            continue;
        };
        let Some(rel_str) = rel_os.to_str() else {
            return Err(CoreError::WorkspaceSecurity(
                "non-UTF-8 filename in workspace is not supported".to_owned(),
            ));
        };
        let rel_posix = rel_str.replace('\\', "/");

        if filter.is_denied(&rel_posix) {
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                skipped_secret_paths.push(rel_posix);
            }
            continue;
        }

        // Only include regular files; skip directories, symlinks, sockets, and FIFOs.
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }

        let validated = validate_workspace_rel_path(&rel_posix, &filter)?;
        rel_paths.push(validated);
    }

    rel_paths.sort();
    rel_paths.dedup();
    skipped_secret_paths.sort();
    skipped_secret_paths.dedup();

    if rel_paths.len() > limits.max_files {
        return Err(CoreError::WorkspaceSecurity(format!(
            "workspace file count {} exceeds limit {}",
            rel_paths.len(),
            limits.max_files
        )));
    }

    let mut manifest_entries = BTreeMap::new();
    let mut baseline_contents = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    let mut zst_buf = Vec::new();
    {
        let encoder = zstd::stream::Encoder::new(&mut zst_buf, 3)?;
        let mut tar_builder = tar::Builder::new(encoder);

        for rel in &rel_paths {
            // Walk every path component with O_DIRECTORY | O_NOFOLLOW and open the final
            // file with O_NOFOLLOW, then read size/mode from the opened descriptor's fstat.
            let Some((file, meta)) = open_file_nofollow(&root_dir, rel)? else {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "file vanished or became non-regular during pack: {rel}"
                )));
            };
            let file_size = meta.len();
            if file_size > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "file '{rel}' ({file_size} bytes) exceeds max file limit {}",
                    limits.max_file_bytes
                )));
            }
            total_bytes = total_bytes.checked_add(file_size).ok_or_else(|| {
                CoreError::WorkspaceSecurity("workspace total byte size overflow".to_owned())
            })?;
            if total_bytes > limits.max_total_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "workspace total size {total_bytes} exceeds limit {}",
                    limits.max_total_bytes
                )));
            }

            let mut data = Vec::with_capacity(usize::try_from(file_size).unwrap_or(0));
            file.take(limits.max_file_bytes.saturating_add(1))
                .read_to_end(&mut data)?;
            let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if actual_len > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "file '{rel}' grew past max file limit during read"
                )));
            }
            if actual_len > file_size {
                total_bytes = total_bytes
                    .checked_add(actual_len - file_size)
                    .ok_or_else(|| {
                        CoreError::WorkspaceSecurity(
                            "workspace total byte size overflow".to_owned(),
                        )
                    })?;
                if total_bytes > limits.max_total_bytes {
                    return Err(CoreError::WorkspaceSecurity(format!(
                        "workspace total size {total_bytes} exceeds limit {}",
                        limits.max_total_bytes
                    )));
                }
            }

            let mode = extract_unix_mode(&meta);
            let digest = sha256_hex(&data);

            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(actual_len);
            header.set_mode(mode);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            tar_builder.append_data(&mut header, rel, Cursor::new(&data))?;

            manifest_entries.insert(
                rel.clone(),
                ManifestEntry {
                    sha256: digest,
                    size: actual_len,
                    mode,
                },
            );
            baseline_contents.insert(rel.clone(), data);
        }

        let encoder = tar_builder.into_inner()?;
        encoder.finish()?;
    }

    let manifest = WorkspaceManifest::from_entries(manifest_entries);
    Ok(PackedWorkspace {
        archive_zst: zst_buf,
        manifest,
        baseline_contents,
        skipped_secret_paths,
    })
}

/// Packs an in-memory map of relative paths to file bytes into a validated `tar.zst` archive.
pub fn pack_in_memory_archive(
    files: &BTreeMap<String, UnpackedFile>,
    limits: &WorkspaceLimits,
) -> Result<Vec<u8>, CoreError> {
    let filter = SecretPathFilter::default_policy()?;
    if files.len() > limits.max_files {
        return Err(CoreError::WorkspaceSecurity(format!(
            "archive file count {} exceeds limit {}",
            files.len(),
            limits.max_files
        )));
    }
    let mut total_bytes: u64 = 0;
    let mut zst_buf = Vec::new();
    {
        let encoder = zstd::stream::Encoder::new(&mut zst_buf, 3)?;
        let mut tar_builder = tar::Builder::new(encoder);
        for (raw_path, file) in files {
            let rel = validate_workspace_rel_path(raw_path, &filter)?;
            let len = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
            if len > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "file '{rel}' exceeds max file limit {}",
                    limits.max_file_bytes
                )));
            }
            total_bytes = total_bytes.checked_add(len).ok_or_else(|| {
                CoreError::WorkspaceSecurity("archive total byte size overflow".to_owned())
            })?;
            if total_bytes > limits.max_total_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "archive total size exceeds limit {}",
                    limits.max_total_bytes
                )));
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(len);
            header.set_mode(sanitize_file_mode(file.mode));
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            tar_builder.append_data(&mut header, &rel, Cursor::new(&file.bytes))?;
        }
        let encoder = tar_builder.into_inner()?;
        encoder.finish()?;
    }
    Ok(zst_buf)
}

/// Safely unpacks a `tar.zst` archive into memory, enforcing decompression caps
/// and rejecting symlinks, hardlinks, device nodes, path traversal, and denied secrets.
pub fn unpack_sealed_archive(
    archive_zst: &[u8],
    limits: &WorkspaceLimits,
) -> Result<BTreeMap<String, UnpackedFile>, CoreError> {
    let filter = SecretPathFilter::default_policy()?;
    let decoder = zstd::stream::Decoder::new(Cursor::new(archive_zst))?;

    // Cap total decompressed stream bytes (payloads + tar header overhead) to stop zstd bombs.
    let header_overhead = u64::try_from(limits.max_files)
        .unwrap_or(u64::MAX)
        .saturating_mul(1024)
        .saturating_add(64 * 1024);
    let stream_cap = limits
        .max_total_bytes
        .saturating_add(header_overhead)
        .saturating_add(1);
    let limited_reader = decoder.take(stream_cap);

    let mut archive = tar::Archive::new(limited_reader);
    let mut files = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    {
        let entries = archive.entries()?;
        for entry_res in entries {
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    return Err(CoreError::WorkspaceSecurity(format!(
                        "invalid or truncated workspace archive entry: {err}"
                    )));
                }
            };
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                continue;
            }
            if !entry_type.is_file() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "non-regular tar entry rejected (type={entry_type:?})"
                )));
            }

            let raw_path_bytes = entry.path_bytes();
            let raw_path = std::str::from_utf8(raw_path_bytes.as_ref()).map_err(|_| {
                CoreError::WorkspaceSecurity("non-UTF-8 path in workspace archive".to_owned())
            })?;
            let rel = validate_workspace_rel_path(raw_path, &filter)?;

            if files.contains_key(&rel) {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "duplicate entry path rejected in workspace archive: {rel}"
                )));
            }
            if files.len() >= limits.max_files {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "archive exceeds max file count {}",
                    limits.max_files
                )));
            }

            let declared_size = entry.header().size()?;
            if declared_size > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "archive file '{rel}' ({declared_size} bytes) exceeds max file limit {}",
                    limits.max_file_bytes
                )));
            }
            total_bytes = total_bytes.checked_add(declared_size).ok_or_else(|| {
                CoreError::WorkspaceSecurity("archive uncompressed size overflow".to_owned())
            })?;
            if total_bytes > limits.max_total_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "archive uncompressed size exceeds limit {}",
                    limits.max_total_bytes
                )));
            }

            let mode = sanitize_file_mode(entry.header().mode().unwrap_or(0o644));
            let mut data = Vec::with_capacity(usize::try_from(declared_size).unwrap_or(0));
            entry
                .by_ref()
                .take(limits.max_file_bytes.saturating_add(1))
                .read_to_end(&mut data)?;
            let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if actual_len > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "archive file '{rel}' exceeded max file limit while reading"
                )));
            }

            files.insert(rel, UnpackedFile::from_bytes(data, mode));
        }
    }

    if archive.into_inner().limit() == 0 {
        return Err(CoreError::WorkspaceSecurity(
            "archive exceeded maximum decompressed byte stream cap".to_owned(),
        ));
    }

    Ok(files)
}

/// Computes a structured diff and combined unified patch between the baseline
/// workspace and the current guest workspace snapshot, including executable-mode
/// changes (`0o644` <-> `0o755`).
#[must_use]
pub fn diff_workspace(
    session_id: &str,
    baseline_manifest: &WorkspaceManifest,
    baseline_contents: &BTreeMap<String, Vec<u8>>,
    guest_files: &BTreeMap<String, UnpackedFile>,
) -> WorkspaceDiffResponse {
    let mut all_paths = BTreeSet::new();
    for p in baseline_manifest.entries.keys() {
        all_paths.insert(p.clone());
    }
    for p in guest_files.keys() {
        all_paths.insert(p.clone());
    }

    let mut entries = Vec::new();
    let mut combined_patch = String::new();

    for path in all_paths {
        let base_entry = baseline_manifest.entries.get(&path);
        let guest_file = guest_files.get(&path);

        match (base_entry, guest_file) {
            (None, Some(guest)) => {
                let guest_mode = sanitize_file_mode(guest.mode);
                let (binary, unified) = render_file_diff(
                    &path,
                    WorkspaceFileChangeKind::Added,
                    None,
                    Some(guest_mode),
                    b"",
                    &guest.bytes,
                );
                if let Some(ref patch) = unified {
                    combined_patch.push_str(patch);
                }
                entries.push(WorkspaceDiffEntry {
                    path,
                    kind: WorkspaceFileChangeKind::Added,
                    baseline_sha256: None,
                    guest_sha256: Some(guest.sha256.clone()),
                    baseline_mode: None,
                    guest_mode: Some(guest_mode),
                    unified_diff: unified,
                    binary,
                });
            }
            (Some(base), None) => {
                let base_mode = sanitize_file_mode(base.mode);
                let old_bytes = baseline_contents
                    .get(&path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let (binary, unified) = render_file_diff(
                    &path,
                    WorkspaceFileChangeKind::Deleted,
                    Some(base_mode),
                    None,
                    old_bytes,
                    b"",
                );
                if let Some(ref patch) = unified {
                    combined_patch.push_str(patch);
                }
                entries.push(WorkspaceDiffEntry {
                    path,
                    kind: WorkspaceFileChangeKind::Deleted,
                    baseline_sha256: Some(base.sha256.clone()),
                    guest_sha256: None,
                    baseline_mode: Some(base_mode),
                    guest_mode: None,
                    unified_diff: unified,
                    binary,
                });
            }
            (Some(base), Some(guest)) => {
                let base_mode = sanitize_file_mode(base.mode);
                let guest_mode = sanitize_file_mode(guest.mode);
                if base.sha256 == guest.sha256 && base_mode == guest_mode {
                    continue;
                }
                let old_bytes = baseline_contents
                    .get(&path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let (binary, unified) = render_file_diff(
                    &path,
                    WorkspaceFileChangeKind::Modified,
                    Some(base_mode),
                    Some(guest_mode),
                    old_bytes,
                    &guest.bytes,
                );
                if let Some(ref patch) = unified {
                    combined_patch.push_str(patch);
                }
                entries.push(WorkspaceDiffEntry {
                    path,
                    kind: WorkspaceFileChangeKind::Modified,
                    baseline_sha256: Some(base.sha256.clone()),
                    guest_sha256: Some(guest.sha256.clone()),
                    baseline_mode: Some(base_mode),
                    guest_mode: Some(guest_mode),
                    unified_diff: unified,
                    binary,
                });
            }
            (None, None) => {}
        }
    }

    WorkspaceDiffResponse {
        session_id: session_id.to_owned(),
        baseline_digest: baseline_manifest.baseline_digest.clone(),
        entries,
        patch: combined_patch,
    }
}

/// Applies guest workspace changes back to `host_root` using confined
/// `cap_std::fs::Dir` (`openat2(RESOLVE_BENEATH)` / `O_NOFOLLOW`) I/O.
///
/// - Rejects path traversal, symlinks, `.git/`, and denied secret paths BEFORE writing.
/// - Detects host-side content or executable-mode modifications since baseline and
///   **fails closed** in [`WorkspaceApplyMode::Safe`] without modifying any host file.
/// - Exports the unified patch without modifying host files in [`WorkspaceApplyMode::PatchOnly`].
/// - Overrides host conflicts only when [`WorkspaceApplyMode::Force`] is explicitly requested.
pub fn apply_workspace_changes(
    host_root: &Path,
    baseline_manifest: &WorkspaceManifest,
    baseline_contents: &BTreeMap<String, Vec<u8>>,
    guest_files: &BTreeMap<String, UnpackedFile>,
    mode: WorkspaceApplyMode,
) -> Result<WorkspaceApplyResult, CoreError> {
    let filter = SecretPathFilter::default_policy()?;
    let root_dir = Dir::open_ambient_dir(host_root, cap_std::ambient_authority())?;

    // Validate every path in both baseline and guest before touching the host filesystem.
    for path in guest_files.keys() {
        let _ = validate_workspace_rel_path(path, &filter)?;
    }
    for path in baseline_manifest.entries.keys() {
        let _ = validate_workspace_rel_path(path, &filter)?;
    }

    let diff = diff_workspace("apply", baseline_manifest, baseline_contents, guest_files);
    if mode == WorkspaceApplyMode::PatchOnly {
        return Ok(WorkspaceApplyResult {
            applied: false,
            applied_paths: Vec::new(),
            conflicts: Vec::new(),
            exported_patch: Some(diff.patch),
        });
    }

    let deleted_paths: BTreeSet<&str> = diff
        .entries
        .iter()
        .filter(|e| e.kind == WorkspaceFileChangeKind::Deleted)
        .map(|e| e.path.as_str())
        .collect();
    let added_paths: BTreeSet<&str> = diff
        .entries
        .iter()
        .filter(|e| e.kind == WorkspaceFileChangeKind::Added)
        .map(|e| e.path.as_str())
        .collect();

    // Phase 1: Inspect every changed target path on host (component-wise O_NOFOLLOW).
    let mut conflicts = Vec::new();
    for entry in &diff.entries {
        let has_conflict = match entry.kind {
            WorkspaceFileChangeKind::Added => {
                if let Some(deleted_ancestor) = find_ancestor_in(&entry.path, &deleted_paths) {
                    // File-to-directory replacement (`foo` deleted, `foo/bar` added):
                    // verify no symlink exists up to the deleted ancestor; `foo/bar` cannot
                    // exist yet while `foo` is still a regular file on the host.
                    ensure_no_symlink_up_to(&root_dir, deleted_ancestor)?;
                    false
                } else {
                    match inspect_host_target_nofollow(&root_dir, &entry.path)? {
                        HostTargetState::Missing => false,
                        HostTargetState::File { sha256, mode } => {
                            entry.guest_sha256.as_deref() != Some(sha256.as_str())
                                || entry.guest_mode != Some(mode)
                        }
                        HostTargetState::Directory => {
                            // Directory-to-file replacement (`dir/child` deleted, `dir` added):
                            // only conflict-free if every regular file under `dir` is being deleted.
                            !is_dir_only_containing_deleted(&root_dir, &entry.path, &deleted_paths)?
                        }
                        HostTargetState::BlockedByFile => true,
                    }
                }
            }
            WorkspaceFileChangeKind::Modified | WorkspaceFileChangeKind::Deleted => {
                match inspect_host_target_nofollow(&root_dir, &entry.path)? {
                    HostTargetState::File {
                        sha256: host_sha,
                        mode: host_mode,
                    } => match (&entry.baseline_sha256, entry.baseline_mode) {
                        (Some(base_sha), Some(base_mode)) => {
                            base_sha != &host_sha || base_mode != host_mode
                        }
                        (Some(base_sha), None) => base_sha != &host_sha,
                        (None, _) => true,
                    },
                    HostTargetState::Missing
                    | HostTargetState::Directory
                    | HostTargetState::BlockedByFile => true,
                }
            }
        };

        if has_conflict {
            conflicts.push(entry.path.clone());
        }
    }

    if mode == WorkspaceApplyMode::Safe && !conflicts.is_empty() {
        return Ok(WorkspaceApplyResult {
            applied: false,
            applied_paths: Vec::new(),
            conflicts,
            exported_patch: Some(diff.patch),
        });
    }

    let force_overwrite = mode == WorkspaceApplyMode::Force;

    // Phase 2a: Apply structural deletions FIRST (and prune emptied directories) so
    // `file -> dir/file` and `dir/file -> file` replacements succeed cleanly.
    let mut applied_paths = Vec::with_capacity(diff.entries.len());
    for entry in diff
        .entries
        .iter()
        .filter(|e| e.kind == WorkspaceFileChangeKind::Deleted)
    {
        let expected = if force_overwrite {
            ExpectedHostState::Any
        } else {
            ExpectedHostState::MatchesBaseline {
                sha256: entry.baseline_sha256.as_deref(),
                mode: entry.baseline_mode,
            }
        };
        if remove_file_nofollow(&root_dir, &entry.path, expected)? {
            applied_paths.push(entry.path.clone());
        }
        prune_empty_ancestor_dirs_nofollow(&root_dir, &entry.path, &added_paths)?;
    }

    // Phase 2b: Apply additions and modifications atomically within component-wise
    // O_NOFOLLOW parent handles, revalidating host state at the mutation boundary in Safe mode.
    for entry in diff
        .entries
        .iter()
        .filter(|e| e.kind != WorkspaceFileChangeKind::Deleted)
    {
        let Some(guest) = guest_files.get(&entry.path) else {
            continue;
        };
        if (force_overwrite || entry.kind == WorkspaceFileChangeKind::Added)
            && matches!(
                inspect_host_target_nofollow(&root_dir, &entry.path)?,
                HostTargetState::Directory
            )
        {
            remove_dir_tree_nofollow(&root_dir, &entry.path, force_overwrite)?;
        }
        let expected = if force_overwrite {
            ExpectedHostState::Any
        } else {
            match entry.kind {
                WorkspaceFileChangeKind::Added => ExpectedHostState::MissingOrMatches {
                    sha256: entry.guest_sha256.as_deref(),
                    mode: entry.guest_mode,
                },
                WorkspaceFileChangeKind::Modified | WorkspaceFileChangeKind::Deleted => {
                    ExpectedHostState::MatchesBaseline {
                        sha256: entry.baseline_sha256.as_deref(),
                        mode: entry.baseline_mode,
                    }
                }
            }
        };
        write_confined_atomic(
            &root_dir,
            &entry.path,
            &guest.bytes,
            guest.mode,
            force_overwrite,
            expected,
        )?;
        applied_paths.push(entry.path.clone());
    }

    applied_paths.sort();

    Ok(WorkspaceApplyResult {
        applied: true,
        applied_paths,
        conflicts,
        exported_patch: None,
    })
}

/// Returns the guest-side `sh -c` arguments to initialize an optional sanitized
/// `.git` baseline commit inside `/workspace` without copying host `.git/config`
/// credentials or hooks.
#[must_use]
pub fn sanitized_git_baseline_args() -> Vec<String> {
    vec![
        "-c".to_owned(),
        "git init -q && git config user.name spookbox && git config user.email spookbox@local && git add -A && git commit -q --allow-empty -m 'spookbox baseline'".to_owned(),
    ]
}

enum HostTargetState {
    Missing,
    File { sha256: String, mode: u32 },
    Directory,
    BlockedByFile,
}

#[derive(Clone, Copy)]
enum ExpectedHostState<'a> {
    /// Force mode: overwrite any non-symlink regular file without checking content/mode.
    Any,
    /// Safe mode for Added files: target must be missing or already match guest content and mode.
    MissingOrMatches {
        sha256: Option<&'a str>,
        mode: Option<u32>,
    },
    /// Safe mode for Modified/Deleted files: target must still match baseline digest and mode.
    MatchesBaseline {
        sha256: Option<&'a str>,
        mode: Option<u32>,
    },
}

impl ExpectedHostState<'_> {
    fn matches_state(&self, state: &HostTargetState) -> bool {
        match (self, state) {
            (Self::Any, HostTargetState::Missing | HostTargetState::File { .. }) => true,
            (Self::Any, HostTargetState::Directory | HostTargetState::BlockedByFile) => false,
            (Self::MissingOrMatches { .. }, HostTargetState::Missing) => true,
            (
                Self::MissingOrMatches { sha256, mode },
                HostTargetState::File {
                    sha256: cur_sha,
                    mode: cur_mode,
                },
            ) => *sha256 == Some(cur_sha.as_str()) && *mode == Some(*cur_mode),
            (Self::MissingOrMatches { .. }, _) => false,
            (
                Self::MatchesBaseline { sha256, mode },
                HostTargetState::File {
                    sha256: cur_sha,
                    mode: cur_mode,
                },
            ) => match (*sha256, *mode) {
                (Some(base_sha), Some(base_mode)) => {
                    base_sha == cur_sha.as_str() && base_mode == *cur_mode
                }
                (Some(base_sha), None) => base_sha == cur_sha.as_str(),
                (None, _) => false,
            },
            (Self::MatchesBaseline { .. }, _) => false,
        }
    }
}

enum DirOpenOutcome {
    Opened(Dir),
    NotFound,
    NotADirectory,
}

fn find_ancestor_in<'a>(rel_path: &'a str, set: &BTreeSet<&str>) -> Option<&'a str> {
    for (idx, byte) in rel_path.bytes().enumerate() {
        if byte == b'/'
            && let Some(prefix) = rel_path.get(..idx)
            && set.contains(prefix)
        {
            return Some(prefix);
        }
    }
    None
}

fn is_symlink_io_error(parent: &Dir, component: &str, err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    #[cfg(not(unix))]
    let _ = err;
    parent
        .symlink_metadata(component)
        .is_ok_and(|meta| meta.is_symlink())
}

fn is_not_a_directory_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::NotADirectory {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ENOTDIR)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Opens a single child directory component under `parent` without following symlinks.
fn open_dir_component_nofollow(parent: &Dir, component: &str) -> Result<DirOpenOutcome, CoreError> {
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        match parent.open_with(component, &opts) {
            Ok(file) => Ok(DirOpenOutcome::Opened(Dir::from_std_file(file.into_std()))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(DirOpenOutcome::NotFound),
            Err(err) if is_symlink_io_error(parent, component, &err) => {
                Err(CoreError::WorkspaceSecurity(format!(
                    "refusing to traverse symlink directory component: {component}"
                )))
            }
            Err(err) if is_not_a_directory_error(&err) => Ok(DirOpenOutcome::NotADirectory),
            Err(err) => Err(CoreError::Io(err)),
        }
    }
    #[cfg(not(unix))]
    {
        match parent.symlink_metadata(component) {
            Ok(meta) => {
                if meta.is_symlink() {
                    return Err(CoreError::WorkspaceSecurity(format!(
                        "refusing to traverse symlink directory component: {component}"
                    )));
                }
                if !meta.is_dir() {
                    return Ok(DirOpenOutcome::NotADirectory);
                }
                Ok(DirOpenOutcome::Opened(parent.open_dir(component)?))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(DirOpenOutcome::NotFound),
            Err(err) => Err(CoreError::Io(err)),
        }
    }
}

/// Opens every component of a directory path without following any symlink.
fn open_dir_path_nofollow(root_dir: &Dir, rel_dir: &str) -> Result<DirOpenOutcome, CoreError> {
    if rel_dir.is_empty() {
        return Ok(DirOpenOutcome::Opened(root_dir.try_clone()?));
    }
    let mut current = root_dir.try_clone()?;
    for segment in rel_dir.split('/') {
        match open_dir_component_nofollow(&current, segment)? {
            DirOpenOutcome::Opened(next) => current = next,
            DirOpenOutcome::NotFound => return Ok(DirOpenOutcome::NotFound),
            DirOpenOutcome::NotADirectory => return Ok(DirOpenOutcome::NotADirectory),
        }
    }
    Ok(DirOpenOutcome::Opened(current))
}

/// Opens a regular file under `root_dir` by traversing every intermediate directory
/// with `O_DIRECTORY | O_NOFOLLOW` and opening the final file with `O_NOFOLLOW | O_NONBLOCK`,
/// returning both the opened file handle and its descriptor `fstat` metadata.
fn open_file_nofollow(
    root_dir: &Dir,
    rel_path: &str,
) -> Result<Option<(cap_std::fs::File, cap_std::fs::Metadata)>, CoreError> {
    let (parent_dir, file_name) = match rel_path.rsplit_once('/') {
        Some((parent, name)) => match open_dir_path_nofollow(root_dir, parent)? {
            DirOpenOutcome::Opened(dir) => (dir, name),
            DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => return Ok(None),
        },
        None => (root_dir.try_clone()?, rel_path),
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = match parent_dir.open_with(file_name, &opts) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) if is_symlink_io_error(&parent_dir, file_name, &err) => {
            return Err(CoreError::WorkspaceSecurity(format!(
                "refusing to open symlink path: {rel_path}"
            )));
        }
        Err(err) => return Err(CoreError::Io(err)),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CoreError::WorkspaceSecurity(format!(
            "non-regular file rejected: {rel_path}"
        )));
    }
    Ok(Some((file, meta)))
}

fn ensure_no_symlink_up_to(root_dir: &Dir, rel_path: &str) -> Result<(), CoreError> {
    let (parent_dir, leaf) = match rel_path.rsplit_once('/') {
        Some((parent, name)) => match open_dir_path_nofollow(root_dir, parent)? {
            DirOpenOutcome::Opened(dir) => (dir, name),
            DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => return Ok(()),
        },
        None => (root_dir.try_clone()?, rel_path),
    };
    match parent_dir.symlink_metadata(leaf) {
        Ok(meta) if meta.is_symlink() => Err(CoreError::WorkspaceSecurity(format!(
            "refusing symlink path: {rel_path}"
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn inspect_host_target_nofollow(
    root_dir: &Dir,
    rel_path: &str,
) -> Result<HostTargetState, CoreError> {
    let (parent_dir, leaf) = match rel_path.rsplit_once('/') {
        Some((parent, name)) => match open_dir_path_nofollow(root_dir, parent)? {
            DirOpenOutcome::Opened(dir) => (dir, name),
            DirOpenOutcome::NotFound => return Ok(HostTargetState::Missing),
            DirOpenOutcome::NotADirectory => return Ok(HostTargetState::BlockedByFile),
        },
        None => (root_dir.try_clone()?, rel_path),
    };
    inspect_leaf_in_dir_nofollow(&parent_dir, leaf, rel_path)
}

fn inspect_leaf_in_dir_nofollow(
    parent_dir: &Dir,
    leaf: &str,
    rel_path: &str,
) -> Result<HostTargetState, CoreError> {
    match parent_dir.symlink_metadata(leaf) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "symlink target rejected during apply: {rel_path}"
                )));
            }
            if meta.is_dir() {
                return Ok(HostTargetState::Directory);
            }
            if !meta.is_file() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "non-regular file target rejected during apply: {rel_path}"
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HostTargetState::Missing);
        }
        Err(err) => return Err(CoreError::Io(err)),
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match parent_dir.open_with(leaf, &opts) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HostTargetState::Missing);
        }
        Err(err) if is_symlink_io_error(parent_dir, leaf, &err) => {
            return Err(CoreError::WorkspaceSecurity(format!(
                "symlink target rejected during apply: {rel_path}"
            )));
        }
        Err(err) => return Err(CoreError::Io(err)),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CoreError::WorkspaceSecurity(format!(
            "non-regular file target rejected during apply: {rel_path}"
        )));
    }
    let host_mode = extract_unix_mode(&meta);
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(HostTargetState::File {
        sha256: sha256_hex(&data),
        mode: host_mode,
    })
}

fn is_dir_only_containing_deleted(
    root_dir: &Dir,
    rel_dir: &str,
    deleted_paths: &BTreeSet<&str>,
) -> Result<bool, CoreError> {
    let dir = match open_dir_path_nofollow(root_dir, rel_dir)? {
        DirOpenOutcome::Opened(d) => d,
        DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => return Ok(true),
    };
    let mut stack = vec![(dir, rel_dir.to_owned())];
    while let Some((cur_dir, prefix)) = stack.pop() {
        for entry_res in cur_dir.entries()? {
            let entry = entry_res?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Ok(false);
            };
            let child_rel = format!("{prefix}/{name}");
            let meta = cur_dir.symlink_metadata(name)?;
            if meta.is_symlink() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "symlink inside replaced directory rejected: {child_rel}"
                )));
            }
            if meta.is_dir() {
                if let DirOpenOutcome::Opened(sub) = open_dir_component_nofollow(&cur_dir, name)? {
                    stack.push((sub, child_rel));
                }
            } else if !meta.is_file() || !deleted_paths.contains(child_rel.as_str()) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn remove_dir_tree_nofollow(
    root_dir: &Dir,
    rel_dir: &str,
    allow_files: bool,
) -> Result<(), CoreError> {
    let (parent_dir, dir_name) = match rel_dir.rsplit_once('/') {
        Some((parent, name)) => match open_dir_path_nofollow(root_dir, parent)? {
            DirOpenOutcome::Opened(d) => (d, name),
            DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => return Ok(()),
        },
        None => (root_dir.try_clone()?, rel_dir),
    };
    remove_dir_tree_recursive(&parent_dir, dir_name, rel_dir, allow_files)
}

fn remove_dir_tree_recursive(
    parent_dir: &Dir,
    dir_name: &str,
    rel_path: &str,
    allow_files: bool,
) -> Result<(), CoreError> {
    let dir = match open_dir_component_nofollow(parent_dir, dir_name)? {
        DirOpenOutcome::Opened(d) => d,
        DirOpenOutcome::NotFound => return Ok(()),
        DirOpenOutcome::NotADirectory => {
            return Err(CoreError::WorkspaceSecurity(format!(
                "expected directory while clearing replacement target: {rel_path}"
            )));
        }
    };
    for entry_res in dir.entries()? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(CoreError::WorkspaceSecurity(format!(
                "non-UTF-8 entry inside replaced directory: {rel_path}"
            )));
        };
        let child_rel = format!("{rel_path}/{name}");
        let meta = dir.symlink_metadata(name)?;
        if meta.is_symlink() {
            return Err(CoreError::WorkspaceSecurity(format!(
                "symlink inside replaced directory rejected: {child_rel}"
            )));
        }
        if meta.is_dir() {
            remove_dir_tree_recursive(&dir, name, &child_rel, allow_files)?;
        } else if meta.is_file() && allow_files {
            dir.remove_file(name)?;
        } else if meta.is_file() {
            return Err(CoreError::WorkspaceConflict {
                conflicts: vec![child_rel],
            });
        } else {
            return Err(CoreError::WorkspaceSecurity(format!(
                "unexpected entry remaining inside replaced directory: {child_rel}"
            )));
        }
    }
    drop(dir);
    match parent_dir.remove_dir(dir_name) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn create_dir_all_nofollow(
    root_dir: &Dir,
    rel_dir: &str,
    target_rel_path: &str,
    force_replace_file: bool,
) -> Result<Dir, CoreError> {
    if rel_dir.is_empty() {
        return Ok(root_dir.try_clone()?);
    }
    let mut current = root_dir.try_clone()?;
    for segment in rel_dir.split('/') {
        match current.create_dir(segment) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(CoreError::Io(err)),
        }
        current = match open_dir_component_nofollow(&current, segment)? {
            DirOpenOutcome::Opened(next) => next,
            DirOpenOutcome::NotADirectory if force_replace_file => {
                let meta = current.symlink_metadata(segment)?;
                if meta.is_symlink() || !meta.is_file() {
                    return Err(CoreError::WorkspaceSecurity(format!(
                        "refusing to replace non-regular ancestor component: {segment}"
                    )));
                }
                current.remove_file(segment)?;
                current.create_dir(segment)?;
                match open_dir_component_nofollow(&current, segment)? {
                    DirOpenOutcome::Opened(next) => next,
                    _ => {
                        return Err(CoreError::WorkspaceSecurity(format!(
                            "directory component vanished during apply: {segment}"
                        )));
                    }
                }
            }
            DirOpenOutcome::NotADirectory => {
                return Err(CoreError::WorkspaceConflict {
                    conflicts: vec![target_rel_path.to_owned()],
                });
            }
            DirOpenOutcome::NotFound => {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "directory component vanished during apply: {segment}"
                )));
            }
        };
    }
    Ok(current)
}

fn remove_file_nofollow(
    root_dir: &Dir,
    rel_path: &str,
    expected: ExpectedHostState<'_>,
) -> Result<bool, CoreError> {
    let (parent_dir, leaf) = match rel_path.rsplit_once('/') {
        Some((parent, name)) => match open_dir_path_nofollow(root_dir, parent)? {
            DirOpenOutcome::Opened(dir) => (dir, name),
            DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => {
                return if matches!(expected, ExpectedHostState::Any) {
                    Ok(false)
                } else {
                    Err(CoreError::WorkspaceConflict {
                        conflicts: vec![rel_path.to_owned()],
                    })
                };
            }
        },
        None => (root_dir.try_clone()?, rel_path),
    };

    if matches!(expected, ExpectedHostState::Any) {
        match parent_dir.symlink_metadata(leaf) {
            Ok(meta) if meta.is_symlink() => {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "refusing to delete symlink target: {rel_path}"
                )));
            }
            Ok(meta) if meta.is_dir() => return Ok(false),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(CoreError::Io(err)),
        }
    } else {
        // Revalidate content and mode immediately before deleting in Safe mode.
        let current_state = inspect_leaf_in_dir_nofollow(&parent_dir, leaf, rel_path)?;
        if !expected.matches_state(&current_state) {
            return Err(CoreError::WorkspaceConflict {
                conflicts: vec![rel_path.to_owned()],
            });
        }
    }

    match parent_dir.remove_file(leaf) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if matches!(expected, ExpectedHostState::Any) {
                Ok(false)
            } else {
                Err(CoreError::WorkspaceConflict {
                    conflicts: vec![rel_path.to_owned()],
                })
            }
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn prune_empty_ancestor_dirs_nofollow(
    root_dir: &Dir,
    deleted_rel_path: &str,
    added_paths: &BTreeSet<&str>,
) -> Result<(), CoreError> {
    let mut current_rel = deleted_rel_path;
    while let Some((parent, _)) = current_rel.rsplit_once('/') {
        let should_prune = added_paths.contains(parent) || {
            matches!(
                open_dir_path_nofollow(root_dir, parent)?,
                DirOpenOutcome::Opened(d) if d.entries().is_ok_and(|mut it| it.next().is_none())
            )
        };
        if !should_prune {
            break;
        }
        let (grandparent, dir_name) = match parent.rsplit_once('/') {
            Some((gp, name)) => match open_dir_path_nofollow(root_dir, gp)? {
                DirOpenOutcome::Opened(d) => (d, name),
                DirOpenOutcome::NotFound | DirOpenOutcome::NotADirectory => break,
            },
            None => (root_dir.try_clone()?, parent),
        };
        match grandparent.remove_dir(dir_name) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => break,
        }
        current_rel = parent;
    }
    Ok(())
}

fn write_confined_atomic(
    root_dir: &Dir,
    rel_path: &str,
    bytes: &[u8],
    mode: u32,
    force_replace_ancestor_file: bool,
    expected: ExpectedHostState<'_>,
) -> Result<(), CoreError> {
    let (parent_dir, leaf) = match rel_path.rsplit_once('/') {
        Some((parent, name)) => (
            create_dir_all_nofollow(root_dir, parent, rel_path, force_replace_ancestor_file)?,
            name,
        ),
        None => (root_dir.try_clone()?, rel_path),
    };

    let tmp_name = format!(".spookbox-apply-{}.tmp", Uuid::new_v4().simple());
    let sanitized_mode = sanitize_file_mode(mode);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(sanitized_mode);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = parent_dir.open_with(&tmp_name, &opts)?;
    #[cfg(unix)]
    {
        use cap_std::fs::{Permissions, PermissionsExt};
        if let Err(err) = file.set_permissions(Permissions::from_mode(sanitized_mode)) {
            drop(file);
            let _ = parent_dir.remove_file(&tmp_name);
            return Err(CoreError::Io(err));
        }
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = parent_dir.remove_file(&tmp_name);
        return Err(CoreError::Io(err));
    }
    drop(file);

    // Revalidate the target inside the opened parent handle right at the mutation boundary:
    // always reject symlinks/non-regular files, and in Safe mode confirm host content and mode
    // still match the expected baseline (or missing/identical state for Added files).
    let current_state = match inspect_leaf_in_dir_nofollow(&parent_dir, leaf, rel_path) {
        Ok(state) => state,
        Err(err) => {
            let _ = parent_dir.remove_file(&tmp_name);
            return Err(err);
        }
    };
    if !expected.matches_state(&current_state) {
        let _ = parent_dir.remove_file(&tmp_name);
        return Err(CoreError::WorkspaceConflict {
            conflicts: vec![rel_path.to_owned()],
        });
    }

    // For brand-new files in Safe mode, link atomically so concurrent creation fails with AlreadyExists
    // instead of silently overwriting the new host file.
    if matches!(expected, ExpectedHostState::MissingOrMatches { .. })
        && matches!(current_state, HostTargetState::Missing)
    {
        match parent_dir.hard_link(&tmp_name, &parent_dir, leaf) {
            Ok(()) => {
                let _ = parent_dir.remove_file(&tmp_name);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = parent_dir.remove_file(&tmp_name);
                return Err(CoreError::WorkspaceConflict {
                    conflicts: vec![rel_path.to_owned()],
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
                // Fall back to rename on filesystems that do not support hard links.
            }
            Err(err) => {
                let _ = parent_dir.remove_file(&tmp_name);
                return Err(CoreError::Io(err));
            }
        }
    }

    if let Err(err) = parent_dir.rename(&tmp_name, &parent_dir, leaf) {
        let _ = parent_dir.remove_file(&tmp_name);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

fn render_file_diff(
    path: &str,
    kind: WorkspaceFileChangeKind,
    baseline_mode: Option<u32>,
    guest_mode: Option<u32>,
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> (bool, Option<String>) {
    let (Ok(old_text), Ok(new_text)) = (
        std::str::from_utf8(old_bytes),
        std::str::from_utf8(new_bytes),
    ) else {
        return (true, None);
    };
    if old_text.contains('\0') || new_text.contains('\0') {
        return (true, None);
    }

    let mut patch = String::new();
    patch.push_str(&format!("diff --git a/{path} b/{path}\n"));
    match kind {
        WorkspaceFileChangeKind::Added => {
            if let Some(m) = guest_mode {
                patch.push_str(&format!("new file mode 100{m:03o}\n"));
            }
        }
        WorkspaceFileChangeKind::Deleted => {
            if let Some(m) = baseline_mode {
                patch.push_str(&format!("deleted file mode 100{m:03o}\n"));
            }
        }
        WorkspaceFileChangeKind::Modified => {
            if let (Some(old_m), Some(new_m)) = (baseline_mode, guest_mode)
                && old_m != new_m
            {
                patch.push_str(&format!(
                    "old mode 100{old_m:03o}\nnew mode 100{new_m:03o}\n"
                ));
            }
        }
    }

    if old_bytes != new_bytes {
        let diff = TextDiff::from_lines(old_text, new_text);
        let mut udiff = diff.unified_diff();
        let (old_header, new_header) = match kind {
            WorkspaceFileChangeKind::Added => ("/dev/null".to_owned(), format!("b/{path}")),
            WorkspaceFileChangeKind::Deleted => (format!("a/{path}"), "/dev/null".to_owned()),
            WorkspaceFileChangeKind::Modified => (format!("a/{path}"), format!("b/{path}")),
        };
        udiff.header(&old_header, &new_header);
        patch.push_str(&udiff.to_string());
    }

    (false, Some(patch))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sanitize_file_mode(raw_mode: u32) -> u32 {
    if raw_mode & 0o111 != 0 { 0o755 } else { 0o644 }
}

fn extract_unix_mode(meta: &cap_std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        sanitize_file_mode(meta.mode())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sealed_pack_excludes_secrets_gitignore_spookboxignore_and_raw_git_while_keeping_env_example()
    {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();

        assert!(fs::create_dir_all(root.join("src")).is_ok());
        assert!(fs::create_dir_all(root.join(".git")).is_ok());
        assert!(fs::create_dir_all(root.join("private")).is_ok());
        assert!(fs::create_dir_all(root.join(".ssh")).is_ok());

        assert!(fs::write(root.join("src/main.rs"), "fn main() {}\n").is_ok());
        assert!(fs::write(root.join(".env.example"), "API_KEY=replace-me\n").is_ok());
        assert!(fs::write(root.join(".env"), "API_KEY=real-secret\n").is_ok());
        assert!(fs::write(root.join(".env.local"), "TOKEN=local-secret\n").is_ok());
        assert!(fs::write(root.join("server.key"), "PRIVATE KEY").is_ok());
        assert!(fs::write(root.join("cluster.kubeconfig"), "kube-secret").is_ok());
        assert!(fs::write(root.join(".ssh/id_ed25519"), "ssh-priv").is_ok());
        assert!(fs::write(root.join("private/notes.md"), "classified").is_ok());
        assert!(fs::write(root.join(".git/config"), "[remote]\nurl=https://u:p@host").is_ok());
        assert!(fs::write(root.join(".gitignore"), "ignored.txt\n").is_ok());
        assert!(fs::write(root.join("ignored.txt"), "skip me").is_ok());
        assert!(fs::write(root.join(".spookboxignore"), "scratch.log\n").is_ok());
        assert!(fs::write(root.join("scratch.log"), "skip me too").is_ok());

        let packed = match pack_sealed_workspace(root, &WorkspaceLimits::default()) {
            Ok(p) => p,
            Err(err) => panic!("pack failed: {err}"),
        };

        assert!(packed.manifest.entries.contains_key("src/main.rs"));
        assert!(packed.manifest.entries.contains_key(".env.example"));
        assert!(!packed.manifest.entries.contains_key(".env"));
        assert!(!packed.manifest.entries.contains_key(".env.local"));
        assert!(!packed.manifest.entries.contains_key("server.key"));
        assert!(!packed.manifest.entries.contains_key("cluster.kubeconfig"));
        assert!(!packed.manifest.entries.contains_key(".ssh/id_ed25519"));
        assert!(!packed.manifest.entries.contains_key("private/notes.md"));
        assert!(!packed.manifest.entries.contains_key(".git/config"));
        assert!(!packed.manifest.entries.contains_key("ignored.txt"));
        assert!(!packed.manifest.entries.contains_key("scratch.log"));

        let unpacked = match unpack_sealed_archive(&packed.archive_zst, &WorkspaceLimits::default())
        {
            Ok(u) => u,
            Err(err) => panic!("unpack failed: {err}"),
        };
        assert_eq!(unpacked.len(), packed.manifest.entries.len());
    }

    #[test]
    fn apply_fails_closed_on_host_conflict_and_supports_patch_and_force() {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();
        assert!(fs::write(root.join("app.txt"), "line 1\nline 2\n").is_ok());

        let packed = match pack_sealed_workspace(root, &WorkspaceLimits::default()) {
            Ok(p) => p,
            Err(err) => panic!("pack failed: {err}"),
        };

        // Guest edits app.txt and adds new.txt.
        let mut guest_files =
            match unpack_sealed_archive(&packed.archive_zst, &WorkspaceLimits::default()) {
                Ok(f) => f,
                Err(err) => panic!("unpack failed: {err}"),
            };
        guest_files.insert(
            "app.txt".to_owned(),
            UnpackedFile::from_bytes(b"line 1\nline 2 from guest\n".to_vec(), 0o644),
        );
        guest_files.insert(
            "new.txt".to_owned(),
            UnpackedFile::from_bytes(b"added by agent\n".to_vec(), 0o644),
        );

        // Simulate conflicting host edit on app.txt before apply.
        assert!(fs::write(root.join("app.txt"), "line 1\nline 2 from host\n").is_ok());

        // Safe mode MUST fail closed and touch ZERO files (not even non-conflicting new.txt).
        let safe_res = match apply_workspace_changes(
            root,
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
            WorkspaceApplyMode::Safe,
        ) {
            Ok(r) => r,
            Err(err) => panic!("safe apply should report conflict cleanly: {err}"),
        };
        assert!(!safe_res.applied);
        assert_eq!(safe_res.conflicts, vec!["app.txt".to_owned()]);
        assert!(!root.join("new.txt").exists());
        assert!(
            safe_res
                .exported_patch
                .as_deref()
                .is_some_and(|p| p.contains("+line 2 from guest"))
        );

        // PatchOnly mode exports patch and touches zero files.
        let patch_res = match apply_workspace_changes(
            root,
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
            WorkspaceApplyMode::PatchOnly,
        ) {
            Ok(r) => r,
            Err(err) => panic!("patch apply failed: {err}"),
        };
        assert!(!patch_res.applied);
        assert!(!root.join("new.txt").exists());
        assert!(patch_res.exported_patch.is_some());

        // Force mode applies cleanly.
        let force_res = match apply_workspace_changes(
            root,
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
            WorkspaceApplyMode::Force,
        ) {
            Ok(r) => r,
            Err(err) => panic!("force apply failed: {err}"),
        };
        assert!(force_res.applied);
        assert_eq!(
            fs::read_to_string(root.join("app.txt")).ok().as_deref(),
            Some("line 1\nline 2 from guest\n")
        );
        assert_eq!(
            fs::read_to_string(root.join("new.txt")).ok().as_deref(),
            Some("added by agent\n")
        );
    }

    #[test]
    fn rejects_path_traversal_denied_secrets_and_symlinks_on_unpack_and_apply() {
        let filter = match SecretPathFilter::default_policy() {
            Ok(f) => f,
            Err(err) => panic!("filter init failed: {err}"),
        };
        assert!(validate_workspace_rel_path("../escape.txt", &filter).is_err());
        assert!(validate_workspace_rel_path("/etc/passwd", &filter).is_err());
        assert!(validate_workspace_rel_path(".env", &filter).is_err());
        assert!(validate_workspace_rel_path(".git/hooks/post-checkout", &filter).is_err());
        assert!(validate_workspace_rel_path("a\\b.txt", &filter).is_err());

        // Craft malicious tar.zst containing a symlink entry and ensure unpack rejects it.
        let mut zst_buf = Vec::new();
        {
            let enc = match zstd::stream::Encoder::new(&mut zst_buf, 1) {
                Ok(e) => e,
                Err(err) => panic!("zstd init failed: {err}"),
            };
            let mut tar = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            assert!(
                tar.append_link(&mut header, "evil_link", "/etc/passwd")
                    .is_ok()
            );
            let enc = match tar.into_inner() {
                Ok(e) => e,
                Err(err) => panic!("tar finish failed: {err}"),
            };
            assert!(enc.finish().is_ok());
        }
        assert!(matches!(
            unpack_sealed_archive(&zst_buf, &WorkspaceLimits::default()),
            Err(CoreError::WorkspaceSecurity(_))
        ));

        // Ensure host symlink target is rejected during apply (TOCTOU / symlink escape guard).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let host_dir = match TempDir::new() {
                Ok(d) => d,
                Err(err) => panic!("tempdir failed: {err}"),
            };
            let outside_dir = match TempDir::new() {
                Ok(d) => d,
                Err(err) => panic!("tempdir failed: {err}"),
            };
            let victim = outside_dir.path().join("victim.txt");
            assert!(fs::write(&victim, "untouched").is_ok());
            assert!(symlink(&victim, host_dir.path().join("link.txt")).is_ok());

            let manifest = WorkspaceManifest::from_entries(BTreeMap::new());
            let mut guest = BTreeMap::new();
            guest.insert(
                "link.txt".to_owned(),
                UnpackedFile::from_bytes(b"pwned".to_vec(), 0o644),
            );
            let res = apply_workspace_changes(
                host_dir.path(),
                &manifest,
                &BTreeMap::new(),
                &guest,
                WorkspaceApplyMode::Force,
            );
            assert!(matches!(res, Err(CoreError::WorkspaceSecurity(_))));
            assert_eq!(
                fs::read_to_string(&victim).ok().as_deref(),
                Some("untouched")
            );
        }
    }

    #[test]
    fn mode_only_changes_are_diffed_and_applied_and_deleted_patches_use_dev_null() {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();
        assert!(fs::write(root.join("run.sh"), "#!/bin/sh\necho hi\n").is_ok());
        assert!(fs::write(root.join("remove_me.txt"), "bye\n").is_ok());

        let packed = match pack_sealed_workspace(root, &WorkspaceLimits::default()) {
            Ok(p) => p,
            Err(err) => panic!("pack failed: {err}"),
        };

        let mut guest_files =
            match unpack_sealed_archive(&packed.archive_zst, &WorkspaceLimits::default()) {
                Ok(f) => f,
                Err(err) => panic!("unpack failed: {err}"),
            };

        // Guest marks run.sh executable (content unchanged), deletes remove_me.txt, and adds fresh.txt.
        if let Some(script) = guest_files.get_mut("run.sh") {
            script.mode = 0o755;
        }
        guest_files.remove("remove_me.txt");
        guest_files.insert(
            "fresh.txt".to_owned(),
            UnpackedFile::from_bytes(b"hello\n".to_vec(), 0o644),
        );

        let diff = diff_workspace(
            "sess-mode",
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
        );
        assert_eq!(diff.entries.len(), 3);
        let script_entry = diff.entries.iter().find(|e| e.path == "run.sh");
        assert!(script_entry.is_some_and(|e| {
            e.kind == WorkspaceFileChangeKind::Modified
                && e.baseline_mode == Some(0o644)
                && e.guest_mode == Some(0o755)
        }));
        assert!(diff.patch.contains("old mode 100644\nnew mode 100755\n"));
        assert!(diff.patch.contains("--- a/remove_me.txt\n+++ /dev/null\n"));
        assert!(diff.patch.contains("--- /dev/null\n+++ b/fresh.txt\n"));

        // Safe apply transfers the executable bit and removes the deleted file.
        let apply_res = match apply_workspace_changes(
            root,
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
            WorkspaceApplyMode::Safe,
        ) {
            Ok(r) => r,
            Err(err) => panic!("apply failed: {err}"),
        };
        assert!(apply_res.applied);
        assert!(!root.join("remove_me.txt").exists());
        assert!(root.join("fresh.txt").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = match fs::metadata(root.join("run.sh")) {
                Ok(m) => m,
                Err(err) => panic!("stat failed: {err}"),
            };
            assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_in_root_directory_symlink_during_nofollow_open_and_apply() {
        use std::os::unix::fs::symlink;

        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();
        assert!(fs::create_dir_all(root.join("private")).is_ok());
        assert!(fs::write(root.join("private/config.json"), "secret-value").is_ok());
        // In-root symlink `src -> private` simulating a TOCTOU directory swap.
        assert!(symlink("private", root.join("src")).is_ok());

        let root_dir = match Dir::open_ambient_dir(root, cap_std::ambient_authority()) {
            Ok(d) => d,
            Err(err) => panic!("open dir failed: {err}"),
        };
        assert!(matches!(
            open_file_nofollow(&root_dir, "src/config.json"),
            Err(CoreError::WorkspaceSecurity(_))
        ));

        let manifest = WorkspaceManifest::from_entries(BTreeMap::new());
        let mut guest = BTreeMap::new();
        guest.insert(
            "src/config.json".to_owned(),
            UnpackedFile::from_bytes(b"overwrite".to_vec(), 0o644),
        );
        assert!(matches!(
            apply_workspace_changes(
                root,
                &manifest,
                &BTreeMap::new(),
                &guest,
                WorkspaceApplyMode::Force,
            ),
            Err(CoreError::WorkspaceSecurity(_))
        ));
        assert_eq!(
            fs::read_to_string(root.join("private/config.json"))
                .ok()
                .as_deref(),
            Some("secret-value")
        );
    }

    #[test]
    fn applies_file_to_directory_and_directory_to_file_replacements_safely() {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();
        assert!(fs::write(root.join("foo"), "old file\n").is_ok());
        assert!(fs::create_dir_all(root.join("bar/empty_sub")).is_ok());
        assert!(fs::write(root.join("bar/child.txt"), "old child\n").is_ok());

        let packed = match pack_sealed_workspace(root, &WorkspaceLimits::default()) {
            Ok(p) => p,
            Err(err) => panic!("pack failed: {err}"),
        };

        // Guest replaces file `foo` with `foo/nested.txt` AND replaces `bar/` (with nested empty subdir) with regular file `bar`.
        let mut guest_files = BTreeMap::new();
        guest_files.insert(
            "foo/nested.txt".to_owned(),
            UnpackedFile::from_bytes(b"new nested\n".to_vec(), 0o644),
        );
        guest_files.insert(
            "bar".to_owned(),
            UnpackedFile::from_bytes(b"now a file\n".to_vec(), 0o644),
        );

        let res = match apply_workspace_changes(
            root,
            &packed.manifest,
            &packed.baseline_contents,
            &guest_files,
            WorkspaceApplyMode::Safe,
        ) {
            Ok(r) => r,
            Err(err) => panic!("structural file<->dir apply failed: {err}"),
        };
        assert!(res.applied);
        assert_eq!(
            fs::read_to_string(root.join("foo/nested.txt"))
                .ok()
                .as_deref(),
            Some("new nested\n")
        );
        assert_eq!(
            fs::read_to_string(root.join("bar")).ok().as_deref(),
            Some("now a file\n")
        );

        // Verify untracked host file inside a directory being replaced with a file fails closed in Safe mode,
        // and an untracked regular file blocking a new directory descendant also reports a conflict cleanly in Safe mode.
        let dir2 = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root2 = dir2.path();
        assert!(fs::create_dir_all(root2.join("pkg")).is_ok());
        assert!(fs::write(root2.join("pkg/a.txt"), "tracked\n").is_ok());
        let packed2 = match pack_sealed_workspace(root2, &WorkspaceLimits::default()) {
            Ok(p) => p,
            Err(err) => panic!("pack2 failed: {err}"),
        };
        // Host adds an untracked file inside `pkg` AND an untracked regular file `blocker` after baseline.
        assert!(fs::write(root2.join("pkg/untracked.txt"), "keep me\n").is_ok());
        assert!(fs::write(root2.join("blocker"), "host file\n").is_ok());

        let mut guest2 = BTreeMap::new();
        guest2.insert(
            "pkg".to_owned(),
            UnpackedFile::from_bytes(b"file replacing dir\n".to_vec(), 0o644),
        );
        guest2.insert(
            "blocker/child.txt".to_owned(),
            UnpackedFile::from_bytes(b"child under blocker\n".to_vec(), 0o644),
        );
        let res2 = match apply_workspace_changes(
            root2,
            &packed2.manifest,
            &packed2.baseline_contents,
            &guest2,
            WorkspaceApplyMode::Safe,
        ) {
            Ok(r) => r,
            Err(err) => panic!("safe apply should report conflicts cleanly: {err}"),
        };
        assert!(!res2.applied);
        assert_eq!(
            res2.conflicts,
            vec!["blocker/child.txt".to_owned(), "pkg".to_owned()]
        );
        assert_eq!(
            fs::read_to_string(root2.join("pkg/untracked.txt"))
                .ok()
                .as_deref(),
            Some("keep me\n")
        );
        assert_eq!(
            fs::read_to_string(root2.join("blocker")).ok().as_deref(),
            Some("host file\n")
        );

        // Force mode resolves both structural conflicts cleanly.
        let res_force = match apply_workspace_changes(
            root2,
            &packed2.manifest,
            &packed2.baseline_contents,
            &guest2,
            WorkspaceApplyMode::Force,
        ) {
            Ok(r) => r,
            Err(err) => panic!("force apply should resolve structural conflicts: {err}"),
        };
        assert!(res_force.applied);
        assert_eq!(
            fs::read_to_string(root2.join("pkg")).ok().as_deref(),
            Some("file replacing dir\n")
        );
        assert_eq!(
            fs::read_to_string(root2.join("blocker/child.txt"))
                .ok()
                .as_deref(),
            Some("child under blocker\n")
        );
    }

    #[test]
    fn rejects_concurrent_host_changes_at_mutation_boundary_in_safe_mode() {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let root = dir.path();
        assert!(fs::write(root.join("app.rs"), "concurrent host edit\n").is_ok());
        assert!(fs::write(root.join("added.rs"), "concurrent host create\n").is_ok());
        assert!(fs::write(root.join("drop.rs"), "concurrent edit before delete\n").is_ok());
        assert!(fs::create_dir_all(root.join("became_dir")).is_ok());

        let root_dir = match Dir::open_ambient_dir(root, cap_std::ambient_authority()) {
            Ok(d) => d,
            Err(err) => panic!("open dir failed: {err}"),
        };
        let stale_sha = sha256_hex(b"baseline content\n");
        let guest_added_sha = sha256_hex(b"guest added\n");

        // 1. Concurrent content change before Modified atomic write fails closed with WorkspaceConflict.
        let mod_err = write_confined_atomic(
            &root_dir,
            "app.rs",
            b"guest version\n",
            0o644,
            false,
            ExpectedHostState::MatchesBaseline {
                sha256: Some(stale_sha.as_str()),
                mode: Some(0o644),
            },
        );
        assert!(matches!(
            mod_err,
            Err(CoreError::WorkspaceConflict { ref conflicts }) if conflicts == &vec!["app.rs".to_owned()]
        ));
        assert_eq!(
            fs::read_to_string(root.join("app.rs")).ok().as_deref(),
            Some("concurrent host edit\n")
        );

        // 2. Concurrent file creation before Added atomic write fails closed with WorkspaceConflict.
        let add_err = write_confined_atomic(
            &root_dir,
            "added.rs",
            b"guest added\n",
            0o644,
            false,
            ExpectedHostState::MissingOrMatches {
                sha256: Some(guest_added_sha.as_str()),
                mode: Some(0o644),
            },
        );
        assert!(matches!(
            add_err,
            Err(CoreError::WorkspaceConflict { ref conflicts }) if conflicts == &vec!["added.rs".to_owned()]
        ));
        assert_eq!(
            fs::read_to_string(root.join("added.rs")).ok().as_deref(),
            Some("concurrent host create\n")
        );

        // 3. Concurrent edit before Deleted removal fails closed without deleting the host file.
        let del_err = remove_file_nofollow(
            &root_dir,
            "drop.rs",
            ExpectedHostState::MatchesBaseline {
                sha256: Some(stale_sha.as_str()),
                mode: Some(0o644),
            },
        );
        assert!(matches!(
            del_err,
            Err(CoreError::WorkspaceConflict { ref conflicts }) if conflicts == &vec!["drop.rs".to_owned()]
        ));
        assert_eq!(
            fs::read_to_string(root.join("drop.rs")).ok().as_deref(),
            Some("concurrent edit before delete\n")
        );

        // 4. Concurrent replacement of a file with a directory fails closed on Modified.
        let dir_err = write_confined_atomic(
            &root_dir,
            "became_dir",
            b"guest edit\n",
            0o644,
            false,
            ExpectedHostState::MatchesBaseline {
                sha256: Some(stale_sha.as_str()),
                mode: Some(0o644),
            },
        );
        assert!(matches!(
            dir_err,
            Err(CoreError::WorkspaceConflict { ref conflicts }) if conflicts == &vec!["became_dir".to_owned()]
        ));
        assert!(root.join("became_dir").is_dir());

        // 5. Concurrent mode-only drift on Unix fails closed before overwrite.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script_bytes = b"#!/bin/sh\necho hi\n";
            let script_sha = sha256_hex(script_bytes);
            assert!(fs::write(root.join("script.sh"), script_bytes).is_ok());
            assert!(
                fs::set_permissions(root.join("script.sh"), fs::Permissions::from_mode(0o755))
                    .is_ok()
            );
            let mode_err = write_confined_atomic(
                &root_dir,
                "script.sh",
                b"#!/bin/sh\necho guest\n",
                0o644,
                false,
                ExpectedHostState::MatchesBaseline {
                    sha256: Some(script_sha.as_str()),
                    mode: Some(0o644),
                },
            );
            assert!(matches!(
                mode_err,
                Err(CoreError::WorkspaceConflict { ref conflicts }) if conflicts == &vec!["script.sh".to_owned()]
            ));
            assert_eq!(
                fs::read_to_string(root.join("script.sh")).ok().as_deref(),
                Some("#!/bin/sh\necho hi\n")
            );
        }

        // Verify no leftover temporary files remain after rejected writes.
        let leftovers: Vec<String> = fs::read_dir(root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with(".spookbox-apply-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // 6. Force mode (ExpectedHostState::Any) still overwrites regular files cleanly.
        assert!(
            write_confined_atomic(
                &root_dir,
                "app.rs",
                b"forced version\n",
                0o644,
                true,
                ExpectedHostState::Any,
            )
            .is_ok()
        );
        assert_eq!(
            fs::read_to_string(root.join("app.rs")).ok().as_deref(),
            Some("forced version\n")
        );
    }
}
