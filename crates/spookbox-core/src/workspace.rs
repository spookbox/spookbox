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
            // Re-verify via cap-std (O_NOFOLLOW / RESOLVE_BENEATH) to close TOCTOU symlink swaps.
            let meta = root_dir.symlink_metadata(rel)?;
            if meta.is_symlink() || !meta.is_file() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "symlink or non-regular file encountered during pack: {rel}"
                )));
            }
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

            let file = root_dir.open(rel)?;
            let mut data = Vec::with_capacity(usize::try_from(file_size).unwrap_or(0));
            file.take(limits.max_file_bytes.saturating_add(1))
                .read_to_end(&mut data)?;
            let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if actual_len > limits.max_file_bytes {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "file '{rel}' grew past max file limit during read"
                )));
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

    // Phase 1: Inspect every changed target path on host (confined, no symlink following).
    let mut conflicts = Vec::new();
    for entry in &diff.entries {
        ensure_no_symlink_components(&root_dir, &entry.path)?;

        let current_host = read_confined_state(&root_dir, &entry.path)?;
        let has_conflict = match entry.kind {
            WorkspaceFileChangeKind::Added => match current_host {
                None => false,
                Some((ref host_sha, host_mode)) => {
                    entry.guest_sha256.as_deref() != Some(host_sha.as_str())
                        || entry.guest_mode != Some(host_mode)
                }
            },
            WorkspaceFileChangeKind::Modified | WorkspaceFileChangeKind::Deleted => {
                match (&entry.baseline_sha256, entry.baseline_mode, &current_host) {
                    (Some(base_sha), Some(base_mode), Some((host_sha, host_mode))) => {
                        base_sha != host_sha || base_mode != *host_mode
                    }
                    (Some(base_sha), None, Some((host_sha, _))) => base_sha != host_sha,
                    _ => true,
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

    // Phase 2: Apply all validated changes atomically within the confined root handle.
    let mut applied_paths = Vec::with_capacity(diff.entries.len());
    for entry in &diff.entries {
        match entry.kind {
            WorkspaceFileChangeKind::Added | WorkspaceFileChangeKind::Modified => {
                let Some(guest) = guest_files.get(&entry.path) else {
                    continue;
                };
                write_confined_atomic(&root_dir, &entry.path, &guest.bytes, guest.mode)?;
                applied_paths.push(entry.path.clone());
            }
            WorkspaceFileChangeKind::Deleted => match root_dir.remove_file(&entry.path) {
                Ok(()) => applied_paths.push(entry.path.clone()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(CoreError::Io(err)),
            },
        }
    }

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

fn ensure_no_symlink_components(root_dir: &Dir, rel_path: &str) -> Result<(), CoreError> {
    let mut prefix = String::new();
    for segment in rel_path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        match root_dir.symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.is_symlink() {
                    return Err(CoreError::WorkspaceSecurity(format!(
                        "refusing to traverse or overwrite symlink path: {prefix}"
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "confined metadata check failed for '{prefix}': {err}"
                )));
            }
        }
    }
    Ok(())
}

fn read_confined_state(root_dir: &Dir, rel_path: &str) -> Result<Option<(String, u32)>, CoreError> {
    let host_mode = match root_dir.symlink_metadata(rel_path) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "symlink target rejected during apply: {rel_path}"
                )));
            }
            if !meta.is_file() {
                return Err(CoreError::WorkspaceSecurity(format!(
                    "non-regular file target rejected during apply: {rel_path}"
                )));
            }
            extract_unix_mode(&meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CoreError::Io(err)),
    };

    let mut file = root_dir.open(rel_path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(Some((sha256_hex(&data), host_mode)))
}

fn write_confined_atomic(
    root_dir: &Dir,
    rel_path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), CoreError> {
    let parent_dir = match rel_path.rsplit_once('/') {
        Some((parent, _)) => {
            root_dir.create_dir_all(parent)?;
            ensure_no_symlink_components(root_dir, parent)?;
            parent
        }
        None => "",
    };

    let tmp_name = format!(".spookbox-apply-{}.tmp", Uuid::new_v4().simple());
    let tmp_rel = if parent_dir.is_empty() {
        tmp_name
    } else {
        format!("{parent_dir}/{tmp_name}")
    };

    let sanitized_mode = sanitize_file_mode(mode);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(sanitized_mode);
    }

    let mut file = root_dir.open_with(&tmp_rel, &opts)?;
    #[cfg(unix)]
    {
        use cap_std::fs::{Permissions, PermissionsExt};
        if let Err(err) = file.set_permissions(Permissions::from_mode(sanitized_mode)) {
            drop(file);
            let _ = root_dir.remove_file(&tmp_rel);
            return Err(CoreError::Io(err));
        }
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = root_dir.remove_file(&tmp_rel);
        return Err(CoreError::Io(err));
    }
    drop(file);

    // Re-check final target has not been swapped to a symlink before atomic rename.
    ensure_no_symlink_components(root_dir, rel_path)?;
    if let Err(err) = root_dir.rename(&tmp_rel, root_dir, rel_path) {
        let _ = root_dir.remove_file(&tmp_rel);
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
}
