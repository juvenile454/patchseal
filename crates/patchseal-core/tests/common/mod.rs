#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Shared deterministic test fixtures, workspace helpers, and tar archive builders
//! for `patchseal-core` integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use patchseal_core::{
    BaseEntryKind, BaseFile, BaseMeta, BaseSnapshot, BaselineManifest, ChangeSet, ContentSource,
    DeltaOp, DirDeltaOptions, DirEntryMeta, DirTarget, GateError, HostFsSnapshot, Limits, Policy,
    RawPath, RelPath, Report, SafeDir, SyncMode, TransferScope, evaluate, from_directory_delta,
    sha256_bytes,
};
use tempfile::TempDir;

/// Paired temporary host and sandbox workspace directories with helper writers.
pub struct WorkspacePair {
    /// Underlying temporary root holding both `host/` and `sandbox/`.
    pub root: TempDir,
    /// Host workspace directory path.
    pub host: PathBuf,
    /// Sandbox workspace directory path.
    pub sandbox: PathBuf,
}

impl WorkspacePair {
    /// Creates a fresh empty host + sandbox workspace pair on the same filesystem.
    pub fn new() -> Self {
        let root = TempDir::new().expect("create temp workspace pair");
        let host = root.path().join("host");
        let sandbox = root.path().join("sandbox");
        fs::create_dir_all(&host).expect("create host dir");
        fs::create_dir_all(&sandbox).expect("create sandbox dir");
        Self {
            root,
            host,
            sandbox,
        }
    }

    /// Writes a file with the given POSIX mode into `host/`.
    pub fn write_host_file(&self, rel: &str, bytes: &[u8], mode: u32) {
        write_file_with_mode(&self.host.join(rel), bytes, mode);
    }

    /// Writes a file with the given POSIX mode into `sandbox/`.
    pub fn write_sandbox_file(&self, rel: &str, bytes: &[u8], mode: u32) {
        write_file_with_mode(&self.sandbox.join(rel), bytes, mode);
    }

    /// Writes an identical file into BOTH `host/` and `sandbox/` (simulating a synced start).
    pub fn write_both(&self, rel: &str, bytes: &[u8], mode: u32) {
        self.write_host_file(rel, bytes, mode);
        self.write_sandbox_file(rel, bytes, mode);
    }

    /// Creates a symlink in `host/`.
    pub fn symlink_host(&self, rel: &str, target: &str) {
        let p = self.host.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        symlink(target, &p).expect("create host symlink");
    }

    /// Creates a symlink in `sandbox/`.
    pub fn symlink_sandbox(&self, rel: &str, target: &str) {
        let p = self.sandbox.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        symlink(target, &p).expect("create sandbox symlink");
    }

    /// Captures a complete pre-session [`BaselineManifest`] from `host/`.
    pub fn capture_baseline(&self, scope: TransferScope, limits: &Limits) -> BaselineManifest {
        let safe = SafeDir::open_root(&self.host).expect("open host SafeDir");
        BaselineManifest::capture(&safe, scope, limits).expect("capture baseline")
    }

    /// Opens a [`HostFsSnapshot`] over `host/`.
    pub fn host_snapshot(&self, limits: Limits) -> HostFsSnapshot {
        HostFsSnapshot::open(&self.host, limits).expect("open HostFsSnapshot")
    }

    /// Runs `from_directory_delta` + `evaluate` with the given baseline, options, and policy.
    pub fn eval_dir_delta(
        &self,
        baseline: Option<&BaselineManifest>,
        opts: &DirDeltaOptions,
        policy: &Policy,
    ) -> Result<Report, GateError> {
        let snap = self.host_snapshot(policy.limits.clone());
        let cs = from_directory_delta(&self.sandbox, &snap, baseline, opts, &policy.limits)?;
        Ok(evaluate(&cs, &snap, policy))
    }
}

/// Writes `bytes` to `path`, creating parent directories and setting exact POSIX permission bits.
pub fn write_file_with_mode(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write fixture file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set fixture file mode");
}

/// Copies a regular directory tree from `src` to `dst` (preserving regular file modes).
pub fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_tree(&entry.path(), &dst_path);
        } else if ty.is_file() {
            let meta = fs::metadata(entry.path()).expect("metadata");
            fs::copy(entry.path(), &dst_path).expect("copy file");
            fs::set_permissions(&dst_path, meta.permissions()).expect("copy perms");
        }
    }
}

/// Deterministic POSIX/GNU tar archive builder supporting valid and adversarial wire payloads.
#[derive(Debug, Default)]
pub struct TarBuilder {
    buf: Vec<u8>,
}

impl TarBuilder {
    /// Creates an empty builder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends a raw 512-byte header with computed unsigned checksum and optional payload + padding.
    pub fn push_raw_member(
        &mut self,
        name: &[u8],
        mode: u32,
        typeflag: u8,
        linkname: &[u8],
        magic_version: &[u8; 8],
        data: &[u8],
    ) -> &mut Self {
        let mut hdr = [0u8; 512];
        let nlen = name.len().min(100);
        hdr[..nlen].copy_from_slice(&name[..nlen]);
        write_octal(&mut hdr[100..108], u64::from(mode));
        write_octal(&mut hdr[108..116], 1000);
        write_octal(&mut hdr[116..124], 1000);
        write_octal(&mut hdr[124..136], data.len() as u64);
        write_octal(&mut hdr[136..148], 1_700_000_000);
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let llen = linkname.len().min(100);
        hdr[157..157 + llen].copy_from_slice(&linkname[..llen]);
        hdr[257..265].copy_from_slice(magic_version);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        write_octal(&mut hdr[148..155], u64::from(sum));
        hdr[155] = b' ';
        self.buf.extend_from_slice(&hdr);
        self.buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
        self
    }

    /// Appends a POSIX `ustar\x0000` regular file entry.
    pub fn add_file(&mut self, name: &str, mode: u32, data: &[u8]) -> &mut Self {
        self.push_raw_member(name.as_bytes(), mode, b'0', b"", b"ustar\x0000", data)
    }

    /// Appends a POSIX `ustar\x0000` directory entry.
    pub fn add_dir(&mut self, name: &str, mode: u32) -> &mut Self {
        self.push_raw_member(name.as_bytes(), mode, b'5', b"", b"ustar\x0000", b"")
    }

    /// Appends a POSIX `ustar\x0000` symbolic link entry.
    pub fn add_symlink(&mut self, name: &str, target: &str) -> &mut Self {
        self.push_raw_member(
            name.as_bytes(),
            0o777,
            b'2',
            target.as_bytes(),
            b"ustar\x0000",
            b"",
        )
    }

    /// Appends a local PAX extended header (`'x'`) with raw record payload.
    pub fn add_pax_raw(&mut self, pax_payload: &[u8]) -> &mut Self {
        self.push_raw_member(
            b"PaxHeader/entry",
            0o644,
            b'x',
            b"",
            b"ustar\x0000",
            pax_payload,
        )
    }

    /// Appends a GNU LongName (`'L'`) header.
    pub fn add_gnu_longname(&mut self, name_with_nul: &[u8]) -> &mut Self {
        self.push_raw_member(
            b"././@LongLink",
            0o644,
            b'L',
            b"",
            b"ustar  \0",
            name_with_nul,
        )
    }

    /// Appends the standard two 512-byte zero EOF blocks and returns the complete tar bytes.
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.resize(self.buf.len() + 1024, 0);
        self.buf
    }

    /// Returns raw buffer without EOF markers (for framing tests).
    pub fn into_raw(self) -> Vec<u8> {
        self.buf
    }
}

/// Encodes one PAX extended header record `<len> <key>=<val>\n`.
pub fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!(" {key}={val}\n");
    let mut len = body.len() + 1;
    loop {
        let s = format!("{len}{body}");
        if s.len() == len {
            return s.into_bytes();
        }
        len = s.len();
    }
}

fn write_octal(slot: &mut [u8], val: u64) {
    let width = slot.len() - 1;
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(width);
    slot[..width].copy_from_slice(&bytes[start..]);
    slot[width] = 0;
}

/// Returns the set of all rule IDs across all operations and report findings.
pub fn collect_rule_ids(report: &Report) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for f in &report.findings {
        ids.insert(f.rule_id.clone());
    }
    for op in &report.operations {
        for f in &op.findings {
            ids.insert(f.rule_id.clone());
        }
    }
    ids
}

/// Asserts that `report` contains at least one finding with `rule_id`.
pub fn assert_has_rule(report: &Report, rule_id: &str) {
    let ids = collect_rule_ids(report);
    assert!(
        ids.contains(rule_id),
        "expected rule '{rule_id}' in report (verdict={:?}), got rules: {ids:?}",
        report.verdict
    );
}

/// Helper to construct a manual `DeltaOp::UpsertFile` for a new file.
pub fn manual_upsert(path: &str, bytes: &[u8], mode: u32) -> DeltaOp {
    DeltaOp::UpsertFile {
        rel_path: RawPath::from(path),
        mode,
        content: ContentSource::InMemory(bytes.to_vec()),
        sha256: sha256_bytes(bytes),
        expected: patchseal_core::BaseExpectation::MustNotExist,
        inode: None,
    }
}

/// Evaluates a manual list of operations against an in-memory host snapshot.
pub fn eval_manual(ops: Vec<DeltaOp>, host: &MemoryBaseSnapshot, policy: &Policy) -> Report {
    let cs = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), ops);
    evaluate(&cs, host, policy)
}

/// In-memory [`BaseSnapshot`] supporting files, directories, and symlinks for fast tests.
#[derive(Debug, Default)]
pub struct MemoryBaseSnapshot {
    /// Stored files keyed by canonical relative path.
    pub files: BTreeMap<String, BaseFile>,
    /// Stored directories keyed by canonical relative path.
    pub dirs: BTreeSet<String>,
    /// Stored symlinks keyed by canonical relative path -> target bytes.
    pub symlinks: BTreeMap<String, Vec<u8>>,
}

impl MemoryBaseSnapshot {
    /// Inserts a regular file (and implicitly registers its ancestor directories).
    pub fn add_file(&mut self, path: &str, bytes: &[u8], mode: u32) {
        let mut prefix = String::new();
        let parts: Vec<&str> = path.split('/').collect();
        for comp in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(comp);
            self.dirs.insert(prefix.clone());
        }
        let sha256 = sha256_bytes(bytes);
        self.files.insert(
            path.to_owned(),
            BaseFile {
                meta: BaseMeta {
                    kind: BaseEntryKind::File,
                    mode: mode & 0o7777,
                    len: bytes.len() as u64,
                    dev: 1,
                    ino: (self.files.len() + 10) as u64,
                    nlink: 1,
                },
                bytes: bytes.to_vec(),
                sha256,
            },
        );
    }

    /// Inserts a symlink at `path` pointing to `target`.
    pub fn add_symlink(&mut self, path: &str, target: &[u8]) {
        self.symlinks.insert(path.to_owned(), target.to_vec());
    }

    fn check_symlink_ancestors(&self, rel_path: &RelPath) -> Result<(), GateError> {
        let mut cur = rel_path.parent();
        while let Some(p) = cur {
            if self.symlinks.contains_key(p.as_str()) {
                return Err(GateError::SymlinkTraversal(format!(
                    "symlink ancestor '{}'",
                    p.as_str()
                )));
            }
            cur = p.parent();
        }
        Ok(())
    }
}

impl BaseSnapshot for MemoryBaseSnapshot {
    fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
        self.check_symlink_ancestors(rel_path)?;
        if let Some(f) = self.files.get(rel_path.as_str()) {
            return Ok(Some(f.meta));
        }
        if let Some(t) = self.symlinks.get(rel_path.as_str()) {
            return Ok(Some(BaseMeta {
                kind: BaseEntryKind::Symlink,
                mode: 0o777,
                len: t.len() as u64,
                dev: 1,
                ino: 999,
                nlink: 1,
            }));
        }
        if self.dirs.contains(rel_path.as_str()) {
            return Ok(Some(BaseMeta {
                kind: BaseEntryKind::Dir,
                mode: 0o755,
                len: 0,
                dev: 1,
                ino: 500,
                nlink: 2,
            }));
        }
        Ok(None)
    }

    fn read_file_nofollow(
        &self,
        rel_path: &RelPath,
        _max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError> {
        self.check_symlink_ancestors(rel_path)?;
        if self.symlinks.contains_key(rel_path.as_str()) {
            return Err(GateError::SymlinkTraversal(format!(
                "target '{}' is a symlink",
                rel_path.as_str()
            )));
        }
        Ok(self.files.get(rel_path.as_str()).cloned())
    }

    fn read_link(&self, rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
        self.check_symlink_ancestors(rel_path)?;
        Ok(self.symlinks.get(rel_path.as_str()).cloned())
    }

    fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
        let prefix = match dir {
            DirTarget::Root => String::new(),
            DirTarget::Subdir(p) => {
                self.check_symlink_ancestors(p)?;
                if self.symlinks.contains_key(p.as_str()) {
                    return Err(GateError::SymlinkTraversal(format!(
                        "dir '{}' is a symlink",
                        p.as_str()
                    )));
                }
                format!("{}/", p.as_str())
            }
        };
        let mut entries: BTreeMap<Vec<u8>, BaseEntryKind> = BTreeMap::new();
        for k in self.files.keys() {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.as_bytes().to_vec(), BaseEntryKind::File);
            }
        }
        for k in &self.dirs {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.as_bytes().to_vec(), BaseEntryKind::Dir);
            }
        }
        for k in self.symlinks.keys() {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.as_bytes().to_vec(), BaseEntryKind::Symlink);
            }
        }
        Ok(entries
            .into_iter()
            .map(|(name, kind)| {
                let fold_name = std::str::from_utf8(&name)
                    .ok()
                    .map(patchseal_core::path::normalize::fold_component);
                DirEntryMeta {
                    name: RawPath(name),
                    fold_name,
                    kind,
                }
            })
            .collect())
    }
}
