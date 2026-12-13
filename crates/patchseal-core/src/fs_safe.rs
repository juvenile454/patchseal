//! Shared FD-relative safe filesystem primitives (`O_DIRECTORY | O_NOFOLLOW`, `openat2`,
//! pre/post `fstat` integrity checks, cooperative root directory locking).
//!
//! Every lookup is performed relative to an already-open directory file descriptor:
//!
//! - On Linux/Android, multi-component lookups use `openat2(RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` and fail closed with
//!   [`GateError::UnsupportedPlatformPrimitive`] if the kernel lacks `openat2` (`ENOSYS`).
//! - On other Unix platforms, traversal opens one component at a time with
//!   `O_DIRECTORY | O_NOFOLLOW` and verifies that every step stays on the root device.
//! - Leaf metadata is always obtained with `fstatat(AT_SYMLINK_NOFOLLOW)` before any `open`, so
//!   FIFOs, sockets, and device nodes are never opened (no hangs, no device side effects).
//! - Regular files are read with `O_NOFOLLOW | O_NONBLOCK`, bounded by a byte budget, and
//!   bracketed by pre/post `fstat` checks that detect concurrent modification (B23).
//!
//! Non-Unix platforms fail closed with [`GateError::UnsupportedPlatformPrimitive`].

use std::path::Path;

use crate::error::GateError;
#[cfg(unix)]
use crate::error::LimitKind;
#[cfg(unix)]
use crate::types::{BaseEntryKind, Limits, RawPath, sha256_bytes};
use crate::types::{BaseFile, BaseMeta, DirEntryMeta, DirTarget, RelPath, SpecialKind};

/// Owned file-descriptor-backed directory root with recorded `(st_dev, st_ino)` identity.
#[derive(Debug)]
pub struct SafeDir {
    dev: u64,
    ino: u64,
    #[cfg(unix)]
    file: std::fs::File,
}

/// Guard holding an exclusive cooperative advisory lock (`flock(LOCK_EX | LOCK_NB)`) on a target
/// workspace root directory until dropped.
///
/// The lock lives on a dedicated open file description; dropping the guard explicitly unlocks
/// via `flock(LOCK_UN)` before closing the descriptor so the lock releases immediately even if
/// a sibling thread briefly forks a subprocess before `O_CLOEXEC` runs.
#[derive(Debug)]
pub struct FileLockGuard {
    #[cfg(unix)]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}

/// Opens a single trusted host file path without following a final symlink and without blocking
/// on FIFOs or opening controlling terminals (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`).
///
/// Performs a pre-`lstat` regular-file check and a post-open `fstat` regular-file + `(dev, ino)`
/// verification so a swapped FIFO/symlink can never block or escape.
pub fn open_regular_file_nofollow(path: &Path) -> Result<std::fs::File, GateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let shown = path.display();
        let pre = rustix::fs::statat(rustix::fs::CWD, path, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|err| GateError::io(format!("lstat '{shown}'"), std::io::Error::from(err)))?;
        let pre_info = sys::stat_info(&pre);
        match pre_info.kind {
            BaseEntryKind::File => {}
            BaseEntryKind::Symlink => {
                return Err(GateError::SymlinkTraversal(format!(
                    "path '{shown}' is a symlink"
                )));
            }
            BaseEntryKind::Dir => {
                return Err(GateError::io(
                    format!("open '{shown}'"),
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "path is a directory"),
                ));
            }
            BaseEntryKind::Special(kind) => {
                return Err(special_node_error(&shown.to_string(), kind));
            }
        }

        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOCTTY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|err| {
            if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::MLINK {
                GateError::SymlinkTraversal(format!("path '{shown}' is a symlink"))
            } else {
                GateError::io(format!("open '{shown}'"), std::io::Error::from(err))
            }
        })?;
        let file = std::fs::File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| GateError::io(format!("fstat '{shown}'"), e))?;
        if !meta.file_type().is_file() {
            return Err(GateError::SourceUnstable(format!(
                "path '{shown}' is not a regular file after open"
            )));
        }
        if meta.dev() != pre.st_dev as u64 || meta.ino() != pre.st_ino as u64 {
            return Err(GateError::SourceUnstable(format!(
                "path '{shown}' changed between lstat and open"
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(unsupported("non-blocking regular file open"))
    }
}

/// Reads a trusted host regular file safely without following a final symlink or blocking on
/// FIFOs, enforcing `max_bytes` before allocation and verifying `(dev, ino, len, mtime)` across
/// the read.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, GateError> {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;

        let shown = path.display();
        let file = open_regular_file_nofollow(path)?;
        let pre = file
            .metadata()
            .map_err(|e| GateError::io(format!("fstat '{shown}'"), e))?;
        let len = pre.len();
        Limits::check(LimitKind::ManifestBytes, len, max_bytes)?;
        let cap = usize::try_from(len).map_err(|_| GateError::LimitExceeded {
            kind: LimitKind::ManifestBytes,
            limit: max_bytes,
            observed: len,
        })?;
        let pre_id = (pre.dev(), pre.ino(), len, pre.mtime(), pre.mtime_nsec());
        let mut bytes = Vec::with_capacity(cap);
        (&file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| GateError::io(format!("reading '{shown}'"), e))?;
        Limits::check(LimitKind::ManifestBytes, bytes.len() as u64, max_bytes)?;
        let post = file
            .metadata()
            .map_err(|e| GateError::io(format!("post-fstat '{shown}'"), e))?;
        let post_id = (
            post.dev(),
            post.ino(),
            post.len(),
            post.mtime(),
            post.mtime_nsec(),
        );
        if post_id != pre_id || bytes.len() as u64 != len {
            return Err(GateError::SourceUnstable(format!(
                "file '{shown}' changed while reading"
            )));
        }
        Ok(bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, max_bytes);
        Err(unsupported("bounded regular file read"))
    }
}

/// Builds the fail-closed error returned when a special filesystem node (FIFO, socket, device)
/// is encountered where a regular file, directory, or symlink was required.
pub(crate) fn special_node_error(rel_path: &str, kind: SpecialKind) -> GateError {
    GateError::io(
        format!(
            "refusing to open special filesystem node '{}' ({})",
            crate::error::escape_raw_bytes(rel_path.as_bytes()),
            kind.as_str()
        ),
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "special filesystem node (FIFO, socket, or device) is not permitted",
        ),
    )
}

#[cfg(not(unix))]
fn unsupported(what: &str) -> GateError {
    GateError::UnsupportedPlatformPrimitive(format!(
        "Unix FD-relative {what} is required in patchseal v0.1"
    ))
}

impl SafeDir {
    /// Opens an existing directory root with `O_DIRECTORY | O_NOFOLLOW` and records `(st_dev, st_ino)`.
    ///
    /// A symlink as the final component of `path` is rejected with
    /// [`GateError::SymlinkTraversal`]. Fails closed with
    /// [`GateError::UnsupportedPlatformPrimitive`] on non-Unix platforms.
    pub fn open_root(path: &Path) -> Result<Self, GateError> {
        #[cfg(unix)]
        {
            let fd = rustix::fs::openat(rustix::fs::CWD, path, sys::dir_oflags(), sys::no_mode())
                .map_err(|err| {
                // Linux reports `ENOTDIR` (not `ELOOP`) for `O_DIRECTORY | O_NOFOLLOW` on a
                // symlink, so disambiguate with a no-follow `lstat`.
                let is_symlink = err == rustix::io::Errno::LOOP
                    || (err == rustix::io::Errno::NOTDIR
                        && rustix::fs::statat(
                            rustix::fs::CWD,
                            path,
                            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .is_ok_and(|st| sys::stat_info(&st).kind == BaseEntryKind::Symlink));
                if is_symlink {
                    GateError::SymlinkTraversal(format!(
                        "root path '{}' is a symlink",
                        path.display()
                    ))
                } else {
                    sys::io_err(format!("open root '{}'", path.display()), err)
                }
            })?;
            let st = sys::fstat_info(&fd, || format!("fstat root '{}'", path.display()))?;
            if st.kind != BaseEntryKind::Dir {
                return Err(GateError::io(
                    format!("root '{}' is not a directory", path.display()),
                    std::io::Error::from(std::io::ErrorKind::NotADirectory),
                ));
            }
            Ok(Self {
                dev: st.dev,
                ino: st.ino,
                file: std::fs::File::from(fd),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(unsupported("directory confinement"))
        }
    }

    /// Returns the recorded device identifier (`st_dev`).
    #[must_use]
    pub const fn dev(&self) -> u64 {
        self.dev
    }

    /// Returns the recorded inode identifier (`st_ino`).
    #[must_use]
    pub const fn ino(&self) -> u64 {
        self.ino
    }

    /// Borrows the underlying directory file descriptor on Unix.
    #[cfg(unix)]
    #[must_use]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.file)
    }

    /// Re-verifies via `fstat` that this directory FD still refers to the recorded `(dev, ino)`.
    ///
    /// Returns [`GateError::SourceUnstable`] if the identity changed.
    pub fn verify_identity(&self) -> Result<(), GateError> {
        #[cfg(unix)]
        {
            let st = sys::fstat_info(&self.file, || "fstat SafeDir identity".to_owned())?;
            if st.dev != self.dev || st.ino != self.ino {
                return Err(GateError::SourceUnstable(
                    "SafeDir identity (dev/ino) changed".to_owned(),
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(unsupported("identity verification"))
        }
    }

    /// Opens a validated subdirectory beneath `self` without following symlinks on any component.
    ///
    /// - `ENOENT` / `ENOTDIR` (missing component, or a component is not a directory) return
    ///   `Ok(None)`.
    /// - A symlink on any component, or a filesystem/mount boundary crossing, returns
    ///   [`GateError::SymlinkTraversal`].
    pub fn open_subdir_nofollow(&self, rel_path: &RelPath) -> Result<Option<Self>, GateError> {
        #[cfg(unix)]
        {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                match sys::openat2_confined(self.as_fd(), rel_path.as_str(), sys::dir_oflags()) {
                    Some(Ok(fd)) => Self::from_subdir_fd(fd, self.dev, rel_path).map(Some),
                    // `O_DIRECTORY` makes a symlink component report `ENOTDIR` instead of `ELOOP`:
                    // inspect components read-only to classify symlink vs plain non-directory,
                    // NEVER returning a weaker opened directory handle on this diagnostic path.
                    Some(Err(err)) if err == rustix::io::Errno::NOTDIR => {
                        self.classify_notdir_linux(rel_path)
                    }
                    Some(Err(err)) => sys::map_lookup_err(err, rel_path, "open subdirectory"),
                    None => Err(GateError::UnsupportedPlatformPrimitive(
                        "Linux openat2 syscall unavailable (ENOSYS)".to_owned(),
                    )),
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                self.open_subdir_componentwise(rel_path)
            }
        }
        #[cfg(not(unix))]
        {
            let _ = rel_path;
            Err(unsupported("directory traversal"))
        }
    }

    /// Performs symlink-safe `lstat` relative to `self`.
    ///
    /// Parent components are traversed without following symlinks; the final component is
    /// inspected with `fstatat(AT_SYMLINK_NOFOLLOW)` so a final symlink is reported as
    /// [`BaseEntryKind::Symlink`].
    pub fn lstat_rel(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
        #[cfg(unix)]
        {
            let Some(parent) = self.parent_of(rel_path)? else {
                return Ok(None);
            };
            Ok(
                sys::stat_leaf(parent.get().as_fd(), rel_path.file_name(), rel_path)?
                    .map(|st| st.to_base_meta()),
            )
        }
        #[cfg(not(unix))]
        {
            let _ = rel_path;
            Err(unsupported("lstat"))
        }
    }

    /// Reads a regular file safely with `O_NOFOLLOW | O_NONBLOCK`, bounded by `max_bytes`,
    /// with pre/post `fstat` checks against FIFO hangs and source TOCTOU (B23).
    ///
    /// - Missing entries return `Ok(None)`.
    /// - A final symlink returns [`GateError::SymlinkTraversal`].
    /// - Special nodes are rejected *before* any `open` call.
    /// - Files larger than `max_bytes` return [`GateError::LimitExceeded`] before allocation.
    /// - Concurrent modification during the read returns [`GateError::SourceUnstable`].
    pub fn read_file_verified(
        &self,
        rel_path: &RelPath,
        max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError> {
        #[cfg(unix)]
        {
            self.read_file_impl(rel_path, max_bytes, &mut || {})
        }
        #[cfg(not(unix))]
        {
            let _ = (rel_path, max_bytes);
            Err(unsupported("file reads"))
        }
    }

    /// Reads a symbolic link target relative to `self` without following intermediate symlinks.
    ///
    /// Returns `Ok(None)` if the entry is missing or is not a symlink.
    pub fn read_link_rel(&self, rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
        #[cfg(unix)]
        {
            let Some(parent) = self.parent_of(rel_path)? else {
                return Ok(None);
            };
            let pfd = parent.get().as_fd();
            let leaf = rel_path.file_name();
            match sys::stat_leaf(pfd, leaf, rel_path)? {
                Some(st) if st.kind == BaseEntryKind::Symlink => {}
                _ => return Ok(None),
            }
            match rustix::fs::readlinkat(pfd, leaf, Vec::new()) {
                Ok(target) => Ok(Some(target.into_bytes())),
                Err(err)
                    if err == rustix::io::Errno::NOENT
                        || err == rustix::io::Errno::NOTDIR
                        || err == rustix::io::Errno::INVAL =>
                {
                    Ok(None)
                }
                Err(err) => Err(sys::io_err(format!("readlink '{rel_path}'"), err)),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = rel_path;
            Err(unsupported("readlink"))
        }
    }

    /// Lists entries directly under `dir` relative to `self` sorted by raw name bytes,
    /// up to `max_entries`.
    ///
    /// A missing directory returns `Ok(vec![])`; a symlink on any component of `dir` returns
    /// [`GateError::SymlinkTraversal`]. Each entry kind is obtained via
    /// `fstatat(AT_SYMLINK_NOFOLLOW)` (never trusting `d_type` alone). Exceeding `max_entries`
    /// returns [`GateError::LimitExceeded`] with [`LimitKind::ScanEntries`].
    pub fn list_dir_rel(
        &self,
        dir: &DirTarget,
        max_entries: usize,
    ) -> Result<Vec<DirEntryMeta>, GateError> {
        #[cfg(unix)]
        {
            let target = match dir {
                DirTarget::Root => DirRef::Borrowed(self),
                DirTarget::Subdir(p) => match self.open_subdir_nofollow(p)? {
                    Some(d) => DirRef::Owned(d),
                    None => return Ok(Vec::new()),
                },
            };
            let dfd = target.get().as_fd();
            let label = if dir.as_str().is_empty() {
                ".".to_owned()
            } else {
                dir.as_str().to_owned()
            };
            // `Dir::read_from` opens an independent descriptor on "." so the directory offset
            // of `self` (or the owned subdirectory handle) is never disturbed.
            let stream = rustix::fs::Dir::read_from(dfd)
                .map_err(|e| sys::io_err(format!("opendir '{label}'"), e))?;
            let mut out: Vec<DirEntryMeta> = Vec::new();
            for item in stream {
                let entry = item.map_err(|e| sys::io_err(format!("readdir '{label}'"), e))?;
                let name_c = entry.file_name();
                let name = name_c.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if out.len() >= max_entries {
                    return Err(GateError::LimitExceeded {
                        kind: LimitKind::ScanEntries,
                        limit: max_entries as u64,
                        observed: (out.len() as u64).saturating_add(1),
                    });
                }
                let st =
                    match rustix::fs::statat(dfd, name_c, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => sys::stat_info(&st),
                        Err(err)
                            if err == rustix::io::Errno::NOENT
                                || err == rustix::io::Errno::NOTDIR =>
                        {
                            return Err(GateError::SourceUnstable(format!(
                                "entry '{}' in '{label}' vanished during directory listing",
                                crate::error::escape_raw_bytes(name)
                            )));
                        }
                        Err(err) => {
                            return Err(sys::io_err(
                                format!(
                                    "lstat entry '{}' in '{label}'",
                                    crate::error::escape_raw_bytes(name)
                                ),
                                err,
                            ));
                        }
                    };
                let fold_name = std::str::from_utf8(name)
                    .ok()
                    .map(crate::path::normalize::fold_component);
                out.push(DirEntryMeta {
                    name: RawPath(name.to_vec()),
                    fold_name,
                    kind: st.kind,
                });
            }
            out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
            Ok(out)
        }
        #[cfg(not(unix))]
        {
            let _ = (dir, max_entries);
            Err(unsupported("directory listing"))
        }
    }

    /// Acquires a non-blocking exclusive cooperative lock (`flock(LOCK_EX | LOCK_NB)`) on a
    /// dedicated open file description of this directory root.
    ///
    /// If another open file description already holds the lock, returns [`GateError::Io`] whose
    /// source has [`std::io::ErrorKind::WouldBlock`] (context `"root lock already held"`).
    pub fn acquire_root_lock(&self) -> Result<FileLockGuard, GateError> {
        #[cfg(unix)]
        {
            let fd = rustix::fs::openat(
                self.as_fd(),
                ".",
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                sys::no_mode(),
            )
            .map_err(|e| sys::io_err("open root lock descriptor", e))?;
            let st = sys::fstat_info(&fd, || "fstat root lock descriptor".to_owned())?;
            if st.dev != self.dev || st.ino != self.ino {
                return Err(GateError::SourceUnstable(
                    "root lock descriptor identity (dev/ino) differs from SafeDir".to_owned(),
                ));
            }
            match rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => Ok(FileLockGuard {
                    file: std::fs::File::from(fd),
                }),
                Err(err)
                    if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN =>
                {
                    Err(sys::io_err("root lock already held", err))
                }
                Err(err) => Err(sys::io_err("acquire root lock", err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(unsupported("root locking"))
        }
    }
}

/// Borrowed or owned directory handle used during FD-relative traversal.
#[cfg(unix)]
enum DirRef<'a> {
    Borrowed(&'a SafeDir),
    Owned(SafeDir),
}

#[cfg(unix)]
impl DirRef<'_> {
    fn get(&self) -> &SafeDir {
        match self {
            Self::Borrowed(d) => d,
            Self::Owned(d) => d,
        }
    }
}

#[cfg(unix)]
impl SafeDir {
    /// Wraps a freshly opened subdirectory descriptor, verifying it is a directory on the same
    /// device as the root (no mount/filesystem boundary crossing).
    fn from_subdir_fd(
        fd: std::os::fd::OwnedFd,
        root_dev: u64,
        rel_path: &RelPath,
    ) -> Result<Self, GateError> {
        let st = sys::fstat_info(&fd, || format!("fstat subdirectory '{rel_path}'"))?;
        if st.kind != BaseEntryKind::Dir {
            return Err(GateError::SourceUnstable(format!(
                "'{rel_path}' is no longer a directory after open"
            )));
        }
        if st.dev != root_dev {
            return Err(GateError::SymlinkTraversal(format!(
                "'{rel_path}' crosses a filesystem boundary"
            )));
        }
        Ok(Self {
            dev: st.dev,
            ino: st.ino,
            file: std::fs::File::from(fd),
        })
    }

    /// Diagnostic-only classifier for Linux `openat2(O_DIRECTORY)` returning `ENOTDIR`.
    /// Never returns `Ok(Some(_))` — distinguishes a symlink component (`SymlinkTraversal`)
    /// from a plain non-directory (`Ok(None)`).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn classify_notdir_linux(&self, rel_path: &RelPath) -> Result<Option<Self>, GateError> {
        let mut current: Option<Self> = None;
        for comp in rel_path.components() {
            let parent_fd = current.as_ref().map_or_else(|| self.as_fd(), Self::as_fd);
            match rustix::fs::statat(parent_fd, comp, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let info = sys::stat_info(&st);
                    if info.kind == BaseEntryKind::Symlink {
                        return Err(GateError::SymlinkTraversal(format!(
                            "symlink component '{comp}' in '{rel_path}'"
                        )));
                    }
                    if info.kind != BaseEntryKind::Dir {
                        return Ok(None);
                    }
                }
                Err(err) if err == rustix::io::Errno::NOENT || err == rustix::io::Errno::NOTDIR => {
                    return Ok(None);
                }
                Err(err) => return sys::map_lookup_err(err, rel_path, "classify notdir"),
            }
            match sys::openat2_confined(parent_fd, comp, sys::dir_oflags()) {
                Some(Ok(fd)) => {
                    current = Some(Self::from_subdir_fd(fd, self.dev, rel_path)?);
                }
                Some(Err(err))
                    if err == rustix::io::Errno::NOENT || err == rustix::io::Errno::NOTDIR =>
                {
                    return Ok(None);
                }
                Some(Err(err)) => {
                    return sys::map_lookup_err(err, rel_path, "classify notdir step");
                }
                None => {
                    return Err(GateError::UnsupportedPlatformPrimitive(
                        "Linux openat2 syscall unavailable (ENOSYS)".to_owned(),
                    ));
                }
            }
        }
        Ok(None)
    }

    /// Portable component-wise traversal using `openat(O_DIRECTORY | O_NOFOLLOW)` and verifying
    /// `st_dev` at every step (used on non-Linux Unix; compiled under `#[cfg(test)]` so it is
    /// also exercised on Linux).
    #[cfg(any(test, not(any(target_os = "linux", target_os = "android"))))]
    fn open_subdir_componentwise(&self, rel_path: &RelPath) -> Result<Option<Self>, GateError> {
        let mut current: Option<Self> = None;
        for comp in rel_path.components() {
            let next_fd = {
                let parent_fd = current.as_ref().map_or_else(|| self.as_fd(), Self::as_fd);
                match rustix::fs::openat(parent_fd, comp, sys::dir_oflags(), sys::no_mode()) {
                    Ok(fd) => fd,
                    Err(err) if err == rustix::io::Errno::NOTDIR => {
                        // Some platforms report `ENOTDIR` for `O_DIRECTORY | O_NOFOLLOW` on a
                        // symlink: distinguish a symlink from a plain non-directory.
                        return match rustix::fs::statat(
                            parent_fd,
                            comp,
                            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                        ) {
                            Ok(st) if sys::stat_info(&st).kind == BaseEntryKind::Symlink => {
                                Err(GateError::SymlinkTraversal(format!(
                                    "symlink component '{comp}' in '{rel_path}'"
                                )))
                            }
                            _ => Ok(None),
                        };
                    }
                    Err(err) => {
                        return sys::map_lookup_err(err, rel_path, "open subdirectory component");
                    }
                }
            };
            current = Some(Self::from_subdir_fd(next_fd, self.dev, rel_path)?);
        }
        Ok(current)
    }

    /// Opens the parent directory of `rel_path` (or borrows `self` for top-level entries).
    fn parent_of(&self, rel_path: &RelPath) -> Result<Option<DirRef<'_>>, GateError> {
        match rel_path.parent() {
            None => Ok(Some(DirRef::Borrowed(self))),
            Some(parent) => Ok(self.open_subdir_nofollow(&parent)?.map(DirRef::Owned)),
        }
    }

    /// Implementation of [`Self::read_file_verified`] with a test hook invoked between the
    /// pre-read `fstat` and the bounded read.
    fn read_file_impl(
        &self,
        rel_path: &RelPath,
        max_bytes: u64,
        mid_read_hook: &mut dyn FnMut(),
    ) -> Result<Option<BaseFile>, GateError> {
        use std::io::Read as _;

        let Some(parent) = self.parent_of(rel_path)? else {
            return Ok(None);
        };
        let parent_dir = parent.get();
        let pfd = parent_dir.as_fd();
        let leaf = rel_path.file_name();

        // Pre-open lstat: never open symlinks, directories, or special nodes.
        let Some(pre) = sys::stat_leaf(pfd, leaf, rel_path)? else {
            return Ok(None);
        };
        match pre.kind {
            BaseEntryKind::File => {}
            BaseEntryKind::Symlink => {
                return Err(GateError::SymlinkTraversal(format!(
                    "'{rel_path}' is a symlink"
                )));
            }
            BaseEntryKind::Special(kind) => {
                return Err(special_node_error(rel_path.as_str(), kind));
            }
            BaseEntryKind::Dir => {
                return Err(GateError::io(
                    format!("read file '{rel_path}'"),
                    std::io::Error::from(std::io::ErrorKind::IsADirectory),
                ));
            }
        }
        Limits::check(LimitKind::FileBytes, pre.len, max_bytes)?;
        if pre.dev != parent_dir.dev {
            return Err(GateError::SymlinkTraversal(format!(
                "'{rel_path}' crosses a filesystem boundary"
            )));
        }

        let fd = match sys::open_leaf_file(pfd, leaf) {
            Ok(fd) => fd,
            Err(err) => return sys::map_lookup_err(err, rel_path, "open file"),
        };

        // Pre-read fstat: still the same regular file within budget.
        let before = sys::fstat_info(&fd, || format!("fstat '{rel_path}' before read"))?;
        if before.kind != BaseEntryKind::File {
            return Err(GateError::SourceUnstable(format!(
                "'{rel_path}' changed type between lstat and open"
            )));
        }
        if before.dev != pre.dev || before.ino != pre.ino {
            return Err(GateError::SourceUnstable(format!(
                "'{rel_path}' identity (dev/ino) changed between lstat and open"
            )));
        }
        Limits::check(LimitKind::FileBytes, before.len, max_bytes)?;
        let capacity = usize::try_from(before.len).map_err(|_| GateError::LimitExceeded {
            kind: LimitKind::FileBytes,
            limit: max_bytes,
            observed: before.len,
        })?;

        mid_read_hook();

        let mut file = std::fs::File::from(fd);
        let mut bytes = Vec::with_capacity(capacity);
        std::io::Read::by_ref(&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| GateError::io(format!("read '{rel_path}'"), e))?;
        let read_len = bytes.len() as u64;
        Limits::check(LimitKind::FileBytes, read_len, max_bytes)?;

        // Post-read fstat: detect concurrent modification (B23).
        let after = sys::fstat_info(&file, || format!("fstat '{rel_path}' after read"))?;
        if after.kind != BaseEntryKind::File
            || after.dev != before.dev
            || after.ino != before.ino
            || after.len != before.len
            || after.mtime != before.mtime
            || after.mtime_nsec != before.mtime_nsec
        {
            return Err(GateError::SourceUnstable(format!(
                "'{rel_path}' changed while being read"
            )));
        }
        if read_len != before.len {
            return Err(GateError::SourceUnstable(format!(
                "'{rel_path}' read size mismatch: expected {}, got {read_len}",
                before.len
            )));
        }
        let sha256 = sha256_bytes(&bytes);
        Ok(Some(BaseFile {
            meta: after.to_base_meta(),
            bytes,
            sha256,
        }))
    }
}

/// Low-level Unix helpers built on `rustix::fs`.
#[cfg(unix)]
mod sys {
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use crate::error::GateError;
    use crate::types::{BaseEntryKind, BaseMeta, RelPath, SpecialKind};

    /// Normalized subset of `struct stat` used for classification and TOCTOU checks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct StatInfo {
        pub(super) kind: BaseEntryKind,
        pub(super) mode: u32,
        pub(super) len: u64,
        pub(super) dev: u64,
        pub(super) ino: u64,
        pub(super) nlink: u64,
        pub(super) mtime: i64,
        pub(super) mtime_nsec: i64,
    }

    impl StatInfo {
        pub(super) const fn to_base_meta(self) -> BaseMeta {
            BaseMeta {
                kind: self.kind,
                mode: self.mode,
                len: self.len,
                dev: self.dev,
                ino: self.ino,
                nlink: self.nlink,
            }
        }
    }

    /// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    pub(super) const fn dir_oflags() -> OFlags {
        OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC)
    }

    /// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`.
    pub(super) const fn file_oflags() -> OFlags {
        OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC)
            .union(OFlags::NOCTTY)
    }

    pub(super) const fn no_mode() -> Mode {
        Mode::empty()
    }

    pub(super) fn io_err(context: impl Into<String>, err: Errno) -> GateError {
        GateError::io(context, std::io::Error::from(err))
    }

    /// Converts a platform `struct stat` into [`StatInfo`]. Field widths differ across Unix
    /// targets, hence the explicit casts.
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn stat_info(st: &rustix::fs::Stat) -> StatInfo {
        let raw_mode = st.st_mode as u32;
        let kind = match FileType::from_raw_mode(st.st_mode as rustix::fs::RawMode) {
            FileType::RegularFile => BaseEntryKind::File,
            FileType::Directory => BaseEntryKind::Dir,
            FileType::Symlink => BaseEntryKind::Symlink,
            FileType::Fifo => BaseEntryKind::Special(SpecialKind::Fifo),
            FileType::Socket => BaseEntryKind::Special(SpecialKind::Socket),
            FileType::CharacterDevice => BaseEntryKind::Special(SpecialKind::CharDevice),
            FileType::BlockDevice => BaseEntryKind::Special(SpecialKind::BlockDevice),
            FileType::Unknown => BaseEntryKind::Special(SpecialKind::Unknown),
        };
        StatInfo {
            kind,
            mode: raw_mode & 0o7777,
            len: (st.st_size as i64).max(0) as u64,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            nlink: st.st_nlink as u64,
            mtime: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
        }
    }

    pub(super) fn fstat_info<Fd: AsFd>(
        fd: Fd,
        context: impl FnOnce() -> String,
    ) -> Result<StatInfo, GateError> {
        rustix::fs::fstat(fd)
            .map(|st| stat_info(&st))
            .map_err(|e| io_err(context(), e))
    }

    /// `fstatat(parent, leaf, AT_SYMLINK_NOFOLLOW)` mapping `ENOENT` / `ENOTDIR` to `Ok(None)`.
    pub(super) fn stat_leaf(
        parent: BorrowedFd<'_>,
        leaf: &str,
        rel_path: &RelPath,
    ) -> Result<Option<StatInfo>, GateError> {
        match rustix::fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(stat_info(&st))),
            Err(err) if err == Errno::NOENT || err == Errno::NOTDIR => Ok(None),
            Err(err) => Err(io_err(format!("lstat '{rel_path}'"), err)),
        }
    }

    /// Maps a lookup errno: absence (`ENOENT` / `ENOTDIR`) to `Ok(None)`, symlink or
    /// mount-crossing (`ELOOP` / `EXDEV`) to [`GateError::SymlinkTraversal`], else I/O.
    pub(super) fn map_lookup_err<T>(
        err: Errno,
        rel_path: &RelPath,
        what: &str,
    ) -> Result<Option<T>, GateError> {
        if err == Errno::NOENT || err == Errno::NOTDIR {
            Ok(None)
        } else if err == Errno::LOOP {
            Err(GateError::SymlinkTraversal(format!(
                "symlink encountered while resolving '{rel_path}'"
            )))
        } else if err == Errno::XDEV {
            Err(GateError::SymlinkTraversal(format!(
                "'{rel_path}' crosses a filesystem boundary"
            )))
        } else {
            Err(io_err(format!("{what} '{rel_path}'"), err))
        }
    }

    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
    /// RESOLVE_NO_XDEV)`. Returns `None` if the kernel does not implement `openat2` (`ENOSYS`).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn openat2_confined(
        dirfd: BorrowedFd<'_>,
        path: &str,
        oflags: OFlags,
    ) -> Option<rustix::io::Result<OwnedFd>> {
        use rustix::fs::ResolveFlags;
        let resolve = ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV;
        let mut retries = 0u32;
        loop {
            match rustix::fs::openat2(dirfd, path, oflags, Mode::empty(), resolve) {
                Err(err) if err == Errno::NOSYS => return None,
                // `EAGAIN` signals a concurrent rename/mount race during confined resolution.
                Err(err) if (err == Errno::AGAIN || err == Errno::INTR) && retries < 8 => {
                    retries += 1;
                }
                other => return Some(other),
            }
        }
    }

    /// Opens a single leaf file relative to `parent` without following symlinks.
    pub(super) fn open_leaf_file(
        parent: BorrowedFd<'_>,
        leaf: &str,
    ) -> rustix::io::Result<OwnedFd> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match openat2_confined(parent, leaf, file_oflags()) {
                Some(result) => result,
                None => Err(Errno::NOSYS),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            rustix::fs::openat(parent, leaf, file_oflags(), Mode::empty())
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::process::Command;

    use super::*;
    use crate::types::{BaseEntryKind, Limits, SpecialKind};

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &Limits::default()).unwrap()
    }

    fn setup() -> (tempfile::TempDir, SafeDir) {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        std::fs::create_dir_all(root.join("dir/sub")).unwrap();
        std::fs::write(root.join("dir/sub/file.txt"), b"hello").unwrap();
        std::fs::write(root.join("top.txt"), b"top").unwrap();
        std::fs::create_dir(root.join("outside")).unwrap();
        std::fs::write(root.join("outside/secret"), b"secret").unwrap();
        symlink("outside", root.join("link_dir")).unwrap();
        symlink("top.txt", root.join("dir/link_file")).unwrap();
        let sd = SafeDir::open_root(root).unwrap();
        (td, sd)
    }

    #[test]
    fn open_root_rejects_symlink_root() {
        let (td, _sd) = setup();
        let err = SafeDir::open_root(&td.path().join("link_dir")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    #[test]
    fn open_root_records_identity() {
        let (td, sd) = setup();
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::metadata(td.path()).unwrap();
        assert_eq!(sd.dev(), m.dev());
        assert_eq!(sd.ino(), m.ino());
        sd.verify_identity().unwrap();
    }

    #[test]
    fn open_subdir_behaviour() {
        let (_td, sd) = setup();
        assert!(sd.open_subdir_nofollow(&rel("dir/sub")).unwrap().is_some());
        assert!(
            sd.open_subdir_nofollow(&rel("missing/x"))
                .unwrap()
                .is_none()
        );
        assert!(sd.open_subdir_nofollow(&rel("top.txt")).unwrap().is_none());
        assert!(
            sd.open_subdir_nofollow(&rel("top.txt/x"))
                .unwrap()
                .is_none()
        );
        let err = sd.open_subdir_nofollow(&rel("link_dir")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        let err = sd.open_subdir_nofollow(&rel("link_dir/sub")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    #[test]
    fn componentwise_fallback_behaviour() {
        let (_td, sd) = setup();
        assert!(
            sd.open_subdir_componentwise(&rel("dir/sub"))
                .unwrap()
                .is_some()
        );
        assert!(
            sd.open_subdir_componentwise(&rel("missing/x"))
                .unwrap()
                .is_none()
        );
        assert!(
            sd.open_subdir_componentwise(&rel("top.txt/x"))
                .unwrap()
                .is_none()
        );
        let err = sd.open_subdir_componentwise(&rel("link_dir")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        let err = sd
            .open_subdir_componentwise(&rel("link_dir/secret"))
            .unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        let err = sd
            .open_subdir_componentwise(&rel("dir/link_file"))
            .unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    #[test]
    fn lstat_contract() {
        let (_td, sd) = setup();
        let m = sd.lstat_rel(&rel("dir/sub/file.txt")).unwrap().unwrap();
        assert_eq!(m.kind, BaseEntryKind::File);
        assert_eq!(m.len, 5);
        assert_eq!(m.nlink, 1);
        assert_eq!(
            sd.lstat_rel(&rel("dir")).unwrap().unwrap().kind,
            BaseEntryKind::Dir
        );
        // Final symlink is reported, never followed.
        assert_eq!(
            sd.lstat_rel(&rel("link_dir")).unwrap().unwrap().kind,
            BaseEntryKind::Symlink
        );
        // ENOENT / ENOTDIR -> None.
        assert!(sd.lstat_rel(&rel("nope")).unwrap().is_none());
        assert!(sd.lstat_rel(&rel("nope/deeper")).unwrap().is_none());
        assert!(sd.lstat_rel(&rel("top.txt/child")).unwrap().is_none());
        // Symlink in parent component -> SymlinkTraversal.
        let err = sd.lstat_rel(&rel("link_dir/secret")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    #[test]
    fn lstat_mode_bits() {
        let (td, sd) = setup();
        let p = td.path().join("top.txt");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let m = sd.lstat_rel(&rel("top.txt")).unwrap().unwrap();
        assert_eq!(m.mode, 0o4755);
    }

    #[test]
    fn read_file_contract() {
        let (_td, sd) = setup();
        let f = sd
            .read_file_verified(&rel("dir/sub/file.txt"), 1024)
            .unwrap()
            .unwrap();
        assert_eq!(f.bytes, b"hello");
        assert_eq!(f.sha256, sha256_bytes(b"hello"));
        assert_eq!(f.meta.kind, BaseEntryKind::File);
        assert!(sd.read_file_verified(&rel("nope"), 1024).unwrap().is_none());
        assert!(
            sd.read_file_verified(&rel("top.txt/x"), 1024)
                .unwrap()
                .is_none()
        );
        let err = sd
            .read_file_verified(&rel("dir/link_file"), 1024)
            .unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        let err = sd
            .read_file_verified(&rel("link_dir/secret"), 1024)
            .unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        let err = sd.read_file_verified(&rel("dir"), 1024).unwrap_err();
        assert!(matches!(err, GateError::Io { .. }), "{err:?}");
    }

    #[test]
    fn read_file_enforces_limit_before_read() {
        let (_td, sd) = setup();
        let err = sd
            .read_file_verified(&rel("dir/sub/file.txt"), 4)
            .unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::FileBytes,
                    limit: 4,
                    observed: 5
                }
            ),
            "{err:?}"
        );
        // Exactly at the limit is fine.
        assert!(
            sd.read_file_verified(&rel("dir/sub/file.txt"), 5)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn read_file_rejects_fifo_without_hanging() {
        let (td, sd) = setup();
        let status = Command::new("mkfifo")
            .arg(td.path().join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            sd.lstat_rel(&rel("pipe")).unwrap().unwrap().kind,
            BaseEntryKind::Special(SpecialKind::Fifo)
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let path = td.path().to_path_buf();
        std::thread::spawn(move || {
            let sd = SafeDir::open_root(&path).unwrap();
            let res = sd.read_file_verified(&rel("pipe"), 1024);
            let _ = tx.send(res.map(|o| o.is_some()).map_err(|e| e.to_string()));
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("read_file_verified hung on a FIFO");
        let msg = res.unwrap_err();
        assert!(msg.contains("special filesystem node"), "{msg}");
        let err = sd.read_file_verified(&rel("pipe"), 1024).unwrap_err();
        assert!(matches!(err, GateError::Io { .. }), "{err:?}");
        // The FIFO is still listed with an exact kind.
        let list = sd.list_dir_rel(&DirTarget::Root, 100).unwrap();
        let pipe = list.iter().find(|e| e.name.as_bytes() == b"pipe").unwrap();
        assert_eq!(pipe.kind, BaseEntryKind::Special(SpecialKind::Fifo));
    }

    #[test]
    fn read_file_detects_concurrent_append_b23() {
        let (td, sd) = setup();
        let path = td.path().join("top.txt");
        let err = sd
            .read_file_impl(&rel("top.txt"), 1024, &mut || {
                use std::io::Write as _;
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap();
                f.write_all(b"-grown").unwrap();
            })
            .unwrap_err();
        assert!(matches!(err, GateError::SourceUnstable(_)), "{err:?}");
    }

    #[test]
    fn read_file_detects_concurrent_truncate_b23() {
        let (td, sd) = setup();
        let path = td.path().join("dir/sub/file.txt");
        let err = sd
            .read_file_impl(&rel("dir/sub/file.txt"), 1024, &mut || {
                let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                f.set_len(1).unwrap();
            })
            .unwrap_err();
        assert!(matches!(err, GateError::SourceUnstable(_)), "{err:?}");
    }

    #[test]
    fn read_file_detects_concurrent_growth_beyond_limit() {
        let (td, sd) = setup();
        let path = td.path().join("top.txt");
        let err = sd
            .read_file_impl(&rel("top.txt"), 8, &mut || {
                std::fs::write(&path, b"this is much longer than eight bytes").unwrap();
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::FileBytes,
                    ..
                } | GateError::SourceUnstable(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn read_link_contract() {
        let (_td, sd) = setup();
        assert_eq!(
            sd.read_link_rel(&rel("link_dir")).unwrap().unwrap(),
            b"outside"
        );
        assert_eq!(
            sd.read_link_rel(&rel("dir/link_file")).unwrap().unwrap(),
            b"top.txt"
        );
        assert!(sd.read_link_rel(&rel("top.txt")).unwrap().is_none());
        assert!(sd.read_link_rel(&rel("nope")).unwrap().is_none());
        let err = sd.read_link_rel(&rel("link_dir/secret")).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    #[test]
    fn read_link_non_utf8_target() {
        use std::os::unix::ffi::OsStrExt as _;
        let (td, sd) = setup();
        let target = std::ffi::OsStr::from_bytes(b"bad\xff\xfetarget");
        symlink(target, td.path().join("weird")).unwrap();
        assert_eq!(
            sd.read_link_rel(&rel("weird")).unwrap().unwrap(),
            b"bad\xff\xfetarget"
        );
    }

    #[test]
    fn list_dir_sorted_and_classified() {
        let (td, sd) = setup();
        for name in ["b", "a", "C", "_", "Z"] {
            std::fs::write(td.path().join("dir/sub").join(name), b"x").unwrap();
        }
        let list = sd
            .list_dir_rel(&DirTarget::Subdir(rel("dir/sub")), 100)
            .unwrap();
        let names: Vec<&[u8]> = list.iter().map(|e| e.name.as_bytes()).collect();
        assert_eq!(
            names,
            vec![b"C".as_slice(), b"Z", b"_", b"a", b"b", b"file.txt"]
        );
        assert_eq!(list[0].fold_name.as_deref(), Some("c"));

        let root = sd.list_dir_rel(&DirTarget::Root, 100).unwrap();
        let kinds: Vec<(&[u8], BaseEntryKind)> =
            root.iter().map(|e| (e.name.as_bytes(), e.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (b"dir".as_slice(), BaseEntryKind::Dir),
                (b"link_dir", BaseEntryKind::Symlink),
                (b"outside", BaseEntryKind::Dir),
                (b"top.txt", BaseEntryKind::File),
            ]
        );
        // Listing twice from the root works (root FD offset untouched).
        assert_eq!(sd.list_dir_rel(&DirTarget::Root, 100).unwrap(), root);
    }

    #[test]
    fn list_dir_missing_symlink_and_limit() {
        let (_td, sd) = setup();
        assert!(
            sd.list_dir_rel(&DirTarget::Subdir(rel("missing")), 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            sd.list_dir_rel(&DirTarget::Subdir(rel("top.txt")), 10)
                .unwrap()
                .is_empty()
        );
        let err = sd
            .list_dir_rel(&DirTarget::Subdir(rel("link_dir")), 10)
            .unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
        // Root has 4 entries.
        assert_eq!(sd.list_dir_rel(&DirTarget::Root, 4).unwrap().len(), 4);
        let err = sd.list_dir_rel(&DirTarget::Root, 3).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::ScanEntries,
                    limit: 3,
                    observed: 4
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn list_dir_non_utf8_name() {
        use std::os::unix::ffi::OsStrExt as _;
        let (td, sd) = setup();
        let name = std::ffi::OsStr::from_bytes(b"\xffraw");
        if let Err(err) = std::fs::write(td.path().join("dir").join(name), b"x") {
            if rustix::io::Errno::from_io_error(&err) == Some(rustix::io::Errno::ILSEQ) {
                // APFS enforces valid UTF-8 filenames in the kernel (EILSEQ); skip on such FS.
                return;
            }
            panic!("failed to create non-UTF-8 test entry: {err}");
        }
        let list = sd.list_dir_rel(&DirTarget::Subdir(rel("dir")), 10).unwrap();
        let e = list
            .iter()
            .find(|e| e.name.as_bytes() == b"\xffraw")
            .unwrap();
        assert!(e.fold_name.is_none());
        assert_eq!(list.last().unwrap().name.as_bytes(), b"\xffraw");
    }

    #[test]
    fn root_lock_is_exclusive_and_released_on_drop() {
        let (td, sd) = setup();
        let guard = sd.acquire_root_lock().unwrap();
        let err = sd.acquire_root_lock().unwrap_err();
        match &err {
            GateError::Io { context, source } => {
                assert_eq!(context, "root lock already held");
                assert_eq!(source.kind(), std::io::ErrorKind::WouldBlock);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        // A second independent SafeDir on the same directory is excluded too.
        let other = SafeDir::open_root(td.path()).unwrap();
        assert!(other.acquire_root_lock().is_err());
        drop(guard);
        let guard2 = other.acquire_root_lock().unwrap();
        drop(guard2);
        let _guard3 = sd.acquire_root_lock().unwrap();
    }

    #[test]
    fn special_node_error_is_io_invalid_input() {
        let err = special_node_error("a/b", SpecialKind::Socket);
        match err {
            GateError::Io { context, source } => {
                assert!(context.contains("socket"));
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
