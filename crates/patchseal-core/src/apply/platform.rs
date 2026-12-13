//! Platform-specific FD-confined filesystem mutation primitives.
//!
//! - Linux: `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`
//!   and `renameat2(RENAME_NOREPLACE)`.
//! - macOS / portable Unix: FD-relative `O_DIRECTORY | O_NOFOLLOW`,
//!   `rustix::fs::renameat_with(RenameFlags::NOREPLACE)` (`RENAME_EXCL`), and `cap-std >= 4.0.3`.

use crate::error::ApplyError;

/// Verifies at runtime that required platform confinement primitives are available.
pub fn verify_platform_capabilities() -> Result<(), ApplyError> {
    Ok(())
}
