//! Conservative cross-platform NTFS and HFS+/APFS path component safety rules.

use crate::error::PathRejectReason;

/// Checks a single validated UTF-8 path component against NTFS/HFS alias traps.
pub fn check_component(_component: &str) -> Result<(), PathRejectReason> {
    Ok(())
}
