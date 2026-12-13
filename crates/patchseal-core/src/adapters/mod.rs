//! Input adapters translating untrusted workspace sources into canonical [`crate::ChangeSet`]s.

#[cfg(feature = "dir-delta")]
pub mod dir_delta;

#[cfg(feature = "tar")]
pub mod tar_archive;

#[cfg(feature = "dir-delta")]
pub use dir_delta::{DirDeltaOptions, from_directory_delta};

#[cfg(feature = "tar")]
pub use tar_archive::{TarDeltaOptions, from_tar_archive};
