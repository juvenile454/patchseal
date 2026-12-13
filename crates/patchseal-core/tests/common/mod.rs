#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Shared deterministic test fixtures and GNU tar archive builders for integration tests.

use std::collections::BTreeMap;

use patchseal_core::{
    BaseFile, BaseMeta, BaseSnapshot, DirEntryMeta, DirTarget, GateError, RelPath,
};

/// Simple in-memory [`BaseSnapshot`] helper for integration tests.
#[derive(Debug, Default)]
pub struct MemoryBaseSnapshot {
    /// Stored files keyed by canonical relative path.
    pub files: BTreeMap<String, BaseFile>,
}

impl BaseSnapshot for MemoryBaseSnapshot {
    fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
        Ok(self.files.get(rel_path.as_str()).map(|f| f.meta))
    }

    fn read_file_nofollow(
        &self,
        rel_path: &RelPath,
        _max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError> {
        Ok(self.files.get(rel_path.as_str()).cloned())
    }

    fn read_link(&self, _rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
        Ok(None)
    }

    fn list_dir(&self, _dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
        Ok(Vec::new())
    }
}
