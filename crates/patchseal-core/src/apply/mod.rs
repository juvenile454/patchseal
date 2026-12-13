//! Two-phase, FD-confined host workspace application (`ApplyRoot`).

pub mod platform;
pub mod root;
pub mod two_phase;

pub use root::ApplyRoot;
pub use two_phase::{ApplyHookFault, ApplyHooks, apply, apply_with_hooks};
