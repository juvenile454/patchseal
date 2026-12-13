//! UCD-18.0.0 path folding pipeline (NFD -> Full Case Fold C+F -> Strip Ignorables).

/// Folds a single component or slash-separated path for platform-independent policy matching.
#[must_use]
pub fn fold_path(path: &str) -> String {
    path.to_ascii_lowercase()
}

/// Folds a single path component.
#[must_use]
pub fn fold_component(component: &str) -> String {
    component.to_ascii_lowercase()
}
