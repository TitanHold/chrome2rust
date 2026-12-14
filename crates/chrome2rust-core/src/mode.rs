use serde::{Deserialize, Serialize};
use std::fmt;

/// Runtime operating mode for `chrome2rust`.
///
/// Defaults to strictly read-only [`OperatingMode::Forensics`]. Standalone cache
/// deletion requires explicit opt-in to [`OperatingMode::Admin`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatingMode {
    #[default]
    Forensics,
    Admin,
}

impl OperatingMode {
    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn is_forensics(self) -> bool {
        matches!(self, Self::Forensics)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forensics => "forensics",
            Self::Admin => "admin",
        }
    }

    pub fn status_label(self) -> &'static str {
        match self {
            Self::Forensics => "Forensics (Read-Only)",
            Self::Admin => "ADMIN / MAINTENANCE (Write-Enabled)",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "forensics" | "forensic" | "readonly" | "read-only" => Some(Self::Forensics),
            "admin" | "maintenance" => Some(Self::Admin),
            _ => None,
        }
    }
}

impl fmt::Display for OperatingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when a mutating maintenance action is attempted in Forensics mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForensicReadOnlyViolation {
    action: &'static str,
}

impl ForensicReadOnlyViolation {
    pub fn new(action: &'static str) -> Self {
        Self { action }
    }

    pub fn action(&self) -> &'static str {
        self.action
    }
}

impl fmt::Display for ForensicReadOnlyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Refused '{}' in strictly read-only Forensics mode. Re-run with '--mode admin' (or '--maintenance') to explicitly authorize standalone cache deletion.",
            self.action
        )
    }
}

impl std::error::Error for ForensicReadOnlyViolation {}

/// Opaque capability token proving the caller explicitly authorized Admin/Maintenance cache deletion.
#[derive(Debug)]
pub struct AdminDeleteCapability {
    _private: (),
}

/// Authorizes standalone cache file deletion only when `mode` is [`OperatingMode::Admin`].
pub fn authorize_admin_delete(mode: OperatingMode) -> Result<AdminDeleteCapability, ForensicReadOnlyViolation> {
    if mode.is_admin() {
        Ok(AdminDeleteCapability { _private: () })
    } else {
        Err(ForensicReadOnlyViolation::new("delete standalone cache files"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_forensics_and_gates_admin_delete_capability() {
        assert_eq!(OperatingMode::default(), OperatingMode::Forensics);
        assert!(OperatingMode::Forensics.is_forensics());
        assert!(!OperatingMode::Forensics.is_admin());

        let err = authorize_admin_delete(OperatingMode::Forensics).unwrap_err();
        assert_eq!(err.action(), "delete standalone cache files");
        assert!(err.to_string().contains("--mode admin"));

        let cap = authorize_admin_delete(OperatingMode::Admin).unwrap();
        let _ = format!("{cap:?}");
        assert_eq!(OperatingMode::parse_str("maintenance"), Some(OperatingMode::Admin));
        assert_eq!(OperatingMode::parse_str("forensics"), Some(OperatingMode::Forensics));
        assert_eq!(OperatingMode::parse_str("unknown"), None);
    }
}
