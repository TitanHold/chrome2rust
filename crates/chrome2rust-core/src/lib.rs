#![forbid(unsafe_code)]

pub mod crypto;
pub mod discovery;
pub mod error;
pub mod logging;
pub mod magic;
pub mod mode;
pub mod mozlz4;
pub mod plist;
pub mod sqlite_util;
pub mod time;

pub use logging::init_logging;
pub use mode::{AdminDeleteCapability, ForensicReadOnlyViolation, OperatingMode, authorize_admin_delete};
