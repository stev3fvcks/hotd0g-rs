//! Harvest: what data can we actually pull from the escaped roots.
//!
//! The escape gives mobile-uid read+write to:
//!
//! * `/private/var/mobile/Containers/Data/Application/<UUID>/` — app sandboxes
//! * `/private/var/mobile/Library/` — user Library (Cookies, Preferences, Caches, Safari, WebKit)
//! * `/private/var/mobile/Media/` — DCIM, PhotoData, iTunes_Control
//!
//! This module models the harvest targets and the data-protection caveat:
//! files marked `NSFileProtectionComplete` are encrypted at rest with a key
//! that requires the device to be unlocked.

use serde::{Deserialize, Serialize};

/// A harvest target: a category of data we can pull from the escaped roots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarvestTarget {
    /// Human-readable name.
    pub name: &'static str,
    /// The root path pattern (with `<UUID>` placeholders for app containers).
    pub path_pattern: &'static str,
    /// What kind of data this holds.
    pub data_class: DataClass,
    /// Whether this target is harvestable given the current device state.
    pub harvestable: bool,
    /// Notes on data-protection caveats.
    pub protection_note: Option<&'static str>,
}

/// The kind of data a target holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataClass {
    /// Login/session tokens, auth cookies.
    Login,
    /// Wallet/balance/transaction data.
    Wallet,
    /// Personal data (documents, messages, notes).
    Personal,
    /// Web content (WebKit localStorage, IndexedDB, caches).
    Web,
    /// Photos and media.
    Media,
    /// App preferences and settings.
    Preferences,
    /// App caches.
    Cache,
    /// Databases (SQLite).
    Database,
}

/// A single harvested file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarvestedFile {
    /// Absolute path.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Whether the file is readable.
    pub readable: bool,
    /// Whether the file is writable.
    pub writable: bool,
    /// Data-protection class (if known).
    pub protection_class: Option<String>,
    /// First N bytes (for inspection).
    pub preview: Option<Vec<u8>>,
}

/// The standard harvest targets, in priority order for bounty workflows.
pub fn standard_targets() -> Vec<HarvestTarget> {
    vec![
        HarvestTarget {
            name: "App Containers (all apps)",
            path_pattern: "/private/var/mobile/Containers/Data/Application/<UUID>/",
            data_class: DataClass::Personal,
            harvestable: true,
            protection_note: Some(
                "Per-file NSFileProtection; CompleteProtection needs device unlocked",
            ),
        },
        HarvestTarget {
            name: "User Library — Cookies",
            path_pattern: "/private/var/mobile/Library/Cookies/",
            data_class: DataClass::Login,
            harvestable: true,
            protection_note: None,
        },
        HarvestTarget {
            name: "User Library — Preferences",
            path_pattern: "/private/var/mobile/Library/Preferences/",
            data_class: DataClass::Preferences,
            harvestable: true,
            protection_note: None,
        },
        HarvestTarget {
            name: "User Library — Caches",
            path_pattern: "/private/var/mobile/Library/Caches/",
            data_class: DataClass::Cache,
            harvestable: true,
            protection_note: None,
        },
        HarvestTarget {
            name: "WebKit Storage",
            path_pattern: "/private/var/mobile/Library/Caches/<app>/fsCachedData/",
            data_class: DataClass::Web,
            harvestable: true,
            protection_note: None,
        },
        HarvestTarget {
            name: "Photo Library (DCIM)",
            path_pattern: "/private/var/mobile/Media/DCIM/",
            data_class: DataClass::Media,
            harvestable: true,
            protection_note: Some("Already reachable via plain AFC"),
        },
        HarvestTarget {
            name: "Photo Library (PhotoData)",
            path_pattern: "/private/var/mobile/Media/PhotoData/",
            data_class: DataClass::Media,
            harvestable: true,
            protection_note: Some("Already reachable via plain AFC"),
        },
        HarvestTarget {
            name: "Shared App Groups",
            path_pattern: "/private/var/mobile/Containers/Shared/AppGroup/",
            data_class: DataClass::Personal,
            harvestable: true,
            protection_note: None,
        },
        HarvestTarget {
            name: "App Extensions",
            path_pattern: "/private/var/mobile/Containers/Data/PluginKitPlugin/",
            data_class: DataClass::Personal,
            harvestable: true,
            protection_note: None,
        },
    ]
}

/// Data-protection assessment for the current device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionAssessment {
    /// Whether the device has a passcode.
    pub password_protected: bool,
    /// The likely effective protection class.
    pub effective_class: &'static str,
    /// Whether files are readable without unlocking.
    pub readable_without_unlock: bool,
    /// Explanation.
    pub explanation: &'static str,
}

/// Assess the data-protection posture for a device.
pub fn assess_protection(password_protected: bool) -> ProtectionAssessment {
    if !password_protected {
        ProtectionAssessment {
            password_protected: false,
            effective_class: "CompleteUntilFirstUserAuthentication (likely)",
            readable_without_unlock: true,
            explanation: "Device has no passcode; files are likely readable once the user has logged in at least once after boot.",
        }
    } else {
        ProtectionAssessment {
            password_protected: true,
            effective_class: "Complete (likely)",
            readable_without_unlock: false,
            explanation: "Device has a passcode; NSFileProtectionComplete files need the device unlocked to decrypt.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_targets_nonempty() {
        let targets = standard_targets();
        assert!(!targets.is_empty());
        assert!(targets.iter().all(|t| !t.name.is_empty()));
    }

    #[test]
    fn protection_assessment() {
        let a = assess_protection(false);
        assert!(a.readable_without_unlock);

        let b = assess_protection(true);
        assert!(!b.readable_without_unlock);
    }
}
