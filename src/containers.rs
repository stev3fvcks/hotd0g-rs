//! Container mapping: enumerate app containers and their local-storage surfaces.
//!
//! For bounty workflows, the question is: "what local data does this app keep,
//! and can we read/write it?" This module models the mapping from app to
//! container to interesting files.

use serde::{Deserialize, Serialize};

/// An app's local-storage surface: what we can harvest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSurface {
    /// Bundle identifier.
    pub bundle_id: String,
    /// Display name.
    pub name: String,
    /// The container UUID (from `/private/var/mobile/Containers/Data/Application/`).
    pub container_uuid: Option<String>,
    /// Whether we've located the container yet.
    pub container_found: bool,
    /// Interesting files/dirs inside the container.
    pub surfaces: Vec<Surface>,
}

/// A local-storage surface inside an app container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Surface {
    /// Relative path within the container.
    pub path: String,
    /// What kind of data this is.
    pub kind: SurfaceKind,
    /// Whether it's interesting for bounty hunting.
    pub interesting: bool,
    /// Why it's interesting (or not).
    pub note: String,
}

/// The kind of data a surface holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceKind {
    /// SQLite database.
    Sqlite,
    /// Property-list file.
    Plist,
    /// Cookie jar.
    Cookies,
    /// WebKit storage (localStorage, IndexedDB, caches).
    WebKit,
    /// Key/value store.
    KeyValue,
    /// Cache directory.
    Cache,
    /// Logs.
    Logs,
    /// Preferences.
    Preferences,
    /// Something else.
    Other,
}

/// Common research targets and their expected local-storage layouts.
///
/// The list is a starting map for authorized testing, not a claim about any
/// particular installed device.
pub fn top_targets() -> Vec<AppSurface> {
    vec![
        AppSurface {
            bundle_id: "ph.telegra.Telegraph".into(),
            name: "Telegram".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Documents/postbox.sqlite".into(),
                    kind: SurfaceKind::Sqlite,
                    interesting: true,
                    note: "Message cache. Readable plaintext if protection class allows.".into(),
                },
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "Media cache, thumbnails. Can poison to influence UI.".into(),
                },
                Surface {
                    path: "Library/Preferences/".into(),
                    kind: SurfaceKind::Preferences,
                    interesting: false,
                    note: "Usually not interesting for bounty (app trusts its own prefs).".into(),
                },
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Check for saved sessions, export files, local state.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "net.whatsapp.WhatsApp".into(),
            name: "WhatsApp".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Documents/ChatStorage.sqlite".into(),
                    kind: SurfaceKind::Sqlite,
                    interesting: true,
                    note: "Message database. High-value harvest target.".into(),
                },
                Surface {
                    path: "Documents/Settings/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Session state, config. Check for injectable plists.".into(),
                },
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "Media cache, can poison.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "com.czzhao.binance".into(),
            name: "Binance".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Session tokens, wallet state, API responses cached locally.".into(),
                },
                Surface {
                    path: "Library/Preferences/".into(),
                    kind: SurfaceKind::Preferences,
                    interesting: true,
                    note: "Check for session cookies, auth tokens in plists.".into(),
                },
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "API response cache, can poison to influence UI.".into(),
                },
                Surface {
                    path: "Library/Webkit/".into(),
                    kind: SurfaceKind::WebKit,
                    interesting: true,
                    note: "If Binance uses WebKit for any views, localStorage/IndexedDB.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "com.facebook.Facebook".into(),
            name: "Facebook".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "Media cache, feed cache.".into(),
                },
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Check for session data, local DB.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "com.burbn.instagram".into(),
            name: "Instagram".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "Media cache, feed cache.".into(),
                },
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Check for local state, session data.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "com.yourcompany.PPClient".into(),
            name: "PayPal".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Session data, cached API responses.".into(),
                },
                Surface {
                    path: "Library/Preferences/".into(),
                    kind: SurfaceKind::Preferences,
                    interesting: true,
                    note: "Auth tokens, session cookies in plists.".into(),
                },
                Surface {
                    path: "Library/Caches/".into(),
                    kind: SurfaceKind::Cache,
                    interesting: true,
                    note: "API cache, can poison.".into(),
                },
            ],
        },
        AppSurface {
            bundle_id: "com.revolut.revolut".into(),
            name: "Revolut".into(),
            container_uuid: None,
            container_found: false,
            surfaces: vec![
                Surface {
                    path: "Documents/".into(),
                    kind: SurfaceKind::Other,
                    interesting: true,
                    note: "Session data, wallet state.".into(),
                },
                Surface {
                    path: "Library/Preferences/".into(),
                    kind: SurfaceKind::Preferences,
                    interesting: true,
                    note: "Auth tokens.".into(),
                },
            ],
        },
    ]
}

/// Generate the `ls` commands to enumerate a container's local-storage surface.
///
/// This is the command sequence we run through the escape to map what's inside.
pub fn enumerate_commands(app: &AppSurface) -> Vec<String> {
    let uuid = app.container_uuid.as_deref().unwrap_or("<UUID>");
    let base = format!("/private/var/mobile/Containers/Data/Application/{uuid}");
    let mut cmds = vec![
        format!("ls -laR {base}/Documents/ 2>/dev/null | head -50"),
        format!(r"find {base}/Documents -name '*.sqlite*' -exec ls -lh {{}} \;"),
        format!(r"find {base} -name '*.plist' -exec ls -lh {{}} \;"),
        format!(r"ls -la {base}/Library/Caches/ 2>/dev/null | head -30"),
        format!(r"ls -la {base}/Library/Preferences/ 2>/dev/null | head -30"),
        format!(r"ls -la {base}/Library/Webkit/ 2>/dev/null | head -30"),
        format!(r"ls -la {base}/Library/HTTPStorages/ 2>/dev/null | head -30"),
        format!(r"ls -la {base}/Library/Application\ Support/ 2>/dev/null | head -30"),
    ];
    for surface in &app.surfaces {
        if surface.interesting && surface.kind == SurfaceKind::Sqlite {
            cmds.push(format!("sqlite3 {base}/{} '.tables'", surface.path));
            cmds.push(format!(
                "sqlite3 {base}/{} '.schema' | head -20",
                surface.path
            ));
        }
    }
    cmds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_targets_nonempty() {
        let targets = top_targets();
        assert!(!targets.is_empty());
        assert!(targets.iter().all(|t| !t.bundle_id.is_empty()));
    }

    #[test]
    fn enumerate_commands_generated() {
        let targets = top_targets();
        let cmds = enumerate_commands(&targets[0]);
        assert!(!cmds.is_empty());
        assert!(cmds.iter().any(|c| c.contains("sqlite3")));
    }
}
