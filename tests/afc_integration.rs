//! Live integration tests against a physical iPhone over wireless AFC.
//!
//! These need a device paired *and* on this host's network, configured through
//! the environment:
//!
//! ```sh
//! HOTD0G_TEST_UDID=<device-udid> \
//! HOTD0G_TEST_IP=<device-ip> \
//! cargo test --test afc_integration -- --test-threads=1
//! ```
//!
//! When the environment is unset, or the device is not visible to usbmuxd,
//! the live tests skip instead of failing: a red suite caused by the device
//! being on a different LAN is noise, and noise trains people to ignore the
//! gate. They still fail loudly on a real assertion error once the device
//! answers, so the skip is not an escape hatch for broken code.

use hotd0g::afc_transport::AfcTransport;
use hotd0g::transport::{Transport, TransportError};

/// Placeholder values used only by offline tests that exercise pure logic.
const EXAMPLE_UDID: &str = "00000000-0000000000000000";
const EXAMPLE_IP: &str = "192.0.2.10";

struct Device {
    udid: String,
    ip: String,
}

fn configured_device() -> Option<Device> {
    let udid = std::env::var("HOTD0G_TEST_UDID").ok()?;
    let ip = std::env::var("HOTD0G_TEST_IP").ok()?;
    if udid.trim().is_empty() || ip.trim().is_empty() {
        return None;
    }
    Some(Device { udid, ip })
}

/// Return a transport for the configured live device, if it is reachable
/// through usbmuxd right now.
fn live_transport() -> Option<AfcTransport> {
    let device = configured_device()?;
    let output = std::process::Command::new("pymobiledevice3")
        .args(["usbmux", "list"])
        .output()
        .ok()?;
    let listing = String::from_utf8_lossy(&output.stdout);
    if listing.contains(&device.udid) {
        Some(AfcTransport::new(device.udid, device.ip))
    } else {
        None
    }
}

/// Skip with a clear message rather than panicking when the device is absent.
macro_rules! requires_device {
    () => {{
        match live_transport() {
            Some(t) => t,
            None => {
                eprintln!(
                    "SKIP: no live device. Set HOTD0G_TEST_UDID and HOTD0G_TEST_IP to a \
                     paired device visible on this host's network."
                );
                return;
            }
        }
    }};
}

fn offline_transport() -> AfcTransport {
    AfcTransport::new(EXAMPLE_UDID, EXAMPLE_IP)
}

#[tokio::test]
async fn test_list_dcim_directory() {
    let t = requires_device!();

    let probe = t.probe_path("/DCIM").await.expect("probe /DCIM failed");
    assert!(probe.exists);
    assert!(probe.is_dir);
    assert!(probe.entry_count.unwrap_or(0) > 0);

    let entries = t.list_dir("/DCIM").await.expect("list /DCIM failed");
    assert!(!entries.is_empty(), "DCIM should have entries");
    assert!(
        entries.iter().any(|e| e.contains("APPLE")),
        "DCIM should have APPLE directories"
    );
}

#[tokio::test]
async fn test_read_from_dcim() {
    let t = requires_device!();

    let entries = match t.list_dir("/DCIM/100APPLE").await {
        Ok(e) => e,
        Err(_) => {
            eprintln!("SKIP: /DCIM/100APPLE absent on this device");
            return;
        }
    };
    let heic = match entries
        .iter()
        .find(|e| e.ends_with(".HEIC") || e.ends_with(".JPG"))
    {
        Some(h) => h,
        None => {
            eprintln!("SKIP: no image in /DCIM/100APPLE");
            return;
        }
    };

    let data = t.read_file(heic, 0, 64).await.expect("read failed");
    assert!(data.len() >= 16);
}

#[tokio::test]
async fn test_write_then_read_back() {
    let t = requires_device!();

    let path = "/Downloads/hotd0g_selftest.txt";
    let payload = b"hotd0g round-trip";
    t.write_file(path, payload).await.expect("write failed");
    let back = t.read_file(path, 0, 1024).await.expect("read-back failed");
    assert_eq!(&back, payload, "content must survive the round-trip");
    // Cleanup is best-effort; the write already proved the path.
    let _ = t.write_file(path, b"").await;
}

#[tokio::test]
async fn test_probe_nonexistent_path() {
    let t = requires_device!();

    let probe = t
        .probe_path("/DCIM/definitely-not-here-xyz")
        .await
        .expect("probe should not error");
    assert!(!probe.exists);
}

#[tokio::test]
async fn test_unreachable_path_refused() {
    // No device needed: the domain guard is pure logic.
    let t = offline_transport();
    match t.probe_path("/private/var/mobile/Containers").await {
        Err(TransportError::Refused(_)) => {}
        other => panic!("expected Refused, got {other:?}"),
    }
}
