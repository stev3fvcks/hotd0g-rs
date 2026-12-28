//! hotd0g — CLI for authorized iOS sandbox-escape research.
//!
//! Usage:
//!   hotd0g probe <udid> <ip>          # probe reachable AFC roots
//!   hotd0g harvest <udid> <ip>        # list standard harvest targets
//!   hotd0g escape <udid> <ip> <item>  # run the escape to an item path
//!   hotd0g help

use anyhow::Result;
use clap::Parser;

use hotd0g::afc_transport::AfcTransport;
use hotd0g::containers::{enumerate_commands, top_targets};
use hotd0g::harvest::{assess_protection, standard_targets};
use hotd0g::transport::Transport;

#[derive(Parser)]
#[command(
    name = "hotd0g",
    version,
    about = "iOS sandbox-escape research tooling for authorized testing"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Probe which AFC roots are reachable on a device.
    Probe {
        /// Device UDID.
        udid: String,
        /// Device IP address.
        ip: String,
    },
    /// List standard harvest targets for a device.
    Harvest {
        /// Device UDID.
        udid: String,
        /// Device IP address.
        ip: String,
        /// Whether the target device has a passcode.
        #[arg(long)]
        password_protected: bool,
    },
    /// Run the escape to an item path via the Photos route.
    Escape {
        /// Device UDID.
        udid: String,
        /// Device IP address.
        ip: String,
        /// Item path (traversal relative to Photos tree).
        item: String,
    },
    /// Map common app-container targets and their local-storage surfaces.
    Map,
    /// Show the enumeration commands for a specific app bundle id.
    Enumerate {
        /// Bundle id (e.g. ph.telegra.Telegraph).
        bundle: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Probe { udid, ip } => {
            let t = AfcTransport::new(&udid, &ip);
            println!("Probing AFC roots for {udid} @ {ip}:\n");
            for root in &t.reachable_roots {
                let probe = t.probe_path(root).await;
                match probe {
                    Ok(p) if p.exists => println!(
                        "  [OK]      {root} (dir={}, entries={:?})",
                        p.is_dir, p.entry_count
                    ),
                    Ok(_) => println!("  [MISSING] {root}"),
                    Err(e) => println!("  [FAIL]    {root}: {e}"),
                }
            }
        }
        Command::Harvest {
            udid,
            ip,
            password_protected,
        } => {
            println!("Harvest targets for {udid} @ {ip}:\n");
            let assessment = assess_protection(password_protected);
            println!("Protection: {}\n", assessment.explanation);
            for target in standard_targets() {
                println!("  {} ({})", target.name, target.path_pattern);
                if let Some(note) = target.protection_note {
                    println!("    note: {note}");
                }
            }
        }
        Command::Escape { udid, ip, item } => {
            let t = AfcTransport::new(&udid, &ip);
            println!("Escape to item {item:?} via Photos route:\n");
            // The escape needs a carrier bookmark + on-device XPC.
            // Over wireless AFC we can only probe the media domain.
            println!("  (wireless AFC cannot resolve bookmarks; use on-device XPC for the escape)");
            println!("  Checking if {item} is within the AFC media domain...");
            let probe = t.probe_path(&item).await;
            match probe {
                Ok(p) if p.exists => println!(
                    "  [REACHABLE] {item}: dir={}, entries={:?}",
                    p.is_dir, p.entry_count
                ),
                Ok(_) => println!("  [MISSING] {item}: within AFC media domain but absent"),
                Err(e) => println!("  [NEEDS ESCAPE] {item}: {e}"),
            }
        }
        Command::Map => {
            println!("Common app-container targets:\n");
            for app in top_targets() {
                println!("  {} ({})", app.name, app.bundle_id);
                for s in &app.surfaces {
                    let flag = if s.interesting { "[HIT] " } else { "[   ] " };
                    println!("    {flag}{:10} {}", format!("{:?}", s.kind), s.path);
                    println!("          {}", s.note);
                }
                println!();
            }
        }
        Command::Enumerate { bundle } => {
            let targets = top_targets();
            let app = targets.iter().find(|a| a.bundle_id == bundle);
            match app {
                Some(app) => {
                    println!(
                        "Enumeration commands for {} ({}):\n",
                        app.name, app.bundle_id
                    );
                    for cmd in enumerate_commands(app) {
                        println!("  {cmd}");
                    }
                }
                None => {
                    eprintln!("Bundle {bundle} not in top targets. Known:");
                    for a in &targets {
                        eprintln!("  {}", a.bundle_id);
                    }
                    std::process::exit(1);
                }
            }
        }
    }

    Ok(())
}
