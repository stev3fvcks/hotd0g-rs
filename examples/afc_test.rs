use hotd0g::afc_transport::AfcTransport;
use hotd0g::transport::Transport;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: {} <udid> <ip>", args[0]);
        eprintln!("Example: {} 00000000-0000000000000000 192.0.2.10", args[0]);
        std::process::exit(1);
    }

    let udid = &args[1];
    let ip = &args[2];

    println!("Creating AFC transport for {} @ {}", udid, ip);
    let transport = AfcTransport::new(udid, ip);

    println!("\n=== Probing /DCIM ===");
    match transport.probe_path("/DCIM").await {
        Ok(probe) => {
            println!("exists: {}", probe.exists);
            println!("is_dir: {}", probe.is_dir);
            println!("entry_count: {:?}", probe.entry_count);
        }
        Err(e) => println!("error: {}", e),
    }

    println!("\n=== Listing /DCIM ===");
    match transport.list_dir("/DCIM").await {
        Ok(entries) => {
            println!("Found {} entries:", entries.len());
            for entry in entries.iter().take(10) {
                println!("  {}", entry);
            }
            if entries.len() > 10 {
                println!("  ... and {} more", entries.len() - 10);
            }
        }
        Err(e) => println!("error: {}", e),
    }

    println!("\n=== Reading a file from /DCIM ===");
    if let Ok(entries) = transport.list_dir("/DCIM/100APPLE").await {
        if let Some(first_file) = entries
            .iter()
            .find(|e| e.ends_with(".HEIC") || e.ends_with(".JPG") || e.ends_with(".MOV"))
        {
            println!("Reading: {}", first_file);
            match transport.read_file(first_file, 0, 1024).await {
                Ok(data) => {
                    println!("Read {} bytes", data.len());
                    let hex: Vec<String> =
                        data.iter().take(16).map(|b| format!("{:02x}", b)).collect();
                    println!("First 16 bytes (hex): {}", hex.join(" "));
                }
                Err(e) => println!("error: {}", e),
            }
        } else {
            println!("No image found in /DCIM/100APPLE");
        }
    }

    let test_remote = "/Downloads/hotd0g_test.txt";
    println!("\n=== Writing a test file to {test_remote} ===");
    let test_data = b"hotd0g test file\nThis is a test from the Rust implementation.\n";
    match transport.write_file(test_remote, test_data).await {
        Ok(()) => println!("Wrote {} bytes", test_data.len()),
        Err(e) => println!("error: {}", e),
    }

    println!("\n=== Reading it back ===");
    match transport.read_file(test_remote, 0, 1024).await {
        Ok(data) => {
            println!("Read back {} bytes:", data.len());
            println!("{}", String::from_utf8_lossy(&data));
            assert_eq!(data, test_data, "round-trip mismatch!");
            println!("Round-trip OK");
        }
        Err(e) => println!("error: {}", e),
    }

    println!("\n=== Cleaning up ===");
    let mut cmd = tokio::process::Command::new("pymobiledevice3");
    cmd.args(["afc", "rm", test_remote, "--udid", udid]);
    match cmd.output().await {
        Ok(output) if output.status.success() => println!("Removed {test_remote}"),
        _ => println!("Cleanup failed"),
    }

    println!("\nDone!");
    Ok(())
}
