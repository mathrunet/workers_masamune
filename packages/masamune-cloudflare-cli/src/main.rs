use std::io::{self, Read};

use masamune_cloudflare_cli::{MigrateRequest, handle_migrate_request};

fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read stdin: {err}");
        std::process::exit(1);
    }
    let req: MigrateRequest = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("invalid migrate JSON request: {err}");
            std::process::exit(2);
        }
    };
    let resp = handle_migrate_request(&req);
    match serde_json::to_string_pretty(&resp) {
        Ok(out) => println!("{out}"),
        Err(err) => {
            eprintln!("failed to serialize migrate response: {err}");
            std::process::exit(1);
        }
    }
}
