//! `arks-probe <bind-ip> <url>`: exits 0 only when an HTTP/3 GET of `url`, sent to
//! `<bind-ip>` with SNI and certificate verification for the URL's host, answers
//! 200 within 8 seconds. The deploy helper runs it as the service user.

#[path = "../modules/h3_probe.rs"]
mod h3_probe;
// The server half of tls_profile is not used here.
#[allow(dead_code)]
#[path = "../modules/tls_profile.rs"]
mod tls_profile;

use std::process::ExitCode;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(8);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [ip, url] = args.as_slice() else {
        eprintln!("usage: arks-probe <bind-ip> <https-url>");
        return ExitCode::from(2);
    };
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
        eprintln!("arks-probe: {ip:?} is not an IP address");
        return ExitCode::from(2);
    };
    if let Err(e) = tls_profile::install_default_provider() {
        eprintln!("arks-probe: crypto module: {e}");
        return ExitCode::from(1);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("arks-probe: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let result = runtime.block_on(async {
        tokio::time::timeout(LIMIT, h3_probe::get_status(ip, url, h3_probe::web_roots())).await
    });
    match result {
        Ok(Ok(200)) => {
            println!("200");
            ExitCode::SUCCESS
        }
        Ok(Ok(status)) => {
            eprintln!("arks-probe: status {status}");
            ExitCode::from(1)
        }
        Ok(Err(e)) => {
            eprintln!("arks-probe: {e}");
            ExitCode::from(1)
        }
        Err(_) => {
            eprintln!("arks-probe: no answer within {LIMIT:?}");
            ExitCode::from(1)
        }
    }
}
