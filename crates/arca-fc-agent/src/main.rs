//! `arca-fc-agent`: listens on vsock port 52 inside a Firecracker job machine and answers the host, one request per
//! connection, each connection on its own thread (a `wait` may block while the host asks for the logs).

use std::sync::Arc;

use arca_fc_agent::system::SystemGuest;
use arca_fc_agent::{PORT, serve};

mod vsock;

fn main() {
    let listener = match vsock::listen(PORT) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("arca-fc-agent: vsock port {PORT}: {error}");
            std::process::exit(1);
        }
    };
    let guest = Arc::new(SystemGuest::new());
    loop {
        match vsock::accept(&listener) {
            Ok(stream) => {
                let guest = Arc::clone(&guest);
                std::thread::spawn(move || {
                    if let Err(error) = serve(stream, guest.as_ref()) {
                        eprintln!("arca-fc-agent: {error}");
                    }
                });
            }
            Err(error) => {
                eprintln!("arca-fc-agent: accept: {error}");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}
