//! Bounded reads from the host tools. Command output stays with the caller and stderr is discarded.

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_OUTPUT: u64 = 1024 * 1024;

pub(crate) fn output(command: &mut Command, timeout: Duration) -> Option<(i32, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let reader = child.stdout.take().and_then(|stdout| {
        thread::Builder::new()
            .spawn(move || {
                let mut bytes = Vec::new();
                stdout.take(MAX_OUTPUT + 1).read_to_end(&mut bytes).ok()?;
                (bytes.len() as u64 <= MAX_OUTPUT).then_some(bytes)
            })
            .ok()
    });
    if let Some(reader) = reader {
        // A descendant may still hold the output pipe after the child exits. Wait for both under the same deadline.
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) if reader.is_finished() => {
                    return Some((status.code()?, reader.join().ok()??));
                }
                Ok(_) => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }
    let _ = child.kill();
    // A device command can be stuck in the kernel even after kill. Reap it away from the sampler.
    let _ = thread::Builder::new().spawn(move || child.wait());
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_preserves_exit_bits_and_bounds_the_command() {
        let (code, bytes) =
            output(Command::new("false").arg("ignored"), Duration::from_secs(2)).unwrap();
        assert_eq!(code, 1);
        assert!(bytes.is_empty());

        let start = Instant::now();
        assert!(output(Command::new("sleep").arg("3"), Duration::from_millis(30)).is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
