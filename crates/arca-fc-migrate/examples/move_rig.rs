//! Drives two privileged helpers in disposable machines for the move proof
//! (`scripts/fc-move-proof`). It replaces only the paired Link between them,
//! and can hold the stream at one frame so that the proof cuts it there.
//!
//! `api ROOT METHOD PATH [JSON]` calls a Firecracker API socket.
//! `listen ADDRESS HELPER ARGS...` serves one connection with the target's helper.
//! `relay ADDRESS HOLD HELPER ARGS...` connects the source's helper. HOLD is
//! `none` or a frame, such as `Ready`, `Proof:activate` or `RoundDone:2`.
use arca_fc_migrate::transport::{FramedStream, MigrateFrame, MigrationStream};
use std::{path::Path, process::Stdio, sync::Mutex};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
};

type Failure = Box<dyn std::error::Error>;

fn helper(words: &[String]) -> std::io::Result<Child> {
    Command::new(&words[0])
        .args(&words[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
}

/// A frame's name for HOLD, without its count.
fn frame_name(frame: &MigrateFrame) -> String {
    let value = serde_json::to_value(frame).expect("a frame is plain data");
    let name = value["type"].as_str().expect("frame type").to_owned();
    match value["cert"]["kind"].as_str() {
        Some(kind) => format!("{name}:{kind}"),
        None => name,
    }
}

/// Counts down to the frame at which the whole stream stops for good.
struct Hold(Mutex<Option<(String, usize)>>);

impl Hold {
    fn parse(text: &str) -> Self {
        let hold = (text != "none").then(|| match text.rsplit_once(':') {
            Some((name, count)) if count.parse::<usize>().is_ok() => {
                (name.to_owned(), count.parse().expect("checked above"))
            }
            _ => (text.to_owned(), 1),
        });
        Self(Mutex::new(hold))
    }

    async fn pass(&self, frame: &MigrateFrame) {
        let name = frame_name(frame);
        let held = {
            let mut hold = self.0.lock().expect("hold");
            match hold.as_mut() {
                Some((wanted, count)) if *wanted == name => {
                    *count -= 1;
                    *count == 0
                }
                _ => false,
            }
        };
        if held {
            println!("HELD {name}");
            std::future::pending::<()>().await;
        }
    }
}

async fn forward(
    from: impl AsyncRead + Unpin + Send,
    to: impl AsyncWrite + Unpin + Send,
    hold: &Hold,
) {
    let mut from = FramedStream::new(tokio::io::join(from, tokio::io::sink()));
    let mut to = FramedStream::new(tokio::io::join(tokio::io::empty(), to));
    while let Ok(frame) = from.recv().await {
        if let MigrateFrame::HotResult { .. } | MigrateFrame::SettleResult { .. } = frame {
            println!("{}", serde_json::to_string(&frame).expect("result"));
            break;
        }
        hold.pass(&frame).await;
        if to.send(frame).await.is_err() {
            break;
        }
    }
    let _ = to.into_inner().shutdown().await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args[0].as_str() {
        "api" => {
            let body = args.get(4).map(|text| serde_json::from_str(text));
            let socket = Path::new(&args[1]).join(arca_fc_api::API_SOCKET);
            if args[2] != "GET" {
                arca_fc_api::wait_socket(&socket, std::time::Duration::from_secs(10))?;
            }
            let reply = arca_fc_api::call(&socket, &args[2], &args[3], body.transpose()?.as_ref())?;
            println!("{reply}");
        }
        "listen" => {
            let listener = TcpListener::bind(&args[1]).await?;
            println!("LISTENING");
            let (mut socket, _) = listener.accept().await?;
            let mut child = helper(&args[2..])?;
            let mut input = child.stdin.take().expect("helper input");
            let mut output = child.stdout.take().expect("helper output");
            let (mut read, mut write) = socket.split();
            let upload = async {
                let _ = tokio::io::copy(&mut read, &mut input).await;
                // The helper sees the end of the stream, as over a Link.
                drop(input);
                std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = tokio::io::copy(&mut output, &mut write) => (),
                () = upload => (),
            }
            let _ = write.shutdown().await;
            println!("{}", child.wait().await?);
        }
        "relay" => {
            let hold = Hold::parse(&args[2]);
            let mut socket = TcpStream::connect(&args[1]).await?;
            let mut child = helper(&args[3..])?;
            let input = child.stdin.take().expect("helper input");
            let output = child.stdout.take().expect("helper output");
            let (read, write) = socket.split();
            let down = async {
                forward(read, input, &hold).await;
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = forward(output, write, &hold) => (),
                () = down => (),
            }
            println!("{}", child.wait().await?);
        }
        _ => return Err("expected api, listen or relay".into()),
    }
    Ok(())
}
