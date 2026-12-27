//! Calls the daemon with tonic over a Unix socket.

use std::path::PathBuf;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint};

use crate::Failure;

#[allow(clippy::all, clippy::pedantic)]
pub mod messages {
    tonic::include_proto!("agentgate");
}

pub type Client = messages::agent_gate_d_client::AgentGateDClient<Channel>;

pub async fn open(path: PathBuf) -> Result<Client, Failure> {
    let connector = tower::service_fn(move |_: tonic::transport::Uri| {
        let path = path.clone();
        async move { UnixStream::connect(path).await.map(TokioIo::new) }
    });
    let channel = Endpoint::from_static("http://localhost")
        .connect_with_connector(connector)
        .await
        .map_err(|_| Failure::Unusual)?;

    Ok(Client::new(channel))
}

/// Runs the calls, and stops them at the time limit.
pub fn run<T>(
    work: impl Future<Output = Result<T, Failure>>,
    remaining: impl Fn() -> Option<Duration>,
) -> Result<T, Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let mut work = std::pin::pin!(work);
        while let Some(limit) = remaining() {
            if let Ok(result) = tokio::time::timeout(limit, &mut work).await {
                return result;
            }
        }

        Err(Failure::Expired)
    })
}
