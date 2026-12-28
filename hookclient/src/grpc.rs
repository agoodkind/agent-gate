//! Asks the daemon for an instruction with tonic over a Unix socket.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::Code;
use tonic::transport::Endpoint;

use crate::{lock, request};
use messages::agent_gate_d_client::AgentGateDClient;
use messages::{HookInstruction, HookProcessRequest};

#[allow(clippy::all, clippy::pedantic)]
pub mod messages {
    tonic::include_proto!("agentgate");
}

/// Returns the instruction, or nothing when the daemon does not answer in time.
pub fn ask(folder: &Path, event: HookProcessRequest, wait: Duration) -> Option<HookInstruction> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .ok()?;
    runtime.block_on(async {
        tokio::time::timeout(wait, instruction(folder, event))
            .await
            .ok()?
    })
}

async fn instruction(folder: &Path, mut event: HookProcessRequest) -> Option<HookInstruction> {
    // The daemon is not replaced while this file has a lock.
    let _lock = lock::share(folder).await.ok()?;
    let socket: PathBuf = folder.join("daemon.sock");
    let connector = tower::service_fn(move |_: tonic::transport::Uri| {
        let socket = socket.clone();
        async move { UnixStream::connect(socket).await.map(TokioIo::new) }
    });
    let channel = Endpoint::from_static("http://localhost")
        .connect_with_connector(connector)
        .await
        .ok()?;
    let mut client = AgentGateDClient::new(channel);

    loop {
        match client.hook_process(event.clone()).await {
            Ok(answer) => {
                let answer = answer.into_inner();
                if answer.send_variables.is_empty() || event.variables_sent {
                    return Some(answer);
                }

                request::add_paths(&mut event, answer.send_variables);
            }
            // An older daemon answers, but it does not know this call.
            Err(status) if status.code() == Code::Unimplemented => {
                return Some(HookInstruction {
                    start_full_program: true,
                    ..HookInstruction::default()
                });
            }
            Err(_) => return None,
        }
    }
}
