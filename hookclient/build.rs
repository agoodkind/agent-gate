//! Generates the messages and the client from the proto file of the daemon.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../api/daemon.proto");
    let files = protox::compile(["daemon.proto"], ["../api"])?;
    tonic_prost_build::configure()
        .build_server(false)
        .build_transport(false)
        .compile_fds(files)?;

    Ok(())
}
