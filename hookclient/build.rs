//! Generates the messages and the client from the proto file of the daemon, and the
//! list of variables from the file that the daemon also reads.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../api/daemon.proto");
    let files = protox::compile(["daemon.proto"], ["../api"])?;
    tonic_prost_build::configure()
        .build_server(false)
        .build_transport(false)
        .compile_fds(files)?;

    let list = "../internal/hook/classification-variables.txt";
    println!("cargo:rerun-if-changed={list}");
    let names: Vec<String> = std::fs::read_to_string(list)?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let folder = std::path::PathBuf::from(std::env::var("OUT_DIR")?);
    std::fs::write(
        folder.join("variables.rs"),
        format!("const VARIABLES: &[&str] = &{names:?};\n"),
    )?;

    Ok(())
}
