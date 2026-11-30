use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=protos/common.proto");
    println!("cargo:rerun-if-changed=protos/extensions.proto");
    println!("cargo:rerun-if-env-changed=PROTOC");
    println!("cargo:rerun-if-env-changed=PROTOC_INCLUDE");

    let protoc = std::env::var_os("PROTOC")
        .map(PathBuf::from)
        .or_else(|| protoc_bin_vendored::protoc_bin_path().ok())
        .or_else(|| which::which("protoc").ok())
        .expect("protoc not found; install protobuf or set PROTOC");

    let include = std::env::var_os("PROTOC_INCLUDE")
        .map(PathBuf::from)
        .or_else(|| protoc_bin_vendored::include_path().ok())
        .unwrap_or_else(|| PathBuf::from("/usr/local/include"));

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set")).join("protos");
    std::fs::create_dir_all(&out_dir).expect("failed to create OUT_DIR/protos");

    protobuf_codegen::Codegen::new()
        .protoc_path(&protoc)
        .out_dir(&out_dir)
        .inputs(&["protos/common.proto", "protos/extensions.proto"])
        .include(".")
        .include(&include)
        .run()
        .expect("Running protoc failed.");

    let dst_dir = PathBuf::from("src/protos");
    std::fs::create_dir_all(&dst_dir).expect("failed to create src/protos");
    for entry in std::fs::read_dir(&out_dir).expect("failed to read OUT_DIR/protos") {
        let entry = entry.expect("failed to read generated proto entry");
        let src = entry.path();
        if !src.is_file() {
            continue;
        }
        let dst = dst_dir.join(entry.file_name());
        let new_bytes = std::fs::read(&src).expect("failed to read generated proto");
        let unchanged = std::fs::read(&dst).map(|old| old == new_bytes).unwrap_or(false);
        if !unchanged {
            std::fs::write(&dst, &new_bytes).expect("failed to update src/protos file");
        }
    }
}
