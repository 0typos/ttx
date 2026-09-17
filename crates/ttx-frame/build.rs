fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=../../proto/frames.proto");
    prost_build::compile_protos(&["../../proto/frames.proto"], &["../../proto"])
}
