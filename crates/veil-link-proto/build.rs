fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=link.proto");
    prost_build::compile_protos(&["link.proto"], &["."])
}
