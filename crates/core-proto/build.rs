fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("vendored protoc binary must exist for target host");
    std::env::set_var("PROTOC", protoc);

    let mut config = prost_build::Config::new();
    config.type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]");
    config
        .compile_protos(&["../../proto/coval.proto"], &["../../proto"])
        .expect("failed to compile proto/coval.proto");

    println!("cargo:rerun-if-changed=../../proto/coval.proto");
}
