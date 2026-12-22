fn main() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/account-vectors.json");
    let text = serde_json::to_string_pretty(&vaultspec_account::vectors::generate()).unwrap() + "\n";
    std::fs::write(path, text).expect("write vectors");
    println!("wrote {path}");
}
