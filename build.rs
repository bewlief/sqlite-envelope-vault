fn main(){
//自动清理重构前旧的单文件 src/hardware.rs 与 src/hardware/keychain.rs

let old_hardware = std::path::Path::new("src/hardware.rs");if old_hardware.exists() {let  = std::fs::remove_file(old_hardware);
if old_keychain.exists() {let  = std::fs::remove_file(old_keychain);
let old_keychain = std::path::Path::new("src/hardware/keychain.rs");
}}
