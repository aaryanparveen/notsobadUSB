#[path = "../../../src/gate/diskfs.rs"]
#[allow(dead_code)]
mod diskfs;

fn main() {
    let _ = diskfs::Limits::default();
}
