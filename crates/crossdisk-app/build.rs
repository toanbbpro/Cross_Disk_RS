use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    winfsp::build::winfsp_link_delayload();
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = new_manifest("CrossDiskRS");
        embed_manifest(manifest).expect("unable to embed Windows manifest");
    }
}
