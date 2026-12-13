fn main() {
    match crossdisk_winfsp::init_check() {
        Ok(_) => println!("crossdisk-cli stub: WinFsp OK"),
        Err(e) => println!("crossdisk-cli stub: WinFsp init error: {e:?}"),
    }
}
