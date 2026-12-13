pub fn init_check() -> Result<winfsp::FspInit, winfsp::FspError> {
    winfsp::winfsp_init()
}
