use std::sync::Arc;

use crossdisk_core::{BlockDevice, Error, Filesystem, FsKind, OpenOptions, Result, probe};
use crossdisk_ext4::Ext4Fs;
use crossdisk_hfs::HfsFs;

pub fn open_filesystem(
    dev: Arc<dyn BlockDevice>,
    kind_hint: Option<FsKind>,
    opts: &OpenOptions,
) -> Result<Arc<dyn Filesystem>> {
    let kind = kind_hint.unwrap_or_else(|| probe(dev.as_ref()));
    match kind {
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => Ok(Arc::new(Ext4Fs::open(dev, opts)?)),
        FsKind::HfsPlus | FsKind::Hfsx => Ok(Arc::new(HfsFs::open(dev, opts)?)),
        FsKind::Apfs => Err(Error::Unsupported(
            "APFS engine pending Step 6 implementation".into(),
        )),
        FsKind::Unknown => Err(Error::Unsupported("unrecognized filesystem".into())),
    }
}
