pub mod block;
pub mod error;
pub mod partition;
pub mod probe;
pub mod vfs;
#[cfg(windows)]
pub mod windows_disk;

pub use block::{
    BlockDevice, CachedDevice, FileBlockDevice, MemBlockDevice, PartitionSlice, read_exact_at,
    write_all_at,
};
pub use error::{Error, Result};
pub use partition::{Partition, PartitionScheme, parse_partitions};
pub use probe::{FsKind, ProbeInfo, probe, probe_detailed};
pub use vfs::{Attr, DirEntry, Filesystem, NodeId, NodeKind, OpenOptions, SetTimes, VolumeInfo};
#[cfg(windows)]
pub use windows_disk::{DiskInfo, WindowsDiskDevice, list_physical_disks};
