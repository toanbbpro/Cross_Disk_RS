use crate::error::{Error, Result};

pub type NodeId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone)]
pub struct VolumeInfo {
    pub label: String,
    pub fs_name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub read_only: bool,
    pub case_sensitive: bool,
    pub block_size: u32,
    pub dirty_journal: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Attr {
    pub id: NodeId,
    pub kind: NodeKind,
    pub size: u64,
    pub alloc_size: u64,
    /// Unix timestamps in nanoseconds since 1970-01-01T00:00:00Z.
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub btime_ns: i64,
    pub mode: u32,
    pub nlink: u32,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub id: NodeId,
    pub attr: Attr,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SetTimes {
    pub atime_ns: Option<i64>,
    pub mtime_ns: Option<i64>,
    pub ctime_ns: Option<i64>,
    pub btime_ns: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenOptions {
    pub writable: bool,
    pub password: Option<String>,
    pub experimental_apfs_rw: bool,
    pub allow_unjournaled_rw: bool,
}

pub trait Filesystem: Send + Sync {
    fn volume(&self) -> VolumeInfo;
    fn is_disconnected(&self) -> bool {
        false
    }
    fn check_online(&self) -> Result<()> {
        if self.is_disconnected() {
            Err(Error::DeviceDisconnected)
        } else {
            Ok(())
        }
    }
    fn root(&self) -> NodeId;
    fn lookup(&self, parent: NodeId, name: &str) -> Result<NodeId>;
    fn getattr(&self, id: NodeId) -> Result<Attr>;
    fn readdir(&self, dir: NodeId) -> Result<Vec<DirEntry>>;
    fn is_dir_empty(&self, dir: NodeId) -> Result<bool> {
        Ok(self.readdir(dir)?.is_empty())
    }
    fn read(&self, id: NodeId, off: u64, buf: &mut [u8]) -> Result<usize>;
    fn readlink(&self, id: NodeId) -> Result<String>;

    fn create(&self, _parent: NodeId, _name: &str, _kind: NodeKind) -> Result<NodeId> {
        Err(Error::ReadOnly)
    }
    fn write(&self, _id: NodeId, _off: u64, _data: &[u8]) -> Result<usize> {
        Err(Error::ReadOnly)
    }
    fn set_len(&self, _id: NodeId, _len: u64) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn set_times(&self, _id: NodeId, _t: SetTimes) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn remove(&self, _parent: NodeId, _name: &str) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn rename(
        &self,
        _src_parent: NodeId,
        _src_name: &str,
        _dst_parent: NodeId,
        _dst_name: &str,
        _replace: bool,
    ) -> Result<()> {
        Err(Error::ReadOnly)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn unmount(&self) -> Result<()> {
        self.flush()
    }
}
