//! A supervised executor keeps state outside its immutable project bundle.
//! A local probe requires both a live event loop and a successful claim poll.
use super::*;
use std::{
    os::unix::fs::FileTypeExt,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    signal::unix::{Signal, SignalKind, signal},
};

const SOCKET: &str = ".ready.sock";

pub(super) fn state_dir() -> Option<PathBuf> {
    env::var_os("CELLS_TASK_STATE_DIR").map(PathBuf::from)
}

pub(crate) struct Shutdown {
    term: Signal,
    interrupt: Signal,
}

impl Shutdown {
    pub(crate) fn install() -> io::Result<Self> {
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }
    pub(super) async fn wait(&mut self) {
        tokio::select! {
            _ = self.term.recv()=>(),
            _ = self.interrupt.recv()=>(),
        }
    }
}

pub(super) fn prepare(dir: &Path, project: &Path) -> io::Result<()> {
    if !dir.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => fs::File::open(dir.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    private(dir)?;
    let state = dir.canonicalize()?;
    let source = project.canonicalize()?;
    if state.starts_with(&source) || source.starts_with(&state) {
        return Err(io::Error::other("Project and task state must be separate"));
    }
    Ok(())
}

// Four 8 MiB artifacts plus room for journals, receipts and metadata.
// A storage check can never guarantee a later write. Recovery still fails
// closed if the volume fills or becomes unavailable after a successful poll.
fn capacity(blocks: u64, size: u64, total_inodes: u64, inodes: u64) -> bool {
    blocks.saturating_mul(size) >= 64 * 1024 * 1024 && (total_inodes == 0 || inodes >= 32)
}

pub(super) fn available(dir: &Path) -> bool {
    private(dir).is_ok()
        && rustix::fs::access(
            dir,
            rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
        )
        .is_ok()
        && rustix::fs::statvfs(dir).is_ok_and(|v| {
            !v.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY)
                && capacity(
                    v.f_bavail,
                    if v.f_frsize == 0 {
                        v.f_bsize
                    } else {
                        v.f_frsize
                    },
                    v.f_files,
                    v.f_favail,
                )
        })
}

pub(super) struct Health {
    enabled: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Health {
    // The caller already owns the exclusive journal lock.
    pub(super) fn start(dir: &Path) -> io::Result<Self> {
        let socket = dir.join(SOCKET);
        match socket.symlink_metadata() {
            Ok(m) if m.file_type().is_socket() => fs::remove_file(&socket)?,
            Ok(_) => return Err(io::Error::other("Unexpected readiness path")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(socket)?;
        let enabled = Arc::new(AtomicBool::new(false));
        let flag = enabled.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    eprintln!("Executor probe unavailable. Retrying local accept.");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let _ = client
                    .write_u8(u8::from(flag.load(Ordering::Acquire)))
                    .await;
            }
        });
        Ok(Self { enabled, task })
    }
    pub(super) fn set(&self, value: bool) {
        self.enabled.store(value, Ordering::Release)
    }
}

impl Drop for Health {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn probe(dir: &Path) -> io::Result<()> {
    private(dir)?;
    let mut client = UnixStream::connect(dir.join(SOCKET)).await?;
    if client.read_u8().await? != 1 {
        return Err(io::Error::other("Executor unavailable"));
    }
    Ok(())
}

pub(crate) async fn ready() -> io::Result<()> {
    let dir = state_dir().ok_or(io::ErrorKind::InvalidInput)?;
    timeout(Duration::from_secs(2), probe(&dir)).await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::tests::Fixture;
    #[test]
    fn require_journal_headroom() {
        assert!(capacity(16384, 4096, 100, 32));
        assert!(!capacity(16383, 4096, 100, 32));
        assert!(!capacity(16384, 4096, 100, 31));
        assert!(capacity(16384, 4096, 0, 0));
        assert!(!available(Path::new("/nonexistent-cells-volume")));
    }

    #[tokio::test]
    async fn readiness_is_local_live_and_not_reused_after_restart() {
        let f = Fixture::new();
        let dir = f.project().dir.join("state");
        let source = Fixture::new();
        prepare(&dir, &source.project().dir).unwrap();
        let service = Health::start(&dir).unwrap();
        assert!(probe(&dir).await.is_err());
        service.set(true);
        probe(&dir).await.unwrap();
        service.set(false);
        assert!(probe(&dir).await.is_err());
        drop(service);
        tokio::task::yield_now().await;
        prepare(&dir, &source.project().dir).unwrap();
        let _new = Health::start(&dir).unwrap();
        assert!(probe(&dir).await.is_err());
    }
    #[test]
    fn preserve_unexpected_files_and_refuse_symlinked_journals() {
        let f = Fixture::new();
        let dir = f.project().dir;
        assert!(prepare(&dir, &dir).is_err());
        fs::write(dir.join(SOCKET), b"keep").unwrap();
        assert!(Health::start(&dir).is_err());
        assert_eq!(fs::read(dir.join(SOCKET)).unwrap(), b"keep");
        std::os::unix::fs::symlink(&dir, dir.join("other")).unwrap();
        assert!(prepare(&dir.join("other"), &dir).is_err());
        assert!(prepare(Path::new("relative"), &dir).is_err());
    }
}
