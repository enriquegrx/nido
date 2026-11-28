// Each server binds a new ephemeral port. A conflict must come from the shared data,
// and exiting the first process must release the operating system lock.
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path) -> Server {
    Server(
        Command::new(env!("CARGO_BIN_EXE_neutrino"))
            .args([
                "--network",
                "regtest",
                "--listen-port",
                "0",
                "--no-browser",
                "--data-dir",
            ])
            .arg(dir)
            .env("NIDO_RPC_PASSWORD", "local-test")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

fn wait_for_lock(dir: &Path, server: &mut Server) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server exited before locking"
        );
        if File::options()
            .read(true)
            .write(true)
            .open(dir.join(".nido.lock"))
            .is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
        {
            return;
        }
        assert!(
            Instant::now() < until,
            "server never locked {}",
            dir.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn independent_ports_cannot_write_the_same_data_directory() {
    let root: PathBuf = std::env::temp_dir().join(format!("nido-lock-test-{}", std::process::id()));
    let dir = root.join("a");
    let other = root.join("b");
    {
        let mut first = start(&dir);
        wait_for_lock(&dir, &mut first);
        let mut second = start(&dir);
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = second.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(1));
                break;
            }
            assert!(Instant::now() < until, "second writer did not exit");
            std::thread::sleep(Duration::from_millis(25));
        }
        let mut independent = start(&other);
        wait_for_lock(&other, &mut independent);
        drop(first);
        let mut restarted = start(&dir);
        wait_for_lock(&dir, &mut restarted);
    }
    std::fs::remove_dir_all(root).unwrap();
}
