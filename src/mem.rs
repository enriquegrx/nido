//! Handing freed memory back to the operating system.

/// glibc keeps freed memory in its arenas instead of returning it, so after a large
/// structure is dropped (a replaced Kyoto node and the headers it held) the process
/// would stay at its peak size. Ask it to release the free pages. No-op elsewhere.
pub fn release_freed() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only returns free pages; it touches no live allocation.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Release freed memory once a replaced node had time to stop and drop its data.
pub fn release_freed_later() {
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        release_freed();
    });
}
