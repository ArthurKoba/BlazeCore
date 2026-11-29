#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    #[cfg(unix)]
    // At process entry, --inherit-tun-fd explicitly transfers descriptors from the launcher.
    unsafe {
        blazecore::cli::standalone_main();
    }
    #[cfg(not(unix))]
    blazecore::cli::main();
}
