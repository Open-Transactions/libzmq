// SPDX-License-Identifier: MPL-2.0
//! Private socket adapter. No callbacks into libzmq from runtime workers.
//! A context owns one runtime. Port handles are owned by the corresponding
//! libzmq listener or outbound session and never outlive their context.
mod dht;
mod network;
mod platform;
use iroh::{PublicKey, RelayUrl, SecretKey};
use network::{Node, Ready};
use parking_lot::Mutex;
use platform::{Signal, Socket};
use std::{
    collections::HashMap,
    ffi::{CStr, c_char, c_int},
    io,
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::runtime::{Handle, Runtime};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

type Key = [u8; 32];
type Directory = Arc<Mutex<HashMap<(Key, Vec<u8>), Weak<Service>>>>;
#[derive(Clone, Hash, Eq, PartialEq)]
struct Profile {
    id: Key,
    discovery: i32,
    mode: i32,
    relay: Option<RelayUrl>,
}
struct Registry {
    runtime: Runtime,
    nodes: Mutex<HashMap<Profile, Weak<Node>>>,
    directory: Directory,
    tasks: TaskTracker,
    bridges: TaskTracker,
    cancel: CancellationToken,
}
impl Drop for Registry {
    fn drop(&mut self) {
        self.cancel.cancel();
        // Stop setup immediately. Established streams own their own deadlines.
        self.bridges.close();
        self.runtime.block_on(self.bridges.wait());
        self.tasks.close();
        self.runtime.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(4), self.tasks.wait()).await;
        });
    }
}

const MAX_PENDING: usize = 128;
struct Service {
    pending: Arc<tokio::sync::Semaphore>,
    queue: Arc<Queue>,
    timeout: Duration,
    cancel: CancellationToken,
    window: u64,
}
struct Queue {
    signal: Signal,
    closed: AtomicBool,
    items: Mutex<std::collections::VecDeque<Result<Ready, i32>>>,
}
impl Queue {
    // Leave one byte readable until the last item has been removed.
    // The same lock serializes signal transitions and queue mutations.
    fn signal(&self) -> bool {
        loop {
            match platform::notify(&self.signal) {
                Ok(_) => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    fn send(&self, item: Result<Ready, i32>) -> bool {
        let mut items = self.items.lock();
        if self.closed.load(Ordering::Acquire)
            || items.len() >= MAX_PENDING
            || (items.is_empty() && !self.signal())
        {
            return false;
        }
        // EAGAIN and EINTR mean "no completion consumed" at the C boundary.
        // A queued failure has consumed the wakeup and must trigger reconnect.
        items.push_back(item.map_err(|e| match e {
            libc::EAGAIN | libc::EINTR => libc::ECONNABORTED,
            other => other,
        }));
        true
    }

    // A dialer has a single outstanding attempt. Publish the local half
    // under its queue lock and roll it back if listener admission fails.
    fn send_pair(&self, local: Ready, listener: &Self, remote: Ready) -> Result<(), i32> {
        let mut items = self.items.lock();
        if !items.is_empty() || !self.signal() {
            return Err(libc::ENOBUFS);
        }
        if listener.send(Ok(remote)) {
            items.push_back(Ok(local));
        } else {
            items.push_back(Err(libc::ECONNREFUSED));
        }
        Ok(())
    }

    fn take(&self, reader: &Signal) -> Result<Ready, i32> {
        let mut items = self.items.lock();
        if items.len() <= 1 {
            platform::consume(reader).map_err(errno)?;
        }
        items.pop_front().ok_or(libc::EAGAIN)?
    }
}
struct Port {
    reader: Signal,
    service: Arc<Service>,
    node: Arc<Node>,
    directory: Directory,
    alpn: Vec<u8>,
    remote: Option<Key>,
    direct: Option<SocketAddr>,
    relay: Option<RelayUrl>,
    active: AtomicBool,
}
impl Port {
    fn stop(&self) {
        let mut directory = self.directory.lock();
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        self.service.cancel.cancel();
        if self.remote.is_none() {
            self.service.queue.closed.store(true, Ordering::Release);
            self.service.queue.items.lock().clear();
            directory.remove(&(self.node.profile.id, self.alpn.clone()));
            self.node.remove(&self.alpn);
        }
    }
}
impl Drop for Port {
    fn drop(&mut self) {
        self.stop()
    }
}

// All pointers are supplied by the private C++ bridge. Configuration strings
// are NUL terminated and borrowed only for the duration of a synchronous call.
#[repr(C)]
struct Config {
    secret: Key,
    discovery: c_int,
    mode: c_int,
    handover: c_int,
    timeout: c_int,
    window: c_int,
    url: *const c_char,
    addr: *const c_char,
    relay: *const c_char,
}
unsafe fn string<'a>(s: *const c_char) -> Result<&'a str, i32> {
    unsafe { CStr::from_ptr(s) }
        .to_str()
        .map_err(|_| libc::EINVAL)
}
fn url(s: &str) -> Result<Option<RelayUrl>, i32> {
    if s.is_empty() {
        return Ok(None);
    }
    if !s.contains("://") || s.chars().any(char::is_whitespace) {
        return Err(libc::EINVAL);
    }
    let u: RelayUrl = s.parse().map_err(|_| libc::EINVAL)?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(libc::EINVAL);
    }
    Ok(Some(u))
}
fn address(s: &str) -> Result<Option<SocketAddr>, i32> {
    if s.is_empty() {
        return Ok(None);
    }
    let a: SocketAddr = s.parse().map_err(|_| libc::EINVAL)?;
    if a.port() == 0 {
        return Err(libc::EINVAL);
    }
    Ok(Some(a))
}
fn open(reg: &Registry, c: &Config, remote: Option<Key>, service: &str) -> Result<Box<Port>, i32> {
    let secret = SecretKey::from_bytes(&c.secret);
    let profile = Profile {
        id: *secret.public().as_bytes(),
        discovery: c.discovery,
        mode: c.mode,
        relay: if c.mode == 2 {
            Some(url(unsafe { string(c.url) }?)?.ok_or(libc::EINVAL)?)
        } else {
            None
        },
    };
    let alpn = format!("zmtp/3/{service}").into_bytes();
    let direct = address(unsafe { string(c.addr) }?)?;
    let relay = url(unsafe { string(c.relay) }?)?;
    let (reader, signal) = platform::signals().map_err(errno)?;
    let service = Arc::new(Service {
        pending: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING)),
        queue: Arc::new(Queue {
            signal,
            closed: AtomicBool::new(false),
            items: Mutex::default(),
        }),
        timeout: Duration::from_millis(if c.timeout > 0 {
            c.timeout as u64
        } else {
            30000
        }),
        cancel: reg.cancel.child_token(),
        window: if c.window > 0 {
            c.window as u64
        } else {
            1_250_000
        },
    });
    let node = {
        let mut nodes = reg.nodes.lock();
        nodes.retain(|_, v| v.strong_count() > 0);
        if let Some(node) = nodes.get(&profile).and_then(Weak::upgrade) {
            node
        } else {
            // The final owner may have dropped between retain and upgrade.
            // A stale entry for this exact profile is never a conflict.
            if c.handover == 0
                && nodes
                    .iter()
                    .any(|(p, n)| p != &profile && p.id == profile.id && n.strong_count() > 0)
            {
                return Err(libc::EADDRINUSE);
            }
            #[cfg(target_os = "android")]
            {
                *ANDROID_STARTED.lock() = true;
            }
            let n = Arc::new(Node::new(reg, profile.clone(), secret));
            nodes.insert(profile, Arc::downgrade(&n));
            n
        }
    };
    if remote.is_none() {
        reg.runtime.block_on(node.endpoint()).map_err(errno)?;
        let mut dir = reg.directory.lock();
        let key = (node.profile.id, alpn.clone());
        if dir.contains_key(&key) {
            return Err(libc::EADDRINUSE);
        }
        node.insert(alpn.clone(), &service);
        dir.insert(key, Arc::downgrade(&service));
    }
    Ok(Box::new(Port {
        reader,
        service,
        node,
        directory: reg.directory.clone(),
        alpn,
        remote,
        direct,
        relay,
        active: AtomicBool::new(true),
    }))
}
fn errno(e: io::Error) -> i32 {
    #[cfg(unix)]
    return e.raw_os_error().unwrap_or(libc::EIO);
    // Winsock uses WSA* codes, whereas libzmq compares CRT errno values.
    #[cfg(windows)]
    match e.kind() {
        io::ErrorKind::WouldBlock => libc::EAGAIN,
        io::ErrorKind::Interrupted => libc::EINTR,
        io::ErrorKind::TimedOut => libc::ETIMEDOUT,
        io::ErrorKind::AddrInUse => libc::EADDRINUSE,
        io::ErrorKind::AddrNotAvailable => libc::EADDRNOTAVAIL,
        io::ErrorKind::ConnectionRefused => libc::ECONNREFUSED,
        io::ErrorKind::ConnectionAborted => libc::ECONNABORTED,
        io::ErrorKind::ConnectionReset => libc::ECONNRESET,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        _ => libc::EIO,
    }
}
fn guard(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or(Err(libc::EIO))
        .unwrap_or_else(|e| -e)
}
#[unsafe(no_mangle)]
extern "C" fn zmi_new(out: &mut *mut Registry) -> i32 {
    guard(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("ZMQ/iroh")
            .build()
            .map_err(errno)?;
        *out = Box::into_raw(Box::new(Registry {
            runtime,
            nodes: Mutex::default(),
            directory: Directory::default(),
            tasks: TaskTracker::new(),
            bridges: TaskTracker::new(),
            cancel: CancellationToken::new(),
        }));
        Ok(0)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_free(p: *mut Registry) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) })
    }
}
// ndk-context permits one process-wide installation before the first reader.
// Serialize that operation against endpoint startup, including native shells.
#[cfg(target_os = "android")]
static ANDROID_STARTED: Mutex<bool> = Mutex::new(false);

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_init_android(
    vm: *mut std::ffi::c_void,
    app: *mut std::ffi::c_void,
) -> i32 {
    guard(|| {
        if vm.is_null() || app.is_null() {
            return Err(libc::EINVAL);
        }
        let mut started = ANDROID_STARTED.lock();
        if *started {
            return Err(libc::EBUSY);
        }
        *started = true;
        // SAFETY: the VM and application global reference live until process
        // exit. The caller must not separately initialize ndk-context.
        unsafe { iroh::dns::install_android_jni_context(vm, app) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_open(
    reg: &Registry,
    c: &Config,
    key: *const Key,
    s: *const c_char,
    out: &mut *mut Port,
    fd: &mut Socket,
) -> i32 {
    guard(|| {
        let port = open(reg, c, unsafe { key.as_ref() }.copied(), unsafe {
            string(s)
        }?)?;
        *fd = platform::borrow(&port.reader);
        *out = Box::into_raw(port);
        Ok(0)
    })
}
#[unsafe(no_mangle)]
extern "C" fn zmi_stop(port: &Port) {
    port.stop()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_drop(port: *mut Port) {
    drop(unsafe { Box::from_raw(port) })
}
#[unsafe(no_mangle)]
extern "C" fn zmi_dial(port: &Port) -> i32 {
    guard(|| {
        port.dial()?;
        Ok(0)
    })
}
#[unsafe(no_mangle)]
extern "C" fn zmi_take(
    port: &Port,
    peer: &mut Key,
    control: &mut *mut network::Control,
    fd: &mut Socket,
) -> i32 {
    guard(|| {
        let ready = port.service.queue.take(&port.reader)?;
        *peer = ready.peer;
        *control = Box::into_raw(Box::new(ready.control));
        *fd = platform::transfer(ready.stream);
        Ok(0)
    })
}
#[unsafe(no_mangle)]
extern "C" fn zmi_public(seed: &Key, key: &mut Key) {
    *key = *SecretKey::from_bytes(seed).public().as_bytes();
}
#[unsafe(no_mangle)]
extern "C" fn zmi_valid_key(key: &Key) -> bool {
    PublicKey::from_bytes(key).is_ok()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_valid_text(s: *const c_char, kind: i32) -> i32 {
    guard(|| {
        let v = unsafe { string(s) }?;
        if kind == 2 {
            address(v)?;
        }
        Ok(0)
    })
}
// Use the same canonical URL for option readback and node pooling.
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_url(s: *const c_char, out: *mut u8, capacity: usize) -> i32 {
    guard(|| {
        let parsed = url(unsafe { string(s) }?)?.ok_or(libc::EINVAL)?;
        let bytes = parsed.as_str().trim_end_matches('/').as_bytes();
        let len = i32::try_from(bytes.len()).map_err(|_| libc::EINVAL)?;
        if !out.is_null() && bytes.len() <= capacity {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        }
        Ok(len)
    })
}
static TRACING: OnceLock<()> = OnceLock::new();
#[unsafe(no_mangle)]
extern "C" fn zmi_tracing(enable: bool) -> bool {
    if enable {
        TRACING.get_or_init(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_env("IROH_C_LOG"))
                .with_writer(std::io::stderr)
                .try_init();
        });
    }
    TRACING.get().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_failures_never_alias_an_empty_queue() {
        let (reader, signal) = platform::signals().unwrap();
        let queue = Queue {
            signal,
            closed: AtomicBool::new(false),
            items: Mutex::default(),
        };
        for e in [libc::EAGAIN, libc::EINTR, libc::ECONNREFUSED] {
            assert!(queue.send(Err(e)));
        }
        for e in [libc::ECONNABORTED, libc::ECONNABORTED, libc::ECONNREFUSED] {
            assert_eq!(queue.take(&reader).err(), Some(e));
        }
        assert_eq!(queue.take(&reader).err(), Some(libc::EAGAIN));
    }

    #[test]
    fn one_wakeup_covers_a_full_queue_and_rearms() {
        let (reader, signal) = platform::signals().unwrap();
        let queue = Queue {
            signal,
            closed: AtomicBool::new(false),
            items: Mutex::default(),
        };
        for _ in 0..4 {
            for i in 0..MAX_PENDING {
                assert!(queue.send(Err(i as i32 + 1000)));
            }
            assert!(!queue.send(Err(libc::ENOBUFS)));
            for i in 0..MAX_PENDING {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                loop {
                    let err = queue.take(&reader).err();
                    if err != Some(libc::EAGAIN) {
                        assert_eq!(err, Some(i as i32 + 1000));
                        break;
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
            }
            assert_eq!(
                platform::consume(&reader).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn stalled_streams_do_not_block_a_sibling_service() {
        let mut ptr = std::ptr::null_mut();
        assert_eq!(zmi_new(&mut ptr), 0);
        let registry = unsafe { Box::from_raw(ptr) };
        let config = Config {
            secret: [41; 32],
            discovery: 0,
            mode: 0,
            handover: 0,
            timeout: 60000,
            window: 0,
            url: c"".as_ptr(),
            addr: c"".as_ptr(),
            relay: c"".as_ptr(),
        };
        let a = open(&registry, &config, None, "stalled").unwrap();
        let b = open(&registry, &config, None, "healthy").unwrap();
        assert!(Arc::ptr_eq(&a.node, &b.node));
        registry.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(45), async {
                let client = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .relay_mode(iroh::RelayMode::Disabled)
                    .bind()
                    .await
                    .unwrap();
                let server = a.node.endpoint().await.unwrap();
                let port = server
                    .bound_sockets()
                    .into_iter()
                    .find(SocketAddr::is_ipv4)
                    .unwrap()
                    .port();
                let target = iroh::EndpointAddr::new(server.id())
                    .with_ip_addr(([127, 0, 0, 1], port).into());
                let mut held = Vec::new();
                for _ in 0..MAX_PENDING {
                    held.push(client.connect(target.clone(), &a.alpn).await.unwrap());
                }
                while a.service.pending.available_permits() != 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let peer = client.connect(target, &b.alpn).await.unwrap();
                let (mut tx, _rx) = peer.open_bi().await.unwrap();
                tx.write_all(b"healthy").await.unwrap();
                let ready = loop {
                    match b.service.queue.take(&b.reader) {
                        Ok(ready) => break ready,
                        Err(libc::EAGAIN) => tokio::time::sleep(Duration::from_millis(2)).await,
                        Err(e) => panic!("admission failed {e}"),
                    }
                };
                assert_eq!(ready.peer, *client.id().as_bytes());
                assert_eq!(a.service.pending.available_permits(), 0);
                assert_eq!(b.service.pending.available_permits(), MAX_PENDING - 1);
                drop(ready);
                assert_eq!(b.service.pending.available_permits(), MAX_PENDING);
                drop(held);
                client.close().await;
            })
            .await
            .unwrap();
        });
    }
}
