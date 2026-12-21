// SPDX-License-Identifier: MPL-2.0
//! Private POSIX adapter. No callbacks into libzmq from runtime workers.
//! A context owns one runtime. Port handles are owned by the corresponding
//! libzmq listener or outbound session and never outlive their context.
mod dht;
mod network;
use iroh::{PublicKey, RelayUrl, SecretKey};
use network::{Node, Ready};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    ffi::{CStr, c_char, c_int},
    io,
    net::SocketAddr,
    os::unix::{
        io::{AsRawFd, IntoRawFd},
        net::UnixDatagram,
    },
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

struct Service {
    queue: Arc<Queue>,
    timeout: Duration,
    cancel: CancellationToken,
    window: u64,
}
struct Queue {
    signal: UnixDatagram,
    closed: AtomicBool,
    items: Mutex<std::collections::VecDeque<Result<Ready, i32>>>,
}
impl Queue {
    fn send(&self, item: Result<Ready, i32>) -> bool {
        let mut items = self.items.lock();
        if self.closed.load(Ordering::Acquire) || items.len() >= 128 {
            return false;
        }
        loop {
            match self.signal.send(&[1]) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        items.push_back(item);
        true
    }
}
struct Port {
    reader: UnixDatagram,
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
    let (reader, signal) = UnixDatagram::pair().map_err(errno)?;
    reader.set_nonblocking(true).map_err(errno)?;
    signal.set_nonblocking(true).map_err(errno)?;
    let service = Arc::new(Service {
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
    e.raw_os_error().unwrap_or(libc::EIO)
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
#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_open(
    reg: &Registry,
    c: &Config,
    key: *const Key,
    s: *const c_char,
    out: &mut *mut Port,
) -> i32 {
    guard(|| {
        let port = open(reg, c, unsafe { key.as_ref() }.copied(), unsafe {
            string(s)
        }?)?;
        let fd = port.reader.as_raw_fd();
        *out = Box::into_raw(port);
        Ok(fd)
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
extern "C" fn zmi_take(port: &Port, peer: &mut Key, control: &mut *mut network::Control) -> i32 {
    guard(|| {
        port.reader.recv(&mut [0]).map_err(errno)?;
        let ready = port
            .service
            .queue
            .items
            .lock()
            .pop_front()
            .ok_or(libc::EAGAIN)??;
        *peer = ready.peer;
        *control = Box::into_raw(Box::new(ready.control));
        Ok(ready.stream.into_raw_fd())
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
        match kind {
            1 => {
                url(v)?;
            }
            2 => {
                address(v)?;
            }
            _ => {}
        }
        Ok(0)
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
