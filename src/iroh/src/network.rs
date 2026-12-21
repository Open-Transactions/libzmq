// SPDX-License-Identifier: MPL-2.0
use super::*;
use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver},
    endpoint::{ConnectOptions, Connection, QuicTransportConfig, VarInt, presets},
};
use std::os::unix::net::UnixStream;
use tokio::{io::copy, sync::OnceCell, time::timeout};

pub(super) struct Ready {
    pub stream: UnixStream,
    pub peer: Key,
    pub control: Control,
}
pub(super) struct Node {
    pub profile: Profile,
    runtime: Handle,
    secret: SecretKey,
    endpoint: OnceCell<Endpoint>,
    services: Mutex<HashMap<Vec<u8>, Weak<Service>>>,
    cancel: CancellationToken,
    tasks: TaskTracker,
    bridges: TaskTracker,
}

fn transport(window: u64) -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_uni_streams(0_u32.into())
        .max_concurrent_bidi_streams(1_u32.into())
        .keep_alive_interval(Duration::from_secs(5))
        .max_idle_timeout(None)
        .receive_window(VarInt::from_u64(window).unwrap())
        .stream_receive_window(VarInt::MAX)
        .build()
}
impl Node {
    pub fn new(reg: &Registry, profile: Profile, secret: SecretKey) -> Self {
        Self {
            profile,
            runtime: reg.runtime.handle().clone(),
            secret,
            endpoint: OnceCell::new(),
            services: Default::default(),
            cancel: reg.cancel.child_token(),
            tasks: reg.tasks.clone(),
            bridges: reg.bridges.clone(),
        }
    }
    pub async fn endpoint(self: &Arc<Self>) -> io::Result<&Endpoint> {
        self.endpoint
            .get_or_try_init(|| async {
                let p = &self.profile;
                let relay = match p.mode {
                    0 => RelayMode::Disabled,
                    2 => RelayMode::Custom(p.relay.clone().unwrap().into()),
                    _ => RelayMode::Default,
                };
                // No stream credit until TLS selects the listening service.
                let mut b = Endpoint::builder(presets::Minimal)
                    .secret_key(self.secret.clone())
                    .relay_mode(relay)
                    .transport_config(transport(0));
                if p.discovery & 1 != 0 {
                    b = b
                        .address_lookup(PkarrPublisher::n0_dns())
                        .address_lookup(PkarrResolver::n0_dns())
                        .address_lookup(DnsAddressLookup::n0_dns());
                }
                if p.discovery & 2 != 0 {
                    b = b.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
                }
                if p.discovery & 4 != 0 {
                    b = b.address_lookup(dht::DeferredDht::new(self.secret.clone()));
                }
                let ep = b.bind().await.map_err(io::Error::other)?;
                self.tasks.spawn(accept(
                    ep.clone(),
                    Arc::downgrade(self),
                    self.cancel.clone(),
                ));
                Ok(ep)
            })
            .await
    }
    pub fn insert(&self, alpn: Vec<u8>, svc: &Arc<Service>) {
        let mut services = self.services.lock();
        services.insert(alpn, Arc::downgrade(svc));
        self.endpoint
            .get()
            .unwrap()
            .set_alpns(services.keys().cloned().collect());
    }
    pub fn remove(&self, alpn: &[u8]) {
        let mut services = self.services.lock();
        services.remove(alpn);
        self.endpoint
            .get()
            .unwrap()
            .set_alpns(services.keys().cloned().collect());
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(ep) = self.endpoint.take() {
            self.tasks
                .spawn_on(async move { ep.close().await }, &self.runtime);
        }
    }
}
// Do not hold a strong node reference while waiting for unauthenticated
// connections. Dropping the last port must be able to cancel these tasks.
async fn accept(ep: Endpoint, node: Weak<Node>, cancel: CancellationToken) {
    let mut pending = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = pending.join_next(), if !pending.is_empty() => {},
            incoming = ep.accept() => {
                let Some(incoming) = incoming else { break };
                if pending.len() >= 128 {
                    incoming.refuse();
                    continue;
                }
                pending.spawn(route(incoming, node.clone()));
            }
        }
    }
}

async fn route(incoming: iroh::endpoint::Incoming, node: Weak<Node>) {
    let started = tokio::time::Instant::now();
    let Ok(Ok(conn)) = timeout(Duration::from_secs(30), incoming.into_future()).await else {
        return;
    };
    let Some(svc) = node
        .upgrade()
        .and_then(|n| n.services.lock().get(conn.alpn()).and_then(Weak::upgrade))
    else {
        return;
    };
    conn.set_receive_window(VarInt::from_u64(svc.window).unwrap());
    let streams = tokio::select! {
        _ = svc.cancel.cancelled() => return,
        result = tokio::time::timeout_at(started + svc.timeout, conn.accept_bi()) => result,
    };
    let ready = match streams {
        Ok(Ok(streams)) => {
            let Some(node) = node.upgrade() else { return };
            bridge(node, conn, streams)
        }
        Ok(Err(_)) => Err(libc::ECONNABORTED),
        Err(_) => Err(libc::ETIMEDOUT),
    };
    svc.queue.send(ready);
}

fn pair() -> Result<(UnixStream, UnixStream), i32> {
    let (a, b) = UnixStream::pair().map_err(errno)?;
    a.set_nonblocking(true).map_err(errno)?;
    b.set_nonblocking(true).map_err(errno)?;
    Ok((a, b))
}
// Shared by the C++ engine and, for inbound peers, the accepted session.
// Only the engine's I/O thread initiates linger. A dropped sender without a
// shutdown request means an error, rejection or a discarded queue entry.
#[derive(Default)]
pub(super) struct Control {
    closing: Option<tokio::sync::oneshot::Sender<(tokio::time::Instant, i32)>>,
}

#[unsafe(no_mangle)]
extern "C" fn zmi_linger(control: &mut Control, millis: i32) {
    if let Some(tx) = control.closing.take() {
        let _ = tx.send((tokio::time::Instant::now(), millis));
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn zmi_release(control: *mut Control) {
    drop(unsafe { Box::from_raw(control) });
}

fn bridge(
    node: Arc<Node>,
    conn: Connection,
    (mut tx, mut rx): (iroh::endpoint::SendStream, iroh::endpoint::RecvStream),
) -> Result<Ready, i32> {
    let peer = *conn.remote_id().as_bytes();
    let (stream, s) = pair()?;
    let mut socket = tokio::net::UnixStream::from_std(s).map_err(errno)?;
    let (closing, deadline) = tokio::sync::oneshot::channel();
    let control = Control {
        closing: Some(closing),
    };
    // Retain the node until QUIC acknowledges the FIN. Port removal and
    // cancellation of incoming handshakes must not truncate queued writes.
    let bridges = node.bridges.clone();
    bridges.spawn(async move {
        let (mut input, mut output) = socket.split();
        let transmit = async {
            copy(&mut input, &mut tx).await.ok()?;
            tx.finish().ok()?;
            tx.stopped().await.ok()
        };
        let expired = async {
            if let Ok((start, ms)) = deadline.await {
                if ms < 0 {
                    std::future::pending::<()>().await;
                } else if ms > 0 {
                    tokio::time::sleep_until(start + Duration::from_millis(ms as u64)).await;
                }
            }
        };
        tokio::select! {
            _ = expired => {},
            _ = copy(&mut rx, &mut output) => {},
            _ = transmit => {},
        }
        drop(conn);
        drop(node);
    });
    Ok(Ready {
        stream,
        peer,
        control,
    })
}
impl Port {
    pub fn dial(&self) -> Result<(), i32> {
        let peer = self.remote.ok_or(libc::EINVAL)?;
        let local = self
            .directory
            .lock()
            .get(&(peer, self.alpn.clone()))
            .and_then(Weak::upgrade);
        if let Some(svc) = local {
            let (stream, other) = pair()?;
            if svc.cancel.is_cancelled()
                || !svc.queue.send(Ok(Ready {
                    stream: other,
                    control: Control::default(),
                    peer: self.node.profile.id,
                }))
            {
                return Err(libc::ECONNREFUSED);
            }
            return self
                .service
                .queue
                .send(Ok(Ready {
                    stream,
                    peer,
                    control: Control::default(),
                }))
                .then_some(())
                .ok_or(libc::ENOBUFS);
        }
        if peer == self.node.profile.id {
            return Err(libc::ECONNREFUSED);
        }
        let mut target = EndpointAddr::new(PublicKey::from_bytes(&peer).map_err(|_| libc::EINVAL)?);
        if let Some(a) = self.direct {
            target = target.with_ip_addr(a)
        }
        if let Some(r) = self.relay.clone() {
            target = target.with_relay_url(r)
        }
        let node = self.node.clone();
        let svc = self.service.clone();
        let alpn = self.alpn.clone();
        self.node.tasks.spawn_on(
            async move {
                let dial = async {
                    let opts = ConnectOptions::new().with_transport_config(transport(svc.window));
                    let conn = node
                        .endpoint()
                        .await
                        .map_err(errno)?
                        .connect_with_opts(target, &alpn, opts)
                        .await
                        .map_err(|_| libc::EHOSTUNREACH)?
                        .await
                        .map_err(|e| connect_error(e.into()))?;
                    let streams = conn.open_bi().await.map_err(|_| libc::ECONNRESET)?;
                    bridge(node, conn, streams)
                };
                tokio::select! {
                    _ = svc.cancel.cancelled() => {},
                    result = timeout(svc.timeout, dial) => {
                        svc.queue.send(result.unwrap_or(Err(libc::ETIMEDOUT)));
                    }
                }
            },
            &self.node.runtime,
        );
        Ok(())
    }
}
fn connect_error(e: iroh::endpoint::ConnectError) -> i32 {
    use iroh::endpoint::{
        ConnectError, ConnectingError, ConnectionError, TransportErrorCode as Code,
    };
    let err = match e {
        ConnectError::Connecting {
            source: ConnectingError::HandshakeFailure { .. },
            ..
        } => return libc::EPROTO,
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | ConnectError::Connection { source, .. } => source,
        _ => return libc::EHOSTUNREACH,
    };
    let code = match err {
        ConnectionError::ConnectionClosed(f) => f.error_code,
        ConnectionError::TransportError(t) => t.code,
        _ => return libc::ECONNRESET,
    };
    if code == Code::CONNECTION_REFUSED || code == Code::crypto(120) {
        libc::ECONNREFUSED
    } else if code == Code::NO_ERROR {
        libc::ECONNABORTED
    } else {
        libc::EPROTO
    }
}

// Return the IPv4 UDP port for out-of-band bootstrap on isolated networks.
#[unsafe(no_mangle)]
extern "C" fn zmi_bound_port(port: &Port) -> i32 {
    guard(|| {
        port.node
            .endpoint
            .get()
            .and_then(|ep| ep.bound_sockets().into_iter().find(SocketAddr::is_ipv4))
            .map(|a| i32::from(a.port()))
            .ok_or(libc::EADDRNOTAVAIL)
    })
}
