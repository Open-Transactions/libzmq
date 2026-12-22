// SPDX-License-Identifier: MPL-2.0
//! The descriptor handed to libzmq must be a pollable native socket.
//! Windows SOCKET is pointer-sized. Never encode an errno in its value.
use std::io;

#[cfg(unix)]
pub(super) use std::os::unix::{
    io::{AsRawFd, IntoRawFd, RawFd as Socket},
    net::{UnixDatagram as Signal, UnixStream as Stream},
};
#[cfg(windows)]
pub(super) use std::{
    net::{TcpStream as Stream, TcpStream as Signal},
    os::windows::io::{AsRawSocket, IntoRawSocket, RawSocket as Socket},
};
#[cfg(windows)]
pub(super) use tokio::net::TcpStream as AsyncStream;
#[cfg(unix)]
pub(super) use tokio::net::UnixStream as AsyncStream;

#[cfg(unix)]
pub(super) fn pair() -> io::Result<(Stream, Stream)> {
    let (a, b) = Stream::pair()?;
    #[cfg(target_vendor = "apple")]
    {
        prevent_sigpipe(&a)?;
        prevent_sigpipe(&b)?;
    }
    Ok((a, b))
}

// The Rust static library runs inside a C application, which may retain
// SIGPIPE's default action. Protect both ends before publishing either one.
#[cfg(target_vendor = "apple")]
fn prevent_sigpipe(socket: &impl AsRawFd) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    // SAFETY: the descriptor is borrowed and enabled lives through setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const enabled).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub(super) use loopback_pair as pair;

#[cfg(any(windows, test))]
use std::net::{Ipv4Addr, TcpListener, TcpStream};

#[cfg(any(windows, test))]
pub(super) fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    // Only expose an ephemeral loopback listener during pair creation.
    // Verify both addresses before either end carries data. A racing local
    // connection must never become an authenticated Iroh peer.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let client = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))?;
    finish_pair(listener, client)
}

#[cfg(any(windows, test))]
fn finish_pair(listener: TcpListener, client: TcpStream) -> io::Result<(TcpStream, TcpStream)> {
    listener.set_nonblocking(true)?;
    let local = client.local_addr()?;
    let remote = client.peer_addr()?;
    // connect() may complete before the listener reports readiness.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let server = loop {
        if std::time::Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match listener.accept() {
            Ok((s, peer)) if peer == local && s.local_addr()? == remote => break s,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    };
    server.set_nonblocking(false)?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((client, server))
}

pub(super) fn signals() -> io::Result<(Signal, Signal)> {
    #[cfg(unix)]
    let (a, b) = Signal::pair()?;
    #[cfg(target_vendor = "apple")]
    prevent_sigpipe(&b)?;
    #[cfg(windows)]
    let (a, b) = pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    Ok((a, b))
}

pub(super) fn notify(s: &Signal) -> io::Result<()> {
    #[cfg(unix)]
    let n = s.send(&[1])?;
    #[cfg(windows)]
    let n = std::io::Write::write(&mut { s }, &[1])?;
    if n == 1 {
        Ok(())
    } else {
        Err(io::ErrorKind::WriteZero.into())
    }
}

pub(super) fn consume(s: &Signal) -> io::Result<()> {
    #[cfg(unix)]
    let n = s.recv(&mut [0])?;
    #[cfg(windows)]
    let n = std::io::Read::read(&mut { s }, &mut [0])?;
    if n == 1 {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

pub(super) fn borrow(s: &Signal) -> Socket {
    #[cfg(unix)]
    return s.as_raw_fd();
    #[cfg(windows)]
    return s.as_raw_socket();
}

pub(super) fn transfer(s: Stream) -> Socket {
    #[cfg(unix)]
    return s.into_raw_fd();
    #[cfg(windows)]
    return s.into_raw_socket();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::time::Duration;

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_socket_pairs_suppress_sigpipe_on_every_writer() {
        let (a, b) = pair().unwrap();
        let (_reader, writer) = signals().unwrap();
        for fd in [a.as_raw_fd(), b.as_raw_fd(), writer.as_raw_fd()] {
            let mut enabled: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&enabled) as libc::socklen_t;
            // SAFETY: the live sockets own the descriptors and the buffer is a c_int.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw mut enabled).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(enabled, 1);
        }
    }

    #[test]
    fn a_different_loopback_client_cannot_supply_the_accepted_half() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let first = TcpStream::connect(address).unwrap();
        let ours = TcpStream::connect(address).unwrap();
        let (client, server) = finish_pair(listener, ours).unwrap();
        assert_eq!(server.peer_addr().unwrap(), client.local_addr().unwrap());
        assert_ne!(server.peer_addr().unwrap(), first.local_addr().unwrap());
    }

    #[test]
    fn loopback_half_close_drains_and_preserves_reverse_traffic() {
        let (mut left, mut right) = loopback_pair().unwrap();
        for side in [&left, &right] {
            assert!(side.local_addr().unwrap().ip().is_loopback());
            assert!(side.nodelay().unwrap());
            side.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        }
        left.write_all(b"tail").unwrap();
        left.shutdown(Shutdown::Write).unwrap();
        let mut data = Vec::new();
        right.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"tail");
        right.write_all(b"reply").unwrap();
        right.shutdown(Shutdown::Write).unwrap();
        data.clear();
        left.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"reply");
    }
}
