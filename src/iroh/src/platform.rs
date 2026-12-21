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
    Stream::pair()
}

#[cfg(windows)]
pub(super) fn pair() -> io::Result<(Stream, Stream)> {
    use std::net::{Ipv4Addr, TcpListener};

    // Only expose an ephemeral loopback listener during pair creation.
    // Verify both addresses before either end carries data. A racing local
    // connection must never become an authenticated Iroh peer.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let client = Stream::connect_timeout(&addr, std::time::Duration::from_secs(2))?;
    listener.set_nonblocking(true)?;
    let (server, peer) = listener.accept()?;
    if peer != client.local_addr()? || server.local_addr()? != client.peer_addr()? {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((client, server))
}

pub(super) fn signals() -> io::Result<(Signal, Signal)> {
    #[cfg(unix)]
    let (a, b) = Signal::pair()?;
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
    let n = std::io::Write::write(&mut &*s, &[1])?;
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
    let n = std::io::Read::read(&mut &*s, &mut [0])?;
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
