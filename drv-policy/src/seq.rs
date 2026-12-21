//! The one transport between our pieces: `SOCK_SEQPACKET` (one postcard message per
//! datagram, fds by `SCM_RIGHTS`) or `SOCK_STREAM` (4-byte little-endian `u32` length
//! prefix followed by postcard payload, no fds, for Cloud Hypervisor `vsock` and stream
//! doors). The socket type is auto-detected via `SO_TYPE`. A closed peer is `UnexpectedEof`;
//! a message that does not fit is an error, never a truncated read.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Messages larger than this are refused.
pub const MAX_MSG: usize = 64 * 1024;
/// Fds per message (only supported on `SOCK_SEQPACKET`).
pub const MAX_FDS: usize = 16;

pub fn send<T: Serialize>(sock: impl AsFd, msg: &T, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sock = sock.as_fd();
    match rustix::net::sockopt::socket_type(sock)? {
        SocketType::SEQPACKET => send_seqpacket(sock, msg, fds),
        SocketType::STREAM => send_stream(sock, msg, fds),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported socket type {other:?}"),
        )),
    }
}

fn send_seqpacket<T: Serialize>(
    sock: BorrowedFd<'_>,
    msg: &T,
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    let payload = postcard::to_stdvec(msg).map_err(|e| io::Error::other(e.to_string()))?;
    if payload.len() > MAX_MSG {
        return Err(io::Error::other("message too large"));
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("too many fds"));
    }
    let sent = rustix::net::sendmsg(
        sock,
        &[IoSlice::new(&payload)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent != payload.len() {
        return Err(io::Error::other("short send"));
    }
    Ok(())
}

fn send_stream<T: Serialize>(
    sock: BorrowedFd<'_>,
    msg: &T,
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if !fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passing file descriptors is not supported over SOCK_STREAM",
        ));
    }
    let payload = postcard::to_stdvec(msg).map_err(|e| io::Error::other(e.to_string()))?;
    if payload.len() > MAX_MSG {
        return Err(io::Error::other("message too large"));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    write_all_nosignal(sock, &frame)
}

fn write_all_nosignal(sock: BorrowedFd<'_>, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::net::send(sock, buf, SendFlags::NOSIGNAL) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole frame",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Ok(())
}

fn read_exact_stream(sock: BorrowedFd<'_>, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::read(sock, &mut *buf) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Ok(())
}

/// One message and the fds that came with it.
pub fn recv<T: DeserializeOwned>(sock: impl AsFd) -> io::Result<(T, Vec<OwnedFd>)> {
    let (bytes, fds) = recv_bytes(sock)?;
    Ok((decode(&bytes)?, fds))
}

/// A message's bytes, undecoded.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    postcard::from_bytes(bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// One message as it came: for a receiver that must not decode it itself (the forker's
/// parent hands the bytes to the child).
pub fn recv_bytes(sock: impl AsFd) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let sock = sock.as_fd();
    match rustix::net::sockopt::socket_type(sock)? {
        SocketType::SEQPACKET => recv_bytes_seqpacket(sock),
        SocketType::STREAM => recv_bytes_stream(sock),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported socket type {other:?}"),
        )),
    }
}

fn recv_bytes_seqpacket(sock: BorrowedFd<'_>) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut buf = vec![0u8; MAX_MSG];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = rustix::net::recvmsg(
        sock,
        &mut [IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = m {
            fds.extend(received);
        }
    }
    if msg.bytes == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
    }
    if msg.flags.contains(rustix::net::ReturnFlags::TRUNC) {
        return Err(io::Error::other("message too large"));
    }
    buf.truncate(msg.bytes);
    Ok((buf, fds))
}

fn recv_bytes_stream(sock: BorrowedFd<'_>) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut hdr = [0u8; 4];
    read_exact_stream(sock, &mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len > MAX_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message of {len} bytes exceeds limit {MAX_MSG}"),
        ));
    }
    let mut buf = vec![0u8; len];
    read_exact_stream(sock, &mut buf)?;
    Ok((buf, Vec::new()))
}

/// A connected `SOCK_SEQPACKET` pair, close-on-exec.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// A connected `SOCK_STREAM` pair, close-on-exec.
pub fn stream_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_fd_and_eof() {
        let (a, b) = pair().unwrap();
        let (x, _y) = pair().unwrap();
        send(&a, &(7u32, "seven"), &[x.as_fd()]).unwrap();
        let (msg, fds): ((u32, String), _) = recv(&b).unwrap();
        assert_eq!(msg, (7, "seven".to_owned()));
        assert_eq!(fds.len(), 1);
        drop(a);
        assert_eq!(
            recv::<u32>(&b).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn stream_roundtrip_and_refuses_fds() {
        let (a, b) = stream_pair().unwrap();
        let (x, _y) = pair().unwrap();
        assert_eq!(
            send(&a, &42u32, &[x.as_fd()]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        send(&a, &(99u32, "stream-hello"), &[]).unwrap();
        let (msg, fds): ((u32, String), _) = recv(&b).unwrap();
        assert_eq!(msg, (99, "stream-hello".to_owned()));
        assert!(fds.is_empty());
    }

    #[test]
    fn stream_back_to_back_multi_message_framing() {
        let (a, b) = stream_pair().unwrap();
        let items: Vec<(u64, String)> = (0..16)
            .map(|i| (i, format!("msg-{i}-{}", "x".repeat(i as usize * 7))))
            .collect();
        for item in &items {
            send(&a, item, &[]).unwrap();
        }
        drop(a);

        for expected in &items {
            let (got, fds): ((u64, String), _) = recv(&b).unwrap();
            assert_eq!(&got, expected);
            assert!(fds.is_empty());
        }
        assert_eq!(
            recv::<(u64, String)>(&b).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn stream_clean_eof_before_header() {
        let (a, b) = stream_pair().unwrap();
        drop(a);
        assert_eq!(
            recv_bytes(&b).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn stream_rejects_oversize_frame() {
        let (a, b) = stream_pair().unwrap();
        let too_big = ((MAX_MSG as u32) + 1).to_le_bytes();
        write_all_nosignal(a.as_fd(), &too_big).unwrap();
        assert_eq!(
            recv_bytes(&b).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
