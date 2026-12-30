//! Kernel-side relay for plain TCP <-> TCP connections (Linux).
//!
//! `copy_bidirectional` and the tracked loop both move every byte through a
//! userspace buffer: a `read` into it, a `write` out of it, two copies across the
//! syscall boundary plus a pair of zeroed buffers per connection that stay
//! resident for as long as the connection lives. `splice(2)` moves the pages
//! between the two sockets inside the kernel instead, so the relay costs two
//! syscalls per chunk, no copy and no per-connection buffer.
//!
//! A direction takes its pipe only when the first byte shows up, so an idle
//! connection costs two sockets and nothing else. When a pipe cannot be had
//! (fd limit) that one direction drops to a small buffered loop instead of
//! failing the connection.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::clash_state::ConnHandle;

/// Largest bytes asked from one splice, matching the pipe capacity.
#[inline]
fn pipe_size() -> usize {
    crate::hardware::HardwareProfile::detect().splice_pipe_size
}
/// Chunk of the buffered fallback, deliberately small: it only runs when fds
/// are scarce, and so is memory.
const FALLBACK_CHUNK: usize = 16 * 1024;
/// A non-blocking pipe pair that closes with its owner.
struct Pipe {
    read: RawFd,
    write: RawFd,
}

impl Pipe {
    fn new(size: usize) -> io::Result<Self> {
        let mut fds = [0 as RawFd; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let pipe = Self {
            read: fds[0],
            write: fds[1],
        };
        let _ = unsafe { libc::fcntl(pipe.write, libc::F_SETPIPE_SZ, size as libc::c_int) };
        Ok(pipe)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read);
            libc::close(self.write);
        }
    }
}

/// One `splice(2)` between two fds, one of which is a pipe. `EAGAIN` becomes
/// `WouldBlock`, which is what `async_io` waits on.
fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    let n = unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn shutdown_write(stream: &TcpStream) {
    // the peer may already be gone; the half-close is a courtesy, not a duty
    let _ = socket2::SockRef::from(stream).shutdown(std::net::Shutdown::Write);
}

/// Write all of `data` to a non-blocking socket without needing `&mut`.
async fn write_all(stream: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = match stream.try_write(data) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                stream
                    .async_io(Interest::WRITABLE, || stream.try_write(data))
                    .await?
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
    }
    Ok(())
}

/// Consume a vless response head (`[version][addonsLen][addons]`) off a
/// non-blocking socket, reading exactly its bytes and no more so the rest stays
/// for the splice.
async fn skip_vless_head(from: &TcpStream) -> io::Result<()> {
    async fn fill(from: &TcpStream, buf: &mut [u8]) -> io::Result<()> {
        let mut got = 0;
        while got < buf.len() {
            let n = match from.try_read(&mut buf[got..]) {
                Ok(n) => n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    from.async_io(Interest::READABLE, || from.try_read(&mut buf[got..]))
                        .await?
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(io::Error::other("vless: connection closed before response"));
            }
            got += n;
        }
        Ok(())
    }
    let mut head = [0u8; 2];
    fill(from, &mut head).await?;
    if head[0] != 0x00 {
        return Err(io::Error::other("bad vless response version"));
    }
    let len = usize::from(head[1]);
    let mut addons = [0u8; 255];
    fill(from, &mut addons[..len]).await
}

/// Move bytes `from` -> `to` until `from` reaches EOF, then half-close `to`.
/// With `head` the source first owes a vless response head, which is dropped.
async fn one_way(
    from: &TcpStream,
    to: &TcpStream,
    head: bool,
    chunk: usize,
    count: impl Fn(u64),
) -> io::Result<()> {
    if head {
        skip_vless_head(from).await?;
    }
    // an idle connection takes no pipe: wait for the first byte
    from.readable().await?;
    let Ok(pipe) = Pipe::new(chunk) else {
        return one_way_buffered(from, to, chunk, count).await;
    };
    let (from_fd, to_fd) = (from.as_raw_fd(), to.as_raw_fd());
    loop {
        let n = match splice(from_fd, pipe.write, chunk) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                from.async_io(Interest::READABLE, || splice(from_fd, pipe.write, chunk))
                    .await?
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            shutdown_write(to);
            return Ok(());
        }
        let mut left = n;
        while left > 0 {
            let m = match splice(pipe.read, to_fd, left) {
                Ok(m) => m,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    to.async_io(Interest::WRITABLE, || splice(pipe.read, to_fd, left))
                        .await?
                }
                Err(e) => return Err(e),
            };
            if m == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            left -= m;
        }
        count(n as u64);
    }
}

/// The same direction through a small userspace buffer.
async fn one_way_buffered(
    from: &TcpStream,
    to: &TcpStream,
    chunk: usize,
    count: impl Fn(u64),
) -> io::Result<()> {
    let mut buf = vec![0u8; FALLBACK_CHUNK.min(chunk)];
    loop {
        let n = match from.try_read(&mut buf) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                from.async_io(Interest::READABLE, || from.try_read(&mut buf))
                    .await?
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            shutdown_write(to);
            return Ok(());
        }
        write_all(to, &buf[..n]).await?;
        count(n as u64);
    }
}

/// Relay both directions of an established connection until both sides are
/// done. `prefix` is what the sniffer already read off the client: it goes
/// upstream first. `vless_head` says the upstream still owes a vless response
/// head. The optional tracker accounts traffic, applies the session limits
/// and interrupts both directions when the node closes the connection.
pub(crate) async fn relay(
    client: &TcpStream,
    upstream: &TcpStream,
    prefix: &[u8],
    tracker: Option<&ConnHandle>,
    vless_head: bool,
) -> io::Result<()> {
    if !prefix.is_empty() {
        write_all(upstream, prefix).await?;
        if let Some(tracker) = tracker {
            tracker.add_upload(prefix.len() as u64);
        }
    }
    let chunk = tracker.map_or_else(pipe_size, |t| t.limits.chunk(pipe_size()));
    let client_to_up = one_way(client, upstream, false, chunk, |n| {
        if let Some(tracker) = tracker {
            tracker.add_upload(n);
        }
    });
    let up_to_client = one_way(upstream, client, vless_head, chunk, |n| {
        if let Some(tracker) = tracker {
            tracker.add_download(n);
        }
    });
    super::relay_pair(client_to_up, up_to_client, tracker).await
}
