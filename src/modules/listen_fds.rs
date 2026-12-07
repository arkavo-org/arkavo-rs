//! Sockets inherited from a launcher (`LISTEN_FDS`), as the production launchd
//! daemon starts arks: the launcher binds as root, drops to the service user and
//! execs arks with fd 3 a listening TCP socket and fd 4 a UDP socket (HTTP/3).
//! `LISTEN_PID` is not required. Anything unexpected stops startup.

#[cfg(unix)]
use std::os::fd::{FromRawFd, RawFd};

#[cfg(unix)]
pub const TCP_FD: RawFd = 3;
#[cfg(unix)]
pub const UDP_FD: RawFd = 4;

/// The two inherited sockets. Defined on every platform so `run` has one
/// signature; only unix can produce one.
#[derive(Debug)]
pub struct Inherited {
    pub tcp: std::net::TcpListener,
    pub udp: std::net::UdpSocket,
}

#[cfg(unix)]
/// Reads `LISTEN_FDS` and adopts fds 3 and 4, then removes the `LISTEN_*`
/// variables so nothing arks starts inherits them.
///
/// # Safety
/// Call while the process has a single thread (it changes the environment), and
/// only once: it takes ownership of fds 3 and 4.
pub unsafe fn take_from_env(port: u16) -> Result<Option<Inherited>, String> {
    let Ok(count) = std::env::var("LISTEN_FDS") else {
        return Ok(None);
    };
    // SAFETY: single-threaded per this function's contract.
    unsafe {
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    // SAFETY: the launcher handed these fds to this process; nothing else owns them.
    unsafe { adopt(&count, TCP_FD, UDP_FD, port) }.map(Some)
}

#[cfg(unix)]
/// # Safety
/// `tcp_fd` and `udp_fd` must be open fds this process may take ownership of.
pub unsafe fn adopt(
    count: &str,
    tcp_fd: RawFd,
    udp_fd: RawFd,
    port: u16,
) -> Result<Inherited, String> {
    if count != "2" {
        return Err(format!(
            "LISTEN_FDS must be 2 (TCP on fd {tcp_fd}, UDP on fd {udp_fd}), got {count:?}"
        ));
    }
    check(tcp_fd, libc::SOCK_STREAM, true, port)?;
    check(udp_fd, libc::SOCK_DGRAM, false, port)?;
    for fd in [tcp_fd, udp_fd] {
        // SAFETY: fcntl on an fd checked above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(format!(
                "fd {fd}: cannot set close-on-exec: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    // SAFETY: ownership per this function's contract; types checked above.
    let (tcp, udp) = unsafe {
        (
            std::net::TcpListener::from_raw_fd(tcp_fd),
            std::net::UdpSocket::from_raw_fd(udp_fd),
        )
    };
    tcp.set_nonblocking(true)
        .map_err(|e| format!("fd {tcp_fd}: {e}"))?;
    udp.set_nonblocking(true)
        .map_err(|e| format!("fd {udp_fd}: {e}"))?;
    Ok(Inherited { tcp, udp })
}

#[cfg(unix)]
fn sockopt(fd: RawFd, opt: libc::c_int) -> Result<libc::c_int, String> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value and len point to a c_int and its size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == -1 {
        return Err(format!(
            "fd {fd} is not a usable socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(value)
}

#[cfg(unix)]
fn check(fd: RawFd, kind: libc::c_int, listening: bool, port: u16) -> Result<(), String> {
    let name = if kind == libc::SOCK_STREAM {
        "TCP"
    } else {
        "UDP"
    };
    if sockopt(fd, libc::SO_TYPE)? != kind {
        return Err(format!("fd {fd} is not a {name} socket"));
    }
    if listening {
        // macOS has no SO_ACCEPTCONN for getsockopt; a listening socket is at
        // least not connected (getpeername fails with ENOTCONN).
        let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: peer and len describe a sockaddr_storage.
        let rc = unsafe {
            libc::getpeername(
                fd,
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            return Err(format!("fd {fd} is a connected socket, not a listener"));
        }
    }
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: addr and len describe a sockaddr_storage.
    if unsafe {
        libc::getsockname(
            fd,
            (&mut addr as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } == -1
    {
        return Err(format!(
            "fd {fd}: getsockname: {}",
            std::io::Error::last_os_error()
        ));
    }
    let bound = match addr.ss_family as libc::c_int {
        // SAFETY: the family says which sockaddr this is.
        libc::AF_INET => {
            u16::from_be(unsafe { (*(&addr as *const _ as *const libc::sockaddr_in)).sin_port })
        }
        libc::AF_INET6 => {
            u16::from_be(unsafe { (*(&addr as *const _ as *const libc::sockaddr_in6)).sin6_port })
        }
        f => return Err(format!("fd {fd} is not an IP socket (family {f})")),
    };
    if bound != port {
        return Err(format!(
            "fd {fd} ({name}) is bound to port {bound}, but PORT is {port}"
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    fn pair() -> (RawFd, RawFd, u16) {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
        (tcp.into_raw_fd(), udp.into_raw_fd(), port)
    }

    #[test]
    fn a_listening_tcp_and_a_udp_socket_on_port_are_adopted() {
        let (t, u, port) = pair();
        let got = unsafe { adopt("2", t, u, port) }.unwrap();
        assert_eq!(got.tcp.local_addr().unwrap().port(), port);
        assert_eq!(got.udp.local_addr().unwrap().port(), port);
    }

    #[test]
    fn swapped_wrong_port_and_wrong_count_are_refused() {
        let (t, u, port) = pair();
        assert!(
            unsafe { adopt("2", u, t, port) }
                .unwrap_err()
                .contains("not a TCP socket")
        );
        assert!(
            unsafe { adopt("2", t, u, port.wrapping_add(1)) }
                .unwrap_err()
                .contains("bound to port")
        );
        assert!(
            unsafe { adopt("1", t, u, port) }
                .unwrap_err()
                .contains("LISTEN_FDS must be 2")
        );
        unsafe {
            libc::close(t);
            libc::close(u);
        }
    }

    #[test]
    fn a_connected_tcp_socket_or_a_file_is_refused() {
        let s = std::net::TcpStream::connect(
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
        )
        .unwrap();
        let (_, u, port) = pair();
        let t = s.into_raw_fd();
        assert!(unsafe { adopt("2", t, u, port) }.is_err());
        let f = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
        assert!(
            unsafe { adopt("2", f, u, port) }
                .unwrap_err()
                .contains("not a usable socket")
        );
        unsafe {
            libc::close(t);
            libc::close(u);
            libc::close(f);
        }
    }
}
