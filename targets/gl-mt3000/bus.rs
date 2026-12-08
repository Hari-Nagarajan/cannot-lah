//! Private, inherited endpoints for the GL-MT3000. No named listener or
//! caller-selected role. Fork only during single-threaded service startup.
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

const MAX_INPUT: usize = 8192;
const MAX_REPLY: usize = 1 << 20;
pub const FACTORY: &str = "/var/run/ngx-ubus-proxy.sock";
pub const PROXY: &str = "/proxy";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Session,
    Status,
    Stage,
    Operations,
}
thread_local! {
    static LINKS: RefCell<Vec<(Role,UnixStream)>>=const{RefCell::new(Vec::new())};
}
pub fn close_links() {
    LINKS.with(|l| l.borrow_mut().clear())
}

fn receive(stream: &mut UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > limit {
        return Err(io::Error::other("oversize mediator frame"));
    }
    let mut buf = vec![0; size];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}
fn send(stream: &mut UnixStream, data: &[u8]) -> io::Result<()> {
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(data)
}

pub fn call(role: Role, data: &[u8]) -> io::Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_INPUT {
        return Err(io::Error::other("invalid mediator request"));
    }
    LINKS.with(|links| {
        let mut links = links.borrow_mut();
        let i = links
            .iter()
            .position(|(r, _)| *r == role)
            .ok_or_else(|| io::Error::other("no mediator channel"))?;
        let (_, mut stream) = links.swap_remove(i);
        // Never reuse a stream after a truncated or timed out exchange.
        send(&mut stream, data)?;
        let response = receive(&mut stream, MAX_REPLY)?;
        links.push((role, stream));
        if response.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mediator refused request",
            ));
        }
        Ok(response)
    })
}

pub fn proxy(path: &str, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut upstream = UnixStream::connect(path)?;
    upstream.set_read_timeout(Some(Duration::from_secs(5)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(5)))?;
    writeln!(upstream, "{}", data.len())?;
    upstream.write_all(data)?;
    let mut response = Vec::new();
    upstream.take(limit as u64 + 1).read_to_end(&mut response)?;
    if response.is_empty() || response.len() > limit {
        return Err(io::Error::other("invalid proxy reply"));
    }
    Ok(response)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::{c_char, c_void},
        fs,
        os::unix::fs::FileTypeExt,
        path::Path,
    };
    unsafe extern "C" {
        fn unshare(flags: i32) -> i32;
        fn mount(
            src: *const c_char,
            dst: *const c_char,
            kind: *const c_char,
            flags: usize,
            data: *const c_void,
        ) -> i32;
        fn chroot(path: *const c_char) -> i32;
        fn fork() -> i32;
        fn getppid() -> i32;
        fn prctl(option: i32, ...) -> i32;
        fn _exit(code: i32) -> !;
    }
    fn check(result: i32) -> io::Result<()> {
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn private_mounts() -> io::Result<()> {
        unsafe {
            check(unshare(0x20000))?;
            check(mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                0x44000,
                std::ptr::null(),
            ))
        }
    }
    pub fn hide_bus(private_bus: bool) -> io::Result<()> {
        private_mounts()?;
        unsafe {
            check(mount(
                c"tmpfs".as_ptr(),
                c"/var/run".as_ptr(),
                c"tmpfs".as_ptr(),
                if private_bus { 14 } else { 15 },
                c"size=64k,mode=0755".as_ptr().cast(),
            ))?;
        }
        for socket in [
            FACTORY,
            "/tmp/run/ngx-ubus-proxy.sock",
            "/var/run/ngx-cmd-proxy.sock",
            "/var/run/ngx-ws-proxy.sock",
            "/var/run/ubus/ubus.sock",
            "/tmp/run/ubus/ubus.sock",
            "/run/ubus/ubus.sock",
        ] {
            if Path::new(socket).try_exists()? || UnixStream::connect(socket).is_ok() {
                return Err(io::Error::other("factory socket visible"));
            }
        }
        eprintln!("factory_bus_hidden=yes");
        Ok(())
    }

    fn restrict_proxy(profile: crate::isolation::Profile) -> io::Result<()> {
        private_mounts()?;
        if !fs::symlink_metadata(FACTORY)?.file_type().is_socket() {
            return Err(io::Error::other("missing factory proxy"));
        }
        unsafe {
            check(unshare(0x40000000))?;
            check(mount(
                c"tmpfs".as_ptr(),
                c"/mnt".as_ptr(),
                c"tmpfs".as_ptr(),
                14,
                c"size=4k,mode=0755".as_ptr().cast(),
            ))?;
            fs::File::create_new("/mnt/proxy")?;
            check(mount(
                c"/var/run/ngx-ubus-proxy.sock".as_ptr(),
                c"/mnt/proxy".as_ptr(),
                std::ptr::null(),
                4096,
                std::ptr::null(),
            ))?;
            check(mount(
                std::ptr::null(),
                c"/mnt".as_ptr(),
                std::ptr::null(),
                32 | 1 | 2 | 4 | 8,
                std::ptr::null(),
            ))?;
            check(chroot(c"/mnt".as_ptr()))?;
        }
        std::env::set_current_dir("/")?;
        crate::isolation::restrict(profile)?;
        if Path::new(FACTORY).try_exists()?
            || Path::new("/proc").try_exists()?
            || !fs::metadata(PROXY)?.file_type().is_socket()
        {
            return Err(io::Error::other("unexpected proxy root"));
        }
        Ok(())
    }

    fn serve(
        mut socket: UnixStream,
        parent: u32,
        role: Role,
        handler: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
    ) -> io::Result<()> {
        close_links();
        crate::check_local()?;
        use crate::isolation::Profile;
        match role {
            Role::Session => restrict_proxy(Profile::Session)?,
            Role::Status => restrict_proxy(Profile::Status)?,
            Role::Stage => restrict_proxy(Profile::Stage)?,
            Role::Operations => (),
        }
        unsafe {
            check(prctl(1, 9usize, 0usize, 0usize, 0usize))?;
            if getppid() as u32 != parent {
                return Err(io::Error::other("mediator lost parent"));
            }
        }
        socket.write_all(&[1])?;
        loop {
            let input = receive(&mut socket, MAX_INPUT)?;
            let response = handler(&input).unwrap_or_else(|error| {
                eprintln!("mediator_error={role:?} kind={:?}", error.kind());
                Vec::new()
            });
            if response.len() > MAX_REPLY {
                return Err(io::Error::other("oversize response"));
            }
            send(&mut socket, &response)?;
        }
    }

    pub fn start(role: Role, handler: impl Fn(&[u8]) -> io::Result<Vec<u8>>) -> io::Result<()> {
        let (mut client, server) = UnixStream::pair()?;
        let parent = std::process::id();
        let pid = unsafe { fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            drop(client);
            if let Err(e) = serve(server, parent, role, handler) {
                eprintln!("mediator_exit={role:?} error={e}")
            }
            unsafe { _exit(1) }
        }
        drop(server);
        client.set_read_timeout(Some(Duration::from_secs(15)))?;
        client.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut ready = [0];
        client.read_exact(&mut ready)?;
        if ready != [1] {
            return Err(io::Error::other("mediator not ready"));
        }
        eprintln!("mediator_ready={role:?} pid={pid}");
        LINKS.with(|links| links.borrow_mut().push((role, client)));
        Ok(())
    }
}
#[cfg(target_os = "linux")]
pub use linux::{hide_bus, start};
#[cfg(not(target_os = "linux"))]
pub fn hide_bus(_: bool) -> io::Result<()> {
    Err(io::Error::other("requires Linux"))
}
#[cfg(not(target_os = "linux"))]
pub fn start(role: Role, _handler: impl Fn(&[u8]) -> io::Result<Vec<u8>>) -> io::Result<()> {
    let _ = role;
    hide_bus(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_frames_drop_the_channel_and_do_not_fall_back() {
        for data in [vec![0xff; 4], vec![0, 0, 0, 2, 1], vec![]] {
            let (client, mut server) = UnixStream::pair().unwrap();
            LINKS.with(|list| list.borrow_mut().push((Role::Status, client)));
            let task = std::thread::spawn(move || {
                assert_eq!(receive(&mut server, MAX_INPUT).unwrap(), b"read");
                server.write_all(&data).unwrap();
            });
            assert!(call(Role::Status, b"read").is_err());
            task.join().unwrap();
            assert!(LINKS.with(|l| l.borrow().is_empty()));
            assert!(call(Role::Status, b"read").is_err());
        }
    }

    #[test]
    fn denied_or_misrouted_requests_do_not_desynchronise_a_channel() {
        let (client, mut server) = UnixStream::pair().unwrap();
        LINKS.with(|list| list.borrow_mut().push((Role::Stage, client)));
        let task = std::thread::spawn(move || {
            for reply in [b"".as_slice(), b"ok"] {
                assert_eq!(receive(&mut server, MAX_INPUT).unwrap(), b"test");
                send(&mut server, reply).unwrap();
            }
        });
        assert!(call(Role::Status, b"test").is_err());
        assert!(call(Role::Stage, &vec![0; MAX_INPUT + 1]).is_err());
        assert!(call(Role::Stage, b"").is_err());
        assert_eq!(
            call(Role::Stage, b"test").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(call(Role::Stage, b"test").unwrap(), b"ok");
        close_links();
        task.join().unwrap();
    }
}
