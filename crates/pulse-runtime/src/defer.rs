//! Отложенные ответы: работа выполняется в пуле, отправка — blocking `sendmsg`.

use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use rustix::net::addr::SocketAddrStorage;

use crate::pktinfo::{CMSG_BUF_LEN, DstInfo};
use crate::socket::write_sockaddr;

type Job = Box<dyn FnOnce() + Send + 'static>;

const WORKERS: usize = 4;
const QUEUE: usize = 1024;

static QUEUE_SENDER: OnceLock<SyncSender<Job>> = OnceLock::new();

/// Ставит отложенный ответ в пул. `false` — очередь переполнена.
pub(crate) fn spawn(
    peer: SocketAddr,
    dst: DstInfo,
    fd: RawFd,
    response: Box<dyn FnOnce() -> Option<Vec<u8>> + Send>,
) -> bool {
    let sender = QUEUE_SENDER.get_or_init(|| {
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..WORKERS {
            let rx = Arc::clone(&rx);
            let _ = thread::Builder::new()
                .name("pulse-defer".to_owned())
                .spawn(move || {
                    loop {
                        let job = {
                            let receiver =
                                rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            receiver.recv()
                        };
                        match job {
                            Ok(job) => job(),
                            Err(_) => return,
                        }
                    }
                });
        }
        tx
    });
    let job: Job = Box::new(move || {
        if let Some(bytes) = response() {
            send(fd, peer, dst, &bytes);
        }
    });
    match sender.try_send(job) {
        Ok(()) => true,
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
    }
}

#[repr(align(8))]
struct AlignedControl([u8; CMSG_BUF_LEN]);

fn send(fd: RawFd, peer: SocketAddr, dst: DstInfo, bytes: &[u8]) {
    let mut name = MaybeUninit::<SocketAddrStorage>::uninit();
    // SAFETY: `name` — валидная выровненная память под `sockaddr_storage`.
    let name_len = unsafe { write_sockaddr(peer, name.as_mut_ptr()) };
    let mut control = AlignedControl([0_u8; CMSG_BUF_LEN]);
    let control_len = dst.write(&mut control.0);
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: `msghdr` — POD; все указатели ссылаются на живые локальные буферы.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = name.as_mut_ptr().cast();
    hdr.msg_namelen = name_len as libc::socklen_t;
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.0.as_mut_ptr().cast();
    hdr.msg_controllen = control_len as _;
    // SAFETY: `fd` принадлежит worker'у, буферы валидны на время вызова.
    let _ = unsafe { libc::sendmsg(fd, &raw const hdr, 0) };
}
