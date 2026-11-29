//! Live packet capture on Linux: a raw `AF_PACKET` socket read by ONE thread that also owns the flow meter (no lock per packet).
//! Port of `Capture` in cloudboot/sensor.py.
//!
//! Everything is bounded and overload is visible: the flow table is capped, finished flows go through a bounded queue (overflow is dropped and
//! counted), and the kernel's own packet-drop counter is read. Frames are truncated to `SNAPLEN` bytes (headers only). On the loopback
//! interface the kernel shows every packet twice (sent + received); only the received copy is used.

use std::{
    ffi::CString,
    io, mem,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::capture::parse_frame;
use crate::flowmeter::{FlowMeter, Key};

pub const SNAPLEN: usize = 160;

/// A finished flow: its source address and the 45 features (in `FEATURE_NAMES` order).
/// One finished flow. The model sees only `features`; the key (source, destination, ports, protocol) and the start time are for recording and for rules.
#[derive(Clone, Debug)]
pub struct FlowRecord {
    pub key: Key,
    pub start_us: f64,
    pub features: [f64; 45],
}

pub type FlowRow = FlowRecord;

#[derive(Default)]
struct Stats {
    packets: AtomicU64,
    kernel_drops: AtomicU64,
    flows_dropped: AtomicU64,
    flows_rejected: AtomicU64,
    active_flows: AtomicU64,
    pending: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub packets: u64,
    pub kernel_drops: u64,
    pub flows_dropped: u64,
    pub flows_rejected: u64,
    pub active_flows: u64,
    pub pending_flows: u64,
}

#[derive(Clone, Debug)]
pub struct Options {
    /// Interface to read, or all of them.
    pub iface: Option<String>,
    pub max_flows: usize,
    pub max_pending: usize,
    /// Seconds of silence after which a flow is finished.
    pub idle_secs: f64,
}

impl Default for Options {
    fn default() -> Self {
        Options { iface: None, max_flows: 50_000, max_pending: 20_000, idle_secs: 3.0 }
    }
}

pub struct Capture {
    rx: Receiver<FlowRow>,
    stats: Arc<Stats>,
    running: Arc<AtomicBool>,
}

fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

fn setsockopt<T>(fd: i32, level: i32, name: i32, v: &T) {
    unsafe { libc::setsockopt(fd, level, name, v as *const T as *const libc::c_void, mem::size_of::<T>() as libc::socklen_t) };
}

fn if_index(name: &str) -> io::Result<u32> {
    let c = CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"))?;
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(io::Error::new(io::ErrorKind::NotFound, format!("no such interface: {name}"))),
        i => Ok(i),
    }
}

fn open_socket(iface: Option<&str>) -> io::Result<i32> {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto as i32) };
    if fd < 0 {
        return Err(io::Error::last_os_error()); // typically EPERM: needs root or CAP_NET_RAW
    }
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &(4i32 << 20));
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &libc::timeval { tv_sec: 0, tv_usec: 500_000 });
    if let Some(name) = iface {
        let idx = match if_index(name) {
            Ok(i) => i,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto;
        sll.sll_ifindex = idx as i32;
        let r = unsafe { libc::bind(fd, &sll as *const _ as *const libc::sockaddr, mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) };
        if r < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
    }
    Ok(fd)
}

/// Packets the kernel dropped because we read too slowly (PACKET_STATISTICS; the counters reset on read).
fn kernel_drops(fd: i32) -> u64 {
    let mut st = [0u32; 2]; // struct tpacket_stats { tp_packets, tp_drops }
    let mut len = mem::size_of_val(&st) as libc::socklen_t;
    let r = unsafe { libc::getsockopt(fd, libc::SOL_PACKET, libc::PACKET_STATISTICS, st.as_mut_ptr() as *mut libc::c_void, &mut len) };
    if r == 0 {
        st[1] as u64
    } else {
        0
    }
}

fn capture_loop(fd: i32, opts: Options, stats: Arc<Stats>, running: Arc<AtomicBool>, tx: SyncSender<FlowRow>) {
    let lo = if_index("lo").unwrap_or(0) as i32;
    let mut meter = FlowMeter::with_max_flows(opts.max_flows);
    meter.idle = opts.idle_secs;
    let mut buf = [0u8; SNAPLEN];
    let mut tick = Instant::now();
    while running.load(Relaxed) {
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let mut slen = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(fd, buf.as_mut_ptr() as *mut libc::c_void, SNAPLEN, 0, &mut sll as *mut _ as *mut libc::sockaddr, &mut slen)
        };
        if n >= 0 {
            // loopback shows each packet as sent and as received; keep only the received copy
            if !(sll.sll_ifindex == lo && sll.sll_pkttype == libc::PACKET_OUTGOING) {
                stats.packets.fetch_add(1, Relaxed);
                if let Some(p) = parse_frame(&buf[..n as usize]) {
                    meter.add(p.key, p.payload, p.flags, now_secs());
                }
            }
        } else {
            match io::Error::last_os_error().kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted => {}
                e => {
                    eprintln!("capture socket: {e}");
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
        // finished flows are collected every 200 ms, not once a second: a one-second sweep releases a whole second of flows at once, and a bounded
        // queue then overflows on the burst however fast the consumer is
        if tick.elapsed() >= Duration::from_millis(200) {
            tick = Instant::now();
            stats.kernel_drops.fetch_add(kernel_drops(fd), Relaxed);
            for f in meter.expire(now_secs()) {
                match tx.try_send(FlowRecord { key: f.key, start_us: f.start_us(), features: f.features() }) {
                    Ok(()) => {
                        stats.pending.fetch_add(1, Relaxed);
                    }
                    Err(TrySendError::Full(_)) => {
                        stats.flows_dropped.fetch_add(1, Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            stats.flows_rejected.store(meter.rejected, Relaxed);
            stats.active_flows.store(meter.active() as u64, Relaxed);
        }
    }
    unsafe { libc::close(fd) };
}

impl Capture {
    /// Open the socket (errors such as missing privileges are returned here, not lost in a thread) and start reading.
    pub fn start(opts: Options) -> io::Result<Capture> {
        let fd = open_socket(opts.iface.as_deref())?;
        let (tx, rx) = sync_channel(opts.max_pending);
        let stats = Arc::new(Stats::default());
        let running = Arc::new(AtomicBool::new(true));
        let (s, r) = (stats.clone(), running.clone());
        thread::Builder::new().name("capture".into()).spawn(move || capture_loop(fd, opts, s, r, tx))?;
        Ok(Capture { rx, stats, running })
    }

    /// Up to `n` finished flows, without blocking.
    pub fn drain(&self, n: usize) -> Vec<FlowRow> {
        let mut out = Vec::new();
        while out.len() < n {
            match self.rx.try_recv() {
                Ok(r) => {
                    self.stats.pending.fetch_sub(1, Relaxed);
                    out.push(r);
                }
                Err(_) => break,
            }
        }
        out
    }

    pub fn stats(&self) -> StatsSnapshot {
        let s = &self.stats;
        StatsSnapshot {
            packets: s.packets.load(Relaxed),
            kernel_drops: s.kernel_drops.load(Relaxed),
            flows_dropped: s.flows_dropped.load(Relaxed),
            flows_rejected: s.flows_rejected.load(Relaxed),
            active_flows: s.active_flows.load(Relaxed),
            pending_flows: s.pending.load(Relaxed),
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.running.store(false, Relaxed);
    }
}
