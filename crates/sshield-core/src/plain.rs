//! Non-SSH terminals: Telnet (network gear, legacy boxes) and local serial ports (console
//! cables). Both produce the same [`Shell`] the SSH path does, so the terminal UI is shared.
//! Neither is encrypted; the UI says so.

use crate::ssh::{Shell, ShellCmd, ShellEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::unbounded_channel;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

/// Incremental Telnet option parser: separates terminal data from negotiation and produces
/// the replies to send back.
#[derive(Default)]
pub struct Telnet {
    state: St,
    sb: Vec<u8>,
    pub naws: bool,
    size: (u16, u16),
}

#[derive(Default, Clone, Copy)]
enum St {
    #[default]
    Data,
    Iac,
    Opt(u8),
    Sb,
    SbIac,
}

impl Telnet {
    pub fn new(cols: u16, rows: u16) -> Self {
        Telnet {
            size: (cols, rows),
            ..Default::default()
        }
    }

    fn naws_msg(&self) -> Vec<u8> {
        let mut m = vec![IAC, SB, OPT_NAWS];
        for b in self
            .size
            .0
            .to_be_bytes()
            .into_iter()
            .chain(self.size.1.to_be_bytes())
        {
            m.push(b);
            if b == IAC {
                m.push(IAC);
            }
        }
        m.extend_from_slice(&[IAC, SE]);
        m
    }

    /// New window size; returns bytes to send (empty unless the server asked for sizes).
    pub fn resize(&mut self, cols: u16, rows: u16) -> Vec<u8> {
        self.size = (cols, rows);
        if self.naws {
            self.naws_msg()
        } else {
            vec![]
        }
    }

    /// Feed bytes from the server. Returns (terminal data, replies to send).
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut data, mut reply) = (Vec::with_capacity(input.len()), vec![]);
        for &b in input {
            self.state = match (self.state, b) {
                (St::Data, IAC) => St::Iac,
                (St::Data, _) => {
                    data.push(b);
                    St::Data
                }
                (St::Iac, IAC) => {
                    data.push(IAC);
                    St::Data
                }
                (St::Iac, DO | DONT | WILL | WONT) => St::Opt(b),
                (St::Iac, SB) => {
                    self.sb.clear();
                    St::Sb
                }
                (St::Iac, _) => St::Data,
                (St::Opt(cmd), opt) => {
                    match (cmd, opt) {
                        (DO, OPT_TTYPE) => reply.extend_from_slice(&[IAC, WILL, OPT_TTYPE]),
                        (DO, OPT_NAWS) => {
                            self.naws = true;
                            reply.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            reply.extend(self.naws_msg());
                        }
                        (DO, _) => reply.extend_from_slice(&[IAC, WONT, opt]),
                        (WILL, OPT_ECHO | OPT_SGA) => reply.extend_from_slice(&[IAC, DO, opt]),
                        (WILL, _) => reply.extend_from_slice(&[IAC, DONT, opt]),
                        _ => {}
                    }
                    St::Data
                }
                (St::Sb, IAC) => St::SbIac,
                (St::Sb, _) => {
                    if self.sb.len() < 256 {
                        self.sb.push(b);
                    }
                    St::Sb
                }
                (St::SbIac, SE) => {
                    // TERMINAL-TYPE SEND -> IS xterm-256color
                    if self.sb == [OPT_TTYPE, 1] {
                        reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                        reply.extend_from_slice(b"xterm-256color");
                        reply.extend_from_slice(&[IAC, SE]);
                    }
                    St::Data
                }
                (St::SbIac, _) => {
                    if self.sb.len() < 256 {
                        self.sb.push(b);
                    }
                    St::Sb
                }
            };
        }
        (data, reply)
    }
}

/// Escape user input for the wire (0xFF must be doubled; a bare CR is sent as CR NUL).
pub fn telnet_escape(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        out.push(b);
        match b {
            IAC => out.push(IAC),
            b'\r' => out.push(0),
            _ => {}
        }
    }
    out
}

/// Open a Telnet session.
pub async fn open_telnet(host: &str, port: u16, cols: u16, rows: u16) -> Result<Shell, String> {
    let fut = tokio::net::TcpStream::connect((host, port));
    let stream = tokio::time::timeout(std::time::Duration::from_secs(20), fut)
        .await
        .map_err(|_| format!("timed out connecting to {host}:{port}"))?
        .map_err(|e| format!("cannot connect to {host}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    let (cmd_tx, mut cmd_rx) = unbounded_channel::<ShellCmd>();
    let (ev_tx, ev_rx) = unbounded_channel::<ShellEvent>();
    tokio::spawn(async move {
        let mut tn = Telnet::new(cols, rows);
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                n = rd.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let (data, reply) = tn.feed(&buf[..n]);
                        if !reply.is_empty() && wr.write_all(&reply).await.is_err() { break; }
                        if !data.is_empty() { let _ = ev_tx.send(ShellEvent::Output(data)); }
                    }
                },
                c = cmd_rx.recv() => match c {
                    Some(ShellCmd::Input(b)) => { if wr.write_all(&telnet_escape(&b)).await.is_err() { break; } }
                    Some(ShellCmd::Resize { cols, rows }) => {
                        let m = tn.resize(cols as u16, rows as u16);
                        if !m.is_empty() && wr.write_all(&m).await.is_err() { break; }
                    }
                    Some(ShellCmd::Close) | None => break,
                }
            }
        }
        let _ = ev_tx.send(ShellEvent::Exit(None));
    });
    Ok(Shell {
        tx: cmd_tx,
        rx: ev_rx,
    })
}

/// Serial ports present on this machine (best effort; you can always type a path).
pub fn serial_ports() -> Vec<String> {
    #[cfg(not(target_os = "android"))]
    {
        let mut v: Vec<String> = serialport::available_ports()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.port_name)
            .collect();
        v.sort();
        v
    }
    #[cfg(target_os = "android")]
    {
        vec![]
    }
}

/// Open a serial console (8 data bits, no parity, 1 stop bit, no flow control).
pub async fn open_serial(device: &str, baud: u32) -> Result<Shell, String> {
    #[cfg(not(target_os = "android"))]
    {
        use std::io::{Read, Write};
        let port = serialport::new(device, baud)
            .timeout(std::time::Duration::from_millis(100))
            .open()
            .map_err(|e| format!("cannot open {device}: {e}"))?;
        let mut writer = port
            .try_clone()
            .map_err(|e| format!("cannot open {device}: {e}"))?;
        let mut reader = port;
        let (cmd_tx, mut cmd_rx) = unbounded_channel::<ShellCmd>();
        let (ev_tx, ev_rx) = unbounded_channel::<ShellEvent>();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(0) => {}
                    Ok(n) => {
                        if ev_tx.send(ShellEvent::Output(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = ev_tx.send(ShellEvent::Exit(None));
        });
        tokio::task::spawn_blocking(move || {
            while let Some(c) = cmd_rx.blocking_recv() {
                match c {
                    ShellCmd::Input(b) => {
                        if writer.write_all(&b).and_then(|_| writer.flush()).is_err() {
                            break;
                        }
                    }
                    ShellCmd::Resize { .. } => {}
                    ShellCmd::Close => break,
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        Ok(Shell {
            tx: cmd_tx,
            rx: ev_rx,
        })
    }
    #[cfg(target_os = "android")]
    {
        let _ = (device, baud);
        Err("serial ports are not available on Android".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_is_answered_and_stripped() {
        let mut t = Telnet::new(80, 24);
        let (data, reply) = t.feed(&[
            IAC, DO, OPT_TTYPE, IAC, DO, OPT_NAWS, IAC, WILL, OPT_ECHO, IAC, DO, 39, b'h', b'i',
        ]);
        assert_eq!(data, b"hi");
        let mut want = vec![IAC, WILL, OPT_TTYPE, IAC, WILL, OPT_NAWS];
        want.extend_from_slice(&[IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]);
        want.extend_from_slice(&[IAC, DO, OPT_ECHO, IAC, WONT, 39]);
        assert_eq!(reply, want);
        assert!(t.naws);
    }

    #[test]
    fn terminal_type_and_split_sequences() {
        let mut t = Telnet::new(80, 24);
        // subnegotiation split across two reads
        let (d1, r1) = t.feed(&[b'a', IAC, SB, OPT_TTYPE]);
        let (d2, r2) = t.feed(&[1, IAC, SE, b'b', IAC, IAC]);
        assert_eq!((d1, r1), (b"a".to_vec(), vec![]));
        assert_eq!(d2, vec![b'b', 255]);
        let mut want = vec![IAC, SB, OPT_TTYPE, 0];
        want.extend_from_slice(b"xterm-256color");
        want.extend_from_slice(&[IAC, SE]);
        assert_eq!(r2, want);
    }

    #[test]
    fn resize_only_after_server_asked() {
        let mut t = Telnet::new(80, 24);
        assert!(t.resize(100, 40).is_empty());
        t.feed(&[IAC, DO, OPT_NAWS]);
        assert_eq!(
            t.resize(255, 40),
            vec![IAC, SB, OPT_NAWS, 0, 255, 255, 0, 40, IAC, SE]
        );
    }

    #[test]
    fn input_escaping() {
        assert_eq!(telnet_escape(b"ls\r"), b"ls\r\0");
        assert_eq!(telnet_escape(&[255]), vec![255, 255]);
    }

    #[tokio::test]
    async fn telnet_round_trip_against_a_local_server() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(&[IAC, DO, OPT_NAWS]).await.unwrap();
            s.write_all(b"login: ").await.unwrap();
            let mut got = vec![];
            let mut buf = [0u8; 256];
            while !got.ends_with(b"root\r\0") {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            got
        });
        let mut sh = open_telnet("127.0.0.1", port, 90, 30).await.unwrap();
        let mut seen = vec![];
        while !seen.ends_with(b"login: ") {
            match sh.rx.recv().await.unwrap() {
                ShellEvent::Output(b) => seen.extend(b),
                ShellEvent::Exit(_) => panic!("closed early"),
            }
        }
        sh.tx.send(ShellCmd::Input(b"root\r".to_vec())).unwrap();
        let got = server.await.unwrap();
        // the server saw our NAWS answer (90x30) before the typed text
        assert!(got.starts_with(&[IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 90, 0, 30, IAC, SE]));
    }
}
