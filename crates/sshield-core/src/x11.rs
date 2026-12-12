//! X11 forwarding (`ssh -X`): remote programs connect back through the SSH connection and are
//! relayed to the local X display. The server only ever learns a throwaway cookie; the real
//! one is substituted here, and connections that do not present the throwaway cookie are dropped.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const COOKIE_PROTO: &str = "MIT-MAGIC-COOKIE-1";

/// Per-connection X11 forwarding state.
#[derive(Clone, Debug)]
pub struct X11 {
    /// Local display, e.g. `:0`, `:99.0`, `localhost:10.0`.
    pub display: String,
    /// Throwaway cookie handed to the server.
    pub fake_cookie: Vec<u8>,
    /// Real cookie for the local display (None = display needs no cookie).
    pub real_cookie: Option<Vec<u8>>,
}

impl X11 {
    /// Prepare forwarding to the local display, or explain why it is impossible.
    pub async fn prepare() -> Result<X11, String> {
        let display = local_display()?;
        let mut fake = vec![0u8; 16];
        getrandom::fill(&mut fake).map_err(|e| e.to_string())?;
        let real_cookie = xauth_cookie(&display).await;
        Ok(X11 {
            display,
            fake_cookie: fake,
            real_cookie,
        })
    }

    pub fn fake_cookie_hex(&self) -> String {
        self.fake_cookie
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

fn local_display() -> Result<String, String> {
    match std::env::var("DISPLAY") {
        Ok(d) if !d.trim().is_empty() => Ok(d.trim().to_string()),
        // Windows X servers (VcXsrv, Xming, X410) listen on display 0 by default.
        _ if cfg!(windows) => Ok("127.0.0.1:0".into()),
        _ => Err("X11 forwarding needs a local X display, but DISPLAY is not set".into()),
    }
}

/// Where a display string points: a Unix socket path or a TCP address.
#[derive(Debug, PartialEq)]
pub enum Endpoint {
    Unix(String),
    Tcp(String, u16),
}

pub fn parse_display(display: &str) -> Result<Endpoint, String> {
    let d = display.strip_prefix("unix").unwrap_or(display);
    let (host, rest) = d
        .rsplit_once(':')
        .ok_or_else(|| format!("cannot understand DISPLAY '{display}'"))?;
    let num: u16 = rest
        .split('.')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| format!("cannot understand DISPLAY '{display}'"))?;
    if host.is_empty() {
        if cfg!(unix) {
            Ok(Endpoint::Unix(format!("/tmp/.X11-unix/X{num}")))
        } else {
            Ok(Endpoint::Tcp("127.0.0.1".into(), 6000 + num))
        }
    } else if host.starts_with('/') {
        // macOS style launchd socket paths: /path/to/socket:0
        Ok(Endpoint::Unix(host.to_string()))
    } else {
        Ok(Endpoint::Tcp(host.to_string(), 6000 + num))
    }
}

/// Ask `xauth` for the display's MIT cookie. Absent xauth / cookie is fine for displays
/// without access control.
async fn xauth_cookie(display: &str) -> Option<Vec<u8>> {
    let mut cmd = tokio::process::Command::new("xauth");
    cmd.args(["list", display])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    parse_xauth(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_xauth(text: &str) -> Option<Vec<u8>> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (_, proto, hex) = (it.next()?, it.next()?, it.next()?);
        if proto == COOKIE_PROTO && hex.len() % 2 == 0 {
            let bytes: Option<Vec<u8>> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                .collect();
            if let Some(b) = bytes {
                return Some(b);
            }
        }
    }
    None
}

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

/// Length of the X11 connection-setup request once its 12-byte header is known.
pub fn setup_len(header: &[u8; 12]) -> Option<usize> {
    let rd = |a: u8, b: u8| -> usize {
        match header[0] {
            b'B' => u16::from_be_bytes([a, b]) as usize,
            _ => u16::from_le_bytes([a, b]) as usize,
        }
    };
    if header[0] != b'B' && header[0] != b'l' {
        return None;
    }
    Some(12 + pad4(rd(header[6], header[7])) + pad4(rd(header[8], header[9])))
}

/// Check that the client presented our throwaway cookie and rewrite the setup request so it
/// carries the real one (or none). `None` = not our cookie: refuse the connection.
pub fn rewrite_setup(setup: &[u8], fake: &[u8], real: Option<&[u8]>) -> Option<Vec<u8>> {
    let header: &[u8; 12] = setup.get(..12)?.try_into().ok()?;
    if setup.len() != setup_len(header)? {
        return None;
    }
    let be = header[0] == b'B';
    let rd = |i: usize| -> usize {
        if be {
            u16::from_be_bytes([setup[i], setup[i + 1]]) as usize
        } else {
            u16::from_le_bytes([setup[i], setup[i + 1]]) as usize
        }
    };
    let (nlen, dlen) = (rd(6), rd(8));
    let name = setup.get(12..12 + nlen)?;
    let data = setup.get(12 + pad4(nlen)..12 + pad4(nlen) + dlen)?;
    // constant-time-ish comparison of the cookie
    let same = data.len() == fake.len()
        && data.iter().zip(fake).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
    if name != COOKIE_PROTO.as_bytes() || !same {
        return None;
    }
    let (new_name, new_data): (&[u8], &[u8]) = match real {
        Some(r) => (COOKIE_PROTO.as_bytes(), r),
        None => (&[], &[]),
    };
    let wr = |v: usize| -> [u8; 2] {
        if be {
            (v as u16).to_be_bytes()
        } else {
            (v as u16).to_le_bytes()
        }
    };
    let mut out = setup[..12].to_vec();
    out[6..8].copy_from_slice(&wr(new_name.len()));
    out[8..10].copy_from_slice(&wr(new_data.len()));
    out.extend_from_slice(new_name);
    out.resize(12 + pad4(new_name.len()), 0);
    out.extend_from_slice(new_data);
    out.resize(12 + pad4(new_name.len()) + pad4(new_data.len()), 0);
    Some(out)
}

/// Relay one forwarded X11 channel to the local display.
pub async fn relay<S>(mut chan: S, x11: &X11) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let mut header = [0u8; 12];
    chan.read_exact(&mut header).await?;
    let total = setup_len(&header).ok_or_else(|| bad("not an X11 connection"))?;
    let mut setup = header.to_vec();
    setup.resize(total, 0);
    chan.read_exact(&mut setup[12..]).await?;
    let setup = rewrite_setup(&setup, &x11.fake_cookie, x11.real_cookie.as_deref())
        .ok_or_else(|| bad("X11 client did not present the forwarding cookie"))?;
    match parse_display(&x11.display).map_err(|e| bad(&e))? {
        Endpoint::Tcp(h, p) => {
            let mut s = tokio::net::TcpStream::connect((h.as_str(), p)).await?;
            s.write_all(&setup).await?;
            tokio::io::copy_bidirectional(&mut chan, &mut s).await?;
        }
        Endpoint::Unix(_path) => {
            #[cfg(unix)]
            {
                let mut s = tokio::net::UnixStream::connect(&_path).await?;
                s.write_all(&setup).await?;
                tokio::io::copy_bidirectional(&mut chan, &mut s).await?;
            }
            #[cfg(not(unix))]
            return Err(bad(
                "unix display sockets are not available on this platform",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(order: u8, name: &[u8], data: &[u8]) -> Vec<u8> {
        let w = |v: usize| {
            if order == b'B' {
                (v as u16).to_be_bytes()
            } else {
                (v as u16).to_le_bytes()
            }
        };
        let mut b = vec![order, 0];
        b.extend_from_slice(&w(11));
        b.extend_from_slice(&w(0));
        b.extend_from_slice(&w(name.len()));
        b.extend_from_slice(&w(data.len()));
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(name);
        b.resize(12 + pad4(name.len()), 0);
        b.extend_from_slice(data);
        b.resize(12 + pad4(name.len()) + pad4(data.len()), 0);
        b
    }

    #[test]
    fn display_strings() {
        assert_eq!(
            parse_display("localhost:10.0").unwrap(),
            Endpoint::Tcp("localhost".into(), 6010)
        );
        #[cfg(unix)]
        assert_eq!(
            parse_display(":99").unwrap(),
            Endpoint::Unix("/tmp/.X11-unix/X99".into())
        );
        assert!(parse_display("nonsense").is_err());
    }

    #[test]
    fn xauth_output() {
        let t = "box/unix:99  MIT-MAGIC-COOKIE-1  00ff10ab\n";
        assert_eq!(parse_xauth(t), Some(vec![0x00, 0xff, 0x10, 0xab]));
        assert_eq!(parse_xauth("no cookies here"), None);
    }

    #[test]
    fn cookie_is_swapped_in_both_byte_orders() {
        let fake = [7u8; 16];
        let real = [9u8; 16];
        for order in [b'B', b'l'] {
            let s = setup(order, COOKIE_PROTO.as_bytes(), &fake);
            let out = rewrite_setup(&s, &fake, Some(&real)).unwrap();
            assert_eq!(out, setup(order, COOKIE_PROTO.as_bytes(), &real));
            // display without access control: auth is stripped entirely
            let out = rewrite_setup(&s, &fake, None).unwrap();
            assert_eq!(out, setup(order, b"", b""));
        }
    }

    #[test]
    fn wrong_cookie_or_garbage_is_refused() {
        let fake = [7u8; 16];
        let s = setup(b'l', COOKIE_PROTO.as_bytes(), &[8u8; 16]);
        assert!(rewrite_setup(&s, &fake, None).is_none());
        let s = setup(b'l', b"XDM-AUTHORIZATION-1", &fake);
        assert!(rewrite_setup(&s, &fake, None).is_none());
        assert!(rewrite_setup(b"GET / HTTP/1.1\r\n", &fake, None).is_none());
        assert!(rewrite_setup(&[], &fake, None).is_none());
    }
}
