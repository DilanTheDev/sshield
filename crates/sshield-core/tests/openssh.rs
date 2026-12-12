//! End-to-end tests against a real OpenSSH server (`sshd`), started on a private port with
//! throwaway keys. Skipped automatically where `sshd`/`ssh-keygen` are not installed.
//! Covers: host certificates, user certificates, system-agent login, password commands,
//! agent forwarding, X11 forwarding (when DISPLAY is set) and tmux reattach.

use futures::future::BoxFuture;
use sshield_core::model::*;
use sshield_core::ssh::*;
use sshield_core::vpn::VpnManager;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

struct Ui;
impl Interactor for Ui {
    fn confirm_host_key(&self, _q: HostKeyQuery) -> BoxFuture<'static, bool> {
        Box::pin(async { true })
    }
    fn prompt(&self, _p: String, _e: bool) -> BoxFuture<'static, Option<String>> {
        Box::pin(async { None })
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/bin"] {
        let p = Path::new(dir).join(bin);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.stdin(Stdio::null()).output().expect("spawn");
    assert!(
        out.status.success(),
        "{:?} failed: {}",
        cmd,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn keygen(path: &Path) {
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
        .arg(path));
}

struct Sshd {
    child: std::process::Child,
    port: u16,
    dir: PathBuf,
}
impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_sshd() -> Option<Sshd> {
    let sshd = which("sshd")?;
    which("ssh-keygen")?;
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).unwrap();
    let dir = std::env::temp_dir().join(format!("sshield-sshd-{}", u32::from_le_bytes(b)));
    std::fs::create_dir_all(&dir).unwrap();
    for k in ["host", "host_ca", "user_ca", "user", "plain"] {
        keygen(&dir.join(k));
    }
    // host certificate for 127.0.0.1, user certificate for the current user
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(dir.join("host_ca"))
        .args(["-I", "test-host", "-h", "-n", "127.0.0.1", "-V", "+1h"])
        .arg(dir.join("host.pub")));
    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(dir.join("user_ca"))
        .args(["-I", "test-user", "-n", &user, "-V", "+1h"])
        .arg(dir.join("user.pub")));
    std::fs::copy(dir.join("plain.pub"), dir.join("authorized_keys")).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let d = dir.display();
    let cfg = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nHostCertificate {d}/host-cert.pub\n\
         TrustedUserCAKeys {d}/user_ca.pub\nAuthorizedKeysFile {d}/authorized_keys\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n\
         PermitRootLogin yes\nAllowAgentForwarding yes\nX11Forwarding yes\nX11UseLocalhost yes\n\
         PidFile {d}/sshd.pid\nLogLevel ERROR\n"
    );
    std::fs::write(dir.join("sshd_config"), cfg).unwrap();
    let _ = std::fs::create_dir_all("/run/sshd");
    let child = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(dir.join("sshd_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(Sshd { child, port, dir });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

fn connector(kh: &Path, identities: Vec<Identity>) -> Connector {
    Connector {
        interactor: Arc::new(Ui),
        known_hosts: kh.to_path_buf(),
        vpn: Arc::new(VpnManager::new()),
        identities,
        vpn_policy: None,
        connect_timeout: Duration::from_secs(5),
    }
}

fn identity(dir: &Path, name: &str, with_cert: bool) -> Identity {
    Identity {
        id: name.into(),
        name: name.into(),
        private_key: std::fs::read_to_string(dir.join(name)).unwrap(),
        passphrase: None,
        certificate: with_cert
            .then(|| std::fs::read_to_string(dir.join(format!("{name}-cert.pub"))).unwrap()),
    }
}

async fn read_until(sh: &mut Shell, needle: &str, secs: u64) -> String {
    let mut all = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, sh.rx.recv()).await {
            Ok(Some(ShellEvent::Output(b))) => {
                all.push_str(&String::from_utf8_lossy(&b));
                if all.contains(needle) {
                    return all;
                }
            }
            Ok(Some(ShellEvent::Exit(_))) | Ok(None) => panic!("shell closed; output:\n{all}"),
            Err(_) => panic!("timed out waiting for {needle:?}; output:\n{all}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn real_openssh_server() {
    let Some(sshd) = start_sshd() else {
        eprintln!("skipped: sshd / ssh-keygen not available");
        return;
    };
    let dir = sshd.dir.clone();
    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let mut host = Host::new("real", "127.0.0.1", &user);
    host.port = sshd.port;
    host.auth = Auth::Identity { id: "plain".into() };
    let ids = vec![identity(&dir, "plain", false), identity(&dir, "user", true)];
    let kh = dir.join("known_hosts");

    // --- host certificate: with no trusted CA the server is verified by its plain key (TOFU)
    let conn = connector(&kh, ids.clone())
        .connect(&host, &[])
        .await
        .expect("plain host key");
    conn.disconnect().await;
    assert!(std::fs::read_to_string(&kh)
        .unwrap()
        .contains("ssh-ed25519"));
    std::fs::remove_file(&kh).unwrap();
    // a CA for some other host changes nothing
    let ca_pub = std::fs::read_to_string(dir.join("host_ca.pub")).unwrap();
    add_cert_authority(&kh, "*.example.com", &ca_pub).unwrap();
    assert!(connector(&kh, ids.clone())
        .connect(&host, &[])
        .await
        .is_ok());
    std::fs::remove_file(&kh).unwrap();
    add_cert_authority(&kh, "*.example.com", &ca_pub).unwrap();
    // the wrong CA for this host does not help either
    let other_ca = std::fs::read_to_string(dir.join("user_ca.pub")).unwrap();
    let wrong = add_cert_authority(&kh, "*", &other_ca).unwrap();
    let err = connector(&kh, ids.clone())
        .connect(&host, &[])
        .await
        .err()
        .expect("wrong CA must be refused")
        .to_string();
    assert!(err.contains("not signed by a trusted"), "{err}");
    remove_cert_authority(&kh, &wrong).unwrap();
    add_cert_authority(&kh, &format!("[127.0.0.1]:{}", sshd.port), &ca_pub).unwrap();
    assert_eq!(cert_authorities(&kh).len(), 2);
    let conn = connector(&kh, ids.clone())
        .connect(&host, &[])
        .await
        .expect("trusted CA + plain key");
    // verified by certificate: nothing was learned as a plain host key
    assert!(std::fs::read_to_string(&kh)
        .unwrap()
        .lines()
        .all(|l| l.trim().is_empty() || l.starts_with("@cert-authority")));
    let out = exec(&conn, "echo hello-$((40+2))").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello-42");
    conn.disconnect().await;

    // --- user certificate (the key itself is NOT in authorized_keys)
    let mut h = host.clone();
    h.auth = Auth::Identity { id: "user".into() };
    let conn = connector(&kh, ids.clone())
        .connect(&h, &[])
        .await
        .expect("user certificate login");
    conn.disconnect().await;
    // without the certificate the same key is refused
    let bare = vec![identity(&dir, "user", false)];
    assert!(matches!(
        connector(&kh, bare).connect(&h, &[]).await,
        Err(SshError::AuthFailed { .. })
    ));

    // --- password from a command (server has passwords off, so we only check the plumbing)
    assert_eq!(
        password_from_command("echo s3cret; echo ignored")
            .await
            .unwrap(),
        "s3cret"
    );
    assert!(password_from_command("exit 3").await.is_err());
    assert!(password_from_command("true").await.is_err());

    // --- system agent login
    if which("ssh-agent").is_some() && which("ssh-add").is_some() {
        let sock = dir.join("agent.sock");
        let mut agent = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // SAFETY: this is the only test in this binary, so no other thread reads the env.
        unsafe { std::env::set_var("SSH_AUTH_SOCK", &sock) };
        let mut h = host.clone();
        h.auth = Auth::Agent;
        let err = connector(&kh, vec![])
            .connect(&h, &[])
            .await
            .err()
            .expect("empty agent")
            .to_string();
        assert!(err.contains("holds no keys"), "{err}");
        run(Command::new("ssh-add")
            .arg("-q")
            .arg(dir.join("plain"))
            .env("SSH_AUTH_SOCK", &sock));
        let conn = connector(&kh, vec![])
            .connect(&h, &[])
            .await
            .expect("agent login");

        // --- agent forwarding, relayed to the system agent
        h.forward_agent = true;
        let conn2 = connector(&kh, vec![]).connect(&h, &[]).await.unwrap();
        let mut sh = open_shell(&conn2, &h, 100, 30).await.unwrap();
        sh.tx
            .send(ShellCmd::Input(b"ssh-add -l; echo FWD-$((1+1))\n".to_vec()))
            .unwrap();
        let out = read_until(&mut sh, "FWD-2", 15).await;
        assert!(
            out.contains("ED25519"),
            "system agent not forwarded:\n{out}"
        );
        conn2.disconnect().await;
        conn.disconnect().await;
        let _ = agent.kill();
        let _ = agent.wait();
        unsafe { std::env::remove_var("SSH_AUTH_SOCK") };

        // --- agent forwarding from the built-in agent (keychain keys), no system agent at all
        let mut h = host.clone();
        h.forward_agent = true;
        let conn = connector(&kh, ids.clone()).connect(&h, &[]).await.unwrap();
        let mut sh = open_shell(&conn, &h, 100, 30).await.unwrap();
        sh.tx
            .send(ShellCmd::Input(
                b"ssh-add -l; echo VAULT-$((1+1))\n".to_vec(),
            ))
            .unwrap();
        let out = read_until(&mut sh, "VAULT-2", 15).await;
        assert_eq!(
            out.matches("ED25519").count(),
            2,
            "expected both keychain keys:\n{out}"
        );
        conn.disconnect().await;

        // forwarding is refused unless the host turned it on
        let conn = connector(&kh, ids.clone())
            .connect(&host, &[])
            .await
            .unwrap();
        let mut sh = open_shell(&conn, &host, 100, 30).await.unwrap();
        sh.tx
            .send(ShellCmd::Input(b"ssh-add -l; echo OFF-$((1+1))\n".to_vec()))
            .unwrap();
        let out = read_until(&mut sh, "OFF-2", 15).await;
        assert!(
            !out.contains("ED25519"),
            "agent leaked without forward_agent:\n{out}"
        );
        conn.disconnect().await;
    } else {
        eprintln!("skipped agent checks: ssh-agent / ssh-add not available");
    }

    // --- X11 forwarding (needs a local display, xauth on the server side and xdpyinfo)
    if std::env::var("DISPLAY").is_ok() && which("xdpyinfo").is_some() && which("xauth").is_some() {
        let mut h = host.clone();
        h.forward_x11 = true;
        let conn = connector(&kh, ids.clone()).connect(&h, &[]).await.unwrap();
        assert!(conn.x11.is_some(), "{:?}", conn.notes);
        let mut sh = open_shell(&conn, &h, 100, 30).await.unwrap();
        sh.tx
            .send(ShellCmd::Input(
                b"echo D=$DISPLAY; xdpyinfo | grep -c 'vendor string'; echo X11-$((1+1))\n"
                    .to_vec(),
            ))
            .unwrap();
        let out = read_until(&mut sh, "X11-2", 20).await;
        assert!(out.contains("D=localhost:"), "no forwarded display:\n{out}");
        assert!(
            out.contains("\n1\r") || out.contains("\r\n1\r\n"),
            "xdpyinfo failed:\n{out}"
        );
        conn.disconnect().await;
    } else {
        eprintln!("skipped X11 check: no DISPLAY / xdpyinfo / xauth");
    }

    // --- tmux: work survives a dropped connection
    if which("tmux").is_some() {
        let mut h = host.clone();
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).unwrap();
        h.tmux_session = format!("sshield-test-{}", u32::from_le_bytes(b));
        let conn = connector(&kh, ids.clone()).connect(&h, &[]).await.unwrap();
        let mut sh = open_shell(&conn, &h, 100, 30).await.unwrap();
        sh.tx
            .send(ShellCmd::Input(
                b"export KEEP=survived-$((20+3))\n".to_vec(),
            ))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        conn.disconnect().await; // connection drops, tmux keeps the shell
        let conn = connector(&kh, ids.clone()).connect(&h, &[]).await.unwrap();
        let mut sh = open_shell(&conn, &h, 100, 30).await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        sh.tx
            .send(ShellCmd::Input(b"echo got=$KEEP\n".to_vec()))
            .unwrap();
        let out = read_until(&mut sh, "got=survived-23", 15).await;
        assert!(out.contains("got=survived-23"));
        let _ = exec(&conn, &format!("tmux kill-session -t {}", h.tmux_session)).await;
        conn.disconnect().await;
    } else {
        eprintln!("skipped tmux check: tmux not installed");
    }
}

#[test]
fn host_patterns() {
    assert!(host_pattern_matches("*", "a.example.com", 22));
    assert!(host_pattern_matches("*.example.com", "a.example.com", 22));
    assert!(!host_pattern_matches("*.example.com", "example.org", 22));
    assert!(!host_pattern_matches(
        "*.example.com,!bad.example.com",
        "bad.example.com",
        22
    ));
    assert!(host_pattern_matches("[10.0.0.1]:2222", "10.0.0.1", 2222));
    assert!(!host_pattern_matches("10.0.0.1", "10.0.0.1", 2222));
    assert!(host_pattern_matches("*", "10.0.0.1", 2222));
}
