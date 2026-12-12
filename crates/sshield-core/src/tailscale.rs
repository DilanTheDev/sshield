//! Import machines from the local Tailscale client (`tailscale status --json`).

use crate::model::Host;

/// Ask the local Tailscale client for its status.
pub fn local_status() -> Result<String, String> {
    let mut cmd = std::process::Command::new("tailscale");
    cmd.args(["status", "--json"])
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Tailscale is not installed on this computer ({e})"))?;
    if !out.status.success() {
        return Err(format!(
            "tailscale status failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Turn the status JSON into host entries (phones and tablets are skipped).
pub fn parse_status(json: &str, username: &str) -> Result<Vec<Host>, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("unexpected Tailscale output: {e}"))?;
    let peers = v
        .get("Peer")
        .and_then(|p| p.as_object())
        .ok_or("Tailscale reported no other machines")?;
    let mut hosts = vec![];
    for p in peers.values() {
        let s = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let os = s("OS");
        if matches!(os.to_ascii_lowercase().as_str(), "ios" | "android" | "tvos") {
            continue;
        }
        let dns = s("DNSName");
        let dns = dns.trim_end_matches('.');
        let ip = p
            .get("TailscaleIPs")
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let address = if dns.is_empty() { ip } else { dns };
        // DNS names and IPs only: nothing here is ever passed to a shell, but keep it clean.
        if address.is_empty()
            || !address
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            continue;
        }
        let name = s("HostName");
        let mut h = Host::new(
            if name.is_empty() { address } else { &name },
            address,
            username,
        );
        h.group = "Tailscale".into();
        if !os.is_empty() {
            h.tags.push(os.to_ascii_lowercase());
        }
        if p.get("Online").and_then(|x| x.as_bool()) == Some(false) {
            h.tags.push("offline".into());
        }
        hosts.push(h);
    }
    hosts.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_become_hosts() {
        let json = r#"{"Self":{"HostName":"laptop"},"Peer":{
          "k1":{"HostName":"nas","DNSName":"nas.tail1234.ts.net.","TailscaleIPs":["100.64.0.2","fd7a::2"],"OS":"linux","Online":true},
          "k2":{"HostName":"phone","DNSName":"phone.tail1234.ts.net.","TailscaleIPs":["100.64.0.3"],"OS":"iOS","Online":true},
          "k3":{"HostName":"old box","DNSName":"","TailscaleIPs":["100.64.0.4"],"OS":"windows","Online":false},
          "k4":{"HostName":"evil","DNSName":"a;b.ts.net.","TailscaleIPs":[],"OS":"linux"}}}"#;
        let h = parse_status(json, "me").unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(
            (h[0].label.as_str(), h[0].hostname.as_str()),
            ("nas", "nas.tail1234.ts.net")
        );
        assert_eq!(h[0].tags, ["linux"]);
        assert_eq!(h[1].hostname, "100.64.0.4");
        assert_eq!(h[1].tags, ["windows", "offline"]);
        assert!(h
            .iter()
            .all(|x| x.group == "Tailscale" && x.username == "me"));
        assert!(parse_status("not json", "me").is_err());
    }
}
