//! Containers on a remote host: list Docker / Podman containers and Kubernetes pods over an
//! existing SSH connection and build the command that opens a shell inside one.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runtime {
    Docker,
    Podman,
    Kubernetes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    pub runtime: Runtime,
    /// Container name, or pod name for Kubernetes.
    pub name: String,
    /// Kubernetes namespace (empty otherwise).
    pub namespace: String,
    pub image: String,
    pub status: String,
}

/// One command that lists everything it can find; missing tools print nothing.
pub const LIST_COMMAND: &str = "docker ps --format 'docker|{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null; \
podman ps --format 'podman|{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null; \
kubectl get pods -A --no-headers -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STATUS:.status.phase 2>/dev/null | sed 's/^/k8s /'; true";

/// Names are placed on a command line, so only plainly safe ones are accepted. Anything else
/// (which Docker and Kubernetes do not allow anyway) is dropped rather than quoted.
fn safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

pub fn parse_list(output: &str) -> Vec<Container> {
    let mut out = vec![];
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("k8s ") {
            let f: Vec<&str> = rest.split_whitespace().collect();
            if let [ns, name, status] = f[..] {
                if safe(ns) && safe(name) {
                    out.push(Container {
                        runtime: Runtime::Kubernetes,
                        name: name.into(),
                        namespace: ns.into(),
                        image: String::new(),
                        status: status.into(),
                    });
                }
            }
            continue;
        }
        let f: Vec<&str> = line.splitn(4, '|').collect();
        if let [rt, name, image, status] = f[..] {
            let runtime = match rt {
                "docker" => Runtime::Docker,
                "podman" => Runtime::Podman,
                _ => continue,
            };
            if safe(name) {
                out.push(Container {
                    runtime,
                    name: name.into(),
                    namespace: String::new(),
                    image: image.into(),
                    status: status.into(),
                });
            }
        }
    }
    out
}

/// Command that opens an interactive shell in the container (bash when it has one).
pub fn shell_command(c: &Container) -> Option<String> {
    if !safe(&c.name) || (c.runtime == Runtime::Kubernetes && !safe(&c.namespace)) {
        return None;
    }
    let sh = "sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'";
    Some(match c.runtime {
        Runtime::Docker => format!("exec docker exec -it {} {sh}", c.name),
        Runtime::Podman => format!("exec podman exec -it {} {sh}", c.name),
        Runtime::Kubernetes => {
            format!(
                "exec kubectl exec -it -n {} {} -- {sh}",
                c.namespace, c.name
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_three_runtimes() {
        let out = "docker|web|nginx:1.27|Up 3 hours\n\
                   podman|db_1|postgres:16|Up 2 days (healthy)\n\
                   k8s kube-system   coredns-5d78c9869d-abcde   Running\n\
                   garbage line\n";
        let l = parse_list(out);
        assert_eq!(l.len(), 3);
        assert_eq!((l[0].runtime, l[0].name.as_str()), (Runtime::Docker, "web"));
        assert_eq!(l[1].status, "Up 2 days (healthy)");
        assert_eq!(l[2].namespace, "kube-system");
        assert_eq!(
            shell_command(&l[2]).unwrap(),
            "exec kubectl exec -it -n kube-system coredns-5d78c9869d-abcde -- sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'"
        );
    }

    #[test]
    fn hostile_names_never_reach_a_command_line() {
        let out = "docker|web; rm -rf /|img|Up\ndocker|$(reboot)|img|Up\ndocker|-it|img|Up\nk8s ns pod`id` Running\n";
        assert!(parse_list(out).is_empty());
        let c = Container {
            runtime: Runtime::Docker,
            name: "a b".into(),
            namespace: String::new(),
            image: String::new(),
            status: String::new(),
        };
        assert!(shell_command(&c).is_none());
    }
}
