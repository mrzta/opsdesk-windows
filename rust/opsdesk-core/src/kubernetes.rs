//! kubectl, Helm, k3s and GitOps over SSH: guarded command builders and tolerant output parsers.
//!
//! Object keys match the C# record members (compared case-insensitively by the bridge).

use std::collections::HashMap;
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::sync::LazyLock;

use chrono::{DateTime, FixedOffset, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::{Value, json};

use super::{input_text, return_text, shell_quote};
use crate::elevation;
use crate::numbers::short_decimal;

const MAX_OUTPUT_CHARS: usize = 4_000_000;
const MAX_OUTPUT_LINES: usize = 20_000;

const HEADER: &str = "SUDO=\"\"; [ \"$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"\n";
const RESOLVER: &str = "K(){ if command -v kubectl >/dev/null 2>&1 && { [ -n \"$KUBECONFIG\" ] || [ -r \"$HOME/.kube/config\" ] || ! command -v k3s >/dev/null 2>&1; }; then kubectl \"$@\"; elif command -v k3s >/dev/null 2>&1; then $SUDO k3s kubectl \"$@\"; elif command -v microk8s >/dev/null 2>&1; then $SUDO microk8s kubectl \"$@\"; elif command -v kubectl >/dev/null 2>&1; then kubectl \"$@\"; else echo \"no kubectl found (looked for kubectl, k3s, microk8s)\" >&2; return 127; fi; }\n";
const SUDO_PROMPT_PREAMBLE: &str = "SUDO=\"sudo -S -p ''\"\n";
const SUDO_PROMPT_RESOLVER: &str = "K(){ if command -v kubectl >/dev/null 2>&1 && { [ -n \"$KUBECONFIG\" ] || [ -r \"$HOME/.kube/config\" ] || ! command -v k3s >/dev/null 2>&1; }; then kubectl \"$@\" </dev/null; elif command -v k3s >/dev/null 2>&1; then $SUDO k3s kubectl \"$@\"; elif command -v microk8s >/dev/null 2>&1; then $SUDO microk8s kubectl \"$@\"; elif command -v kubectl >/dev/null 2>&1; then kubectl \"$@\" </dev/null; else echo \"no kubectl found (looked for kubectl, k3s, microk8s)\" >&2; return 127; fi; }\n";
const CONFIG_MAP_TEMPLATE: &str = "{{\"NAMESPACE\\tNAME\\tKEYS\\tCREATIONTIMESTAMP\\n\"}}{{range .items}}{{.metadata.namespace}}{{\"\\t\"}}{{.metadata.name}}{{\"\\t\"}}{{range $k, $_ := .data}}{{$k}} {{end}}{{range $k, $_ := .binaryData}}{{$k}} {{end}}{{\"\\t\"}}{{.metadata.creationTimestamp}}{{\"\\n\"}}{{end}}";
const SECRET_TEMPLATE: &str = "{{\"NAMESPACE\\tNAME\\tTYPE\\tKEYS\\tCREATIONTIMESTAMP\\n\"}}{{range .items}}{{.metadata.namespace}}{{\"\\t\"}}{{.metadata.name}}{{\"\\t\"}}{{.type}}{{\"\\t\"}}{{range $k, $_ := .data}}{{$k}} {{end}}{{range $k, $_ := .stringData}}{{$k}} {{end}}{{\"\\t\"}}{{.metadata.creationTimestamp}}{{\"\\n\"}}{{end}}";
const POD_RESOURCES: &str = "{range .items[*]}{\"namespace\":\"{.metadata.namespace}\",\"pod\":\"{.metadata.name}\"}{\"\\n\"}{range .spec.containers[*]}{\"container\":\"{.name}\",\"cpuRequest\":\"{.resources.requests.cpu}\",\"cpuLimit\":\"{.resources.limits.cpu}\",\"memoryRequest\":\"{.resources.requests.memory}\",\"memoryLimit\":\"{.resources.limits.memory}\"}{\"\\n\"}{end}{end}";
const KUSTOMIZATIONS: &str = "{range .items[*]}@@OPSDESK_KUSTOMIZATION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.lastAppliedRevision}{\"\n\"}@@OPSDESK_CONDITION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].type}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].message}{\"\n\"}{end}";
const HELM_RELEASES: &str = "{range .items[*]}@@OPSDESK_HELMRELEASE{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.lastAppliedRevision}{\"\t\"}{.status.lastReleaseRevision}{\"\n\"}@@OPSDESK_CONDITION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].type}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].message}{\"\n\"}{end}";
const APPLICATIONS: &str = "{range .items[*]}@@OPSDESK_ARGO_APPLICATION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.spec.syncPolicy.suspended}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.sync.status}{\"\t\"}{.status.health.status}{\"\t\"}{.status.sync.revision}{\"\t\"}{.status.sync.comparedTo.revision}{\"\t\"}{.status.operationState.syncResult.revision}{\"\t\"}{.status.operationState.operation.sync.revision}{\"\t\"}{.status.operationState.phase}{\"\n\"}@@OPSDESK_ARGO_MESSAGE{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}operation{\"\t\"}{.status.operationState.message}{\"\n\"}@@OPSDESK_ARGO_MESSAGE{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}health{\"\t\"}{.status.health.message}{\"\n\"}@@OPSDESK_ARGO_MESSAGE{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}sync{\"\t\"}{.status.sync.message}{\"\n\"}@@OPSDESK_CONDITION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].type}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].status}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].message}{\"\n\"}@@OPSDESK_CONDITION{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].type}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].status}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].message}{\"\n\"}{end}";
const CERTIFICATE_COLUMNS: &str = "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,ISSUER:.spec.issuerRef.name,KIND:.spec.issuerRef.kind,SECRET:.spec.secretName,NOT-BEFORE:.status.notBefore,NOT-AFTER:.status.notAfter,RENEWAL:.status.renewalTime,CREATED:.metadata.creationTimestamp";
const REQUEST_COLUMNS: &str = "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,ISSUER:.spec.issuerRef.name,KIND:.spec.issuerRef.kind,CREATED:.metadata.creationTimestamp";
const CHALLENGE_COLUMNS: &str = "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,DNS:.spec.dnsName,ISSUER:.spec.issuerRef.name,STATE:.status.state,PROCESSING:.status.processing,PRESENTED:.status.presented,CREATED:.metadata.creationTimestamp";

const KUBEADM_CERTIFICATES: &str = r#"if command -v kubeadm >/dev/null 2>&1; then
  if json=$(kubeadm certs check-expiration -o json 2>&1) && [ -n "$json" ]; then
    printf '%s\n' "$json"
  else
    kubeadm certs check-expiration 2>&1
  fi
else
  printf '%s\n' 'kubeadm is not installed on this host'
fi"#;

const K3S_CERTIFICATES: &str = r#"if ! command -v openssl >/dev/null 2>&1; then
  printf '%s\n' 'openssl is not installed on this host'
elif [ ! -d '/var/lib/rancher/k3s/server/tls' ]; then
  printf '%s\n' 'k3s TLS certificate directory was not found'
else
  found=0
  for cert in '/var/lib/rancher/k3s/server/tls/'*.crt '/var/lib/rancher/k3s/server/tls/etcd/'*.crt; do
    [ -r "$cert" ] || continue
    enddate=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null)
    [ -n "$enddate" ] || continue
    name=${cert#/var/lib/rancher/k3s/server/tls/}
    printf '%s\t%s\n' "$name" "$enddate"
    found=1
  done
  [ "$found" -eq 1 ] || printf '%s\n' 'no readable k3s TLS certificates were found'
fi"#;

// ---------------------------------------------------------------- arguments and validation

/// Why a command was refused; the bridge turns each into its own exception type.
enum Refusal {
    Argument(String),
    OutOfRange(&'static str),
    NotSupported(&'static str),
    Unknown(String),
}

type Checked<T> = Result<T, Refusal>;

fn argument<T>(message: impl Into<String>) -> Checked<T> {
    Err(Refusal::Argument(message.into()))
}

struct Args<'a>(&'a Value);

impl Args<'_> {
    fn text(&self, name: &str) -> &str {
        self.0.get(name).and_then(Value::as_str).unwrap_or("").trim()
    }
    fn raw(&self, name: &str) -> &str {
        self.0.get(name).and_then(Value::as_str).unwrap_or("")
    }
    fn number(&self, name: &str) -> i64 {
        self.0.get(name).and_then(Value::as_i64).unwrap_or(0)
    }
    fn flag(&self, name: &str) -> bool {
        self.0.get(name).and_then(Value::as_bool).unwrap_or(false)
    }
    fn elevation(&self) -> c_int {
        self.number("elevation") as c_int
    }
    fn in_range(&self, name: &str, low: i64, high: i64, message: &'static str) -> Checked<i64> {
        let value = self.number(name);
        if (low..=high).contains(&value) { Ok(value) } else { Err(Refusal::OutOfRange(message)) }
    }
    /// `-A` or `-n 'ns'`.
    fn scope(&self) -> Checked<String> {
        let ns = namespace(self.text("ns"))?;
        Ok(if ns == "all" { "-A".to_owned() } else { format!("-n {}", shell_quote(ns)) })
    }
    /// A quoted namespace for actions that must not touch every namespace.
    fn single_namespace(&self) -> Checked<String> {
        match namespace(self.text("ns"))? {
            "all" => argument("This action needs a single namespace, not 'all'."),
            ns => Ok(shell_quote(ns)),
        }
    }
    fn name(&self, key: &str, label: &str) -> Checked<String> {
        resource_name(self.text(key), label).map(shell_quote)
    }
    fn workload(&self, allowed: &[&str]) -> Checked<String> {
        let kind = self.text("kind").to_lowercase();
        let kind = match kind.as_str() {
            "deploy" | "deployments" => "deployment",
            "sts" | "statefulsets" => "statefulset",
            "ds" | "daemonsets" => "daemonset",
            "rs" | "replicasets" => "replicaset",
            other => other,
        };
        if allowed.contains(&kind) {
            Ok(kind.to_owned())
        } else {
            argument(format!("Kind must be one of: {}.", allowed.join(", ")))
        }
    }
}

fn token(value: &str, maximum: usize, extra: &str) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && !value.starts_with('-')
        && value.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn namespace(value: &str) -> Checked<&str> {
    let value = value.trim();
    if token(value, 63, "-") {
        Ok(value)
    } else {
        argument("Namespace must be 'all' or match ^[A-Za-z0-9-]+$ (and not start with '-').")
    }
}

fn resource_name<'a>(value: &'a str, label: &str) -> Checked<&'a str> {
    let value = value.trim();
    if token(value, 253, "_.-") {
        Ok(value)
    } else {
        argument(format!("{label} must match ^[A-Za-z0-9_.-]+$ and not start with '-'."))
    }
}

fn node_name(value: &str) -> Checked<&str> {
    let value = value.trim();
    if token(value, 253, ".-") && !value.contains("..") {
        Ok(value)
    } else {
        argument("Invalid node name.")
    }
}

fn resource_kind(value: &str, label: &str) -> Checked<String> {
    let value = value.trim().to_lowercase();
    if token(&value, 63, ".-") {
        Ok(value)
    } else {
        argument(format!("{label} must match ^[A-Za-z0-9.-]+$ and not start with '-'."))
    }
}

fn is_snapshot_name(value: &str) -> bool {
    token(value, 64, "_.-")
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !value.contains("..")
}

fn snapshot_name(value: &str) -> Checked<&str> {
    if is_snapshot_name(value) {
        Ok(value)
    } else {
        argument("Snapshot name must be a safe basename segment of at most 64 characters (letters, digits, '-', '_' or '.').")
    }
}

// ---------------------------------------------------------------- commands

/// Defines `$SUDO` and `K()`, which picks kubectl, `k3s kubectl` or `microk8s kubectl`.
fn ktl(mode: c_int) -> String {
    match mode {
        1 => format!("SUDO=\"sudo -n\"\n{RESOLVER}"),
        2 => format!("{SUDO_PROMPT_PREAMBLE}{SUDO_PROMPT_RESOLVER}"),
        3 => format!("SUDO=\"doas -n\"\n{RESOLVER}"),
        _ => format!("{HEADER}{RESOLVER}"),
    }
}

/// Defines `H()`: plain helm must not consume a sudo password, while k3s may elevate to read its kubeconfig.
fn helm(command: &str, mode: c_int) -> String {
    let stdin = if mode == 2 { " </dev/null" } else { "" };
    format!(
        "{}H(){{ if ! command -v kubectl >/dev/null 2>&1 && [ -e /etc/rancher/k3s/k3s.yaml ]; then $SUDO env KUBECONFIG=/etc/rancher/k3s/k3s.yaml helm \"$@\"; else helm \"$@\"{stdin}; fi; }}\n{command}",
        ktl(mode)
    )
}

fn k3s(command: &str, mode: c_int) -> String {
    format!(
        "{}E(){{ if command -v k3s >/dev/null 2>&1; then $SUDO k3s \"$@\"; else echo \"k3s is not installed on this host\" >&2; return 127; fi; }}\n{command} 2>&1",
        ktl(mode)
    )
}

fn build_command(operation: &str, a: &Args) -> Checked<String> {
    let mode = a.elevation();
    let run = |command: String| Ok(format!("{}{command} 2>&1", ktl(mode)));
    let get_json = |resource: &str| {
        run(format!("K get {resource} {} -o json --request-timeout=15s", a.scope()?))
    };
    let get_inventory = |resource: &str| {
        run(format!("K get {resource} {} --request-timeout=15s -o json", a.scope()?))
    };
    let get_columns = |resource: &str, columns: &str| {
        let scope = a.scope()?;
        let columns = shell_quote(columns);
        run(format!("K get {resource} {scope} --no-headers -o custom-columns={columns} --request-timeout=15s"))
    };
    let get_template = |resource: &str, template: &str| {
        let scope = a.scope()?;
        let template = shell_quote(template);
        run(format!("K get {resource} {scope} --request-timeout=15s -o go-template={template}"))
    };
    let get_projection = |resource: &str, projection: &str| {
        let scope = a.scope()?;
        let projection = shell_quote(projection);
        run(format!("K get {resource} {scope} -o jsonpath={projection} --request-timeout=15s"))
    };
    match operation {
        "ktl" => Ok(ktl(mode)),
        "validate_namespace" => namespace(a.text("value")).map(str::to_owned),
        "validate_resource_name" => {
            resource_name(a.text("value"), a.raw("label")).map(str::to_owned)
        }
        "validate_node_name" => node_name(a.text("value")).map(str::to_owned),
        "validate_kind" => resource_kind(a.text("value"), a.raw("label")),
        "validate_snapshot_name" => snapshot_name(a.raw("value")).map(str::to_owned),

        "version" => run("K version --client 2>&1 || K version".to_owned()),
        "nodes" => run("K get nodes -o json".to_owned()),
        "top_nodes" => run("K top nodes".to_owned()),
        "pods" => {
            let format = if a.flag("wide") { "wide" } else { "json" };
            run(format!("K get pods {} -o {format}", a.scope()?))
        }
        "events" => run(format!("K get events {} -o json", a.scope()?)),
        "pod_logs" => {
            let (ns, pod) = (a.single_namespace()?, a.name("pod", "Pod name")?);
            let container = match a.text("container") {
                "" => String::new(),
                _ => format!(" -c {}", a.name("container", "Container name")?),
            };
            let previous = if a.flag("previous") { " --previous" } else { "" };
            let tail = a.number("tail").clamp(10, 2000);
            let logs = format!("K logs -n {ns} {pod}{container}{previous} --tail={tail}");
            if a.flag("follow") {
                Ok(format!("{}exec 2>&1; {logs} --follow", ktl(mode)))
            } else {
                run(logs)
            }
        }
        "exec_pod" => {
            let (ns, pod) = (a.single_namespace()?, a.name("pod", "Pod name")?);
            if mode == 2 {
                return Err(Refusal::NotSupported("Pod shells cannot use sudo password prompts (stdin belongs to the terminal). Use passwordless sudo or run as root."));
            }
            Ok(format!(
                "{}K exec -it -n {ns} {pod} -- sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'",
                ktl(mode)
            ))
        }
        "describe" => {
            let kind = resource_kind(a.text("kind"), "Kind")?;
            run(format!("K describe {kind} -n {} {}", a.single_namespace()?, a.name("name", "Name")?))
        }
        "rollout_restart" | "rollout_undo" => {
            let action = operation.trim_start_matches("rollout_");
            let kind = a.workload(&["deployment", "statefulset", "daemonset"])?;
            run(format!("K rollout {action} {kind} -n {} {}", a.single_namespace()?, a.name("name", "Name")?))
        }
        "scale" => {
            let replicas = a.in_range("replicas", 0, 100, "Replicas must be 0-100.")?;
            let kind = a.workload(&["deployment", "statefulset", "replicaset"])?;
            run(format!(
                "K scale {kind} -n {} {} --replicas={replicas}",
                a.single_namespace()?,
                a.name("name", "Name")?
            ))
        }
        "trigger_job" => {
            let cron = a.name("cron", "CronJob name")?;
            let (ns, job) = (a.single_namespace()?, a.name("job", "Job name")?);
            run(format!("K create job {job} --from=cronjob/{cron} -n {ns}"))
        }
        "port_forward" => {
            let kind = match a.text("kind").to_lowercase().as_str() {
                "pod" => "pod",
                "service" | "svc" => "service",
                _ => return argument("Kind must be 'pod' or 'service'."),
            };
            let (ns, name) = (a.single_namespace()?, a.name("name", "Name")?);
            let remote = a.in_range("remote_port", 1, 65535, "Remote port must be 1-65535.")?;
            // Without a port in front, kubectl listens on a free one of the server and prints which.
            run(format!("K port-forward {kind}/{name} -n {ns} --address 127.0.0.1 :{remote} 2>&1"))
        }
        "delete_pod" => run(format!("K delete pod -n {} {}", a.single_namespace()?, a.name("name", "Pod name")?)),
        "drain" | "cordon" | "uncordon" => {
            let node = shell_quote(node_name(a.text("node"))?);
            let flags = if operation == "drain" { " --ignore-daemonsets --delete-emptydir-data" } else { "" };
            run(format!("K {operation} {node}{flags}"))
        }

        "releases" => Ok(helm(
            "if command -v helm >/dev/null 2>&1; then H list -A -o json --max 1000 2>&1; else echo \"helm is not installed on this host\"; fi",
            mode,
        )),
        "helm_history" | "helm_values" | "helm_rollback" => {
            const RANGE: &str = "Revision must be 1-10000.";
            let (ns, name) = (a.single_namespace()?, a.name("release", "Release name")?);
            let command = match operation {
                "helm_history" => format!("H history {name} -n {ns} -o json"),
                "helm_rollback" => {
                    let revision = a.in_range("revision", 1, 10000, RANGE)?;
                    format!("H rollback {name} {revision} -n {ns} --wait --timeout 10m")
                }
                _ => {
                    let revision = match a.0.get("revision") {
                        None | Some(Value::Null) => String::new(),
                        _ => format!(" --revision {}", a.in_range("revision", 1, 10000, RANGE)?),
                    };
                    let all = if a.flag("all") { " --all" } else { "" };
                    format!("H get values {name} -n {ns}{all}{revision} -o yaml")
                }
            };
            Ok(helm(&format!("{command} 2>&1"), mode))
        }

        "etcd_snapshots" => Ok(k3s("E etcd-snapshot ls -o json 2>&1 || E etcd-snapshot ls", mode)),
        "etcd_save" => {
            let name = shell_quote(snapshot_name(a.raw("name"))?);
            Ok(k3s(&format!("E etcd-snapshot save --name {name}"), mode))
        }
        "etcd_prune" => {
            let keep = a.in_range("retention", 1, 10000, "Snapshot retention must be 1-10000.")?;
            Ok(k3s(&format!("E etcd-snapshot prune --name 'on-demand' --etcd-snapshot-retention {keep}"), mode))
        }

        "config_maps" => get_template("configmaps", CONFIG_MAP_TEMPLATE),
        "secrets" => get_template("secrets", SECRET_TEMPLATE),
        "config_map_data" | "secret_payload" => {
            let (resource, label) = if operation == "secret_payload" {
                ("secret", "Secret name")
            } else {
                ("configmap", "ConfigMap name")
            };
            run(format!(
                "K get {resource} -n {} {} --request-timeout=15s -o json",
                a.single_namespace()?,
                a.name("name", label)?
            ))
        }
        "roles" => get_inventory("roles"),
        "role_bindings" => get_inventory("rolebindings"),
        "cluster_roles" => run("K get clusterroles --request-timeout=15s -o json".to_owned()),
        "cluster_role_bindings" => run("K get clusterrolebindings --request-timeout=15s -o json".to_owned()),

        "services" | "endpoints" | "ingresses" => get_json(operation),
        "networking_core" => get_json("services,endpoints,ingresses"),
        "gateways" => get_json("gateways.gateway.networking.k8s.io"),
        "http_routes" => get_json("httproutes.gateway.networking.k8s.io"),
        "gateway_api" => get_json("gateways.gateway.networking.k8s.io,httproutes.gateway.networking.k8s.io"),
        "gateway_routes" => get_json("grpcroutes.gateway.networking.k8s.io,tlsroutes.gateway.networking.k8s.io,tcproutes.gateway.networking.k8s.io,udproutes.gateway.networking.k8s.io"),
        "gateway_classes" => {
            run("K get gatewayclasses.gateway.networking.k8s.io -o json --request-timeout=15s".to_owned())
        }
        // cert-manager specs can hold literal keystore passwords, so only these columns cross SSH.
        "certificates" => get_columns("certificates.cert-manager.io", CERTIFICATE_COLUMNS),
        "certificate_requests" => get_columns("certificaterequests.cert-manager.io", REQUEST_COLUMNS),
        "acme_challenges" => get_columns("challenges.acme.cert-manager.io", CHALLENGE_COLUMNS),

        "persistent_volumes" => run("K get persistentvolumes -o json --request-timeout=15s".to_owned()),
        "persistent_volume_claims" => get_json("persistentvolumeclaims"),
        "storage_classes" => run("K get storageclasses -o json --request-timeout=15s".to_owned()),

        "top_pods" => run(format!("K top pods {} --request-timeout=15s", a.scope()?)),
        "pod_resource_specs" => get_projection("pods", POD_RESOURCES),
        // Projections leave out spec.values, patches and sources, which can hold secrets.
        "kustomizations" => get_projection("kustomizations.kustomize.toolkit.fluxcd.io", KUSTOMIZATIONS),
        "flux_helm_releases" => get_projection("helmreleases.helm.toolkit.fluxcd.io", HELM_RELEASES),
        "applications" => get_projection("applications.argoproj.io", APPLICATIONS),

        "kubeadm_certificates" => Ok(elevation::wrap(KUBEADM_CERTIFICATES, mode)),
        "k3s_certificates" => Ok(elevation::wrap(K3S_CERTIFICATES, mode)),
        _ => Err(Refusal::Unknown(format!("Unknown Kubernetes native command operation: {operation}"))),
    }
}

// ---------------------------------------------------------------- JSON helpers

fn matching_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let open = bytes[start];
    let close = if open == b'{' { b'}' } else { b']' };
    let (mut depth, mut in_string, mut escaped) = (0, false, false);
    for (index, &byte) in bytes.iter().enumerate().skip(start) {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == open {
            depth += 1;
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

/// The longest JSON object or array in `text`, with its end: kubectl prints warnings around the payload.
fn find_json(text: &str) -> Option<(Value, &str, usize)> {
    let mut best: Option<(Value, &str, usize)> = None;
    let mut start = 0;
    while let Some(offset) = text[start..].find(['{', '[']) {
        start += offset;
        if let Some(end) = matching_end(text, start)
            && let Ok(value) = serde_json::from_str::<Value>(&text[start..=end])
        {
            if best.as_ref().is_none_or(|b| end + 1 - start > b.1.len()) {
                best = Some((value, &text[start..=end], end + 1));
            }
            start = end; // Anything nested in a valid document is shorter than it.
        }
        start += 1;
    }
    best
}

fn list_of(root: Value) -> Vec<Value> {
    match root {
        Value::Array(items) => items,
        Value::Object(mut map) => match map.remove("items") {
            Some(Value::Array(items)) => items,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn items(text: &str) -> Vec<Value> {
    find_json(text).map(|(value, ..)| list_of(value)).unwrap_or_default()
}

/// Items of one kind from a combined `get a,b,c`; without a kind every item is kept.
fn items_of_kind(text: &str, kind: &str) -> Vec<Value> {
    let mut found = items(text);
    if !kind.is_empty() {
        found.retain(|item| str_of(item, "kind").eq_ignore_ascii_case(kind));
    }
    found
}

/// Pods, nodes, events and releases read everything after the first bracket, so a cut-off reply yields
/// nothing instead of a fragment.
fn whole_items(text: &str) -> Vec<Value> {
    text.find(['{', '['])
        .and_then(|start| serde_json::from_str(text[start..].trim()).ok())
        .map(list_of)
        .unwrap_or_default()
}

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    path.iter()
        .fold(value, |value, name| value.get(name).unwrap_or(&Value::Null))
}

fn each<'a>(value: &'a Value, path: &[&str]) -> &'a [Value] {
    at(value, path).as_array().map_or(&[], Vec::as_slice)
}

fn raw_str(value: &Value, name: &str) -> String {
    match value.get(name) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn str_of(value: &Value, name: &str) -> String {
    raw_str(value, name).trim().to_owned()
}

fn str_or(value: &Value, name: &str, fallback: &str) -> String {
    let text = str_of(value, name);
    if text.is_empty() { fallback.to_owned() } else { text }
}

fn int_of(value: &Value, name: &str) -> i32 {
    value
        .get(name)
        .and_then(Value::as_i64)
        .and_then(|number| i32::try_from(number).ok())
        .unwrap_or(0)
}

fn bool_text(text: &str) -> bool {
    text.trim().eq_ignore_ascii_case("true")
}

fn bool_of(value: &Value, name: &str) -> bool {
    match value.get(name) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => bool_text(text),
        _ => false,
    }
}

fn strings(value: &Value, name: &str) -> Vec<String> {
    each(value, &[name])
        .iter()
        .filter_map(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .collect()
}

fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for value in values {
        if !value.is_empty() && !result.contains(&value) {
            result.push(value);
        }
    }
    result
}

fn sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

/// Sorts rows by string members, in order.
fn sorted_by(mut rows: Vec<Value>, keys: &[&str]) -> Value {
    rows.sort_by(|a, b| {
        keys.iter()
            .map(|key| a[*key].as_str().cmp(&b[*key].as_str()))
            .find(|order| order.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Value::Array(rows)
}

fn parse_time(text: &str) -> Option<DateTime<FixedOffset>> {
    let text = text.trim();
    if let Ok(time) = DateTime::parse_from_rfc3339(text) {
        return Some(time);
    }
    if let Ok(time) = DateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f %z") {
        return Some(time);
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
        .and_then(|time| Local.from_local_datetime(&time).earliest())
        .map(|time| time.fixed_offset())
}

/// An ISO timestamp the bridge can read, or null.
fn time(text: &str) -> Value {
    parse_time(text).map_or(Value::Null, |time| json!(time.to_rfc3339()))
}

fn created(meta: &Value) -> Value {
    time(&str_of(meta, "creationTimestamp"))
}

fn lines(output: &str) -> impl Iterator<Item = String> {
    let bounded: String = output.chars().take(MAX_OUTPUT_CHARS).collect();
    bounded
        .replace("\r\n", "\n")
        .split(['\r', '\n'])
        .take(MAX_OUTPUT_LINES)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
}

// ---------------------------------------------------------------- quantities

static QUANTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)([A-Za-z]*)$").unwrap()
});

/// CPU, memory and storage values: `100m`, `1Gi`, `1e3`.
fn quantity(value: &str) -> Option<f64> {
    let parts = QUANTITY.captures(value.trim())?;
    let factor = match &parts[2] {
        "" => 1.0,
        "n" => 1e-9,
        "u" => 1e-6,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => 1024.0,
        "Mi" => 1024f64.powi(2),
        "Gi" => 1024f64.powi(3),
        "Ti" => 1024f64.powi(4),
        "Pi" => 1024f64.powi(5),
        "Ei" => 1024f64.powi(6),
        _ => return None,
    };
    let result = parts[1].parse::<f64>().ok()? * factor;
    result.is_finite().then_some(result)
}

fn usage_quantity(value: &str) -> Option<f64> {
    quantity(value).filter(|number| *number >= 0.0)
}

fn format_cpu(cores: f64) -> String {
    if cores.is_nan() || cores <= 0.0 {
        "0".to_owned()
    } else if cores < 1.0 {
        format!("{}m", short_decimal(cores * 1000.0, 3))
    } else {
        short_decimal(cores, if cores < 10.0 { 3 } else { 2 })
    }
}

fn format_bytes(bytes: f64) -> String {
    if bytes.is_nan() || bytes <= 0.0 {
        return "0 B".to_owned();
    }
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let (mut value, mut unit) = (bytes, 0);
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{} {}", short_decimal(value, if unit == 0 { 0 } else { 2 }), units[unit])
}

// ---------------------------------------------------------------- pods, nodes, events, Helm

const BAD_REASONS: [&str; 7] = [
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ErrImagePull",
    "Pending",
    "CreateContainerConfigError",
    "OOMKilled",
    "Error",
];

fn parse_pods(text: &str) -> Value {
    let mut pods = Vec::new();
    for item in whole_items(text) {
        let (meta, status) = (at(&item, &["metadata"]), at(&item, &["status"]));
        let name = raw_str(meta, "name");
        if name.is_empty() {
            continue;
        }
        let phase = match raw_str(status, "phase") {
            phase if phase.is_empty() => "Unknown".to_owned(),
            phase => phase,
        };
        let regular = each(status, &["containerStatuses"]);
        let containers = unique(
            regular
                .iter()
                .chain(each(status, &["initContainerStatuses"]))
                .map(|container| raw_str(container, "name")),
        );
        let mut reason = String::new();
        for container in regular {
            let state = at(container, &["state"]);
            if reason.is_empty() {
                reason = raw_str(at(state, &["waiting"]), "reason");
            }
            let terminated = at(state, &["terminated"]);
            if reason.is_empty() && int_of(terminated, "exitCode") != 0 {
                reason = raw_str(terminated, "reason");
                if reason.is_empty() {
                    reason = "Error".to_owned();
                }
            }
        }
        let settled = phase == "Running" || phase == "Succeeded";
        let ready = if regular.is_empty() {
            settled
        } else {
            regular.iter().all(|c| c.get("ready") != Some(&Value::Bool(false)))
        };
        let restarts: i32 = regular
            .iter()
            .fold(0, |sum, c| sum.saturating_add(int_of(c, "restartCount")));
        let unhealthy = !settled || BAD_REASONS.contains(&reason.as_str());
        pods.push((
            !unhealthy,
            raw_str(meta, "namespace"),
            name.clone(),
            json!({"ns":raw_str(meta, "namespace"),"name":name,"phase":phase,"ready":ready,
                "restarts":restarts,"reason":reason,"containers":containers}),
        ));
    }
    // Unhealthy pods come first.
    pods.sort_by(|a, b| (a.0, &a.1, &a.2).cmp(&(b.0, &b.1, &b.2)));
    pods.into_iter().map(|pod| pod.3).collect()
}

/// The port of the server that `kubectl port-forward` listens on, from "Forwarding from 127.0.0.1:43211 -> 80".
fn forwarded_port(line: &str) -> Option<u16> {
    let (from, _) = line.trim().strip_prefix("Forwarding from 127.0.0.1:")?.split_once(" -> ")?;
    from.parse().ok().filter(|port| *port > 0)
}

fn parse_nodes(text: &str) -> Value {
    let mut nodes = Vec::new();
    for item in whole_items(text) {
        let meta = at(&item, &["metadata"]);
        let name = raw_str(meta, "name");
        if name.is_empty() {
            continue;
        }
        let labels = at(meta, &["labels"]).as_object();
        let roles = labels
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| match key.strip_prefix("node-role.kubernetes.io/") {
                Some(role) => Some(role.to_owned()),
                None if key == "kubernetes.io/role" => value.as_str().map(str::to_owned),
                None => None,
            })
            .filter(|role| !role.is_empty())
            .collect();
        let condition = |kind: &str| {
            each(&item, &["status", "conditions"])
                .iter()
                .rfind(|c| raw_str(c, "type") == kind)
                .is_some_and(|c| raw_str(c, "status").eq_ignore_ascii_case("true"))
        };
        // Kubernetes has no CPU-pressure condition; PIDPressure is shown in its place.
        nodes.push(json!({"name":name,"ready":condition("Ready"),"roles":sorted(roles).join(","),
            "kubeletVersion":raw_str(at(&item, &["status", "nodeInfo"]), "kubeletVersion"),
            "cpuPressure":condition("PIDPressure"),"memoryPressure":condition("MemoryPressure"),
            "cordoned":at(&item, &["spec", "unschedulable"]) == &Value::Bool(true)}));
    }
    sorted_by(nodes, &["name"])
}

fn parse_events(text: &str, warnings_only: bool) -> Value {
    let mut events = Vec::new();
    for item in whole_items(text) {
        let kind = raw_str(&item, "type");
        if warnings_only && !kind.eq_ignore_ascii_case("warning") {
            continue;
        }
        let object = at(&item, &["involvedObject"]);
        let stamp = ["lastTimestamp", "lastObservedTime", "eventTime", "firstTimestamp"]
            .iter()
            .map(|name| raw_str(&item, name))
            .find(|stamp| !stamp.is_empty())
            .unwrap_or_default();
        let (ns, name) = (raw_str(object, "namespace"), raw_str(object, "name"));
        let event = json!({"namespace":ns,"kind":raw_str(object, "kind"),"name":name,
            "reason":raw_str(&item, "reason"),"message":raw_str(&item, "message"),"type":kind,
            "count":int_of(&item, "count"),"lastSeen":time(&stamp)});
        events.push((std::cmp::Reverse(parse_time(&stamp)), ns, name, event));
    }
    events.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    events.into_iter().map(|event| event.3).collect()
}

fn release(item: &Value, revision: i32, text: fn(&Value, &str) -> String) -> Value {
    json!({"name":text(item, "name"),"namespace":text(item, "namespace"),"revision":revision,
        "status":text(item, "status"),"chart":text(item, "chart"),"updated":text(item, "updated")})
}

fn parse_releases(text: &str) -> Value {
    let rows = whole_items(text)
        .iter()
        .filter(|item| !raw_str(item, "name").is_empty())
        .map(|item| release(item, int_of(item, "revision"), raw_str))
        .collect();
    sorted_by(rows, &["namespace", "name"])
}

/// Helm 3 prints revisions as strings, Helm 4 as numbers.
fn parse_helm_list(text: &str) -> Value {
    let rows = items(text)
        .iter()
        .filter(|item| !str_of(item, "name").is_empty())
        .filter_map(|item| {
            let revision = str_of(item, "revision").parse::<i32>().ok()?;
            (revision > 0).then(|| release(item, revision, str_of))
        })
        .collect();
    sorted_by(rows, &["namespace", "name"])
}

fn parse_helm_history(text: &str) -> Value {
    let mut rows = items(text)
        .iter()
        .filter(|item| int_of(item, "revision") > 0)
        .map(|item| {
            json!({"revision":int_of(item, "revision"),"updated":str_of(item, "updated"),
                "status":str_of(item, "status"),"chart":str_of(item, "chart"),
                "description":str_of(item, "description"),"appVersion":str_of(item, "app_version")})
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| std::cmp::Reverse(row["revision"].as_i64()));
    Value::Array(rows)
}

// ---------------------------------------------------------------- storage and etcd

fn parse_storage(text: &str, kind: &str) -> Value {
    let mut rows = Vec::new();
    for item in items(text) {
        let (meta, spec, status) =
            (at(&item, &["metadata"]), at(&item, &["spec"]), at(&item, &["status"]));
        let name = str_of(meta, "name");
        if name.is_empty() {
            continue;
        }
        if kind == "storage_class" {
            let notes = at(meta, &["annotations"]);
            rows.push(json!({"name":name,"provisioner":str_of(&item, "provisioner"),
                "reclaimPolicy":str_or(&item, "reclaimPolicy", "Delete"),
                "bindingMode":str_or(&item, "volumeBindingMode", "Immediate"),
                "allowVolumeExpansion":bool_of(&item, "allowVolumeExpansion"),"created":created(meta),
                "isDefault":bool_of(notes, "storageclass.kubernetes.io/is-default-class")
                    || bool_of(notes, "storageclass.beta.kubernetes.io/is-default-class")}));
            continue;
        }
        let mut row = json!({"name":name,"accessModes":unique(strings(spec, "accessModes")),
            "phase":str_or(status, "phase", "Unknown"),"created":created(meta)});
        let capacity = if kind == "pv" {
            let claim = at(spec, &["claimRef"]);
            row["claimRef"] = json!(match (str_of(claim, "namespace"), str_of(claim, "name")) {
                (_, name) if name.is_empty() => name,
                (ns, name) if ns.is_empty() => name,
                (ns, name) => format!("{ns}/{name}"),
            });
            row["storageClass"] = json!(str_of(spec, "storageClassName"));
            str_of(at(spec, &["capacity"]), "storage")
        } else {
            row["namespace"] = json!(str_of(meta, "namespace"));
            row["storageClass"] = json!(str_of(spec, "storageClassName"));
            row["volumeName"] = json!(str_of(spec, "volumeName"));
            // What was granted wins over what was asked for.
            let request = str_of(at(spec, &["resources", "requests"]), "storage");
            str_or(at(status, &["capacity"]), "storage", &request)
        };
        row["capacityBytes"] = json!(usage_quantity(&capacity).unwrap_or(0.0));
        row["capacity"] = json!(capacity);
        rows.push(row);
    }
    sorted_by(rows, &["namespace", "name"])
}

fn snapshot_size(value: &str) -> i64 {
    static GROUPED: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[0-9][0-9,]*$").unwrap());
    if GROUPED.is_match(value)
        && let Ok(size) = value.replace(',', "").parse()
    {
        return size;
    }
    usage_quantity(value)
        .filter(|bytes| *bytes < i64::MAX as f64)
        .map_or(0, |bytes| bytes as i64)
}

fn snapshot_cells(line: &str) -> Vec<String> {
    static WIDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s{2,}|\t+").unwrap());
    let cells: Vec<&str> = if line.starts_with('+') && line.chars().all(|c| "+-=".contains(c)) {
        Vec::new()
    } else if line.contains('|') {
        line.split('|').collect()
    } else if WIDE.is_match(line) {
        WIDE.split(line).collect()
    } else {
        line.split_whitespace().collect()
    };
    cells
        .into_iter()
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .map(str::to_owned)
        .collect()
}

fn header_index(cells: &[String], names: &[&str]) -> Option<usize> {
    cells
        .iter()
        .position(|cell| names.iter().any(|name| cell.replace(' ', "").eq_ignore_ascii_case(name)))
}

fn parse_etcd(text: &str) -> Value {
    let snapshot = |name: &str, location: &str, size: i64, created: &str, status: &str| {
        let row = json!({"name":name,"location":location,"size":size,"created":time(created),"status":status});
        (std::cmp::Reverse(parse_time(created)), name.to_owned(), location.to_owned(), row)
    };
    let mut rows = Vec::new();
    let json_root = find_json(text)
        .map(|(value, ..)| value)
        .filter(|root| root.is_array() || at(root, &["items"]).is_array());
    if let Some(root) = json_root {
        for item in list_of(root) {
            let (spec, status) = (at(&item, &["spec"]), at(&item, &["status"]));
            let name = str_of(spec, "snapshotName");
            if !is_snapshot_name(&name) {
                continue;
            }
            let failed_at = str_or(at(status, &["error"]), "time", &str_of(at(&item, &["metadata"]), "creationTimestamp"));
            let state = match str_of(status, "readyToUse").to_ascii_lowercase().as_str() {
                "true" => "ready",
                "false" => "failed",
                _ if at(status, &["error"]).is_object() => "failed",
                _ => "ready",
            };
            rows.push(snapshot(
                &name,
                &str_of(spec, "location"),
                snapshot_size(&str_of(status, "size")),
                &str_or(status, "creationTime", &failed_at),
                state,
            ));
        }
    } else {
        // Older k3s prints a table.
        static SIZE_CREATED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([0-9][0-9,]*)\s+(.+)$").unwrap());
        let mut header: Option<(usize, Option<usize>, Option<usize>, Option<usize>)> = None;
        for line in lines(text) {
            let mut cells = snapshot_cells(line.trim());
            let created = header_index(&cells, &["created", "creationtime", "creationtimestamp"]);
            if let Some(created) = created.filter(|c| *c > 0)
                && header_index(&cells, &["name"]) == Some(0)
            {
                let find = |name| header_index(&cells, &[name]);
                header = Some((created, find("location"), find("size"), find("status")));
                continue;
            }
            let Some((created, location, size, status)) = header else {
                continue;
            };
            let last = [Some(created), location, size, status].into_iter().flatten().max().unwrap_or(0);
            // Size and date can be one space apart, which makes them look like a single cell.
            if let Some(size) = size
                && cells.len() == last
                && created == size + 1
                && let Some(parts) = cells.get(size).and_then(|cell| SIZE_CREATED.captures(cell))
            {
                let split = [parts[1].to_owned(), parts[2].to_owned()];
                cells.splice(size..=size, split);
            }
            if cells.len() <= last || !is_snapshot_name(&cells[0]) || parse_time(&cells[created]).is_none() {
                continue;
            }
            rows.push(snapshot(
                &cells[0],
                location.map_or("", |i| &cells[i]),
                size.map_or(0, |i| snapshot_size(&cells[i])),
                &cells[created],
                status.map_or("ready", |i| &cells[i]),
            ));
        }
    }
    rows.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    rows.into_iter().map(|row| row.3).collect()
}

// ---------------------------------------------------------------- ConfigMaps, Secrets, RBAC

fn is_identity(ns: &str, name: &str) -> bool {
    ns != "all" && namespace(ns).is_ok() && resource_name(name, "").is_ok()
}

fn key_names(text: &str) -> Vec<String> {
    sorted(text.split([' ', '\t']).filter(|key| !key.is_empty()).map(str::to_owned).collect())
}

fn is_header(fields: &[&str], names: &[&str]) -> bool {
    fields.len() == names.len()
        && fields.iter().zip(names).all(|(field, name)| field.trim().eq_ignore_ascii_case(name))
}

fn parse_config_maps(text: &str) -> Value {
    let mut maps = Vec::new();
    for item in items(text) {
        let meta = at(&item, &["metadata"]);
        let (ns, name) = (str_of(meta, "namespace"), str_of(meta, "name"));
        if !is_identity(&ns, &name) {
            continue;
        }
        let keys = ["data", "binaryData"]
            .iter()
            .filter_map(|part| at(&item, &[part]).as_object())
            .flat_map(|map| map.keys().cloned())
            .collect();
        maps.push(json!({"namespace":ns,"name":name,"creationTime":created(meta),"keys":sorted(keys)}));
    }
    if maps.is_empty() {
        for line in lines(text) {
            let f = line.split('\t').collect::<Vec<_>>();
            if f.len() == 4
                && !is_header(&f, &["NAMESPACE", "NAME", "KEYS", "CREATIONTIMESTAMP"])
                && is_identity(f[0].trim(), f[1].trim())
            {
                maps.push(json!({"namespace":f[0].trim(),"name":f[1].trim(),"creationTime":time(f[3]),
                    "keys":key_names(f[2])}));
            }
        }
    }
    sorted_by(maps, &["namespace", "name"])
}

/// Reads only the projected columns. Full Secret JSON is ignored, so payloads never enter the model.
fn parse_secrets(text: &str) -> Value {
    let mut secrets = Vec::new();
    for line in lines(text) {
        let f = line.split('\t').collect::<Vec<_>>();
        if f.len() == 5
            && !is_header(&f, &["NAMESPACE", "NAME", "TYPE", "KEYS", "CREATIONTIMESTAMP"])
            && is_identity(f[0].trim(), f[1].trim())
        {
            secrets.push(json!({"namespace":f[0].trim(),"name":f[1].trim(),"type":f[2].trim(),
                "creationTime":time(f[4]),"keys":key_names(f[3])}));
        }
    }
    sorted_by(secrets, &["namespace", "name"])
}

fn parse_rbac(text: &str, bindings: bool, cluster: bool) -> Value {
    let mut rows = Vec::new();
    for item in items(text) {
        let meta = at(&item, &["metadata"]);
        let (ns, name) = (str_of(meta, "namespace"), str_of(meta, "name"));
        if resource_name(&name, "").is_err() || (!cluster && !is_identity(&ns, &name)) {
            continue;
        }
        let mut row = json!({"name":name,"creationTime":created(meta)});
        if !cluster {
            row["namespace"] = json!(ns);
        }
        if bindings {
            row["subjects"] = each(&item, &["subjects"])
                .iter()
                .filter(|subject| !str_of(subject, "name").is_empty())
                .map(|subject| {
                    json!({"kind":str_of(subject, "kind"),"name":str_of(subject, "name"),
                        "namespace":str_of(subject, "namespace"),"apiGroup":str_of(subject, "apiGroup")})
                })
                .collect();
            let role = at(&item, &["roleRef"]);
            let (kind, name) = (str_of(role, "kind"), str_of(role, "name"));
            row["roleRef"] = if kind.is_empty() || resource_name(&name, "").is_err() {
                Value::Null
            } else {
                json!({"kind":kind,"name":name,"apiGroup":str_of(role, "apiGroup")})
            };
        } else {
            row["rules"] = each(&item, &["rules"])
                .iter()
                .filter(|rule| rule.is_object())
                .map(|rule| {
                    // An empty API group means the core group, so empty strings are kept there.
                    let groups = each(rule, &["apiGroups"]).iter().filter_map(Value::as_str).collect::<Vec<_>>();
                    json!({"apiGroups":groups,"resources":strings(rule, "resources"),
                        "resourceNames":strings(rule, "resourceNames"),"verbs":strings(rule, "verbs"),
                        "nonResourceUrls":strings(rule, "nonResourceURLs")})
                })
                .collect();
        }
        rows.push(row);
    }
    sorted_by(rows, &["namespace", "name"])
}

// ---------------------------------------------------------------- networking

/// Runs `parse` for every named item and sorts the rows.
fn named(items: Vec<Value>, parse: impl Fn(&Value, &Value, &Value) -> Value) -> Value {
    let rows = items
        .iter()
        .filter_map(|item| {
            let meta = at(item, &["metadata"]);
            let name = str_of(meta, "name");
            if name.is_empty() {
                return None;
            }
            let mut row = parse(item, at(item, &["spec"]), at(item, &["status"]));
            row["ns"] = json!(str_of(meta, "namespace"));
            row["name"] = json!(name);
            row["created"] = created(meta);
            Some(row)
        })
        .collect();
    sorted_by(rows, &["ns", "name"])
}

fn parse_services(items: Vec<Value>) -> Value {
    named(items, |_, spec, status| {
        let ports = each(spec, &["ports"])
            .iter()
            .map(|p| {
                json!({"name":str_of(p, "name"),"port":int_of(p, "port"),"targetPort":str_of(p, "targetPort"),
                    "protocol":str_or(p, "protocol", "TCP"),"nodePort":int_of(p, "nodePort")})
            })
            .collect::<Vec<_>>();
        let mut external = strings(spec, "externalIPs");
        for address in each(status, &["loadBalancer", "ingress"]) {
            let value = str_or(address, "ip", &str_of(address, "hostname"));
            if !value.is_empty() && !external.contains(&value) {
                external.push(value);
            }
        }
        let selectors = at(spec, &["selector"]).as_object();
        json!({"type":str_or(spec, "type", "ClusterIP"),"clusterIp":str_of(spec, "clusterIP"),
            "externalIps":external,"ports":ports,
            "selectors":sorted(selectors.into_iter().flat_map(|s| s.keys().cloned()).collect())})
    })
}

fn parse_endpoints(items: Vec<Value>) -> Value {
    named(items, |item, _, _| {
        let addresses = |name: &str| {
            unique(
                each(item, &["subsets"])
                    .iter()
                    .flat_map(|subset| each(subset, &[name]))
                    .map(|address| str_of(address, "ip")),
            )
        };
        json!({"ready":addresses("addresses"),"notReady":addresses("notReadyAddresses")})
    })
}

fn ingress_path(path: &str, backend: &Value) -> Value {
    let service = Some(at(backend, &["service"])).filter(|s| s.is_object()).unwrap_or(backend);
    let port = at(service, &["port"]);
    json!({"path":if path.is_empty() { "/" } else { path },"backendService":str_of(service, "name"),
        "backendPort":str_or(port, "number", &str_of(port, "name"))})
}

fn ingress_paths(source: &Value) -> Vec<Value> {
    if let Some(paths) = at(source, &["paths"]).as_array() {
        return paths.iter().map(|p| ingress_path(&str_of(p, "path"), at(p, &["backend"]))).collect();
    }
    let backend = at(source, &["backend"]);
    if backend.is_object() {
        vec![ingress_path(&str_of(source, "path"), backend)]
    } else if at(source, &["service"]).is_object() {
        vec![ingress_path(&str_of(source, "path"), source)]
    } else {
        Vec::new()
    }
}

fn parse_ingresses(items: Vec<Value>) -> Value {
    named(items, |item, spec, _| {
        let legacy = str_of(at(item, &["metadata", "annotations"]), "kubernetes.io/ingress.class");
        let mut hosts = each(spec, &["rules"])
            .iter()
            .map(|rule| {
                let http = Some(at(rule, &["http"])).filter(|h| h.is_object());
                json!({"host":str_of(rule, "host"),"paths":http.map(ingress_paths).unwrap_or_default()})
            })
            .collect::<Vec<_>>();
        let default = ingress_paths(at(spec, &["defaultBackend"]));
        if !default.is_empty() {
            hosts.push(json!({"host":"(default)","paths":default}));
        }
        let tls = each(spec, &["tls"])
            .iter()
            .map(|t| json!({"secretName":str_of(t, "secretName"),"hosts":strings(t, "hosts")}))
            .collect::<Vec<_>>();
        json!({"class":str_or(spec, "ingressClassName", &legacy),"hosts":hosts,"tls":tls})
    })
}

fn has_condition(owner: &Value, kind: &str) -> bool {
    each(owner, &["conditions"])
        .iter()
        .any(|c| str_of(c, "type") == kind && str_of(c, "status") == "True")
}

fn accepted(status: &Value) -> bool {
    each(status, &["parents"]).iter().any(|parent| has_condition(parent, "Accepted"))
}

fn parent_refs(spec: &Value) -> Vec<String> {
    each(spec, &["parentRefs"])
        .iter()
        .map(|parent| str_of(parent, "name"))
        .filter(|name| !name.is_empty())
        .collect()
}

fn parse_gateway_classes(items: Vec<Value>) -> Value {
    let mut classes = named(items, |_, spec, _| {
        json!({"controller":str_of(spec, "controllerName"),"description":str_of(spec, "description")})
    });
    // Cluster-scoped: the name alone decides the order.
    sorted_by(classes.as_array_mut().map(std::mem::take).unwrap_or_default(), &["name"])
}

fn parse_gateways(items: Vec<Value>) -> Value {
    named(items, |_, spec, status| {
        let listeners = each(spec, &["listeners"])
            .iter()
            .map(|listener| {
                let name = str_of(listener, "name");
                let routes = each(status, &["listeners"])
                    .iter()
                    .find(|s| str_of(s, "name") == name)
                    .map_or(0, |s| int_of(s, "attachedRoutes"));
                json!({"name":name,"hostname":str_of(listener, "hostname"),"port":int_of(listener, "port"),
                    "protocol":str_or(listener, "protocol", "HTTP"),"routes":routes})
            })
            .collect::<Vec<_>>();
        json!({"class":str_of(spec, "gatewayClassName"),
            "addresses":unique(each(status, &["addresses"]).iter().map(|a| str_of(a, "value"))),
            "listeners":listeners,"ready":has_condition(status, "Ready")})
    })
}

fn parse_http_routes(items: Vec<Value>) -> Value {
    named(items, |_, spec, status| {
        let rules = each(spec, &["rules"])
            .iter()
            .map(|rule| {
                let path = each(rule, &["matches"])
                    .first()
                    .map_or_else(String::new, |m| str_of(at(m, &["path"]), "value"));
                let backends = each(rule, &["backendRefs"])
                    .iter()
                    .map(|b| {
                        json!({"name":str_of(b, "name"),"namespace":str_of(b, "namespace"),
                            "port":int_of(b, "port"),"weight":int_of(b, "weight").max(1)})
                    })
                    .collect::<Vec<_>>();
                json!({"path":path,"backends":backends})
            })
            .collect::<Vec<_>>();
        json!({"hostnames":strings(spec, "hostnames"),"parentRefs":parent_refs(spec),"rules":rules,
            "ready":accepted(status)})
    })
}

fn route_rule(rule: &Value) -> Option<String> {
    let mut matches = Vec::new();
    for entry in each(rule, &["matches"]) {
        for (field, value) in [
            ("path", str_of(at(entry, &["path"]), "value")),
            ("host", str_of(entry, "host")),
            ("method", str_of(at(entry, &["method"]), "value")),
            ("port", int_of(entry, "port").to_string()),
        ] {
            if !value.is_empty() && value != "0" {
                matches.push(format!("{field}={value}"));
            }
        }
    }
    let backends = each(rule, &["backendRefs"])
        .iter()
        .filter(|b| !str_of(b, "name").is_empty())
        .map(|b| match int_of(b, "port") {
            port if port > 0 => format!("{}:{port}", str_of(b, "name")),
            _ => str_of(b, "name"),
        })
        .collect::<Vec<_>>();
    if matches.is_empty() && backends.is_empty() {
        return None;
    }
    let target = if backends.is_empty() { String::new() } else { format!(" -> {}", backends.join(",")) };
    Some(matches.join(" ") + &target)
}

fn parse_gateway_routes(mut items: Vec<Value>) -> Value {
    items.retain(|item| !str_of(item, "kind").is_empty());
    named(items, |item, spec, status| {
        json!({"kind":str_of(item, "kind"),"parentRefs":parent_refs(spec),"hostnames":strings(spec, "hostnames"),
            "rules":each(spec, &["rules"]).iter().filter_map(route_rule).collect::<Vec<_>>(),
            "ready":accepted(status)})
    })
}

/// Rows of a `custom-columns` table; `<none>` becomes empty.
fn column_rows(text: &str, expected: usize) -> Vec<Vec<String>> {
    let clean = |cell: &str| match cell.trim() {
        "<none>" => String::new(),
        cell => cell.to_owned(),
    };
    text.replace('\r', "")
        .split('\n')
        .filter_map(|line| {
            let line = line.trim();
            let mut cells = line.split('\t').collect::<Vec<_>>();
            if cells.len() < expected {
                cells = line.split_whitespace().collect();
            }
            let row = cells.get(..expected)?.iter().map(|cell| clean(cell)).collect::<Vec<_>>();
            (!row[1].is_empty() && !row[1].eq_ignore_ascii_case("NAME")).then_some(row)
        })
        .collect()
}

fn parse_cert_table(text: &str, kind: &str) -> Value {
    let columns = match kind {
        "certificate" => 10,
        "request" => 6,
        _ => 9,
    };
    let rows = column_rows(text, columns)
        .iter()
        .map(|c| {
            let ready = c[2] == "True";
            let mut row = json!({"ns":c[0],"name":c[1],"ready":ready,"created":time(&c[columns - 1])});
            if kind == "challenge" {
                row["dnsName"] = json!(c[3]);
                row["solver"] = json!("");
                row["issuer"] = json!(c[4]);
                row["state"] = json!(c[5]);
                row["processing"] = json!(c[6] == "true");
                row["presented"] = json!(c[7] == "true");
                return row;
            }
            row["issuer"] = json!(if c[4].is_empty() || c[4] == "Issuer" {
                c[3].clone()
            } else {
                format!("{}/{}", c[4], c[3])
            });
            row["conditions"] =
                json!([{"type":"Ready","status":c[2],"reason":"","message":"","lastTransition":null}]);
            if kind == "request" {
                row["issued"] = json!(ready);
            } else {
                row["secretName"] = json!(c[5]);
                row["notBefore"] = time(&c[6]);
                row["notAfter"] = time(&c[7]);
                row["renewalTime"] = time(&c[8]);
            }
            row
        })
        .collect();
    sorted_by(rows, &["ns", "name"])
}

// ---------------------------------------------------------------- resource usage

fn is_usage_token(value: &str) -> bool {
    token(value, usize::MAX, "._-")
}

fn is_usage_value(value: &str) -> bool {
    value.eq_ignore_ascii_case("<unknown>") || value.eq_ignore_ascii_case("unknown") || quantity(value).is_some()
}

/// Missing or malformed quantities stay null: unknown is not zero.
fn parse_top_pods(text: &str, default_namespace: &str) -> Value {
    let mut rows = Vec::new();
    let mut header: Option<(Option<usize>, usize, usize, usize)> = None;
    for line in lines(text) {
        let f = line.split_whitespace().collect::<Vec<_>>();
        let position = |name: &str, or_unit: bool| {
            f.iter().position(|field| {
                let field = field.to_ascii_uppercase();
                field == name || (or_unit && field.starts_with(&format!("{name}(")))
            })
        };
        if let (Some(name), Some(cpu), Some(memory)) =
            (position("NAME", false), position("CPU", true), position("MEMORY", true))
        {
            header = Some((position("NAMESPACE", false), name, cpu, memory));
            continue;
        }
        let get = |index: usize| f.get(index).copied().unwrap_or("");
        let (ns, name, cpu, memory) = match header {
            Some((ns, name, cpu, memory)) if f.len() > name => (
                ns.and_then(|i| f.get(i).copied()).unwrap_or(default_namespace),
                f[name],
                get(cpu),
                get(memory),
            ),
            None if f.len() == 4 => (f[0], f[1], f[2], f[3]),
            None if f.len() == 3 => (default_namespace, f[0], f[1], f[2]),
            _ => continue,
        };
        if is_usage_token(name)
            && (ns.is_empty() || is_usage_token(ns))
            && (is_usage_value(cpu) || is_usage_value(memory))
        {
            rows.push(json!({"namespace":ns,"name":name,"cpuCores":usage_quantity(cpu),
                "memoryBytes":usage_quantity(memory)}));
        }
    }
    sorted_by(rows, &["namespace", "name"])
}

/// The projection prints one object per pod, then one per container of that pod.
fn projected_specs(objects: impl Iterator<Item = Value>) -> Vec<Value> {
    let (mut ns, mut pod) = (String::new(), String::new());
    let mut specs = Vec::new();
    for item in objects.filter(Value::is_object) {
        let name = str_of(&item, "pod");
        if !name.is_empty() {
            ns = str_of(&item, "namespace");
            pod = name;
        }
        let container = str_of(&item, "container");
        if pod.is_empty() || container.is_empty() {
            continue;
        }
        let amount = |name: &str| usage_quantity(&str_of(&item, name));
        specs.push(json!({"namespace":ns,"pod":pod,"container":container,
            "cpuRequest":amount("cpuRequest"),"cpuLimit":amount("cpuLimit"),
            "memoryRequest":amount("memoryRequest"),"memoryLimit":amount("memoryLimit")}));
    }
    specs
}

fn parse_resource_specs(text: &str) -> Vec<Value> {
    let specs = projected_specs(
        lines(text)
            .filter(|line| line.trim_start().starts_with('{'))
            .filter_map(|line| serde_json::from_str(line.trim()).ok()),
    );
    if !specs.is_empty() {
        return specs;
    }
    match find_json(text) {
        Some((Value::Array(list), ..)) => projected_specs(list.into_iter()),
        _ => specs,
    }
}

/// The first non-empty list, even when a warning before it contains valid JSON of its own.
fn inventory(text: &str) -> Vec<Value> {
    let mut rest = text;
    while let Some((value, _, end)) = find_json(rest) {
        let found = list_of(value);
        if !found.is_empty() {
            return found;
        }
        rest = &rest[end..];
    }
    Vec::new()
}

struct PodSpec {
    ns: String,
    name: String,
    containers: Vec<Value>,
}

fn group_specs(specs: &[Value], key: fn(&str) -> String) -> Vec<PodSpec> {
    let mut pods: Vec<PodSpec> = Vec::new();
    let mut known = HashMap::new();
    for spec in specs {
        let get = |name: &str| spec.get(key(name)).cloned().unwrap_or(Value::Null);
        let text = |name: &str| get(name).as_str().unwrap_or("").to_owned();
        let (ns, name, container) = (text("namespace"), text("pod"), text("container"));
        if name.is_empty() || container.is_empty() {
            continue;
        }
        let index = *known.entry((ns.clone(), name.clone())).or_insert_with(|| {
            pods.push(PodSpec { ns, name, containers: Vec::new() });
            pods.len() - 1
        });
        pods[index].containers.push(json!({"name":container,
            "cpuRequest":get("cpuRequest"),"cpuLimit":get("cpuLimit"),
            "memoryRequest":get("memoryRequest"),"memoryLimit":get("memoryLimit")}));
    }
    pods
}

/// Pods from a full `get pods -o json`, including pods without containers.
fn full_pod_specs(text: &str) -> Vec<PodSpec> {
    let mut pods = Vec::new();
    for item in inventory(text) {
        let meta = at(&item, &["metadata"]);
        let name = str_of(meta, "name");
        if name.is_empty() {
            continue;
        }
        let containers = each(&item, &["spec", "containers"])
            .iter()
            .filter(|container| !str_of(container, "name").is_empty())
            .map(|container| {
                let amount = |group: &str, name: &str| {
                    usage_quantity(&str_of(at(container, &["resources", group]), name))
                };
                json!({"name":str_of(container, "name"),
                    "cpuRequest":amount("requests", "cpu"),"cpuLimit":amount("limits", "cpu"),
                    "memoryRequest":amount("requests", "memory"),"memoryLimit":amount("limits", "memory")})
            })
            .collect();
        pods.push(PodSpec { ns: str_of(meta, "namespace"), name, containers });
    }
    pods
}

fn pascal(name: &str) -> String {
    name[..1].to_ascii_uppercase() + &name[1..]
}

fn join_resource_usage(options: &Args) -> Value {
    // Specs that C# already parsed arrive as serialised records; anything else is raw kubectl output.
    let pods = match serde_json::from_str::<Vec<Value>>(options.raw("specsJson")) {
        Ok(specs) => group_specs(&specs, pascal),
        Err(_) => {
            let text = options.raw("podsJson");
            match parse_resource_specs(text) {
                specs if specs.is_empty() => full_pod_specs(text),
                specs => group_specs(&specs, str::to_owned),
            }
        }
    };
    let live = serde_json::from_str::<Vec<Value>>(options.raw("liveUsageJson")).unwrap_or_default();
    let mut metrics = HashMap::new();
    for row in live.iter().filter(|row| !raw_str(row, "Name").is_empty()) {
        metrics.insert((raw_str(row, "Namespace"), raw_str(row, "Name")), row);
    }
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for pod in &pods {
        *name_counts.entry(&pod.name).or_default() += 1;
    }
    let rows = pods
        .iter()
        .map(|pod| {
            // A metric without a namespace is used only when the pod name is unambiguous.
            let metric = metrics.get(&(pod.ns.clone(), pod.name.clone())).or_else(|| {
                (!pod.ns.is_empty() && name_counts[pod.name.as_str()] == 1)
                    .then(|| metrics.get(&(String::new(), pod.name.clone())))?
            });
            let used = |name: &str| metric.and_then(|m| m.get(name)).and_then(Value::as_f64);
            // One container without a value makes the pod total unknown.
            let total = |name: &str| {
                let sum = pod.containers.iter().map(|c| c[name].as_f64()).try_fold(0.0, |sum, v| Some(sum + v?));
                sum.filter(|sum: &f64| !pod.containers.is_empty() && sum.is_finite())
            };
            json!({"namespace":pod.ns,"name":pod.name,"containers":pod.containers,
                "cpuRequest":total("cpuRequest"),"cpuLimit":total("cpuLimit"),"cpuUsage":used("CpuCores"),
                "memoryRequest":total("memoryRequest"),"memoryLimit":total("memoryLimit"),
                "memoryUsage":used("MemoryBytes")})
        })
        .collect();
    sorted_by(rows, &["namespace", "name"])
}

// ---------------------------------------------------------------- Flux and Argo CD

type ObjectKey = (String, String);

struct Condition {
    kind: String,
    status: String,
    message: String,
    generation: Option<i64>,
}

fn generation(value: &str) -> Option<i64> {
    value.trim().parse().ok()
}

fn condition<'a>(conditions: &'a [Condition], kind: &str) -> Option<&'a Condition> {
    conditions.iter().find(|c| c.kind.eq_ignore_ascii_case(kind))
}

fn condition_bool(conditions: &[Condition], kind: &str) -> Option<bool> {
    match condition(conditions, kind)?.status.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn observed_generation(reported: Option<i64>, conditions: &[Condition]) -> Option<i64> {
    reported
        .or_else(|| condition(conditions, "Ready")?.generation)
        .or_else(|| conditions.iter().find_map(|c| c.generation))
}

fn condition_message(conditions: &[Condition]) -> String {
    condition(conditions, "Ready")
        .filter(|c| !c.message.trim().is_empty())
        .or_else(|| {
            conditions.iter().find(|c| !c.status.eq_ignore_ascii_case("true") && !c.message.is_empty())
        })
        .or_else(|| conditions.iter().find(|c| !c.message.is_empty()))
        .map_or_else(String::new, |c| c.message.clone())
}

struct Projection {
    items: Vec<(ObjectKey, Vec<String>)>,
    conditions: HashMap<ObjectKey, Vec<Condition>>,
    messages: HashMap<(ObjectKey, String), String>,
}

/// Reads the tagged rows of a projection. Item rows must have at least `minimum` of `columns` fields.
fn projection(text: &str, tag: &str, columns: usize, minimum: usize) -> Projection {
    let mut result = Projection { items: Vec::new(), conditions: HashMap::new(), messages: HashMap::new() };
    for line in lines(text) {
        let line = line.trim_start();
        let limit = match line.split('\t').next() {
            Some("@@OPSDESK_ARGO_MESSAGE") => 5,
            Some("@@OPSDESK_CONDITION") => 7,
            _ => columns,
        };
        let f = line.splitn(limit, '\t').map(str::to_owned).collect::<Vec<_>>();
        if f.len() < 4 || f[2].is_empty() {
            continue;
        }
        let key = (f[1].clone(), f[2].clone());
        let get = |index: usize| f.get(index).cloned().unwrap_or_default();
        if f[0] == tag && f.len() >= minimum {
            match result.items.iter_mut().find(|(known, _)| *known == key) {
                Some(known) => known.1 = f,
                None => result.items.push((key, f)),
            }
        } else if f[0] == "@@OPSDESK_CONDITION" && f.len() >= 5 && !f[1].is_empty() && !f[3].is_empty() {
            result.conditions.entry(key).or_default().push(Condition {
                kind: get(3),
                status: get(4),
                message: get(6),
                generation: generation(&get(5)),
            });
        } else if f[0] == "@@OPSDESK_ARGO_MESSAGE" {
            result.messages.insert((key, f[3].to_ascii_lowercase()), get(4));
        }
    }
    result
}

fn parse_flux(text: &str, helm: bool) -> Value {
    let tag = if helm { "@@OPSDESK_HELMRELEASE" } else { "@@OPSDESK_KUSTOMIZATION" };
    let data = projection(text, tag, 7, 5);
    let rows = data
        .items
        .iter()
        .map(|(key, f)| {
            let conditions = data.conditions.get(key).map_or(&[][..], Vec::as_slice);
            let revision = [f.get(5), f.get(6).filter(|_| helm)]
                .into_iter()
                .flatten()
                .find(|revision| !revision.is_empty());
            json!({"namespace":key.0,"name":key.1,"ready":condition_bool(conditions, "Ready"),
                "suspended":bool_text(&f[3]),
                "observedGeneration":observed_generation(generation(&f[4]), conditions),
                "revision":revision.map_or("", String::as_str),"message":condition_message(conditions)})
        })
        .collect();
    sorted_by(rows, &["namespace", "name"])
}

fn parse_argo(text: &str) -> Value {
    let data = projection(text, "@@OPSDESK_ARGO_APPLICATION", 13, 13);
    let rows = data
        .items
        .iter()
        .map(|(key, f)| {
            let conditions = data.conditions.get(key).map_or(&[][..], Vec::as_slice);
            let known = |value: &str| if value.is_empty() { "Unknown".to_owned() } else { value.to_owned() };
            let (sync, health) = (known(&f[6]), known(&f[7]));
            let revision = [&f[8], &f[10], &f[11]].into_iter().find(|r| !r.is_empty()).map_or("", |r| r);
            let failed = ["Failed", "Error"].contains(&f[12].as_str());
            let ready = if sync == "Synced" && health == "Healthy" {
                Some(true)
            } else if sync == "OutOfSync" || health == "Degraded" || health == "Missing" || failed {
                Some(false)
            } else {
                None
            };
            let drifted = match sync.as_str() {
                "OutOfSync" => Some(true),
                "Synced" => Some(false),
                _ => condition_bool(conditions, "DriftDetected")
                    .or_else(|| (!revision.is_empty() && !f[9].is_empty()).then(|| revision != f[9])),
            };
            let message = |kind: &str| {
                data.messages.get(&(key.clone(), kind.to_owned())).filter(|m| !m.is_empty()).cloned()
            };
            let message = message("operation")
                .or_else(|| message("health").filter(|_| health != "Healthy"))
                .or_else(|| message("sync"))
                .unwrap_or_else(|| condition_message(conditions));
            json!({"namespace":key.0,"name":key.1,"ready":ready,
                "suspended":bool_text(&f[3]) || bool_text(&f[4]),"sync":sync,"health":health,"drifted":drifted,
                "observedGeneration":observed_generation(generation(&f[5]), conditions),
                "revision":revision,"message":message})
        })
        .collect();
    sorted_by(rows, &["namespace", "name"])
}

// ---------------------------------------------------------------- control-plane certificates

/// .NET ticks (100 ns) per second.
const TICKS: i64 = 10_000_000;
const DAY: i64 = 86_400 * TICKS;

fn is_certificate_name(value: &str) -> bool {
    value.split('/').all(is_usage_token)
}

/// The `[-][d.]hh:mm:ss[.fffffff]` form that .NET reads as a TimeSpan.
fn timespan(ticks: i64) -> String {
    let sign = if ticks < 0 { "-" } else { "" };
    let ticks = ticks.unsigned_abs();
    let seconds = ticks / TICKS as u64;
    let days = match seconds / 86_400 {
        0 => String::new(),
        days => format!("{days}."),
    };
    let fraction = match ticks % TICKS as u64 {
        0 => String::new(),
        fraction => format!(".{fraction:07}"),
    };
    format!(
        "{sign}{days}{:02}:{:02}:{:02}{fraction}",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[derive(Default)]
struct CertificateRow {
    name: String,
    expires: Option<DateTime<Utc>>,
    /// Time left as reported by the tool; otherwise it is worked out from `expires`.
    residual_ticks: Option<i64>,
    residual_seconds: Option<i64>,
    external: bool,
    missing: bool,
    ca: String,
}

impl CertificateRow {
    fn finish(self, now: DateTime<Utc>) -> (bool, i64, String, Value) {
        let left = self
            .residual_ticks
            .or_else(|| Some((self.expires? - now).num_nanoseconds()? / 100))
            .filter(|_| !self.missing);
        // CertificateUrgency: Unknown, Healthy, Warning, Critical, Expired.
        let urgency = match left {
            None => 0,
            Some(left) if left <= 0 => 4,
            Some(left) if left <= 30 * DAY => 3,
            Some(left) if left <= 90 * DAY => 2,
            Some(_) => 1,
        };
        let text = match left {
            _ if self.missing => "missing".to_owned(),
            None => "unknown".to_owned(),
            Some(left) if left <= 0 => "expired".to_owned(),
            Some(left) if left >= DAY => format!("{}d", left / DAY),
            Some(left) if left >= 3600 * TICKS => format!("{}h", left / (3600 * TICKS)),
            Some(left) if left >= 60 * TICKS => format!("{}m", left / (60 * TICKS)),
            Some(left) => format!("{}s", left / TICKS),
        };
        let row = json!({"name":self.name,"expires":self.expires.map(|e| e.to_rfc3339()),
            "remaining":left.map(timespan),"residualText":text,"urgency":urgency,
            "externallyManaged":self.external,"missing":self.missing,"caName":self.ca,
            "residualTimeSeconds":self.residual_seconds});
        (left.is_none(), left.unwrap_or(0), self.name, row)
    }
}

fn kubeadm_json(text: &str) -> Option<Vec<CertificateRow>> {
    let mut rest = text;
    loop {
        let (root, _, end) = find_json(rest)?;
        let lists = ["certificates", "certificateAuthorities"].map(|name| at(&root, &[name]).as_array());
        if lists.iter().all(Option::is_none) {
            rest = &rest[end..];
            continue;
        }
        let rows = lists
            .into_iter()
            .flatten()
            .flatten()
            .filter(|item| is_certificate_name(&str_of(item, "name")))
            .map(|item| {
                let missing = bool_of(item, "missing");
                let expires = parse_time(&str_of(item, "expirationDate")).filter(|_| !missing);
                let residual = item.get("residualTime");
                let seconds = residual.and_then(|v| v.as_i64().or_else(|| v.as_str()?.trim().parse().ok()));
                CertificateRow {
                    name: str_of(item, "name"),
                    expires: expires.map(|e| e.to_utc()),
                    residual_ticks: seconds.and_then(|s| s.checked_mul(TICKS)),
                    residual_seconds: seconds,
                    external: bool_of(item, "externallyManaged"),
                    missing,
                    ca: str_of(item, "caName"),
                }
            })
            .collect();
        return Some(rows);
    }
}

fn utc(text: &str, format: &str) -> Option<DateTime<Utc>> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    NaiveDateTime::parse_from_str(&text, format).ok().map(|time| time.and_utc())
}

/// `None` when the cell is not a duration at all, `Some(None)` when it is one that cannot be read.
fn residual_seconds(cell: &str) -> Option<Option<i64>> {
    static RESIDUAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:expired|[0-9]+(?:\.[0-9]+)?(?:ns|us|ms|s|m|h|d|w|y))\b").unwrap()
    });
    let text = RESIDUAL.find(cell)?.as_str();
    if text.eq_ignore_ascii_case("expired") {
        return Some(Some(0));
    }
    let (amount, unit) = text.split_at(text.len() - 1);
    let factor = match unit {
        "y" => 365.0 * 86_400.0,
        "w" => 7.0 * 86_400.0,
        "d" => 86_400.0,
        "h" => 3600.0,
        "m" => 60.0,
        "s" => 1.0,
        _ => 0.0,
    };
    Some(amount.parse::<f64>().ok().map(|amount| {
        let seconds = amount * factor;
        if seconds > i64::MAX as f64 { 0 } else { seconds as i64 }
    }))
}

fn kubeadm_row(line: &str) -> Option<CertificateRow> {
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},\s+\d{4}\s+\d{2}:\d{2}\s+(?:UTC|GMT)\b").unwrap()
    });
    let mut fields = line.split_whitespace();
    let name = fields.next().filter(|name| is_certificate_name(name))?.to_owned();
    if fields.any(|field| field.eq_ignore_ascii_case("missing")) {
        return Some(CertificateRow { name, missing: true, ..Default::default() });
    }
    let date = DATE.find(line)?;
    let day = date.as_str().trim_end_matches("UTC").trim_end_matches("GMT");
    let mut tail = line[date.end()..].split_whitespace().collect::<Vec<_>>();
    let mut seconds = None;
    if let Some(residual) = tail.first().and_then(|cell| residual_seconds(cell)) {
        seconds = residual;
        tail.remove(0);
    }
    let external = tail.last().is_some_and(|cell| cell.eq_ignore_ascii_case("yes"));
    if tail.last().is_some_and(|cell| *cell == "yes" || *cell == "no") {
        tail.pop();
    }
    Some(CertificateRow {
        name,
        expires: utc(day, "%b %d, %Y %H:%M"),
        residual_seconds: seconds,
        external,
        ca: tail.join(" "),
        ..Default::default()
    })
}

fn openssl_row(line: &str) -> Option<CertificateRow> {
    let (name, date) = line.split_once("notAfter=")?;
    let name = name.trim();
    is_certificate_name(name).then(|| CertificateRow {
        name: name.to_owned(),
        expires: utc(date, "%b %d %H:%M:%S %Y GMT"),
        ..Default::default()
    })
}

fn parse_certificate_probe(text: &str, tool: &str, now: &str) -> Value {
    let now = parse_time(now).map_or_else(Utc::now, |time| time.to_utc());
    let openssl = tool.eq_ignore_ascii_case("openssl");
    let mut available = None;
    let mut message: Option<String> = None;
    let mut rows = Vec::new();
    let from_json = if tool.eq_ignore_ascii_case("kubeadm") { kubeadm_json(text) } else { None };
    if let Some(found) = from_json {
        rows = found;
        available = Some(true);
    } else {
        for line in lines(text) {
            let line = line.trim();
            let upper = line.to_ascii_uppercase();
            if line.is_empty() {
                continue;
            }
            if upper.starts_with("CERTIFICATE") && upper.contains("EXPIRES") {
                available = Some(true);
            } else if let Some(row) = if openssl { openssl_row(line) } else { kubeadm_row(line) } {
                rows.push(row);
                available = Some(true);
            } else if message.is_none() && !upper.starts_with("WARNING:") {
                message = Some(line.to_owned());
            }
        }
    }
    let missing_tool = lines(text).find(|line| {
        let line = line.to_lowercase();
        !tool.trim().is_empty()
            && line.contains(&tool.to_lowercase())
            && ["not installed", "command not found", "no such file"].iter().any(|text| line.contains(text))
    });
    if let Some(line) = missing_tool {
        available = Some(false);
        message = Some(line.trim().to_owned());
    } else if available.is_none() {
        let known = [
            "k3s TLS certificate directory was not found",
            "no readable k3s TLS certificates were found",
        ];
        let output = text.to_lowercase();
        if let Some(outcome) = known.iter().find(|known| output.contains(&known.to_lowercase())) {
            available = Some(true);
            message = Some((*outcome).to_owned());
        }
    }
    // Soonest expiry first, unknown last.
    let mut rows = rows.into_iter().map(|row| row.finish(now)).collect::<Vec<_>>();
    rows.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    json!({"tool":tool,"available":available,"message":message,
        "certificates":rows.into_iter().map(|row| row.3).collect::<Vec<_>>()})
}

// ---------------------------------------------------------------- bridge

fn options(input: *const c_char) -> Value {
    input_text(input)
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_k8s_command(operation: *const c_char, args: *const c_char) -> *mut c_char {
    let Some(operation) = input_text(operation) else {
        return ptr::null_mut();
    };
    let result = match build_command(&operation, &Args(&options(args))) {
        Ok(command) => json!({"ok":true,"command":command}),
        Err(refusal) => {
            let (kind, message) = match refusal {
                Refusal::Argument(message) => ("argument", message),
                Refusal::OutOfRange(message) => ("out_of_range", message.to_owned()),
                Refusal::NotSupported(message) => ("not_supported", message.to_owned()),
                Refusal::Unknown(message) => ("invalid_operation", message),
            };
            json!({"ok":false,"error_kind":kind,"error":message})
        }
    };
    return_text(&result.to_string())
}

/// Null for an unknown `kind`, which the bridge reports as a programming error.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_k8s_parse(
    kind: *const c_char,
    input: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    let text = input_text(input).unwrap_or_default();
    let text = text.as_str();
    let options = options(options_json);
    let options = Args(&options);
    let of_kind = || items_of_kind(text, options.text("itemKind"));
    let result = match input_text(kind).unwrap_or_default().as_str() {
        "pods" => parse_pods(text),
        "nodes" => parse_nodes(text),
        "events" => parse_events(text, options.flag("warningsOnly")),
        "releases" => parse_releases(text),
        "helm_list" => parse_helm_list(text),
        "helm_history" => parse_helm_history(text),
        kind @ ("pv" | "pvc" | "storage_class") => parse_storage(text, kind),
        "etcd" => parse_etcd(text),
        "config_maps" => parse_config_maps(text),
        "secrets" => parse_secrets(text),
        "roles" => parse_rbac(text, false, false),
        "cluster_roles" => parse_rbac(text, false, true),
        "role_bindings" => parse_rbac(text, true, false),
        "cluster_role_bindings" => parse_rbac(text, true, true),
        "services" => parse_services(of_kind()),
        "endpoints" => parse_endpoints(of_kind()),
        "ingresses" => parse_ingresses(of_kind()),
        "gateway_classes" => parse_gateway_classes(of_kind()),
        "gateways" => parse_gateways(of_kind()),
        "http_routes" => parse_http_routes(of_kind()),
        "gateway_routes" => parse_gateway_routes(of_kind()),
        "certificates_table" => parse_cert_table(text, "certificate"),
        "certificate_requests_table" => parse_cert_table(text, "request"),
        "acme_challenges_table" => parse_cert_table(text, "challenge"),
        "top_pods" => parse_top_pods(text, options.text("defaultNamespace")),
        "resource_specs" => Value::Array(parse_resource_specs(text)),
        "join_resource_usage" => join_resource_usage(&options),
        "flux" => parse_flux(text, false),
        "flux_helm" => parse_flux(text, true),
        "argo" => parse_argo(text),
        "forwarded_port" => forwarded_port(text).map(|port| json!({ "port": port })).into_iter().collect(),
        "certificate_probe" => parse_certificate_probe(text, options.raw("tool"), options.text("now")),
        _ => return ptr::null_mut(),
    };
    return_text(&result.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_k8s_quantity_parse(input: *const c_char, output: *mut f64) -> c_int {
    if input.is_null() || output.is_null() {
        return -1;
    }
    let Some(text) = input_text(input) else {
        return 1;
    };
    let Some(value) = quantity(&text) else {
        return 2;
    };
    unsafe { *output = value };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_k8s_format_quantity(
    input: *const c_char,
    bytes_kind: c_int,
) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let value = text.parse::<f64>().unwrap_or(0.0);
    if bytes_kind == 1 {
        return_text(&format_bytes(value))
    } else {
        return_text(&format_cpu(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn a_port_forward_uses_a_free_port_of_the_server_and_says_which() {
        assert_eq!(forwarded_port("Forwarding from 127.0.0.1:43211 -> 80\n"), Some(43211));
        for other in ["Forwarding from [::1]:43211 -> 80", "Handling connection for 43211", "error: unable to forward port", "Forwarding from 127.0.0.1:0 -> 80", ""] {
            assert_eq!(forwarded_port(other), None, "{other}");
        }
    }

    #[test]
    fn native_commands_quote_and_validate() {
        let operation = CString::new("delete_pod").unwrap();
        let args = CString::new(r#"{"elevation":0,"ns":"prod","name":"api-7"}"#).unwrap();
        let native = opsdesk_k8s_command(operation.as_ptr(), args.as_ptr());
        let command = unsafe { std::ffi::CStr::from_ptr(native) }
            .to_string_lossy()
            .into_owned();
        super::super::opsdesk_free_string(native);
        assert!(command.contains("\"ok\":true"));
        assert!(command.contains("K delete pod"));
        assert!(command.contains("'api-7'"));

        let bad_args = CString::new(r#"{"elevation":0,"ns":"bad ns","name":"api"}"#).unwrap();
        let invalid = opsdesk_k8s_command(operation.as_ptr(), bad_args.as_ptr());
        let invalid_text = unsafe { std::ffi::CStr::from_ptr(invalid) }
            .to_string_lossy()
            .into_owned();
        super::super::opsdesk_free_string(invalid);
        assert!(invalid_text.contains("\"ok\":false"));
    }

    #[test]
    fn native_pod_and_quantity_parsers() {
        let fixture = r#"{"items":[{"metadata":{"name":"api","namespace":"prod"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":false,"restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}"#;
        let parsed = parse_pods(fixture);
        assert_eq!(parsed.as_array().map(|items| items.len()), Some(1));
        assert_eq!(raw_str(&parsed[0], "reason"), "CrashLoopBackOff");
        assert_eq!(quantity("1Gi"), Some(1024.0 * 1024.0 * 1024.0));
        assert_eq!(format_bytes(1024.0 * 1024.0), "1 MiB");
    }
}
