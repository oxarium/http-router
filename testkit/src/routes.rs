//! Builders for routes snapshots in the wire format of
//! `fleet-protocol.md` ("HTTP router endpoints").

use std::net::SocketAddr;

use serde_json::{Value, json};

use crate::pki::Leaf;

#[derive(Clone, Debug)]
pub struct UpstreamSpec {
    pub instance_id: String,
    pub node_id: String,
    pub addr: SocketAddr,
    pub state: &'static str,
    pub wake_url: Option<String>,
}

impl UpstreamSpec {
    pub fn running(instance_id: &str, addr: SocketAddr) -> Self {
        Self { instance_id: instance_id.into(), node_id: "node-1".into(), addr, state: "running", wake_url: None }
    }

    pub fn sleeping(instance_id: &str, node_id: &str, addr: SocketAddr, wake_url: String) -> Self {
        Self {
            instance_id: instance_id.into(),
            node_id: node_id.into(),
            addr,
            state: "sleeping",
            wake_url: Some(wake_url),
        }
    }

    pub fn state(mut self, state: &'static str) -> Self {
        self.state = state;
        self
    }

    pub fn wake(mut self, node_id: &str, wake_url: String) -> Self {
        self.node_id = node_id.into();
        self.wake_url = Some(wake_url);
        self
    }
}

#[derive(Clone, Debug)]
pub struct ServiceSpec {
    pub id: String,
    pub environment_id: String,
    pub name: String,
    pub status: &'static str,
    pub max_requests: Option<u64>,
    pub max_body_bytes: Option<u64>,
    pub response_head_timeout_s: Option<u64>,
    pub upstreams: Vec<UpstreamSpec>,
    /// `services[].platform` (iteration 5); omitted when `None`.
    pub platform: Option<&'static str>,
    /// `services[].analytics` (iteration 7); omitted when `None`.
    pub analytics: Option<Value>,
}

impl ServiceSpec {
    /// An `active` service named `name` in `environment_id`, with the
    /// contract's limits of a free service.
    pub fn new(id: &str, environment_id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            environment_id: environment_id.into(),
            name: name.into(),
            status: "active",
            max_requests: Some(200),
            max_body_bytes: Some(100 << 20),
            response_head_timeout_s: Some(60),
            upstreams: Vec::new(),
            platform: None,
            analytics: None,
        }
    }

    /// The service collects analytics for `project_id`, without (`None`) or
    /// with `excluded_paths`.
    pub fn analytics(mut self, project_id: &str, excluded_paths: Option<&[&str]>) -> Self {
        let mut v = json!({ "project_id": project_id });
        if let Some(rules) = excluded_paths {
            v["excluded_paths"] = json!(rules);
        }
        self.analytics = Some(v);
        self
    }

    /// A platform service (`"auth"`): no environment, no limits.
    pub fn platform(id: &str, platform: &'static str) -> Self {
        Self { environment_id: String::new(), max_requests: None, platform: Some(platform), ..Self::new(id, "", id) }
    }

    pub fn upstream(mut self, upstream: UpstreamSpec) -> Self {
        self.upstreams.push(upstream);
        self
    }

    pub fn status(mut self, status: &'static str) -> Self {
        self.status = status;
        self
    }

    fn to_json(&self) -> Value {
        let mut v = self.tenant_json();
        if let (Some(analytics), Some(o)) = (&self.analytics, v.as_object_mut()) {
            o.insert("analytics".into(), analytics.clone());
        }
        if let (Some(platform), Some(o)) = (self.platform, v.as_object_mut()) {
            o.insert("platform".into(), json!(platform));
            o.remove("environment_id");
            o.remove("internal_name");
        }
        v
    }

    fn tenant_json(&self) -> Value {
        json!({
            "id": self.id,
            "environment_id": self.environment_id,
            "name": self.name,
            "status": self.status,
            "internal_name": format!("{}.internal", self.name),
            "port": self.upstreams.first().map_or(8080, |u| u.addr.port()),
            "limits": {
                "max_requests": self.max_requests,
                "max_body_bytes": self.max_body_bytes,
                "response_head_timeout_s": self.response_head_timeout_s,
            },
            "upstreams": self.upstreams.iter().map(|u| json!({
                "instance_id": u.instance_id,
                "node_id": u.node_id,
                "address": u.addr.ip().to_string(),
                "port": u.addr.port(),
                "state": u.state,
                "wake_url": u.wake_url,
            })).collect::<Vec<_>>(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct HostSpec {
    pub hostname: String,
    pub service_id: String,
    pub certificate_id: Option<String>,
    pub redirect_to: Option<String>,
    /// A former name of the server: its new address; omitted when `None`.
    pub moved_to: Option<String>,
    /// `(prefix, service id)`; the field is omitted when empty, as from a
    /// control plane that predates it.
    pub paths: Vec<(String, String)>,
}

#[derive(Clone)]
pub struct CertSpec {
    pub id: String,
    pub names: Vec<String>,
    pub chain_pem: String,
    pub key_pem: String,
}

impl CertSpec {
    pub fn new(id: &str, names: &[&str], leaf: &Leaf) -> Self {
        Self {
            id: id.into(),
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            chain_pem: leaf.cert_pem.clone(),
            key_pem: leaf.key_pem.clone(),
        }
    }
}

/// A port of a sandbox at a name of its own (`sandboxes[]`).
#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub hostname: String,
    pub addr: SocketAddr,
    /// What opens it; the routes have its SHA-256.
    pub key: String,
    pub as_localhost: bool,
    pub max_requests: Option<u64>,
    pub max_body_bytes: Option<u64>,
}

impl SandboxSpec {
    pub fn new(hostname: &str, addr: SocketAddr, key: &str) -> Self {
        Self {
            hostname: hostname.into(),
            addr,
            key: key.into(),
            as_localhost: false,
            max_requests: None,
            max_body_bytes: None,
        }
    }

    fn to_json(&self) -> Value {
        let sha256 = ring::digest::digest(&ring::digest::SHA256, self.key.as_bytes());
        json!({
            "hostname": self.hostname,
            "certificate_id": null,
            "address": self.addr.ip().to_string(),
            "port": self.addr.port(),
            "key_sha256": data_encoding::BASE64.encode(sha256.as_ref()),
            "as_localhost": self.as_localhost,
            "limits": { "max_requests": self.max_requests, "max_body_bytes": self.max_body_bytes },
        })
    }
}

/// Everything a snapshot carries except its generation.
#[derive(Clone, Default)]
pub struct RoutesSpec {
    pub trusted_proxies: Vec<String>,
    pub certificates: Vec<CertSpec>,
    /// `(hostname, token, key_authorization)`.
    pub acme_challenges: Vec<(String, String, String)>,
    pub hosts: Vec<HostSpec>,
    pub services: Vec<ServiceSpec>,
    /// `(environment id, instance addresses)`.
    pub environments: Vec<(String, Vec<String>)>,
    /// The top-level `analytics`: `(day, salt in base64)`; omitted when `None`.
    pub analytics: Option<(String, String)>,
    /// `control_plane.key` (base64 of 32 bytes); omitted when `None`.
    pub control_plane_key: Option<String>,
    /// Omitted when empty, as from a control plane that predates it.
    pub sandboxes: Vec<SandboxSpec>,
}

impl RoutesSpec {
    /// Adds or replaces a service.
    pub fn service(&mut self, service: ServiceSpec) -> &mut Self {
        self.services.retain(|s| s.id != service.id);
        self.services.push(service);
        self
    }

    pub fn service_mut(&mut self, id: &str) -> &mut ServiceSpec {
        self.services.iter_mut().find(|s| s.id == id).expect("service in the spec")
    }

    /// Adds or replaces a host.
    pub fn host(&mut self, hostname: &str, service_id: &str, certificate_id: Option<&str>) -> &mut Self {
        self.hosts.retain(|h| h.hostname != hostname);
        self.hosts.push(HostSpec {
            hostname: hostname.into(),
            service_id: service_id.into(),
            certificate_id: certificate_id.map(str::to_owned),
            redirect_to: None,
            moved_to: None,
            paths: Vec::new(),
        });
        self
    }

    /// Adds a path route to an existing host.
    pub fn path(&mut self, hostname: &str, prefix: &str, service_id: &str) -> &mut Self {
        let host = self.hosts.iter_mut().find(|h| h.hostname == hostname).expect("host in the spec");
        host.paths.push((prefix.into(), service_id.into()));
        self
    }

    /// Adds or replaces a certificate.
    pub fn certificate(&mut self, certificate: CertSpec) -> &mut Self {
        self.certificates.retain(|c| c.id != certificate.id);
        self.certificates.push(certificate);
        self
    }

    /// Adds or replaces a port of a sandbox.
    pub fn sandbox(&mut self, sandbox: SandboxSpec) -> &mut Self {
        self.sandboxes.retain(|s| s.hostname != sandbox.hostname);
        self.sandboxes.push(sandbox);
        self
    }

    pub fn environment(&mut self, id: &str, sources: &[&str]) -> &mut Self {
        self.environments.retain(|(e, _)| e != id);
        self.environments.push((id.into(), sources.iter().map(|s| (*s).to_owned()).collect()));
        self
    }

    pub fn to_json(&self, generation: u64) -> Value {
        let mut v = self.snapshot_json(generation);
        if let Some(key) = &self.control_plane_key {
            v["control_plane"] = json!({ "key": key });
        }
        if let Some((day, salt)) = &self.analytics {
            v["analytics"] = json!({ "day": day, "salt": salt });
        }
        if !self.sandboxes.is_empty() {
            v["sandboxes"] = self.sandboxes.iter().map(SandboxSpec::to_json).collect();
        }
        v
    }

    fn snapshot_json(&self, generation: u64) -> Value {
        json!({
            "generation": generation,
            "apps_domain": "apps.oxarium.test",
            "trusted_proxies": self.trusted_proxies,
            "certificates": self.certificates.iter().map(|c| json!({
                "id": c.id,
                "names": c.names,
                "chain_pem": c.chain_pem,
                "key_pem": c.key_pem,
                "not_after": "2027-03-01T00:00:00Z",
            })).collect::<Vec<_>>(),
            "acme_challenges": self.acme_challenges.iter().map(|(hostname, token, key_authorization)| json!({
                "hostname": hostname, "token": token, "key_authorization": key_authorization,
            })).collect::<Vec<_>>(),
            "hosts": self.hosts.iter().map(|h| {
                let mut v = json!({
                    "hostname": h.hostname,
                    "service_id": h.service_id,
                    "certificate_id": h.certificate_id,
                    "redirect_to": h.redirect_to,
                });
                if let Some(origin) = &h.moved_to {
                    v["moved_to"] = json!(origin);
                }
                if !h.paths.is_empty() {
                    v["paths"] = h.paths.iter().map(|(prefix, id)| json!({ "prefix": prefix, "service_id": id })).collect();
                }
                v
            }).collect::<Vec<_>>(),
            "services": self.services.iter().map(ServiceSpec::to_json).collect::<Vec<_>>(),
            "environments": self.environments.iter().map(|(id, sources)| json!({
                "id": id, "sources": sources,
            })).collect::<Vec<_>>(),
        })
    }
}
