use std::collections::HashSet;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::thread;
use std::time::Duration;

use humantime_serde::Serde;
use serde::{Deserialize, Deserializer, de};

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default, deserialize_with = "deserialize_workers_config")]
    pub workers: WorkersConfig,
    pub proxy: Vec<Proxy>,
    pub backend: Vec<Backend>,
}

impl Config {
    pub fn read(path: &str) -> anyhow::Result<Self> {
        let file = File::open(path)?;

        Ok(serde_yaml::from_reader(file)?)
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct Proxy {
    #[serde(flatten)]
    pub bind: Bind,
    pub backend: String,
    #[serde(default)]
    pub filter: Vec<Filter>,
    pub cache: Option<Cache>,
    #[serde(default)]
    pub route: Vec<Route>,
    pub retry_attempts: Option<NonZeroUsize>,
}

#[derive(Debug, Default, Clone)]
pub enum WorkersConfig {
    #[default]
    Auto,
    Count(usize),
}

fn deserialize_workers_config<'de, D>(deserializer: D) -> Result<WorkersConfig, D::Error>
where
    D: Deserializer<'de>,
{
    let value = <String>::deserialize(deserializer)?;
    if value.eq_ignore_ascii_case("auto") {
        return Ok(WorkersConfig::Auto);
    }

    value
        .parse::<usize>()
        .map_err(de::Error::custom)
        .map(WorkersConfig::Count)
}

impl WorkersConfig {
    pub fn count(&self) -> usize {
        match self {
            WorkersConfig::Auto => thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(4),
            WorkersConfig::Count(n) => (*n).max(1),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Bind {
    Udp(UdpBind),
    Tcp(TcpBind),
    Tls(TlsBasedBind),
    Quic(TlsBasedBind),
    Https(HttpsBasedBind),
    H3(HttpsBasedBind),
}

#[derive(Debug, Deserialize, Clone)]
pub struct UdpBind {
    pub bind_addr: SocketAddr,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TcpBind {
    pub bind_addr: SocketAddr,
    pub timeout: Option<Serde<Duration>>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct HttpsBasedBind {
    pub bind_addr: SocketAddr,
    pub bind_domain: Option<String>,
    #[serde(default = "HttpsBasedBind::default_bind_path")]
    pub bind_path: String,
    pub timeout: Option<Serde<Duration>>,
    pub private_key: String,
    pub certificate: String,
}

impl HttpsBasedBind {
    fn default_bind_path() -> String {
        "/dns-query".to_string()
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsBasedBind {
    pub bind_addr: SocketAddr,
    pub bind_tls_name: Option<String>,
    pub timeout: Option<Serde<Duration>>,
    pub private_key: String,
    pub certificate: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Backend {
    pub name: String,
    #[serde(flatten)]
    pub backend_detail: BackendDetail,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackendDetail {
    Tls(TlsBackend),
    Udp(UdpBackend),
    Https(HttpsBackend),
    H3(HttpsBackend),
    Quic(TlsBackend),
    StaticFile(StaticFileBackend),

    Group(GroupBackend),
}

impl BackendDetail {
    pub fn backend_type(&self) -> &'static str {
        match self {
            BackendDetail::Tls(_) => "tls",
            BackendDetail::Udp(_) => "udp",
            BackendDetail::Https(_) => "https",
            BackendDetail::H3(_) => "h3",
            BackendDetail::Quic(_) => "quic",
            BackendDetail::StaticFile(_) => "static_file",
            BackendDetail::Group(_) => "group",
        }
    }
}

/// Configuration for static file backend (used for deserialization)
#[derive(Debug, Deserialize, Clone)]
pub struct StaticFileBackend {
    pub file: String,
}

impl StaticFileBackend {
    pub fn load(&self) -> anyhow::Result<StaticFileBackendConfig> {
        let file = File::open(&self.file)?;
        let records = serde_yaml::from_reader(file)?;

        Ok(StaticFileBackendConfig { records })
    }
}

/// Runtime data for static file backend (contains parsed records)
#[derive(Debug, Eq, PartialEq, Hash)]
pub struct StaticFileBackendConfig {
    pub records: Vec<StaticRecord>,
}

#[derive(Debug, Deserialize, Clone, Eq, PartialEq, Hash)]
pub struct StaticRecord {
    pub domain: String,
    pub ips: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsBackend {
    pub tls_name: String,
    #[serde(default = "TlsBackend::default_port")]
    pub port: u16,
    #[serde(flatten)]
    pub bootstrap_or_addrs: BootstrapOrAddrs,

    /// Drop a pooled connection after it has been idle for this long.
    ///
    /// This should be shorter than the upstream server's idle timeout,
    /// otherwise a connection that the server has already closed would be
    /// handed out again and the first query after an idle period would fail.
    #[serde(default = "TlsBackend::default_idle_timeout")]
    pub idle_timeout: Serde<Duration>,

    /// Maximum time allowed for a single query on a pooled connection.
    #[serde(default = "TlsBackend::default_request_timeout")]
    pub request_timeout: Serde<Duration>,

    /// Maximum time allowed for TCP connect plus TLS handshake.
    #[serde(default = "TlsBackend::default_connect_timeout")]
    pub connect_timeout: Serde<Duration>,

    /// Maximum number of pooled connections per worker.
    ///
    /// This only bounds concurrent queries; connections are created lazily,
    /// so a low-QPS client uses one connection regardless of this value.
    /// `None` uses deadpool's default (`CPU count * 2`).
    pub max_connections: Option<NonZeroUsize>,
}

impl TlsBackend {
    const fn default_port() -> u16 {
        853
    }

    fn default_idle_timeout() -> Serde<Duration> {
        Duration::from_secs(20).into()
    }

    fn default_request_timeout() -> Serde<Duration> {
        Duration::from_secs(5).into()
    }

    fn default_connect_timeout() -> Serde<Duration> {
        Duration::from_secs(5).into()
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct HttpsBackend {
    pub url: String,
    pub ips: HashSet<IpAddr>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapOrAddrs {
    Bootstrap(HashSet<SocketAddr>),
    Addr(HashSet<SocketAddr>),
}

#[derive(Debug, Deserialize, Clone, Eq, PartialEq, Hash)]
pub struct UdpBackend {
    pub addr: Vec<SocketAddr>,
    pub timeout: Option<Serde<Duration>>,
}

#[derive(Debug, Deserialize, Clone, Eq, PartialEq, Hash)]
pub struct GroupBackend {
    pub backends: Vec<GroupBackendInfo>,
}

#[derive(Debug, Deserialize, Clone, Eq, PartialEq, Hash)]
pub struct GroupBackendInfo {
    pub name: String,
    pub weight: usize,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Route {
    #[serde(flatten)]
    pub route_type: RouteType,
    pub backend: String,
    #[serde(default)]
    pub filter: Vec<Filter>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouteType {
    Normal { path: String },
    Dnsmasq { path: String },
}

#[derive(Debug, Deserialize, Clone)]
pub struct Cache {
    /// Maximum number of responses kept by the cache.
    ///
    /// The cache is shared by all workers, so this is the total capacity of
    /// the process rather than a per-worker value.
    #[serde(default = "Cache::default_capacity")]
    pub capacity: NonZeroUsize,
    #[serde(default = "Cache::default_ipv4_fuzz_prefix", alias = "ipv4_prefix")]
    pub ipv4_fuzz_prefix: u8,
    #[serde(default = "Cache::default_ipv6_fuzz_prefix", alias = "ipv6_prefix")]
    pub ipv6_fuzz_prefix: u8,
}

impl Cache {
    const fn default_capacity() -> NonZeroUsize {
        NonZeroUsize::new(8192).unwrap()
    }

    const fn default_ipv4_fuzz_prefix() -> u8 {
        16
    }

    const fn default_ipv6_fuzz_prefix() -> u8 {
        64
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Filter {
    EdnsClientSubnet {
        ipv4_prefix: Option<u8>,
        ipv6_prefix: Option<u8>,
    },

    StaticEdnsClientSubnet {
        ipv4: Option<StaticEdnsClientSubnetIpv4>,
        ipv6: Option<StaticEdnsClientSubnetIpv6>,
    },
}

#[derive(Debug, Deserialize, Clone)]
pub struct StaticEdnsClientSubnetIpv4 {
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StaticEdnsClientSubnetIpv6 {
    pub ip: Ipv6Addr,
    pub prefix: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_example_config() {
        let config = Config::read("examples/config.yaml").unwrap();

        assert!(!config.proxy.is_empty());
        assert!(!config.backend.is_empty());
    }

    #[test]
    fn cache_accepts_legacy_prefix_names() {
        let cache: Cache =
            serde_yaml::from_str("capacity: 1\nipv4_prefix: 8\nipv6_prefix: 32").unwrap();

        assert_eq!(cache.ipv4_fuzz_prefix, 8);
        assert_eq!(cache.ipv6_fuzz_prefix, 32);
    }
}
