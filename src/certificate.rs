use crate::language::{message, text as tr};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex},
    time::SystemTime,
};

use ipnetwork::IpNetwork;
use notify::{RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Host;

use crate::{
    Result,
    component::Component,
    config::{Config, Store},
    form::{self, choices},
    inbound::Inbound,
    progress::Progress,
    tui::{Menu, Screen},
};

#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Challenge {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "http-01")]
    Http,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn,
    #[serde(rename = "dns-01")]
    Dns,
}

choices!(Challenge {
    Auto: "auto" => ("Automatic", "自动"),
    Http: "http-01" => "HTTP-01",
    TlsAlpn: "tls-alpn-01" => "TLS-ALPN-01",
    Dns: "dns-01" => "DNS-01",
});

impl Challenge {
    pub fn ports(self) -> &'static [u16] {
        match self {
            Self::Auto => &[80, 443],
            Self::Http => &[80],
            Self::TlsAlpn => &[443],
            Self::Dns => &[],
        }
    }
}

pub type Zones = BTreeMap<String, Token>;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Token(String);

impl form::Value for Token {
    fn edit(&mut self, screen: &mut Screen, menu: &Menu<'_>, selected: usize) -> Result<bool> {
        let Some(token) = screen.input(menu, selected, "", |input, _| {
            let token = input.trim();
            if token.is_empty() {
                return Err(
                    tr("Enter a Cloudflare API token", "请填写 Cloudflare API 令牌").into(),
                );
            }
            Ok(token.to_owned())
        })?
        else {
            return Ok(false);
        };
        self.0 = token;
        Ok(true)
    }
}

pub fn zones(tokens: &Zones) -> Result<BTreeMap<String, &Token>> {
    let mut zones = BTreeMap::new();
    for (zone, token) in tokens {
        let name = server_name(None, zone)?;
        if !public(&name) || !name.contains('.') || name.parse::<IpAddr>().is_ok() {
            return Err(message!(
                "Invalid Cloudflare zone: {zone}",
                "Cloudflare 区域名无效：{zone}"
            )
            .into());
        }
        if token.0.trim().is_empty() {
            return Err(message!(
                "Missing Cloudflare API token for {zone}",
                "缺少 {zone} 的 Cloudflare API 令牌"
            )
            .into());
        }
        if zones.insert(name, token).is_some() {
            return Err(message!(
                "Duplicate Cloudflare zone: {zone}",
                "Cloudflare 区域重复：{zone}"
            )
            .into());
        }
    }
    Ok(zones)
}

pub fn name(source: &Inbound) -> Result<String> {
    server_name(
        source
            .security
            .tls()
            .and_then(|tls| tls.server_name.as_deref()),
        &source.listen.host,
    )
}

pub fn server_name(server: Option<&str>, host: &str) -> Result<String> {
    let value = server
        .filter(|value| !value.is_empty())
        .unwrap_or(host)
        .trim()
        .trim_end_matches('.');
    if value.contains('*') {
        return Err(tr(
            "Enter a specific server name and select Wildcard certificate",
            "请填写具体服务名并选择通配符证书",
        )
        .into());
    }
    let address = value.trim_start_matches('[').trim_end_matches(']');
    if let Ok(address) = address
        .split_once('%')
        .map_or(address, |(address, _)| address)
        .parse::<IpAddr>()
    {
        return Ok(address.to_canonical().to_string());
    }
    Ok(Host::parse(value)
        .map_err(|error| {
            message!(
                "Invalid certificate address {value}: {error}",
                "证书地址 {value} 的格式不正确：{error}"
            )
        })?
        .to_string())
}

pub fn subject(source: &Inbound) -> Result<String> {
    let name = name(source)?;
    if source.security.tls().is_some_and(|tls| tls.wildcard) {
        let Some(suffix) = wildcard(&name) else {
            return Err(message!(
                "A wildcard certificate cannot cover {name}",
                "通配符证书无法覆盖 {name}"
            )
            .into());
        };
        return Ok(format!("*.{suffix}"));
    }
    Ok(name)
}

pub fn wildcard(name: &str) -> Option<&str> {
    let (_, suffix) = name.split_once('.')?;
    (public(name) && name.parse::<IpAddr>().is_err() && suffix.contains('.')).then_some(suffix)
}

pub fn public(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains([
            '(', ')', '[', ']', '{', '}', '<', '>', ' ', '\t', '\n', '"', '\\', '!', '@', '#', '$',
            '%', '^', '&', '|', ';', '\'', '+', '=',
        ])
        && (!name.contains('*')
            || name.starts_with("*.")
                && name.matches('*').count() == 1
                && name.matches('.').count() > 1)
        && name != "localhost"
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        && !name.parse::<IpAddr>().is_ok_and(|address| {
            PRIVATE
                .iter()
                .any(|network| network.contains(address.to_canonical()))
        })
}

pub fn paths(store: &Store, name: &str) -> (PathBuf, PathBuf) {
    let issuer = if public(name) {
        "acme-v02.api.letsencrypt.org-directory"
    } else {
        "local"
    };
    let name = safe(name);
    let directory = store
        .directory
        .join("caddy")
        .join("certificates")
        .join(issuer)
        .join(&name);
    (
        directory.join(format!("{name}.crt")),
        directory.join(format!("{name}.key")),
    )
}

pub fn root(store: &Store) -> PathBuf {
    store.directory.join("caddy/pki/authorities/local/root.crt")
}

pub fn ready(store: &Store, name: &str) -> Result<bool> {
    let (certificate, key) = paths(store, name);
    let bytes = match fs::read(&certificate) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let certificates = x509_cert::Certificate::load_pem_chain(&bytes)?;
    let certificate = certificates.first().ok_or_else(|| {
        message!(
            "Certificate file is empty: {}",
            "证书文件为空：{}",
            certificate.display()
        )
    })?;
    let now = SystemTime::now();
    let validity = certificate.tbs_certificate().validity();
    if now < validity.not_before.to_system_time() {
        return Err(message!(
            "Certificate {name} is valid from {}",
            "证书 {name} 从 {} 开始生效",
            validity.not_before
        )
        .into());
    }
    Ok(key.try_exists()? && now < validity.not_after.to_system_time())
}

pub fn wait(
    store: &Store,
    names: &BTreeSet<String>,
    progress: &Progress,
    mut current: impl FnMut() -> Result<bool>,
) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let failure = Arc::new(Mutex::new(None));
    let error = failure.clone();
    let changed = progress.clone();
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        match event {
            Ok(event) if event.kind.is_access() => return,
            Ok(_) => {}
            Err(value) => *error.lock().expect("certificate lock poisoned") = Some(value),
        }
        changed.notify();
    })?;
    let directory = store.directory.join("caddy");
    store.create_dir(&directory)?;
    watcher.watch(&directory, RecursiveMode::Recursive)?;
    watcher.watch(&store.directory, RecursiveMode::NonRecursive)?;
    progress.until(|| {
        if !current()? {
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                tr("Deployment superseded", "部署已被替换"),
            )
            .into());
        }
        if let Some(error) = failure.lock().expect("certificate lock poisoned").take() {
            return Err(error.into());
        }
        let mut complete = true;
        for name in names {
            complete &= ready(store, name)?;
        }
        Ok(complete)
    })
}

pub fn request(names: &mut BTreeMap<String, Challenge>, source: &Inbound) -> Result<String> {
    let name = subject(source)?;
    let requested = source.security.tls().unwrap().challenge;
    let current = names.entry(name.clone()).or_default();
    if *current == Challenge::Auto {
        *current = requested;
    } else if requested != Challenge::Auto && *current != requested {
        return Err(message!(
            "Conflicting validation methods for certificate {name} on inbound {}",
            "入站 {} 与其他入站为证书 {name} 指定了不同的验证方式",
            source.name
        )
        .into());
    }
    Ok(name)
}

pub fn config(
    store: &Store,
    config: &Config,
    names: &mut BTreeMap<String, Challenge>,
    port: u16,
    [http, alpn]: [Option<&str>; 2],
) -> Result<(Value, BTreeMap<String, String>)> {
    let zones = zones(&config.cloudflare)?;
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    let mut local = Vec::new();
    let mut requires_cloudflare = Vec::new();
    for (name, requested) in names.iter_mut() {
        let challenge = *requested;
        if !public(name) {
            if challenge != Challenge::Auto {
                return Err(message!(
                    "Local certificate {name} does not use ACME validation",
                    "本地证书 {name} 不使用 ACME 验证"
                )
                .into());
            }
            local.push(name);
            continue;
        }
        let wildcard = name.starts_with("*.");
        let ip = name.parse::<IpAddr>().is_ok();
        if wildcard && !matches!(challenge, Challenge::Auto | Challenge::Dns) {
            return Err(message!(
                "Wildcard certificate {name} requires DNS-01 validation",
                "通配符证书 {name} 需要 DNS-01 验证"
            )
            .into());
        }
        let domain = name.strip_prefix("*.").unwrap_or(name);
        let zone = std::iter::successors(Some(domain), |s| {
            s.split_once('.').map(|(_, parent)| parent)
        })
        .find(|suffix| zones.contains_key(*suffix));
        let method = match (challenge, http, alpn) {
            (Challenge::Dns, _, _) if ip => {
                return Err(message!(
                    "DNS-01 cannot validate IP address {name}",
                    "IP 地址 {name} 无法使用 DNS-01 验证"
                )
                .into());
            }
            (Challenge::Auto, _, _) if wildcard => Challenge::Dns,
            (Challenge::Auto, Some(_), Some(_)) if !ip && zone.is_some() => Challenge::Dns,
            (Challenge::Auto, Some(a), Some(b)) => {
                return Err(message!(
                    "Cannot validate {name}: TCP 80 is used by {a} and TCP 443 by {b}",
                    "无法验证 {name}：{a} 使用了 TCP 80，{b} 使用了 TCP 443"
                )
                .into());
            }
            (Challenge::Http, Some(inbound), _) => {
                return Err(message!(
                    "HTTP-01 for {name} requires TCP 80, used by {inbound}",
                    "{name} 的 HTTP-01 验证需要 TCP 80，已由入站 {inbound} 使用"
                )
                .into());
            }
            (Challenge::TlsAlpn, _, Some(inbound)) => {
                return Err(message!(
                    "TLS-ALPN-01 for {name} requires TCP 443, used by {inbound}",
                    "{name} 的 TLS-ALPN-01 验证需要 TCP 443，已由入站 {inbound} 使用"
                )
                .into());
            }
            (Challenge::Auto, Some(_), _) => Challenge::TlsAlpn,
            (Challenge::Auto, _, Some(_)) => Challenge::Http,
            _ => challenge,
        };
        if method == Challenge::Dns && !config.channel(Component::Caddy).cloudflare() {
            requires_cloudflare.push(name.as_str());
            continue;
        }
        *requested = method;
        let zone = zone.filter(|_| method == Challenge::Dns);
        // Caddy uses the first matching policy, including wildcard matches.
        groups
            .entry((wildcard, ip, method, zone))
            .or_default()
            .push(name.as_str());
    }
    if !requires_cloudflare.is_empty() {
        let names = requires_cloudflare.join(tr(", ", "、"));
        return Err(message!(
            "DNS-01 for {names} requires the Cloudflare update channel for Caddy",
            "{names} 的 DNS-01 验证需要将 Caddy 的更新渠道切换为 Cloudflare 版"
        )
        .into());
    }
    let mut policies = Vec::new();
    let mut environment = BTreeMap::new();
    for ((_, ip, method, zone), subjects) in groups {
        let mut issuer = json!({"module": "acme"});
        if ip {
            issuer["profile"] = json!("shortlived");
        }
        match method {
            Challenge::Auto => {}
            Challenge::Http => issuer["challenges"] = json!({"tls-alpn": {"disabled": true}}),
            Challenge::TlsAlpn => issuer["challenges"] = json!({"http": {"disabled": true}}),
            Challenge::Dns => {
                let zone = zone.ok_or_else(|| {
                    let names = subjects.join(tr(", ", "、"));
                    message!(
                        "No Cloudflare zone configured for {names}",
                        "未配置 {names} 所属的 Cloudflare 区域"
                    )
                })?;
                let variable = format!("CLOUDFLARE_API_TOKEN_{zone}");
                issuer["challenges"] = json!({"dns": {"provider": {
                    "name": "cloudflare", "api_token": format!("{{env.{variable}}}")
                }}});
                environment.insert(variable, zones[zone].0.clone());
            }
        }
        policies.push(json!({"subjects": subjects, "issuers": [issuer]}));
    }
    let has_local = !local.is_empty();
    if has_local {
        policies.push(json!({"subjects": local, "issuers": [{"module": "internal"}]}));
    }
    let mut output = json!({
        "admin": {"listen": format!("127.0.0.1:{port}"), "config": {"persist": false}},
        "storage": {"module": "file_system", "root": store.directory.join("caddy")},
        "apps": {"tls": {"certificates": {"automate": names.keys().collect::<Vec<_>>()}, "automation": {"policies": policies}}},
    });
    if has_local {
        output["apps"]["pki"] =
            json!({"certificate_authorities": {"local": {"install_trust": false}}});
    }
    Ok((output, environment))
}

fn safe(name: &str) -> String {
    name.to_lowercase()
        .trim()
        .replace(' ', "_")
        .replace('+', "_plus_")
        .replace('*', "wildcard_")
        .replace(':', "-")
        .replace("..", "")
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '@' | '.' | '-')
        })
        .collect()
}

static PRIVATE: LazyLock<Vec<IpNetwork>> = LazyLock::new(|| {
    [
        "127.0.0.0/8",
        "0.0.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::/7",
        "fe80::/10",
        "fc00::/7",
    ]
    .into_iter()
    .map(|network| network.parse().unwrap())
    .collect()
});
