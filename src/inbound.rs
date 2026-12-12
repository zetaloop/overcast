use crate::language::{message, text as tr};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv6Addr},
    path::Path,
};

use serde::{Deserialize, Serialize};
use termina::{
    event::KeyCode,
    style::{AnsiColor, StyleExt},
};
use uuid::Uuid;

use crate::{
    Result, certificate,
    config::Store,
    connection::{FastOpen, SocketOption},
    endpoint::Endpoint,
    form::{self, Form, Value, choices, fields},
    native::{schema::Schema, stack::Stack},
    transport::Transport,
    tui::{Action, Item, Menu, Screen},
    user,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub uuid: Uuid,
    pub name: String,
    pub core: Core,
    pub users: bool,
    pub credentials: Option<Credentials>,
    pub protocol: Protocol,
    #[serde(default)]
    pub transport: Transport,
    pub security: Security,
    pub listen: Listen,
}

impl Inbound {
    fn new(kind: Kind) -> Self {
        let protocol = kind.protocol();
        Self {
            uuid: Uuid::new_v4(),
            name: String::new(),
            core: kind.core(),
            users: protocol.supports_users(kind.core()),
            credentials: None,
            protocol,
            transport: Transport::default(),
            security: if matches!(kind, Kind::Mixed | Kind::Shadowsocks | Kind::Forward) {
                Security::None
            } else {
                Security::Tls(Tls::default())
            },
            listen: Listen {
                ports: kind.port().to_string(),
                ..Listen::default()
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(tr("Enter an inbound name", "入站名称不能为空").into());
        }
        if self.listen.enabled && self.listen.host.trim().is_empty() {
            return Err(tr("Enter a server address", "连接地址不能为空").into());
        }
        if !self.listen.host.is_empty() && !is_ip(&self.listen.host) {
            url::Host::parse(&self.listen.host).map_err(|error| {
                message!(
                    "Invalid server address: {error}",
                    "连接地址格式不正确：{error}"
                )
            })?;
        }
        let address = &self.listen.address;
        if self.listen.enabled
            && !is_ip(address)
            && address != "localhost"
            && !Path::new(address).is_absolute()
            && !address.starts_with('@')
        {
            return Err(tr(
                "Expected an IP address, localhost, or socket path for the listener",
                "监听地址需要填写 IP、localhost 或套接字路径",
            )
            .into());
        }
        self.ports()?;
        Stack::Inbound(&self.protocol)
            .check(self.core, self.security.index(), &self.transport)
            .map_err(|error| message!("Inbound {}: {error}", "入站 {}：{error}", self.name))?;
        if let Some(tls) = self.security.tls() {
            if let Some(ech) = &tls.ech {
                ech.key.validate(tr("ECH key", "ECH 密钥"))?;
            }
            for cert in &tls.client_certificates {
                cert.validate(tr("Trusted client certificates", "客户端信任证书"))?;
            }
        }
        if let Transport::XHttp(x) = &self.transport
            && let Some(tls) = x.download.as_ref().and_then(|v| v.security.tls())
        {
            tls.materials().map_err(|error| {
                message!(
                    "XHTTP download connection: {error}",
                    "XHTTP 下载连接：{error}"
                )
            })?;
        }
        let credential = self.protocol.credential();
        if self.users && !self.protocol.supports_users(self.core) {
            return Err(message!(
                "Inbound {} does not support user authentication with these settings",
                "入站 {} 的协议设置不支持系统用户认证",
                self.name
            )
            .into());
        }
        if credential.is_none() && self.credentials.is_some() {
            return Err(message!(
                "Inbound {} does not authenticate credentials with these settings",
                "入站 {} 的协议设置没有凭据认证",
                self.name
            )
            .into());
        }
        if let Some(credentials) = &self.credentials {
            if self.users {
                return Err(message!(
                    "Inbound {} uses system users and cannot also specify inbound credentials",
                    "入站 {} 已使用系统用户，不能同时指定入口凭据",
                    self.name
                )
                .into());
            }
            if credential != Some(CredentialKind::Uuid) {
                user::password(&credentials.password)?;
            }
        }
        if let Protocol::Shadowsocks(server) = &self.protocol {
            server.validate(self.core)?;
        }
        if let Protocol::Hysteria2(server) = &self.protocol
            && let Some(obfs) = &server.obfs
        {
            obfs.validate()?;
        }
        Ok(())
    }

    fn securities(&self) -> Vec<usize> {
        Stack::Inbound(&self.protocol).modes(std::iter::once(self.core))
    }

    fn supports_transport(&self, transport: &Transport) -> bool {
        Stack::Inbound(&self.protocol).transport(self.core, self.security.index(), transport)
    }

    fn effective(&self) -> Self {
        let mut value = self.clone();
        let modes = value.securities();
        if !modes.contains(&value.security.index()) {
            value.security = match modes[0] {
                1 => Security::Tls(Tls::default()),
                _ => Security::None,
            };
        }
        if !value.supports_transport(&value.transport) {
            value.transport = Transport::default();
        } else if let Transport::Grpc(grpc) = &mut value.transport {
            grpc.fit(value.core, true);
        }
        if let Protocol::Hysteria2(server) = &mut value.protocol {
            server.fit(value.core);
        }
        if let Protocol::Vless(v) = &mut value.protocol
            && !value.core.vless_encryption()
        {
            v.encryption = None;
        }
        if let Protocol::Shadowsocks(server) = &mut value.protocol {
            server.fit(value.core);
        }
        if let Security::Reality(reality) = &mut value.security {
            reality.use_names();
            let allowed = reality.fields_for(value.core);
            form::retain(reality.as_mut(), allowed);
        }
        if let Security::Tls(tls) = &mut value.security {
            let name = tls.public_name(&value.listen.host);
            tls.wildcard &= name.as_deref().and_then(certificate::wildcard).is_some();
            if tls.wildcard {
                tls.challenge = certificate::Challenge::Dns;
            } else if name.is_none()
                || tls.challenge == certificate::Challenge::Dns
                    && name.as_deref().is_some_and(is_ip)
            {
                tls.challenge = Default::default();
            }
        }
        value.users = value.system_users();
        if value.users || value.protocol.credential().is_none() {
            value.credentials = None;
        }
        value
    }

    pub fn system_users(&self) -> bool {
        self.users && self.protocol.supports_users(self.core)
    }

    pub fn response_only(&self) -> bool {
        !self.system_users()
            && self.credentials.is_none()
            && (self.protocol.responds() || !self.protocol.fallbacks().is_empty())
    }

    pub fn account<'a>(&'a self, user: Option<&'a user::User>) -> Option<(Uuid, &'a str)> {
        self.protocol.credential()?;
        if self.system_users() {
            user.map(|user| (user.uuid, user.password.as_str()))
        } else {
            self.credentials
                .as_ref()
                .map(|entry| (entry.uuid, entry.password.as_str()))
        }
    }

    pub fn quic(&self) -> bool {
        match &self.security {
            Security::Tls(tls) => self.transport.udp(true, &tls.alpn),
            _ => self.transport.udp(false, &[]),
        }
    }

    pub fn ports(&self) -> Result<BTreeSet<u16>> {
        if !self.listen.enabled && self.listen.ports.trim().is_empty() {
            return Ok(BTreeSet::from([self.protocol.kind().port()]));
        }
        crate::connection::ports(&self.listen.ports)
    }

    pub(crate) fn summary(&self) -> String {
        let kind = self.protocol.kind().text();
        match self.listen.text() {
            text if text.is_empty() => kind,
            text => format!("{kind} {text}"),
        }
    }
}

fn is_ip(value: &str) -> bool {
    match value.split_once('%') {
        Some((address, zone)) => !zone.is_empty() && address.parse::<Ipv6Addr>().is_ok(),
        None => value.parse::<IpAddr>().is_ok(),
    }
}

impl crate::core::Draft for Inbound {
    type Core = Core;
    fn core(&self) -> Core {
        self.core
    }
    fn supports(&self, core: Core) -> bool {
        Stack::Inbound(&self.protocol).implements(core)
    }
    fn set_core(&mut self, core: Core) {
        self.core = core;
    }
    fn projected(&self) -> Self {
        self.effective()
    }
    fn changes(&self, next: &Self, changes: &mut crate::core::Changes) {
        changes.mode(tr("Handshake", "握手"), &self.security, &next.security);
        changes.transport(&self.transport, &next.transport);
        changes.flag(tr("Use system users", "用户支持"), self.users, next.users);
        changes.flag(
            tr("Inbound credentials", "入口凭据"),
            self.credentials.is_some(),
            next.credentials.is_some(),
        );
        if let (Security::Reality(a), Security::Reality(b)) = (&self.security, &next.security) {
            changes.fields("REALITY ", &a.tls, &b.tls);
            changes.fields("REALITY ", a.as_ref(), b.as_ref());
        }
        match (&self.protocol, &next.protocol) {
            (Protocol::Vless(a), Protocol::Vless(b)) => changes.flag(
                "VLESS Encryption",
                a.encryption.is_some(),
                b.encryption.is_some(),
            ),
            (Protocol::Shadowsocks(a), Protocol::Shadowsocks(b)) => {
                changes.mode(
                    tr("Shadowsocks cipher", "Shadowsocks 算法"),
                    &a.cipher,
                    &b.cipher,
                );
                changes.flag(tr("Accept TCP", "TCP 接收"), a.tcp, b.tcp);
                changes.flag(
                    tr("Shared inbound key", "入口共享密钥"),
                    a.password.is_some(),
                    b.password.is_some(),
                );
                if a.user_level != b.user_level {
                    changes.lines.push(if let Some(level) = b.user_level {
                        message!("Set user level to {level}", "用户等级改为 {level}")
                    } else {
                        tr("Reset user level to default", "用户等级恢复默认").into()
                    });
                }
                changes.flag("S-Mux", a.multiplex.is_some(), b.multiplex.is_some());
            }
            (Protocol::Hysteria2(a), Protocol::Hysteria2(b)) => {
                changes.flag(
                    tr("Masquerade response", "伪装响应"),
                    a.masquerade.is_some(),
                    b.masquerade.is_some(),
                );
                if let (Some(a), Some(b)) = (&a.masquerade, &b.masquerade) {
                    changes.fields(tr("Masquerade ", "伪装响应的"), a, b);
                }
            }
            _ => {}
        }
    }
    fn materials(&mut self, active: &Self, changes: &mut crate::core::Changes) {
        if matches!(active.security, Security::Tls(_))
            && let Security::Tls(tls) = &mut self.security
        {
            if !active.core.ech_file(true)
                && let Some(ech) = &mut tls.ech
            {
                changes.inline(tr("ECH key", "ECH 密钥"), &mut ech.key);
            }
            if active.core.inline_trust(true, &tls.client_certificates) {
                for material in &mut tls.client_certificates {
                    changes.inline(
                        tr("Trusted client certificates", "客户端信任证书"),
                        material,
                    );
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Core {
    Xray,
    #[default]
    SingBox,
    Mihomo,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    #[default]
    Mixed,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    AnyTls,
    Forward,
}

impl Kind {
    fn port(self) -> u16 {
        match self {
            Self::Mixed => 1080,
            Self::Shadowsocks => 8388,
            _ => 443,
        }
    }

    fn core(self) -> Core {
        match self {
            Self::Mixed
            | Self::Vmess
            | Self::Trojan
            | Self::Shadowsocks
            | Self::Hysteria2
            | Self::AnyTls
            | Self::Forward => Core::SingBox,
            Self::Vless => Core::Xray,
        }
    }

    fn protocol(self) -> Protocol {
        match self {
            Self::Mixed => Protocol::Mixed(Mixed::default()),
            Self::Vless => Protocol::Vless(crate::vless::Server::default()),
            Self::Vmess => Protocol::Vmess(crate::vmess::Server::default()),
            Self::Trojan => Protocol::Trojan(crate::trojan::Server::default()),
            Self::Shadowsocks => Protocol::Shadowsocks(crate::shadowsocks::Server::default()),
            Self::Hysteria2 => Protocol::Hysteria2(Box::default()),
            Self::AnyTls => Protocol::AnyTls(crate::anytls::Server::default()),
            Self::Forward => Protocol::Forward(crate::forward::Server::default()),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Protocol {
    Mixed(Mixed),
    Vless(crate::vless::Server),
    Vmess(crate::vmess::Server),
    Trojan(crate::trojan::Server),
    Shadowsocks(crate::shadowsocks::Server),
    Hysteria2(Box<crate::hysteria::Server>),
    #[serde(rename = "anytls")]
    AnyTls(crate::anytls::Server),
    Forward(crate::forward::Server),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    Account,
    Uuid,
    Password,
}

impl Protocol {
    pub fn responds(&self) -> bool {
        matches!(self, Self::Hysteria2(value) if value.masquerade.is_some())
    }

    pub fn fallbacks(&self) -> &[Fallback] {
        match self {
            Self::Vless(value) => &value.fallbacks,
            Self::Trojan(value) => &value.fallbacks,
            _ => &[],
        }
    }

    pub fn fallbacks_mut(&mut self) -> Option<&mut Vec<Fallback>> {
        match self {
            Self::Vless(value) => Some(&mut value.fallbacks),
            Self::Trojan(value) => Some(&mut value.fallbacks),
            _ => None,
        }
    }

    pub fn routing(&self) -> bool {
        self.destination().is_none()
    }

    pub fn credential(&self) -> Option<CredentialKind> {
        match self {
            Self::Forward(_) => None,
            Self::Shadowsocks(ss) if ss.cipher == crate::shadowsocks::Cipher::None => None,
            Self::Mixed(_) => Some(CredentialKind::Account),
            Self::Vless(_) | Self::Vmess(_) => Some(CredentialKind::Uuid),
            Self::Trojan(_) | Self::Shadowsocks(_) | Self::Hysteria2(_) | Self::AnyTls(_) => {
                Some(CredentialKind::Password)
            }
        }
    }

    pub fn needs_credentials(&self) -> bool {
        matches!(
            self.credential(),
            Some(CredentialKind::Uuid | CredentialKind::Password)
        ) && self.fallbacks().is_empty()
            && !self.responds()
    }

    fn supports_users(&self, core: Core) -> bool {
        match self {
            Self::Shadowsocks(ss) => ss.cipher.authentication(core).named(),
            _ => self.credential().is_some(),
        }
    }

    pub fn destination(&self) -> Option<crate::route::Destination> {
        match self {
            Self::Forward(value) => Some(value.outbound),
            _ => None,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Mixed(_) => Kind::Mixed,
            Self::Vless(_) => Kind::Vless,
            Self::Vmess(_) => Kind::Vmess,
            Self::Trojan(_) => Kind::Trojan,
            Self::Shadowsocks(_) => Kind::Shadowsocks,
            Self::Hysteria2(_) => Kind::Hysteria2,
            Self::AnyTls(_) => Kind::AnyTls,
            Self::Forward(_) => Kind::Forward,
        }
    }

    fn edit(&mut self, screen: &mut Screen, core: Core, tls: bool, schema: &Schema) -> Result<()> {
        let title = self.kind().text();
        match self {
            Self::Mixed(value) => form::controls(
                screen,
                &title,
                value,
                None,
                |v| v.fields(Default::default()),
                &[("http", &|mixed, screen, menu, index| {
                    let title = format!("{} / {}", menu.title, menu.items[index].label.content);
                    let mut versions = HttpVersion::choices();
                    versions.retain(|(_, _, version)| {
                        *version == HttpVersion::Http1
                            || core == Core::SingBox
                                && schema.inbound.supports("http", "version")
                                && (*version != HttpVersion::Http3 || tls)
                    });
                    form::controls(
                        screen,
                        &title,
                        &mut mixed.http,
                        None,
                        |http| http.controls(core, mixed.socks.enabled, schema),
                        &[("versions", &|http, s, m, i| {
                            form::list(&mut http.versions, s, m, i, &versions)
                        })],
                    )
                })],
            ),
            Self::Vless(value) => form::subset(screen, &title, value, |key| {
                key != "encryption" || core.vless_encryption()
            }),
            Self::Vmess(value) => form::edit(screen, &title, value),
            Self::Trojan(value) => form::edit(screen, &title, value),
            Self::Shadowsocks(value) => value.edit(screen, &title, core),
            Self::Forward(value) => form::edit(screen, &title, value),
            Self::Hysteria2(value) => value.edit(screen, &title, core),
            Self::AnyTls(value) => form::edit(screen, &title, value),
        }
        .map(|_| ())
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fallback {
    pub server_name: Option<String>,
    pub alpn: Option<String>,
    pub path: Option<String>,
    pub target: Endpoint,
    pub network: Option<String>,
    pub proxy_protocol: Option<u8>,
}

impl form::Form for Fallback {
    fn fields(&mut self, defaults: Self) -> form::Fields<'_> {
        let address = matches!(self.target, Endpoint::Address(_));
        let mut fields = Vec::new();
        macro_rules! field {
            ($name:ident, $label:expr) => {
                fields.push(form::field(
                    stringify!($name),
                    $label,
                    &mut self.$name,
                    defaults.$name,
                ));
            };
        }
        field!(server_name, tr("Server name", "服务名"));
        field!(alpn, "ALPN");
        field!(path, tr("Path", "路径"));
        field!(target, tr("Target", "目标"));
        if address {
            field!(network, tr("Network type", "网络类型"));
            field!(
                proxy_protocol,
                tr("PROXY protocol version", "PROXY protocol 版本")
            );
        }
        fields
    }
}

form::group!(Fallback);

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Credentials {
    pub uuid: Uuid,
    pub password: String,
}

impl Credentials {
    fn new() -> Result<Self> {
        Ok(Self {
            uuid: Uuid::new_v4(),
            password: user::secret()?,
        })
    }
}

#[derive(Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpVersion {
    #[default]
    Http1,
    Http2,
    Http3,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mixed {
    pub http: Http,
    pub socks: Socks,
    pub udp: bool,
    pub user_level: Option<u32>,
}

impl Default for Mixed {
    fn default() -> Self {
        Self {
            http: Http::default(),
            socks: Socks::default(),
            udp: true,
            user_level: None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http {
    pub enabled: bool,
    pub versions: Vec<HttpVersion>,
    pub transparent: bool,
    pub idle_timeout: Option<String>,
    pub keep_alive: Option<String>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu_discovery: bool,
}

impl Http {
    fn controls(&mut self, core: Core, socks: bool, schema: &Schema) -> form::Fields<'_> {
        let active = crate::native::options::Options::new(self).expect("HTTP options serialize");
        let tuning = schema.inbound.http_tuning(self.singbox_version(socks));
        let mut fields = self.fields(Self::default());
        fields.retain(|field| {
            let key = field.key();
            if key == "enabled" || active.keys().any(|k| k == key) {
                return true;
            }
            if core != Core::SingBox {
                return key == "transparent" && core == Core::Xray && !socks;
            }
            match key {
                "versions" => schema.inbound.supports("http", "version"),
                _ => tuning.contains(key),
            }
        });
        fields
    }
}

impl Default for Http {
    fn default() -> Self {
        Self {
            enabled: true,
            versions: Vec::new(),
            transparent: false,
            idle_timeout: None,
            keep_alive: None,
            stream_receive_window: None,
            connection_receive_window: None,
            max_concurrent_streams: None,
            initial_packet_size: None,
            disable_path_mtu_discovery: false,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Socks {
    pub enabled: bool,
    pub udp_address: Option<String>,
}

impl Default for Socks {
    fn default() -> Self {
        Self {
            enabled: true,
            udp_address: None,
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub server_name: Option<String>,
    pub wildcard: bool,
    pub challenge: certificate::Challenge,
    pub alpn: Vec<String>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub cipher_suites: Vec<String>,
    pub curves: Vec<String>,
    pub session_resumption: Option<bool>,
    pub reject_unknown_sni: Option<bool>,
    pub client_auth: ClientAuth,
    pub client_certificates: Vec<crate::security::Material>,
    pub client_certificate_sha256: Vec<String>,
    pub client_public_key_sha256: Vec<String>,
    pub handshake_timeout: Option<String>,
    pub kernel_tx: Option<bool>,
    pub kernel_rx: Option<bool>,
    pub key_log: Option<String>,
    pub ech: Option<Ech>,
}

impl Tls {
    fn public_name(&self, host: &str) -> Option<String> {
        certificate::server_name(self.server_name.as_deref(), host)
            .ok()
            .filter(|name| certificate::public(name))
    }

    fn edit_server(
        &mut self,
        screen: &mut Screen,
        title: &str,
        host: &str,
        zones: &mut certificate::Zones,
        core: Core,
        schema: &Schema,
    ) -> Result<bool> {
        form::grouped(screen, title, &mut (self, zones), |(tls, zones)| {
            let name = tls.public_name(host);
            let domain = name.as_deref().is_some_and(|name| !is_ip(name));
            let can_cover = name.as_deref().and_then(certificate::wildcard).is_some();
            let wildcard = can_cover && tls.wildcard;
            let dns = wildcard || domain && tls.challenge == certificate::Challenge::Dns;
            let groups = tls.groups();
            let certificate = !tls.client_certificate_sha256.is_empty()
                || core == Core::SingBox
                    && schema.inbound.supports("tls", "client_certificate_sha256");
            let key = !tls.client_public_key_sha256.is_empty()
                || core == Core::SingBox
                    && schema
                        .inbound
                        .supports("tls", "client_certificate_public_key_sha256");
            let mut fields = tls.fields(Self::default());
            fields.retain_mut(|field| match field.key() {
                "client_certificate_sha256" => certificate,
                "client_public_key_sha256" => key,
                "wildcard" => can_cover,
                "challenge" => {
                    field.restrict(&|key| domain || key != "dns-01");
                    name.is_some() && !wildcard
                }
                _ => true,
            });
            if dns {
                let index = fields
                    .iter()
                    .rposition(|f| matches!(f.key(), "challenge" | "wildcard"))
                    .unwrap();
                fields.insert(
                    index + 1,
                    form::field(
                        "cloudflare",
                        tr("Cloudflare zones and API tokens", "Cloudflare 区域与令牌"),
                        *zones,
                        BTreeMap::new(),
                    ),
                );
            }
            (groups, fields)
        })
    }
}

#[derive(Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientAuth {
    #[default]
    None,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ech {
    pub key: crate::security::Material,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Listen {
    pub enabled: bool,
    pub host: String,
    pub ports: String,
    pub address: String,
    pub socket: Socket,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Socket {
    pub interface: Option<String>,
    pub routing_mark: Option<u32>,
    pub namespace: Option<String>,
    pub reuse_address: Option<bool>,
    pub ipv6_only: Option<bool>,
    pub tcp_fast_open: Option<FastOpen>,
    pub tcp_multi_path: Option<bool>,
    pub tcp_keep_alive: Option<bool>,
    pub tcp_keep_alive_idle: Option<String>,
    pub tcp_keep_alive_interval: Option<String>,
    pub tcp_congestion: Option<String>,
    pub tcp_window: Option<u32>,
    pub tcp_max_segment: Option<u32>,
    pub tcp_user_timeout: Option<String>,
    pub udp_fragment: Option<bool>,
    pub udp_timeout: Option<String>,
    pub proxy_protocol: bool,
    pub forwarded_sources: Vec<String>,
    pub socket_options: Vec<SocketOption>,
}

impl Listen {
    fn text(&self) -> String {
        if !self.enabled || self.host.is_empty() {
            return String::new();
        }
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.ports.trim().is_empty() {
            return host;
        }
        format!("{host}:{}", self.ports)
    }
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            ports: String::new(),
            address: "::".to_owned(),
            socket: Socket::default(),
        }
    }
}

fn edit(
    screen: &mut Screen,
    store: &Store,
    existing: bool,
    mut inbound: Inbound,
) -> Result<Option<Uuid>> {
    let mut protocols = BTreeMap::new();
    let initial = serde_json::to_vec(&inbound.effective())?;
    let saved_zones = store.load()?.cloudflare;
    let mut zones = saved_zones.clone();
    let deployed = if existing {
        Some(crate::service::Deployment::confirmed(store)?)
    } else {
        None
    };
    let handshake = deployed.as_ref().and_then(|deployment| {
        let source = deployment
            .config
            .inbounds
            .iter()
            .find(|source| source.uuid == inbound.uuid)?;
        Some((source, deployment.config.keys.get(&inbound.uuid)?))
    });
    let mut selected = 0;
    let mut opening = !existing;
    let mut notice = String::new();
    loop {
        let mut active = inbound.effective();
        let changed = !existing || zones != saved_zones || serde_json::to_vec(&active)? != initial;
        let title = if existing {
            message!("Inbound / {}", "入站 / {}", inbound.name)
        } else {
            tr("Create inbound", "创建入站").to_owned()
        };
        let mut items: Vec<_> = [
            ("name", tr("Name", "名称"), inbound.name.clone()),
            (
                "protocol",
                tr("Protocol", "协议"),
                inbound.protocol.kind().text(),
            ),
            ("core", tr("Core", "核心"), inbound.core.text()),
        ]
        .into_iter()
        .map(|(key, label, value)| {
            let mut item = Item::new(key, label.stylized());
            item.value = value;
            item
        })
        .collect();
        if let Some(destination) = inbound.protocol.destination() {
            let mut item = Item::new("outbound", tr("Outbound", "出站").stylized());
            item.value = destination.text();
            items.push(item);
        }
        let credential = active.protocol.credential();
        if active.protocol.supports_users(active.core) {
            let mut users = Item::new("users", tr("Use system users", "用户支持").stylized());
            users.marker = inbound.users.marker();
            items.push(users);
        }
        if let Some(kind) = credential
            && !active.system_users()
        {
            let (label, value) = match kind {
                CredentialKind::Account => (
                    tr("Inbound credentials", "入口凭据"),
                    inbound.credentials.as_ref().map(|c| c.uuid.to_string()),
                ),
                CredentialKind::Uuid => (
                    tr("Inbound UUID", "入口 UUID"),
                    inbound.credentials.as_ref().map(|c| c.uuid.to_string()),
                ),
                CredentialKind::Password => (
                    tr("Inbound password", "入口密码"),
                    inbound.credentials.as_ref().map(|c| c.password.clone()),
                ),
            };
            let mut credentials = Item::new("credentials", label.stylized());
            credentials.value = value.unwrap_or_else(|| tr("None", "无").to_owned());
            if inbound.credentials.is_some() && !active.protocol.needs_credentials() {
                credentials.detail = tr("Del to clear credentials", "Del 清除凭据").to_owned();
            }
            items.push(credentials);
        }
        let mut security = Item::new("security", tr("Encryption", "加密").stylized());
        security.value = active.security.text();
        let mut transport = Item::new("transport", tr("Transport", "传输").stylized());
        transport.value = active.transport.text();
        let mut listen = Item::new("listen", tr("Listener", "监听").stylized());
        listen.value = match inbound.listen.text() {
            text if text.is_empty() => inbound.listen.enabled.text(),
            text => text,
        };
        if std::mem::take(&mut opening) {
            selected = items.len();
        }
        items.push(listen);
        items.push(Item::new(
            "options",
            if matches!(inbound.protocol, Protocol::AnyTls(_)) {
                tr("Padding scheme", "填充方案")
            } else {
                tr("Protocol options", "协议参数")
            }
            .stylized(),
        ));
        if Transport::variants()
            .iter()
            .any(|(_, value)| !value.is_default() && active.supports_transport(value))
        {
            items.push(transport);
        }
        if inbound.securities() != [0] {
            items.push(security);
        }
        let actions = items.len();
        if !changed && inbound.listen.enabled {
            items.push(Item::new(
                "export",
                tr("Connection details", "连接资料").stylized(),
            ));
        }
        if !changed && handshake.is_some() {
            items.push(Item::new(
                "handshake",
                tr("Handshake details", "握手资料").stylized(),
            ));
        }
        items.push(if existing && changed {
            Item::new("apply", tr("Confirm", "确定").stylized())
        } else if existing {
            Item::new(
                "delete",
                tr("Delete inbound", "删除入站").foreground(AnsiColor::BrightRed),
            )
        } else {
            Item::new("create", tr("Create", "创建").stylized())
        });
        items.push(Item::new(
            "back",
            if changed {
                tr("Cancel", "取消")
            } else {
                tr("Back", "返回")
            }
            .stylized(),
        ));
        items[actions].gap = true;
        let menu = Menu {
            title: &title,
            heading: "",
            items: &items,
            help: if changed {
                tr(
                    "Arrow keys to select\nEnter to edit\nEsc to cancel",
                    "方向键 选择\n回车键 编辑\nEsc 取消",
                )
            } else {
                tr(
                    "Arrow keys to select\nEnter to edit\nEsc to go back",
                    "方向键 选择\n回车键 编辑\nEsc 返回",
                )
            },
        };
        let action = screen.select(&menu, &mut selected, &notice)?;
        if matches!(action, Action::Back)
            || matches!(action, Action::Select) && items[selected].key == "back"
        {
            return Ok(existing.then_some(inbound.uuid));
        }
        macro_rules! edit {
            ($field:ident) => {
                inbound.$field.edit(screen, &menu, selected).map(|_| ())
            };
        }
        let result = match action {
            Action::Back => return Ok(existing.then_some(inbound.uuid)),
            Action::Key(key)
                if key.code == KeyCode::Delete
                    && items[selected].key == "credentials"
                    && !active.protocol.needs_credentials() =>
            {
                inbound.credentials = None;
                Ok(())
            }
            Action::Select => match items[selected].key.as_str() {
                "export" => crate::profile::copy(screen, store, Some(inbound.uuid), None),
                "name" => edit!(name),
                "core" => {
                    let title = message!("{} / Core", "{} / 核心", menu.title);
                    crate::core::choose(&mut inbound, screen, &title, store).map(|_| ())
                }
                "users" => {
                    if inbound.users
                        && inbound.credentials.is_none()
                        && active.protocol.needs_credentials()
                    {
                        inbound.credentials = Some(Credentials::new()?);
                    }
                    inbound.users = !inbound.users;
                    Ok(())
                }
                "outbound" => {
                    let current = inbound.protocol.destination().unwrap();
                    let progress = crate::progress::Progress::default();
                    crate::route::destination(
                        screen,
                        store,
                        current,
                        false,
                        |config, destination| {
                            crate::native::available(store, config, &active, destination, &progress)
                        },
                    )
                    .map(|selection| {
                        if let Some(destination) = selection
                            && let Protocol::Forward(value) = &mut inbound.protocol
                        {
                            value.outbound = destination;
                        }
                    })
                }
                "protocol" => {
                    let mut kind = inbound.protocol.kind();
                    kind.edit(screen, &menu, selected).map(|edited| {
                        if edited {
                            protocols.insert(
                                inbound.protocol.kind(),
                                (inbound.core, inbound.protocol.clone()),
                            );
                            (inbound.core, inbound.protocol) = protocols
                                .remove(&kind)
                                .unwrap_or_else(|| (kind.core(), kind.protocol()));
                        }
                    })
                }
                "credentials" => {
                    let credentials = match &inbound.credentials {
                        Some(credentials) => Ok(credentials.clone()),
                        None => Credentials::new(),
                    };
                    credentials.and_then(|mut credentials| {
                        let changed = match credential.expect("missing credential field") {
                            CredentialKind::Account => {
                                form::edit(
                                    screen,
                                    tr("Inbound credentials", "入口凭据"),
                                    &mut credentials,
                                )? || inbound.credentials.is_none()
                            }
                            CredentialKind::Uuid => {
                                credentials.uuid.edit(screen, &menu, selected)?
                            }
                            CredentialKind::Password => {
                                credentials.password.edit(screen, &menu, selected)?
                            }
                        };
                        if changed {
                            inbound.credentials = Some(credentials);
                        }
                        Ok(())
                    })
                }
                "options" => match &mut inbound.protocol {
                    Protocol::AnyTls(value) => value
                        .padding_scheme
                        .edit(screen, &menu, selected)
                        .map(|_| ()),
                    protocol => protocol.edit(
                        screen,
                        inbound.core,
                        matches!(active.security, Security::Tls(_)),
                        Schema::current(store)?.as_ref(),
                    ),
                },
                "security" => {
                    let schema = Schema::current(store)?;
                    let title = message!("{} / Encryption", "{} / 加密", menu.title);
                    let mut security = if inbound.security.index() == active.security.index() {
                        inbound.security.clone()
                    } else {
                        std::mem::take(&mut active.security)
                    };
                    security
                        .choose(
                            screen,
                            &title,
                            &inbound.securities(),
                            |screen, title, tls| {
                                tls.edit_server(
                                    screen,
                                    title,
                                    &inbound.listen.host,
                                    &mut zones,
                                    inbound.core,
                                    &schema,
                                )
                            },
                            |screen, title, reality| {
                                reality.use_names();
                                let allowed = reality.fields_for(inbound.core);
                                form::subset(screen, title, reality, allowed)
                            },
                        )
                        .map(|edited| {
                            if edited {
                                inbound.security = security;
                            }
                        })
                }
                "transport" => {
                    let mut transport = inbound.transport.draft(&active.transport);
                    let choices: Vec<_> = Transport::variants()
                        .into_iter()
                        .filter(|(_, value)| active.supports_transport(value))
                        .collect();
                    transport
                        .select(
                            screen,
                            &menu,
                            selected,
                            &choices,
                            |value, screen, title| {
                                let peers =
                                    crate::native::parameters::Peers::transports(&active, store)?;
                                value.edit(
                                    screen,
                                    title,
                                    &peers(&Transport::Grpc(Default::default())),
                                    None,
                                )
                            },
                            |screen, title, value| {
                                let peers =
                                    crate::native::parameters::Peers::transports(&active, store)?;
                                crate::connection::editor::edit_xhttp(
                                    value,
                                    screen,
                                    title,
                                    crate::connection::Core::Auto,
                                    &|x| peers(&Transport::XHttp(Box::new(x.clone()))),
                                )
                            },
                        )
                        .map(|edited| {
                            if edited {
                                inbound.transport = transport;
                            }
                        })
                }
                "listen" => edit!(listen),
                "handshake" => {
                    let (source, keys) = handshake.expect("missing deployed material");
                    keys.show(source, screen)
                }
                "create" | "apply" => {
                    let result = screen.work(
                        tr("Saving inbound", "保存入站"),
                        &inbound.name,
                        |progress| {
                            store.update(progress, |config, _| {
                                if zones != saved_zones {
                                    config.cloudflare.clone_from(&zones);
                                }
                                let mut value = active.clone();
                                if value.name.trim().is_empty() {
                                    value.name = value.summary();
                                }
                                if existing {
                                    let current = config
                                        .inbounds
                                        .iter_mut()
                                        .find(|current| current.uuid == inbound.uuid)
                                        .ok_or(tr(
                                            "The inbound has been deleted",
                                            "入站已被删除",
                                        ))?;
                                    *current = value;
                                } else {
                                    config.inbounds.push(value);
                                }
                                Ok(())
                            })
                        },
                    );
                    if result.is_ok() {
                        return Ok(Some(inbound.uuid));
                    }
                    result
                }
                "delete" => {
                    let result = screen.work(
                        tr("Delete inbound", "删除入站"),
                        &format!(" -- {}", inbound.name),
                        |progress| {
                            store.update(progress, |config, _| {
                                config.inbounds.retain(|value| value.uuid != inbound.uuid);
                                Ok(())
                            })
                        },
                    );
                    if result.is_ok() {
                        return Ok(None);
                    }
                    result
                }
                _ => return Ok(existing.then_some(inbound.uuid)),
            },
            _ => continue,
        };
        notice = result
            .err()
            .map_or_else(String::new, |error| error.to_string());
    }
}

pub fn select(
    screen: &mut Screen,
    store: &Store,
    current: Option<Uuid>,
    filter: impl Fn(&Inbound) -> bool,
) -> Result<Option<Uuid>> {
    loop {
        let config = store.load()?;
        let inbounds: Vec<_> = config
            .inbounds
            .iter()
            .filter(|inbound| filter(inbound))
            .collect();
        let mut items: Vec<_> = inbounds
            .iter()
            .map(|inbound| {
                let mut item = Item::new(inbound.uuid.to_string(), inbound.name.clone().stylized());
                item.value = inbound.summary();
                item
            })
            .collect();
        items.push(Item::new(
            "new",
            tr("Create inbound", "创建入站").stylized(),
        ));
        let selected = inbounds
            .iter()
            .position(|inbound| Some(inbound.uuid) == current)
            .unwrap_or(0);
        let menu = Menu {
            title: tr("Select inbound", "选择入站"),
            heading: "",
            items: &items,
            help: "",
        };
        match screen.search(menu.title, &items, selected)? {
            Some(index) if index < inbounds.len() => return Ok(Some(inbounds[index].uuid)),
            Some(index) => {
                if let Some(uuid) = create(screen, store, &menu, index)?
                    && store
                        .load()?
                        .inbounds
                        .iter()
                        .any(|inbound| inbound.uuid == uuid && filter(inbound))
                {
                    return Ok(Some(uuid));
                }
            }
            None => return Ok(None),
        }
    }
}

pub fn create(
    screen: &mut Screen,
    store: &Store,
    menu: &Menu<'_>,
    selected: usize,
) -> Result<Option<Uuid>> {
    match Kind::create(screen, menu, selected)? {
        Some(kind) => edit(screen, store, false, Inbound::new(kind)),
        None => Ok(None),
    }
}

pub fn run(screen: &mut Screen, store: &Store) -> Result<()> {
    let mut selected = 0;
    let mut notice = String::new();
    loop {
        let config = store.load()?;
        let mut items: Vec<_> = config
            .inbounds
            .iter()
            .map(|inbound| {
                let mut item = Item::new(inbound.uuid.to_string(), inbound.name.clone().stylized());
                item.value = inbound.summary();
                item
            })
            .collect();
        items.extend([
            Item::new("new", tr("Create inbound", "创建入站").stylized()),
            Item::new("back", tr("Back", "返回").stylized()),
        ]);
        let menu = Menu {
            title: tr("Inbound", "入站"),
            heading: "",
            items: &items,
            help: tr(
                "Arrow keys to select\nEnter to confirm\nEsc to go back",
                "方向键 选择\n回车键 确定\nEsc 返回",
            ),
        };
        let result = match screen.select(&menu, &mut selected, &notice)? {
            Action::Back => return Ok(()),
            Action::Select if selected < config.inbounds.len() => {
                edit(screen, store, true, config.inbounds[selected].clone()).map(|_| ())
            }
            Action::Select if selected == config.inbounds.len() => {
                create(screen, store, &menu, selected).map(|_| ())
            }
            Action::Select => return Ok(()),
            _ => continue,
        };
        notice = result
            .err()
            .map_or_else(String::new, |error| error.to_string());
    }
}

choices!(Core {
    Xray: "xray" => "Xray",
    SingBox: "sing-box" => "sing-box",
    Mihomo: "mihomo" => "Mihomo",
});

choices!(Kind {
    Mixed: "mixed" => "HTTP/SOCKS",
    Vless: "vless" => "VLESS",
    Vmess: "vmess" => "VMess",
    Trojan: "trojan" => "Trojan",
    Shadowsocks: "shadowsocks" => "Shadowsocks",
    Hysteria2: "hysteria2" => "Hysteria 2",
    AnyTls: "anytls" => "AnyTLS",
    Forward: "forward" => ("TCP/UDP forwarding", "TCP/UDP 转发"),
});

choices!(HttpVersion {
    Http1: "http1" => "HTTP/1.1",
    Http2: "http2" => "HTTP/2",
    Http3: "http3" => "HTTP/3",
});

choices!(ClientAuth {
    None: "none" => ("None", "不要求"),
    Request: "request" => ("Request a certificate", "请求证书"),
    RequireAny: "require-any" => ("Require a certificate", "要求提供证书"),
    VerifyIfGiven: "verify-if-given" => ("Verify if provided", "提供时验证"),
    RequireAndVerify: "require-and-verify" => ("Require and verify", "要求提供并验证"),
});

fields!(Credentials {
    uuid: "UUID",
    password: ("Master password", "主密码"),
});

fields!(Mixed {
    http: "HTTP",
    socks: "SOCKS",
    udp: "UDP",
    user_level: ("User level", "用户等级"),
});

fields!(Http {
    enabled: ("Enabled", "启用"),
    versions: ("Version", "版本"),
    transparent: ("Transparent requests", "透明请求"),
    idle_timeout: ("Idle timeout", "空闲超时"),
    keep_alive: ("Keepalive interval", "保活间隔"),
    stream_receive_window: ("Stream receive window", "流接收窗口"),
    connection_receive_window: ("Connection receive window", "连接接收窗口"),
    max_concurrent_streams: ("Concurrent streams", "并发流数"),
    initial_packet_size: ("Initial packet size", "初始数据包大小"),
    disable_path_mtu_discovery: ("Disable path MTU discovery", "关闭路径 MTU 探测"),
});

fields!(Socks {
    enabled: ("Enabled", "启用"),
    udp_address: ("Advertised UDP address", "UDP 公布地址"),
});

fields!(Tls {
    server_name: ("Server name", "服务名"),
    wildcard: ("Wildcard certificate", "通配符证书"),
    challenge: ("Certificate validation", "证书验证"),
    alpn: "ALPN",
    min_version: ("Minimum version", "最低版本"),
    max_version: ("Maximum version", "最高版本"),
    cipher_suites: ("Cipher suites", "密码套件"),
    curves: ("Curves", "曲线"),
    session_resumption: ("Session resumption", "会话复用"),
    reject_unknown_sni: ("Match SNI", "匹配 SNI"),
    client_auth: ("Client certificate", "客户端证书"),
    client_certificates: ("Trusted client certificates", "客户端信任证书"),
    client_certificate_sha256: ("Client certificate SHA-256", "客户端证书 SHA-256"),
    client_public_key_sha256: ("Client public key SHA-256", "客户端公钥 SHA-256"),
    handshake_timeout: ("Handshake timeout", "握手超时"),
    kernel_tx: ("Kernel TLS transmit", "内核发送"),
    kernel_rx: ("Kernel TLS receive", "内核接收"),
    key_log: ("Key log file", "密钥日志文件"),
    ech: "ECH",
} groups {
    certificates: ("Client authentication", "客户端认证") => [client_auth, client_certificates, client_certificate_sha256, client_public_key_sha256],
    protocol: ("Versions and ciphers", "版本与密码") => [min_version, max_version, cipher_suites, curves],
    handshake: ("Handshake", "握手") => [session_resumption, reject_unknown_sni, handshake_timeout, kernel_tx, kernel_rx, key_log],
});

fields!(Ech {
    key: ("Key", "密钥")
});

fields!(Listen {
    host: ("Server address", "连接地址"),
    ports: ("Port", "端口"),
    address: ("Bind address", "绑定地址"),
    enabled: ("Enabled", "启用"),
    socket: ..,
});

fields!(Socket {
    interface: ("Interface", "接口"),
    routing_mark: ("Routing mark", "路由标记"),
    namespace: ("Network namespace", "网络命名空间"),
    reuse_address: ("Reuse address", "复用地址"),
    ipv6_only: ("IPv6 only", "仅 IPv6"),
    tcp_fast_open: ("TCP Fast Open", "TCP 快速打开"),
    tcp_multi_path: ("Multipath TCP", "多路径 TCP"),
    tcp_keep_alive: ("TCP keepalive", "TCP 保活"),
    tcp_keep_alive_idle: ("TCP keepalive idle time", "TCP 保活起始时间"),
    tcp_keep_alive_interval: ("TCP keepalive interval", "TCP 保活间隔"),
    tcp_congestion: ("TCP congestion control", "TCP 拥塞算法"),
    tcp_window: ("TCP receive window", "TCP 接收窗口"),
    tcp_max_segment: ("TCP maximum segment size", "TCP 最大分段"),
    tcp_user_timeout: ("TCP user timeout", "TCP 用户超时"),
    udp_fragment: ("UDP fragmentation", "UDP 分片"),
    udp_timeout: ("UDP timeout", "UDP 超时"),
    proxy_protocol: "PROXY protocol",
    forwarded_sources: ("Forwarded sources", "转发来源"),
    socket_options: ("Custom socket options", "自定义套接字选项"),
} groups {
    tcp: "TCP" => [tcp_fast_open, tcp_multi_path, tcp_keep_alive, tcp_keep_alive_idle, tcp_keep_alive_interval, tcp_congestion, tcp_window, tcp_max_segment, tcp_user_timeout],
    udp: "UDP" => [udp_fragment, udp_timeout],
    binding: ("Binding and routing", "绑定与路由") => [routing_mark, namespace, reuse_address, ipv6_only, socket_options],
    forwarding: ("Source information", "来源信息") => [proxy_protocol, forwarded_sources],
});

pub type Security = crate::security::Security<Tls, crate::reality::Server>;
