use crate::language::{message, text as tr};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    rc::Rc,
};

use serde::Serialize;
use uuid::Uuid;

use crate::{
    Result,
    config::Store,
    graph::{Entry, Graph, Layer, Network},
    inbound::{Core, CredentialKind, HttpVersion, Inbound, Protocol},
    progress::Progress,
};

use super::binding::{Address, Binding};

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Credential {
    pub password: String,
    pub cipher: Option<crate::shadowsocks::Cipher>,
    pub level: Option<u8>,
}

impl Credential {
    pub fn identity(&self) -> (Option<crate::shadowsocks::Cipher>, &str) {
        (self.cipher, &self.password)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    Http1 { udp: bool },
    Http2,
    Http3,
    Socks,
    SocksUdp,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    ShadowsocksUdp,
    Hysteria2,
    AnyTls,
    Forward,
    ForwardUdp,
}

impl Mode {
    fn wire(self, source: &Inbound, layer: Layer) -> Network {
        if layer == Layer::Transport && source.quic() {
            return Network::Udp;
        }
        match self {
            Self::Http3
            | Self::SocksUdp
            | Self::ShadowsocksUdp
            | Self::Hysteria2
            | Self::ForwardUdp => Network::Udp,
            _ => Network::Tcp,
        }
    }

    fn family(self) -> &'static str {
        match self {
            Self::Http1 { .. } | Self::Http2 | Self::Http3 => "HTTP/HTTPS",
            Self::Socks | Self::SocksUdp => "SOCKS",
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks | Self::ShadowsocksUdp => "Shadowsocks",
            Self::Hysteria2 => "Hysteria 2",
            Self::AnyTls => "AnyTLS",
            Self::Forward | Self::ForwardUdp => tr("TCP/UDP forwarding", "TCP/UDP 转发"),
        }
    }

    pub fn carries(self, source: &Inbound, network: Network) -> bool {
        if network == Network::Udp
            && matches!(&source.protocol, Protocol::Mixed(value) if !value.udp)
        {
            return false;
        }
        match self {
            Self::SocksUdp | Self::ShadowsocksUdp | Self::ForwardUdp => network == Network::Udp,
            Self::Forward => network == Network::Tcp,
            Self::Http1 { udp } => network == Network::Tcp || udp,
            Self::Socks => network == Network::Tcp || source.core != Core::Mihomo,
            Self::Vless
            | Self::Vmess
            | Self::Trojan
            | Self::Shadowsocks
            | Self::Hysteria2
            | Self::AnyTls => true,
            _ => network == Network::Tcp || source.core == Core::SingBox,
        }
    }

    pub fn verifies(self, source: &Inbound) -> bool {
        self != Self::SocksUdp && source.protocol.credential().is_some()
    }

    pub fn accepts(self, source: &Inbound, wire: Network, network: Network, layer: Layer) -> bool {
        self.wire(source, layer) == wire && self.carries(source, network)
    }

    pub fn matches_client(self, client: &crate::connection::Connection) -> bool {
        use crate::connection::{Connection, HttpVersion};
        match client {
            Connection::Http(v) => match v.http.version {
                HttpVersion::Auto => matches!(self, Self::Http1 { .. } | Self::Http2 | Self::Http3),
                HttpVersion::Http1 => matches!(self, Self::Http1 { .. }),
                HttpVersion::Http2 => self == Self::Http2,
                HttpVersion::Http3 => self == Self::Http3,
            },
            Connection::Socks(_) => matches!(self, Self::Socks | Self::SocksUdp),
            _ => true,
        }
    }
}

#[derive(Clone)]
pub struct Member {
    pub entry: usize,
    source: Rc<Inbound>,
    modes: BTreeSet<Mode>,
    pub(super) users: Rc<BTreeMap<Uuid, Credential>>,
    pub(super) binding: Binding,
}

impl Member {
    pub fn protocol(&self) -> Option<&'static str> {
        if self.source.core != Core::Mihomo || !matches!(self.source.protocol, Protocol::Mixed(_)) {
            return None;
        }
        let families: BTreeSet<_> = self.modes.iter().map(|mode| mode.family()).collect();
        (families.len() == 1).then(|| *families.first().unwrap())
    }

    pub fn carries(&self, network: Network) -> bool {
        self.modes
            .iter()
            .any(|mode| mode.carries(&self.source, network))
    }

    pub fn accepts(&self, wire: Network, network: Network, layer: Layer) -> bool {
        self.modes
            .iter()
            .any(|mode| mode.accepts(&self.source, wire, network, layer))
    }

    pub fn internal(&self, port: u16, layer: Layer) -> Result<Listener> {
        let mut source = self.source.as_ref().clone();
        let mut member = self.clone();
        let mut networks = self.binding.networks.clone();
        if layer == Layer::Protocol {
            if !self.users.is_empty()
                && matches!(&source.protocol, Protocol::Vless(value)
                    if value.flow == crate::vless::Flow::Vision && value.encryption.is_none())
            {
                return Err(message!(
                    "Vision on inbound {} requires the outer TLS context",
                    "入站 {} 的 Vision 处理需要外层 TLS 上下文",
                    source.name
                )
                .into());
            }
            member
                .modes
                .retain(|mode| mode.wire(&source, layer) == Network::Tcp);
            source.transport = crate::transport::Transport::default();
            source.security = crate::inbound::Security::None;
            networks = BTreeSet::from([Network::Tcp]);
        }
        configure(&mut source, &member.modes);
        source.listen = crate::inbound::Listen {
            host: source.listen.host,
            ports: port.to_string(),
            address: "127.0.0.1".to_owned(),
            socket: crate::inbound::Socket {
                proxy_protocol: layer == Layer::Protocol && source.core == Core::Xray,
                ..Default::default()
            },
            ..crate::inbound::Listen::default()
        };
        validate(&source, &member.modes, &self.users)?;
        let binding = Binding::local(port, networks)?;
        Ok(Listener {
            source,
            members: vec![member],
            users: self.users.as_ref().clone(),
            binding,
        })
    }
}

pub fn modes(source: &Inbound, connect_udp: bool) -> BTreeSet<Mode> {
    let mut modes = BTreeSet::new();
    match &source.protocol {
        Protocol::Mixed(protocol) => {
            if protocol.http.enabled {
                let udp = source.core == Core::SingBox && connect_udp;
                let versions = if protocol.http.versions.is_empty() {
                    if udp {
                        vec![HttpVersion::Http1, HttpVersion::Http2]
                    } else {
                        vec![HttpVersion::Http1]
                    }
                } else {
                    protocol.http.versions.clone()
                };
                modes.extend(versions.into_iter().map(|version| match version {
                    HttpVersion::Http1 => Mode::Http1 { udp },
                    HttpVersion::Http2 => Mode::Http2,
                    HttpVersion::Http3 => Mode::Http3,
                }));
            }
            if protocol.socks.enabled {
                modes.insert(Mode::Socks);
                if source.core == Core::Mihomo && protocol.udp {
                    modes.insert(Mode::SocksUdp);
                }
            }
        }
        Protocol::Vless(_) => {
            modes.insert(Mode::Vless);
        }
        Protocol::Vmess(_) => {
            modes.insert(Mode::Vmess);
        }
        Protocol::Trojan(_) => {
            modes.insert(Mode::Trojan);
        }
        Protocol::Hysteria2(_) => {
            modes.insert(Mode::Hysteria2);
        }
        Protocol::AnyTls(_) => {
            modes.insert(Mode::AnyTls);
        }
        Protocol::Shadowsocks(value) => {
            if value.tcp {
                modes.insert(Mode::Shadowsocks);
            }
            if value.udp {
                modes.insert(Mode::ShadowsocksUdp);
            }
        }
        Protocol::Forward(value) => {
            if value.tcp {
                modes.insert(Mode::Forward);
            }
            if value.udp {
                modes.insert(Mode::ForwardUdp);
            }
        }
    }
    modes
}

pub struct Listener {
    pub source: Inbound,
    pub members: Vec<Member>,
    pub users: BTreeMap<Uuid, Credential>,
    pub binding: Binding,
}

fn configure(source: &mut Inbound, modes: &BTreeSet<Mode>) {
    match &mut source.protocol {
        Protocol::Mixed(value) => {
            let versions = versions(modes);
            let explicit = !value.http.versions.is_empty();
            if source.core == Core::SingBox
                && value.http.versions.contains(&HttpVersion::Http3)
                && !versions.contains(&HttpVersion::Http3)
            {
                // When HTTP/3 is enabled, sing-box interprets the tuning fields as QUIC options.
                value.http = crate::inbound::Http {
                    transparent: value.http.transparent,
                    ..Default::default()
                };
            }
            value.http.enabled = !versions.is_empty();
            if explicit {
                value.http.versions = versions;
            }
            value.socks.enabled = modes.contains(&Mode::Socks);
            if source.core == Core::Mihomo {
                value.udp = modes.contains(&Mode::SocksUdp);
            }
        }
        Protocol::Shadowsocks(value) => {
            value.tcp = modes.contains(&Mode::Shadowsocks);
            value.udp = modes.contains(&Mode::ShadowsocksUdp);
        }
        Protocol::Forward(value) => {
            value.tcp = modes.contains(&Mode::Forward);
            value.udp = modes.contains(&Mode::ForwardUdp);
        }
        _ => {}
    }
}

fn validate(
    source: &Inbound,
    modes: &BTreeSet<Mode>,
    users: &BTreeMap<Uuid, Credential>,
) -> Result<()> {
    let unix =
        source.listen.address.starts_with('@') || Path::new(&source.listen.address).is_absolute();
    let transport_udp = source.quic();
    if unix && source.core != Core::Xray {
        return Err(message!(
            "The core for inbound {} cannot listen on Unix sockets",
            "入站 {} 的核心没有 Unix socket 监听配置",
            source.name
        )
        .into());
    }
    if unix
        && modes
            .iter()
            .any(|mode| mode.wire(source, Layer::Transport) == Network::Udp)
    {
        return Err(message!(
            "The transport for inbound {} requires a UDP listener",
            "入站 {} 的传输需要 UDP 监听地址",
            source.name
        )
        .into());
    }
    if (unix || transport_udp)
        && source.core == Core::Xray
        && matches!(&source.protocol, Protocol::Mixed(protocol) if protocol.socks.enabled)
    {
        return Err(message!(
            "Xray SOCKS on inbound {} requires TCP; HTTP can use this transport",
            "入站 {} 的 Xray SOCKS 处理器需要 TCP 地址，HTTP 可使用当前传输",
            source.name
        )
        .into());
    }
    for (stream, packet, name) in [
        (Mode::Shadowsocks, Mode::ShadowsocksUdp, "Shadowsocks "),
        (Mode::Forward, Mode::ForwardUdp, ""),
    ] {
        if modes.contains(&packet) && (unix || transport_udp && modes.contains(&stream)) {
            return Err(message!(
                "Inbound {} requires a separate UDP socket for {name}datagrams",
                "入站 {} 的{name}数据报需要独立 UDP 套接字",
                source.name
            )
            .into());
        }
    }
    if users.is_empty() && source.protocol.needs_credentials() {
        return Err(message!(
            "Inbound {} requires a user or inbound credentials",
            "入站 {} 需要用户或入口凭据",
            source.name
        )
        .into());
    }
    if matches!(source.protocol, Protocol::Hysteria2(_)) {
        for credential in users.values() {
            crate::hysteria::password(&credential.password)?;
        }
    }
    Ok(())
}

pub struct Group<'a> {
    pub entries: BTreeSet<usize>,
    pub listeners: Vec<&'a Listener>,
}

pub fn related<'a>(
    listeners: impl Iterator<Item = &'a Listener>,
    progress: &Progress,
) -> Result<Vec<Group<'a>>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for listener in listeners {
        progress.check()?;
        let mut entries: BTreeSet<_> = listener.members.iter().map(|member| member.entry).collect();
        let mut listeners = vec![listener];
        let connected: Vec<_> = groups
            .extract_if(.., |group| !group.entries.is_disjoint(&entries))
            .collect();
        for mut group in connected {
            entries.extend(group.entries);
            listeners.append(&mut group.listeners);
        }
        groups.push(Group { entries, listeners });
    }
    Ok(groups)
}

pub fn build(
    store: &Store,
    graph: &mut Graph<'_>,
    keys: &BTreeMap<Uuid, crate::keys::Keys>,
    progress: &Progress,
) -> Result<Vec<Listener>> {
    let step = progress.activity(tr("Allocating listeners", "分配监听资源"));
    let mut groups: BTreeMap<Option<u16>, Vec<Vec<Member>>> = BTreeMap::new();
    let mut unbound = Vec::new();
    for (index, entry) in graph.entries.iter().enumerate() {
        progress.check()?;
        let mut source = entry.inbound.clone();
        if !source.listen.enabled {
            source.listen.address = "127.0.0.1".to_owned();
            source.listen.socket = Default::default();
        }
        if let Some(fallbacks) = source.protocol.fallbacks_mut() {
            for fallback in fallbacks {
                if !matches!(fallback.target, crate::endpoint::Endpoint::Address(_)) {
                    fallback.network = None;
                    fallback.proxy_protocol = None;
                }
            }
        }
        if let crate::inbound::Security::Reality(reality) = &mut source.security {
            if let Some(keys) = keys
                .get(&source.uuid)
                .and_then(|keys| keys.reality.as_ref())
            {
                if reality.private_key.is_none() {
                    reality.private_key = Some(keys.private_key.clone());
                }
                if reality.short_ids.is_empty() {
                    reality.short_ids = keys.short_ids.clone();
                }
                if reality.signature_seed.is_none() {
                    reality.signature_seed = keys.signature_seed.clone();
                }
            }
            reality.target = reality.address()?;
            reality.server_names = reality.names(reality.tls.server_name.as_deref())?;
            reality
                .short_ids
                .iter_mut()
                .for_each(|value| value.make_ascii_lowercase());
            reality.short_ids.sort();
            reality.short_ids.dedup();
            if !reality.signature {
                reality.signature_seed = None;
            }
        }
        if let Protocol::Vless(value) = &mut source.protocol
            && let Some(encryption) = &mut value.encryption
            && encryption.private_keys.is_empty()
            && let Some(keys) = keys
                .get(&source.uuid)
                .and_then(|keys| keys.encryption.as_ref())
            && keys.matches(encryption.authentication)
        {
            encryption.private_keys = keys.private_keys.clone();
        }
        if let Protocol::Shadowsocks(value) = &mut source.protocol
            && let Some(password) = &value.password
        {
            value.password = Some(value.cipher.password(password)?);
        }
        step.detail(&source.name);
        if source.listen.address == "localhost" {
            source.listen.address = "127.0.0.1".to_owned();
        }
        let socket = &mut source.listen.socket;
        for value in [&mut socket.interface, &mut socket.namespace] {
            if value.as_deref() == Some("") {
                *value = None;
            }
        }
        if socket.ipv6_only == Some(false) {
            socket.ipv6_only = None;
        }
        let unix = source.listen.address.starts_with('@')
            || Path::new(&source.listen.address).is_absolute();
        let mut modes = entry.modes.clone();
        let needed = |network| {
            entry
                .accounts
                .iter()
                .any(|account| account.network == network)
        };
        modes.retain(|mode| match mode {
            Mode::SocksUdp | Mode::ShadowsocksUdp | Mode::ForwardUdp => needed(Network::Udp),
            Mode::Forward => needed(Network::Tcp),
            _ => true,
        });
        let parts =
            if source.core == Core::SingBox && modes.contains(&Mode::Http3) && modes.len() > 1 {
                let mut tcp = modes.clone();
                tcp.remove(&Mode::Http3);
                vec![tcp, BTreeSet::from([Mode::Http3])]
            } else {
                vec![modes]
            };
        let ports: Vec<_> = if unix || !source.listen.enabled {
            vec![None]
        } else {
            source.ports()?.into_iter().map(Some).collect()
        };
        let users = Rc::new(credentials(entry));
        for modes in parts {
            let mut source = source.clone();
            configure(&mut source, &modes);
            if let Protocol::Mixed(protocol) = &mut source.protocol
                && source.core != Core::SingBox
            {
                protocol.udp = entry
                    .accounts
                    .iter()
                    .any(|account| account.network == Network::Udp);
            }
            let wires: BTreeSet<_> = modes
                .iter()
                .map(|mode| mode.wire(&source, Layer::Transport))
                .collect();
            if !wires.contains(&Network::Tcp) {
                let socket = &mut source.listen.socket;
                socket.tcp_fast_open = None;
                socket.tcp_multi_path = None;
                socket.tcp_keep_alive = None;
                socket.tcp_keep_alive_idle = None;
                socket.tcp_keep_alive_interval = None;
                socket.tcp_congestion = None;
                socket.tcp_window = None;
                socket.tcp_max_segment = None;
                socket.tcp_user_timeout = None;
            }
            let binding = Binding::new(&source, ports[0], wires)?;
            if binding.current_namespace()? {
                source.listen.socket.namespace = None;
            }
            if matches!(binding.address, Address::Ip(std::net::IpAddr::V6(_))) {
                source.listen.socket.ipv6_only = None;
            }
            let source = Rc::new(source);
            for port in &ports {
                progress.check()?;
                let mut binding = binding.clone();
                binding.ports = port.iter().copied().collect();
                let member = Member {
                    entry: index,
                    source: Rc::clone(&source),
                    modes: modes.clone(),
                    users: Rc::clone(&users),
                    binding,
                };
                if !source.listen.enabled {
                    unbound.push(Listener {
                        source: source.as_ref().clone(),
                        binding: member.binding.clone(),
                        users: users.as_ref().clone(),
                        members: vec![member],
                    });
                    continue;
                }
                let groups = groups.entry(*port).or_default();
                let mut combined = Vec::new();
                for group in groups.extract_if(.., |group| {
                    group
                        .iter()
                        .any(|other| other.binding.overlaps(&member.binding))
                }) {
                    combined.extend(group);
                }
                combined.push(member);
                groups.push(combined);
            }
        }
    }
    let mut combined: BTreeMap<Vec<(usize, BTreeSet<Mode>)>, Vec<Member>> = BTreeMap::new();
    for mut members in groups.into_values().flatten() {
        progress.check()?;
        members.sort_by(|left, right| (left.entry, &left.modes).cmp(&(right.entry, &right.modes)));
        let key = members
            .iter()
            .map(|member| (member.entry, member.modes.clone()))
            .collect();
        if let Some(existing) = combined.get_mut(&key) {
            for (existing, member) in existing.iter_mut().zip(members) {
                existing.binding.ports.extend(member.binding.ports);
            }
        } else {
            combined.insert(key, members);
        }
    }
    let mut result = Vec::new();
    for members in combined.into_values() {
        result.push(merge(store, graph, members, progress)?);
    }
    step.finish(message!("Listener groups: {}", "{} 组监听", result.len()));
    result.extend(unbound);
    Ok(result)
}

fn merge(
    store: &Store,
    graph: &mut Graph<'_>,
    members: Vec<Member>,
    progress: &Progress,
) -> Result<Listener> {
    progress.check()?;
    let index = members
        .iter()
        .position(|candidate| {
            members
                .iter()
                .all(|member| candidate.binding.contains(&member.binding))
        })
        .ok_or_else(|| {
            conflict(
                &members,
                tr(
                    "The bind address and interface cannot be combined",
                    "监听地址与接口的组合无法合并",
                ),
            )
        })?;
    let mut binding = members[index].binding.clone();
    let mut source = (*members[index].source).clone();
    if let crate::inbound::Security::Reality(reality) = &mut source.security {
        let others = || {
            members
                .iter()
                .filter_map(|member| member.source.security.reality())
        };
        reality.private_key = others().find_map(|other| other.private_key.clone());
        reality.signature_seed = others().find_map(|other| other.signature_seed.clone());
        reality.short_ids = others()
            .find_map(|other| (!other.short_ids.is_empty()).then(|| other.short_ids.clone()))
            .unwrap_or_default();
    }
    let modes: BTreeSet<_> = members
        .iter()
        .flat_map(|member| member.modes.iter())
        .copied()
        .collect();
    binding.networks = members
        .iter()
        .flat_map(|member| member.binding.networks.iter().copied())
        .collect();
    let mut users = BTreeMap::new();
    for member in &members {
        if member.source.core != source.core {
            return Err(conflict(
                &members,
                tr(
                    "The same listener is assigned to different cores",
                    "同一监听资源指定了不同核心",
                ),
            )
            .into());
        }
        if member.users.is_empty() != members[0].users.is_empty() {
            return Err(conflict(&members, tr("Authenticated and anonymous connections cannot share this authentication table", "认证与无凭据连接无法共用原生认证表")).into());
        }
        for (&user, credential) in member.users.iter() {
            if source.protocol.credential() == Some(CredentialKind::Account)
                && users.get(&user).is_some_and(|other| other != credential)
            {
                return Err(conflict(
                    &members,
                    &message!(
                        "Credential {user} has conflicting passwords",
                        "凭据 {user} 对应不同密码"
                    ),
                )
                .into());
            }
            users.insert(user, credential.clone());
        }
        if binding.interface != member.binding.interface {
            return Err(conflict(
                &members,
                tr(
                    "Listeners bind to different interfaces",
                    "监听套接字绑定到不同接口",
                ),
            )
            .into());
        }
        same(
            binding.settings.as_ref(),
            member.binding.settings.as_ref(),
            &[],
            tr("Listener", "监听"),
            &members,
        )?;
        if matches!(source.security, crate::inbound::Security::None)
            != matches!(member.source.security, crate::inbound::Security::None)
        {
            return Err(conflict(
                &members,
                tr(
                    "TLS and plaintext connections use the same listener",
                    "TLS 与明文连接使用了同一监听资源",
                ),
            )
            .into());
        }
        if source.core == Core::Xray {
            same(
                &super::transport::xray(
                    &source.transport,
                    true,
                    store.into(),
                    !matches!(source.security, crate::inbound::Security::None),
                )?,
                &super::transport::xray(
                    &member.source.transport,
                    true,
                    store.into(),
                    !matches!(member.source.security, crate::inbound::Security::None),
                )?,
                &[],
                tr("Transport", "传输"),
                &members,
            )?;
        } else if source.core == Core::SingBox {
            same(
                &super::transport::singbox(
                    &source.transport,
                    true,
                    !matches!(source.security, crate::inbound::Security::None),
                    source.security.reality().is_some(),
                )?
                .unwrap_or(serde_json::json!({})),
                &super::transport::singbox(
                    &member.source.transport,
                    true,
                    !matches!(member.source.security, crate::inbound::Security::None),
                    member.source.security.reality().is_some(),
                )?
                .unwrap_or(serde_json::json!({})),
                &[],
                tr("Transport", "传输"),
                &members,
            )?;
        } else {
            same(
                &super::transport::mihomo_server(&source.transport)?,
                &super::transport::mihomo_server(&member.source.transport)?,
                &[],
                tr("Transport", "传输"),
                &members,
            )?;
        }
        match (&source.security, &member.source.security) {
            (crate::inbound::Security::Tls(current), crate::inbound::Security::Tls(other)) => {
                same(
                    current,
                    other,
                    &["server_name", "challenge", "wildcard"],
                    "TLS",
                    &members,
                )?;
                if source.core != Core::Xray
                    && crate::certificate::subject(&source)?
                        != crate::certificate::subject(&member.source)?
                {
                    return Err(conflict(
                        &members,
                        tr(
                            "This core uses one certificate and private key per listener",
                            "这个核心的监听使用一组证书与私钥",
                        ),
                    )
                    .into());
                }
            }
            (
                crate::inbound::Security::Reality(current),
                crate::inbound::Security::Reality(other),
            ) => {
                let mut other = other.as_ref().clone();
                if other.private_key.is_none() {
                    other.private_key = current.private_key.clone();
                }
                if other.signature_seed.is_none() {
                    other.signature_seed = current.signature_seed.clone();
                }
                if other.short_ids.is_empty() {
                    other.short_ids = current.short_ids.clone();
                }
                same(current.as_ref(), &other, &["tls"], "REALITY", &members)?;
                same(&current.tls, &other.tls, &["server_name"], "TLS", &members)?;
            }
            (crate::inbound::Security::None, crate::inbound::Security::None) => {}
            _ => {
                return Err(conflict(
                    &members,
                    tr(
                        "TLS and REALITY use the same listener",
                        "TLS 与 REALITY 使用了同一监听资源",
                    ),
                )
                .into());
            }
        }
        match (&mut source.protocol, &member.source.protocol) {
            (Protocol::Mixed(current), Protocol::Mixed(other)) => {
                if current.user_level != other.user_level {
                    return Err(conflict(&members, tr("User levels differ", "用户等级不同")).into());
                }
                current.udp |= other.udp;
                if current.http.enabled && other.http.enabled {
                    same(
                        &current.http,
                        &other.http,
                        &["enabled", "versions"],
                        "HTTP",
                        &members,
                    )?;
                    if current.http.versions.is_empty() {
                        current.http.versions.clone_from(&other.http.versions);
                    }
                } else if other.http.enabled {
                    current.http = other.http.clone();
                }
                if current.socks.enabled && other.socks.enabled {
                    same(
                        &current.socks,
                        &other.socks,
                        &["enabled"],
                        "SOCKS",
                        &members,
                    )?;
                } else if other.socks.enabled {
                    current.socks = other.socks.clone();
                }
            }
            (Protocol::Vless(current), Protocol::Vless(other)) => {
                same(current, other, &["encryption"], "VLESS", &members)?;
                match (&mut current.encryption, &other.encryption) {
                    (None, None) => {}
                    (Some(current), Some(other)) => {
                        let mut other = other.clone();
                        current.inherit(&other);
                        other.inherit(current);
                        if current.authentication != other.authentication
                            || super::encryption::server(current)?
                                != super::encryption::server(&other)?
                        {
                            return Err(conflict(
                                &members,
                                tr("VLESS encryption parameters differ", "VLESS 加密参数不同"),
                            )
                            .into());
                        }
                    }
                    _ => {
                        return Err(conflict(
                            &members,
                            tr("VLESS encryption parameters differ", "VLESS 加密参数不同"),
                        )
                        .into());
                    }
                }
            }
            (Protocol::Vmess(current), Protocol::Vmess(other)) => {
                same(current, other, &[], "VMess", &members)?
            }
            (Protocol::Trojan(current), Protocol::Trojan(other)) => {
                same(current, other, &[], "Trojan", &members)?
            }
            (Protocol::Hysteria2(current), Protocol::Hysteria2(other)) => {
                same(current, other, &["client"], "Hysteria 2", &members)?
            }
            (Protocol::AnyTls(current), Protocol::AnyTls(other)) => {
                same(current, other, &[], "AnyTLS", &members)?
            }
            (Protocol::Shadowsocks(current), Protocol::Shadowsocks(other)) => {
                let mut omitted = vec!["tcp", "udp", "password"];
                if source.core == Core::Xray {
                    omitted.push("user_level");
                    if current.cipher.aead(source.core) && other.cipher.aead(source.core) {
                        omitted.push("cipher");
                    }
                }
                same(current, other, &omitted, "Shadowsocks", &members)?;
                if current.password.is_none() {
                    current.password = other.password.clone();
                } else if other.password.is_some() && current.password != other.password {
                    return Err(conflict(
                        &members,
                        tr(
                            "Shared Shadowsocks inbound keys differ",
                            "Shadowsocks 入口共享密钥不同",
                        ),
                    )
                    .into());
                }
                current.tcp |= other.tcp;
                current.udp |= other.udp;
            }
            (Protocol::Forward(current), Protocol::Forward(other)) => {
                same(
                    current,
                    other,
                    &["outbound", "tcp", "udp"],
                    tr("Fixed forwarding", "固定转发"),
                    &members,
                )?;
                current.tcp |= other.tcp;
                current.udp |= other.udp;
            }
            _ => {
                return Err(conflict(
                    &members,
                    tr(
                        "Protocol settings cannot share one listener",
                        "协议参数无法合并为同一监听配置",
                    ),
                )
                .into());
            }
        }
    }
    configure(&mut source, &modes);
    validate(&source, &modes, &users)?;
    let password_identity = source.protocol.credential() == Some(CredentialKind::Password);
    let credentials: BTreeSet<_> = members
        .iter()
        .flat_map(|member| {
            member
                .users
                .iter()
                .map(|(uuid, credential)| (*uuid, credential.clone()))
        })
        .collect();
    let mut addresses: BTreeSet<_> = members
        .iter()
        .map(|member| member.binding.address.clone())
        .collect();
    addresses.extend([Address::V4, Address::V6]);
    let mut interfaces: BTreeSet<_> = members
        .iter()
        .map(|member| member.binding.interface)
        .collect();
    interfaces.insert(None);
    for address in &addresses {
        for &interface in &interfaces {
            if !binding.accepts(address, interface) {
                continue;
            }
            for &mode in &modes {
                let identities: Vec<_> = if users.is_empty() || !mode.verifies(&source) {
                    vec![None]
                } else {
                    credentials.iter().map(Some).collect()
                };
                for identity in identities {
                    progress.check()?;
                    let eligible: Vec<_> = members
                        .iter()
                        .filter(|member| {
                            member.binding.accepts(address, interface)
                                && member.modes.contains(&mode)
                                && identity.is_none_or(|(user, credential)| {
                                    if password_identity {
                                        member
                                            .users
                                            .values()
                                            .any(|value| value.identity() == credential.identity())
                                    } else {
                                        member.users.contains_key(user)
                                    }
                                })
                        })
                        .collect();
                    if eligible.is_empty() {
                        return Err(conflict(
                            &members,
                            tr(
                                "Combining these listeners would grant additional access",
                                "合并后的协议与凭据会产生原配置之外的接入资格",
                            ),
                        )
                        .into());
                    }
                }
            }
        }
    }
    for (position, left) in members.iter().enumerate() {
        for right in &members[position + 1..] {
            if source.protocol.destination().is_some() {
                continue;
            }
            for network in [Network::Tcp, Network::Udp] {
                let mut overlap = left
                    .modes
                    .iter()
                    .filter(|mode| {
                        mode.carries(&source, network)
                            && right.modes.iter().any(|other| {
                                other.carries(&source, network)
                                    && (source.core != Core::Mihomo
                                        || other.family() == mode.family())
                            })
                    })
                    .peekable();
                if overlap.peek().is_none() {
                    continue;
                }
                let verified = overlap.all(|mode| mode.verifies(&source));
                let identities: Vec<_> = if !verified || users.is_empty() {
                    vec![(None, None)]
                } else if password_identity {
                    left.users
                        .iter()
                        .flat_map(|(left_user, credential)| {
                            right
                                .users
                                .iter()
                                .filter(move |(_, other)| other.identity() == credential.identity())
                                .map(move |(right_user, _)| (Some(*left_user), Some(*right_user)))
                        })
                        .collect()
                } else {
                    left.users
                        .keys()
                        .filter(|user| right.users.contains_key(user))
                        .map(|user| (Some(*user), Some(*user)))
                        .collect()
                };
                for (left_identity, right_identity) in identities {
                    if left_identity.is_some()
                        && left.source.system_users() != right.source.system_users()
                    {
                        return Err(conflict(
                            &members,
                            tr(
                                "The same credentials identify different system users",
                                "相同凭据对应不同的系统用户归属",
                            ),
                        )
                        .into());
                    }
                    if !graph.equivalent(
                        left.entry,
                        right.entry,
                        network,
                        left_identity,
                        right_identity,
                    )? {
                        return Err(conflict(
                            &members,
                            &message!(
                                "{} traffic has different routes for the same identity",
                                "{} 流量在相同接入身份下具有不同分流结果",
                                network.name().to_uppercase()
                            ),
                        )
                        .into());
                    }
                }
            }
        }
    }
    if password_identity {
        let mut identities: BTreeMap<_, (Uuid, bool, Credential)> = BTreeMap::new();
        for member in &members {
            for (&uuid, credential) in member.users.iter() {
                let identity = (credential.cipher, credential.password.clone());
                if let Some((_, _, current)) = identities.get(&identity)
                    && current.level.unwrap_or_default() != credential.level.unwrap_or_default()
                {
                    return Err(conflict(
                        &members,
                        tr(
                            "The same credentials have different user levels",
                            "相同认证凭据对应不同的用户等级",
                        ),
                    )
                    .into());
                }
                identities
                    .entry(identity)
                    .and_modify(|(current, system, _)| {
                        if member.source.system_users() {
                            *current = uuid;
                            *system = true;
                        } else if !*system {
                            *current = (*current).min(uuid);
                        }
                    })
                    .or_insert((uuid, member.source.system_users(), credential.clone()));
            }
        }
        users = identities
            .into_values()
            .map(|(uuid, system, credential)| {
                let uuid = if credential.cipher.is_some() {
                    Uuid::new_v5(&uuid, &serde_json::to_vec(&credential.identity())?)
                } else if system {
                    uuid
                } else {
                    Uuid::new_v5(&uuid, credential.password.as_bytes())
                };
                Ok((uuid, credential))
            })
            .collect::<Result<_>>()?;
    }
    Ok(Listener {
        source,
        members,
        users,
        binding,
    })
}

fn credentials(entry: &Entry<'_>) -> BTreeMap<Uuid, Credential> {
    let credential = |password: &str| {
        if let Protocol::Shadowsocks(source) = &entry.inbound.protocol {
            Credential {
                password: source.cipher.credential(password),
                cipher: Some(source.cipher),
                level: source.user_level,
            }
        } else {
            Credential {
                password: password.to_owned(),
                ..Credential::default()
            }
        }
    };
    entry
        .accounts
        .iter()
        .filter_map(|account| entry.inbound.account(account.user))
        .map(|(id, secret)| (id, credential(secret)))
        .collect()
}

fn versions(modes: &BTreeSet<Mode>) -> Vec<HttpVersion> {
    modes
        .iter()
        .filter_map(|mode| match mode {
            Mode::Http1 { .. } => Some(HttpVersion::Http1),
            Mode::Http2 => Some(HttpVersion::Http2),
            Mode::Http3 => Some(HttpVersion::Http3),
            _ => None,
        })
        .collect()
}

fn same<T: Serialize>(
    left: &T,
    right: &T,
    omitted: &[&str],
    name: &str,
    members: &[Member],
) -> Result<()> {
    let left = serde_json::to_value(left)?;
    let right = serde_json::to_value(right)?;
    let fields: BTreeSet<_> = left
        .as_object()
        .unwrap()
        .keys()
        .chain(right.as_object().unwrap().keys())
        .filter(|key| !omitted.contains(&key.as_str()) && left.get(*key) != right.get(*key))
        .map(String::as_str)
        .collect();
    if fields.is_empty() {
        Ok(())
    } else {
        Err(conflict(
            members,
            &message!(
                "Conflicting {name} settings: {}",
                "{name} 参数不同：{}",
                fields.into_iter().collect::<Vec<_>>().join(tr(", ", "、"))
            ),
        )
        .into())
    }
}

fn conflict(members: &[Member], reason: &str) -> String {
    let names: BTreeSet<_> = members
        .iter()
        .map(|member| member.source.name.as_str())
        .collect();
    message!(
        "Listener conflict on inbound {}: {reason}",
        "入站 {} 的监听发生冲突：{reason}",
        names.into_iter().collect::<Vec<_>>().join(tr(", ", "、"))
    )
}
