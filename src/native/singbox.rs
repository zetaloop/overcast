use crate::language::{message, text as tr};
use serde_json::{Map, Value, json};

use crate::{
    Result,
    config::Store,
    connection::{self, AddressStrategy, Connection, FastOpen, Security, SocksVersion},
    inbound::{self, Inbound, Protocol},
};

use super::{certificate_paths, hashes, listener::Credential, options::Options, unsupported};

impl connection::HttpOptions {
    pub(crate) fn has_host(&self) -> bool {
        self.headers.iter().any(|(key, values)| {
            key.eq_ignore_ascii_case("host") && values.first().is_some_and(|v| !v.is_empty())
        })
    }

    pub(crate) fn singbox_version(&self) -> u8 {
        use connection::HttpVersion::*;
        match self.version {
            Auto if self.has_host() || self.path.as_ref().is_some_and(|v| !v.is_empty()) => 1,
            Http1 => 1,
            Auto | Http2 => 2,
            Http3 => 3,
        }
    }
}

impl inbound::Http {
    pub(crate) fn singbox_version(&self, socks: bool) -> u8 {
        if self.versions.contains(&inbound::HttpVersion::Http3) {
            3
        } else if !socks
            && (self.versions.is_empty() || self.versions.contains(&inbound::HttpVersion::Http2))
        {
            2
        } else {
            1
        }
    }
}

impl super::schema::Fields {
    pub(crate) fn http_tuning(&self, version: u8) -> std::collections::BTreeSet<String> {
        let mut fields = Options::fields(|options| http(options, &mut Map::new(), version));
        fields.retain(|key| {
            self.supports(
                "http",
                if key == "keep_alive" {
                    "keep_alive_period"
                } else {
                    key
                },
            )
        });
        fields
    }
}

pub fn outbound(
    source: &Connection,
    input: super::parameters::Input<'_>,
    globals: &mut Map<String, Value>,
) -> Result<Map<String, Value>> {
    if source.multiplex().is_some()
        && !matches!(
            source,
            Connection::Vless(_)
                | Connection::Vmess(_)
                | Connection::Trojan(_)
                | Connection::Shadowsocks(_)
        )
    {
        return unsupported(tr(
            "sing-box HTTP and SOCKS outbounds do not support multiplexing",
            "sing-box HTTP/SOCKS 出站没有流复用配置",
        ));
    }
    let (kind, proxy, network) = match source {
        Connection::Direct(value) => ("direct", None, &value.network),
        Connection::Http(value) => ("http", Some(&value.proxy), &value.network),
        Connection::Socks(value) => ("socks", Some(&value.proxy), &value.network),
        Connection::Vless(value) => ("vless", None, &value.network),
        Connection::Vmess(value) => ("vmess", None, &value.network),
        Connection::Trojan(value) => ("trojan", None, &value.network),
        Connection::Shadowsocks(value) => ("shadowsocks", None, &value.network),
        Connection::Hysteria2(value) => ("hysteria2", None, &value.network),
        Connection::AnyTls(value) => ("anytls", None, &value.network),
        Connection::Warp(_) => {
            return unsupported(tr(
                "sing-box does not support WARP authentication",
                "sing-box 没有 WARP 认证配置",
            ));
        }
        Connection::Forward(_) => unreachable!(),
    };
    let mut output = Map::from_iter([("type".to_owned(), json!(kind))]);
    dialer(network, &mut output)?;
    if let Some(proxy) = proxy {
        output.insert("server".to_owned(), json!(proxy.server));
        output.insert("server_port".to_owned(), json!(proxy.port));
        if let Some(username) = &proxy.username {
            output.insert("username".to_owned(), json!(username));
        }
        if let Some(password) = &proxy.password {
            output.insert("password".to_owned(), json!(password));
        }
    }
    match source {
        Connection::Direct(_) => {}
        Connection::Warp(_) => unreachable!(),
        Connection::Hysteria2(value) => {
            output.extend(super::hysteria::client(value, inbound::Core::SingBox)?);
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port()?));
            output.insert("password".to_owned(), json!(value.password));
            output.insert(
                "tls".to_owned(),
                client_tls(&Security::Tls(value.tls.clone()), input, globals)?,
            );
        }
        Connection::AnyTls(value) => {
            if matches!(value.network.tcp_fast_open, Some(FastOpen::Enabled(true))) {
                return unsupported(tr(
                    "sing-box AnyTLS outbounds cannot use TCP Fast Open",
                    "sing-box AnyTLS 出站与 TCP Fast Open 不兼容",
                ));
            }
            let mut options = Options::new(&value.anytls)?;
            options.take("tcp");
            options.take("udp");
            if value.anytls.reuse == Some(true) {
                options.take("reuse");
            }
            options.copy(&mut output, &["min_idle_session", "client_metadata"]);
            options.durations(
                &mut output,
                &[
                    ("idle_session_check_interval", "idle_session_check_interval"),
                    ("idle_session_timeout", "idle_session_timeout"),
                ],
                None,
            )?;
            options.finish("sing-box AnyTLS")?;
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port));
            output.insert("password".to_owned(), json!(value.password));
            output.insert(
                "tls".to_owned(),
                client_tls(&value.security, input, globals)?,
            );
        }
        Connection::Forward(_) => unreachable!(),
        Connection::Http(value) => {
            let mut options = Options::new(&value.http)?;
            let host = value.http.has_host();
            let path = value
                .http
                .path
                .as_ref()
                .is_some_and(|path| !path.is_empty());
            if host && path {
                return unsupported(tr(
                    "sing-box HTTP cannot set both a path and a Host header",
                    "sing-box HTTP 的路径与 Host 请求头不能同时设置",
                ));
            }
            options.take("version");
            let version = value.http.singbox_version();
            if version >= 2 && (path || host) {
                return unsupported(tr(
                    "sing-box only supports a path or Host header with HTTP/1",
                    "sing-box 只有 HTTP/1 支持路径或 Host 请求头",
                ));
            }
            if (version == 3 || version == 2 && value.http.fixed_version)
                && matches!(value.security, Security::None)
            {
                return unsupported(message!(
                    "sing-box HTTP/{version} requires TLS",
                    "sing-box HTTP/{version} 需要 TLS"
                ));
            }
            if value.http.version != connection::HttpVersion::Auto {
                output.insert("version".to_owned(), json!(version));
            }
            options.rename(
                &mut output,
                &[("fixed_version", "disable_version_fallback")],
            );
            options.copy(&mut output, &["path", "headers"]);
            http(&mut options, &mut output, version)?;
            options.finish("sing-box HTTP")?;
            if !matches!(value.security, Security::None) {
                output.insert(
                    "tls".to_owned(),
                    client_tls(&value.transport.client_tls(&value.security), input, globals)?,
                );
            }
        }
        Connection::Socks(value) => {
            let mut options = Options::new(&value.socks)?;
            options.take("version");
            output.insert(
                "version".to_owned(),
                json!(match value.socks.version {
                    SocksVersion::V4 => "4",
                    SocksVersion::V4a => "4a",
                    SocksVersion::V5 => "5",
                }),
            );
            if let Some(version) = options.take("udp_over_tcp") {
                output.insert(
                    "udp_over_tcp".to_owned(),
                    json!({
                        "enabled": true,
                        "version": version,
                    }),
                );
            }
            options.take("tcp");
            options.take("udp");
            let mut network = Vec::new();
            if value.socks.tcp.unwrap_or(true) {
                network.push("tcp");
            }
            if value.socks.udp.unwrap_or(true) && value.socks.version == SocksVersion::V5 {
                network.push("udp");
            }
            output.insert("network".to_owned(), json!(network));
            options.finish("sing-box SOCKS")?;
        }
        Connection::Vless(value) => {
            let mut options = input.vless(&value.vless, inbound::Core::SingBox)?;
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port));
            output.insert("uuid".to_owned(), json!(value.uuid));
            options.take("flow");
            if value.vless.flow == crate::vless::Flow::Vision {
                output.insert("flow".to_owned(), json!("xtls-rprx-vision"));
            }
            options.take("encryption");
            options.take("tcp");
            options.take("udp");
            let mut networks = Vec::new();
            if value.vless.tcp.unwrap_or(true) {
                networks.push("tcp");
            }
            if value.vless.udp.unwrap_or(true) {
                networks.push("udp");
            }
            output.insert("network".to_owned(), json!(networks));
            options.take("packet_encoding");
            if value.multiplex.as_ref().is_some_and(|mux| !mux.tcp_only) {
                options.take("udp_concurrency");
            } else {
                match value.vless.packet_encoding {
                    crate::connection::PacketEncoding::Default => {}
                    encoding => {
                        output.insert(
                            "packet_encoding".to_owned(),
                            json!(match encoding {
                                crate::connection::PacketEncoding::Packet => "",
                                crate::connection::PacketEncoding::PacketAddr => "packetaddr",
                                _ => "xudp",
                            }),
                        );
                    }
                }
            }
            if let Some(multiplex) = &value.multiplex {
                output.insert(
                    "multiplex".to_owned(),
                    super::multiplex::client(multiplex, inbound::Core::SingBox)?,
                );
            }
            options.finish("sing-box VLESS")?;
            if !matches!(value.security, Security::None) {
                output.insert(
                    "tls".to_owned(),
                    client_tls(&value.transport.client_tls(&value.security), input, globals)?,
                );
            }
            if let Some(transport) = super::transport::singbox(
                &value.transport,
                false,
                !matches!(value.security, Security::None),
                value.security.reality().is_some(),
            )? {
                output.insert("transport".to_owned(), transport);
            }
        }
        Connection::Vmess(value) => {
            let mut options = Options::new(&value.vmess)?;
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port));
            output.insert("uuid".to_owned(), json!(value.uuid));
            options.take("cipher");
            output.insert(
                "security".to_owned(),
                serde_json::to_value(value.vmess.cipher.resolve())?,
            );
            options.copy(
                &mut output,
                &["alter_id", "global_padding", "authenticated_length"],
            );
            if value.vmess.termination_signal == Some(true) {
                options.take("termination_signal");
            }
            options.take("tcp");
            options.take("udp");
            let mut networks = Vec::new();
            if value.vmess.tcp.unwrap_or(true) {
                networks.push("tcp");
            }
            if value.vmess.udp.unwrap_or(true) {
                networks.push("udp");
            }
            output.insert("network".to_owned(), json!(networks));
            options.take("packet_encoding");
            if value.multiplex.as_ref().is_some_and(|mux| !mux.tcp_only) {
                options.take("udp_concurrency");
            } else if value.vmess.packet_encoding != connection::PacketEncoding::Default {
                output.insert(
                    "packet_encoding".to_owned(),
                    json!(match value.vmess.packet_encoding {
                        connection::PacketEncoding::PacketAddr => "packetaddr",
                        connection::PacketEncoding::Xudp => "xudp",
                        _ => "",
                    }),
                );
            }
            options.finish("sing-box VMess")?;
            if let Some(multiplex) = &value.multiplex {
                output.insert(
                    "multiplex".to_owned(),
                    super::multiplex::client(multiplex, inbound::Core::SingBox)?,
                );
            }
            if !matches!(value.security, Security::None) {
                output.insert(
                    "tls".to_owned(),
                    client_tls(&value.transport.client_tls(&value.security), input, globals)?,
                );
            }
            if let Some(transport) = super::transport::singbox(
                &value.transport,
                false,
                !matches!(value.security, Security::None),
                value.security.reality().is_some(),
            )? {
                output.insert("transport".to_owned(), transport);
            }
        }
        Connection::Trojan(value) => {
            let mut options = Options::new(&value.trojan)?;
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port));
            output.insert("password".to_owned(), json!(value.password));
            options.take("tcp");
            options.take("udp");
            let mut networks = Vec::new();
            if value.trojan.tcp.unwrap_or(true) {
                networks.push("tcp");
            }
            if value.trojan.udp.unwrap_or(true) {
                networks.push("udp");
            }
            output.insert("network".to_owned(), json!(networks));
            options.finish("sing-box Trojan")?;
            if let Some(multiplex) = &value.multiplex {
                output.insert(
                    "multiplex".to_owned(),
                    super::multiplex::client(multiplex, inbound::Core::SingBox)?,
                );
            }
            if !matches!(value.security, Security::None) {
                output.insert(
                    "tls".to_owned(),
                    client_tls(&value.transport.client_tls(&value.security), input, globals)?,
                );
            }
            if let Some(transport) = super::transport::singbox(
                &value.transport,
                false,
                !matches!(value.security, Security::None),
                value.security.reality().is_some(),
            )? {
                output.insert("transport".to_owned(), transport);
            }
        }
        Connection::Shadowsocks(value) => {
            let mut options = Options::new(&value.shadowsocks)?;
            output.insert("server".to_owned(), json!(value.server));
            output.insert("server_port".to_owned(), json!(value.port));
            output.insert(
                "method".to_owned(),
                super::shadowsocks::cipher(
                    value.shadowsocks.cipher,
                    inbound::Core::SingBox,
                    false,
                )?,
            );
            if let Some(password) =
                input.material(|| value.shadowsocks.cipher.password(&value.password))?
            {
                output.insert("password".to_owned(), json!(password));
            }
            for name in ["cipher", "tcp", "udp", "plugin", "udp_over_tcp"] {
                options.take(name);
            }
            let mut networks = Vec::new();
            if value.shadowsocks.tcp.unwrap_or(true) {
                networks.push("tcp");
            }
            if value.shadowsocks.udp.unwrap_or(true) {
                networks.push("udp");
            }
            output.insert("network".to_owned(), json!(networks));
            if let Some(version) = value.shadowsocks.udp_over_tcp {
                if version > 2 {
                    return unsupported(tr(
                        "UDP over TCP requires version 1 or 2",
                        "UDP over TCP 使用版本 1 或 2",
                    ));
                }
                if value.multiplex.is_some() {
                    return unsupported(tr(
                        "sing-box Shadowsocks uses separate connections for UoT and S-Mux",
                        "sing-box Shadowsocks 的 UoT 与 S-Mux 分别建立连接",
                    ));
                }
                output.insert(
                    "udp_over_tcp".to_owned(),
                    json!({"enabled": true, "version": if version == 0 { 2 } else { version }}),
                );
            }
            if let Some(multiplex) = &value.multiplex {
                output.insert(
                    "multiplex".to_owned(),
                    super::multiplex::client(multiplex, inbound::Core::SingBox)?,
                );
            }
            if let Some(plugin) = &value.shadowsocks.plugin {
                output.extend(super::shadowsocks::plugin(
                    plugin,
                    inbound::Core::SingBox,
                    &value.server,
                    input.directory,
                    globals,
                )?);
            }
            options.finish("sing-box Shadowsocks")?;
        }
    }
    Ok(output)
}

pub(super) fn socket(source: &inbound::Socket) -> Result<Map<String, Value>> {
    let mut output = Map::new();
    let mut options = Options::new(source)?;
    options.rename(
        &mut output,
        &[
            ("interface", "bind_interface"),
            ("reuse_address", "reuse_addr"),
            ("namespace", "netns"),
        ],
    );
    options.copy(
        &mut output,
        &["routing_mark", "tcp_multi_path", "udp_fragment"],
    );
    options.invert(&mut output, "tcp_keep_alive", "disable_tcp_keep_alive");
    options.durations(
        &mut output,
        &[
            ("tcp_keep_alive_idle", "tcp_keep_alive"),
            ("tcp_keep_alive_interval", "tcp_keep_alive_interval"),
            ("udp_timeout", "udp_timeout"),
        ],
        None,
    )?;
    if let Some(FastOpen::Enabled(value)) = source.tcp_fast_open {
        options.take("tcp_fast_open");
        output.insert("tcp_fast_open".to_owned(), json!(value));
    }
    options.finish(tr("sing-box listener", "sing-box 监听"))?;
    // udp_fragment is a *bool; the other boolean listen options have a false zero value.
    output.retain(|key, value| match key.as_str() {
        "tcp_fast_open" | "tcp_multi_path" | "reuse_addr" | "disable_tcp_keep_alive" => {
            value != false
        }
        "routing_mark" => value != 0,
        "tcp_keep_alive" | "tcp_keep_alive_interval" => {
            source.tcp_keep_alive != Some(false) && value != "0ns"
        }
        "udp_timeout" => value != "0ns",
        _ => true,
    });
    Ok(output)
}

pub fn listeners(
    source: &Inbound,
    users: &[(String, Credential)],
    store: &Store,
    target: Option<(&str, u16)>,
    schema: &super::schema::Fields,
) -> Result<Vec<Map<String, Value>>> {
    let mut output = Map::from_iter([
        ("listen".to_owned(), json!(source.listen.address)),
        (
            "users".to_owned(),
            json!(
                users
                    .iter()
                    .map(|(name, credential)| match &source.protocol {
                        Protocol::Mixed(_) =>
                            json!({"username": name, "password": credential.password}),
                        Protocol::Vless(value) => {
                            let mut user = Map::from_iter([
                                ("name".to_owned(), json!(name)),
                                ("uuid".to_owned(), json!(name)),
                            ]);
                            if value.flow == crate::vless::Flow::Vision {
                                user.insert("flow".to_owned(), json!("xtls-rprx-vision"));
                            }
                            json!(user)
                        }
                        Protocol::Vmess(value) => {
                            let mut user = Map::from_iter([
                                ("name".to_owned(), json!(name)),
                                ("uuid".to_owned(), json!(name)),
                            ]);
                            if let Some(alter_id) = value.alter_id {
                                user.insert("alterId".to_owned(), json!(alter_id));
                            }
                            json!(user)
                        }
                        Protocol::Trojan(_) =>
                            json!({"name": name, "password": credential.password}),
                        Protocol::Shadowsocks(_) =>
                            json!({"name": name, "password": credential.password}),
                        Protocol::Hysteria2(_) =>
                            json!({"name": name, "password": credential.password}),
                        Protocol::AnyTls(_) =>
                            json!({"name": name, "password": credential.password}),
                        Protocol::Forward(_) => unreachable!(),
                    })
                    .collect::<Vec<_>>()
            ),
        ),
    ]);
    output.extend(socket(&source.listen.socket)?);
    if let Protocol::AnyTls(value) = &source.protocol {
        let mut options = Options::new(value)?;
        options.copy(&mut output, &["padding_scheme"]);
        options.finish(tr("sing-box AnyTLS inbound", "sing-box AnyTLS 入站"))?;
        output.insert("type".to_owned(), json!("anytls"));
        if let Some(tls) = server_tls(source, store)? {
            output.insert("tls".to_owned(), tls);
        }
        return Ok(vec![output]);
    }
    if let Protocol::Hysteria2(value) = &source.protocol {
        output.insert("type".to_owned(), json!("hysteria2"));
        output.extend(super::hysteria::server(
            value,
            inbound::Core::SingBox,
            store,
        )?);
        if let Some(tls) = server_tls(source, store)? {
            output.insert("tls".to_owned(), tls);
        }
        return Ok(vec![output]);
    }
    if let Protocol::Vless(value) = &source.protocol {
        source.core.check_encryption(value.encryption.is_some())?;
        if users.is_empty() {
            return unsupported(tr(
                "VLESS requires authenticated users",
                "VLESS 入口需要认证用户",
            ));
        }
        let mut options = Options::new(value)?;
        options.take("encryption");
        options.take("flow");
        options.take("multiplex");
        if let Some(multiplex) = &value.multiplex {
            output.insert(
                "multiplex".to_owned(),
                super::multiplex::server(multiplex, inbound::Core::SingBox)?,
            );
        }
        options.finish(tr("sing-box VLESS inbound", "sing-box VLESS 入站"))?;
        output.insert("type".to_owned(), json!("vless"));
        if let Some(tls) = server_tls(source, store)? {
            output.insert("tls".to_owned(), tls);
        }
        if let Some(transport) = super::transport::singbox(
            &source.transport,
            true,
            !matches!(source.security, inbound::Security::None),
            source.security.reality().is_some(),
        )? {
            output.insert("transport".to_owned(), transport);
        }
        return Ok(vec![output]);
    }
    if let Protocol::Vmess(value) = &source.protocol {
        if users.is_empty() {
            return unsupported(tr(
                "VMess requires authenticated users",
                "VMess 入口需要认证用户",
            ));
        }
        let mut options = Options::new(value)?;
        options.take("alter_id");
        options.take("multiplex");
        options.finish(tr("sing-box VMess inbound", "sing-box VMess 入站"))?;
        output.insert("type".to_owned(), json!("vmess"));
        if let Some(multiplex) = &value.multiplex {
            output.insert(
                "multiplex".to_owned(),
                super::multiplex::server(multiplex, inbound::Core::SingBox)?,
            );
        }
        if let Some(tls) = server_tls(source, store)? {
            output.insert("tls".to_owned(), tls);
        }
        if let Some(transport) = super::transport::singbox(
            &source.transport,
            true,
            !matches!(source.security, inbound::Security::None),
            source.security.reality().is_some(),
        )? {
            output.insert("transport".to_owned(), transport);
        }
        return Ok(vec![output]);
    }
    if let Protocol::Trojan(value) = &source.protocol {
        if users.is_empty() && value.fallbacks.is_empty() {
            return unsupported(tr(
                "Trojan requires authenticated users",
                "Trojan 入口需要认证用户",
            ));
        }
        let mut options = Options::new(value)?;
        options.take("fallbacks");
        options.take("multiplex");
        options.finish(tr("sing-box Trojan inbound", "sing-box Trojan 入站"))?;
        output.insert("type".to_owned(), json!("trojan"));
        if let Some(multiplex) = &value.multiplex {
            output.insert(
                "multiplex".to_owned(),
                super::multiplex::server(multiplex, inbound::Core::SingBox)?,
            );
        }
        if let Some(tls) = server_tls(source, store)? {
            output.insert("tls".to_owned(), tls);
        }
        if let Some(transport) = super::transport::singbox(
            &source.transport,
            true,
            !matches!(source.security, inbound::Security::None),
            source.security.reality().is_some(),
        )? {
            output.insert("transport".to_owned(), transport);
        }
        fallbacks(source, &value.fallbacks, &mut output)?;
        return Ok(vec![output]);
    }
    if let Protocol::Shadowsocks(value) = &source.protocol {
        let mut options = Options::new(value)?;
        for name in ["cipher", "tcp", "udp", "multiplex"] {
            options.take(name);
        }
        output.insert("type".to_owned(), json!("shadowsocks"));
        output.insert(
            "method".to_owned(),
            super::shadowsocks::cipher(value.cipher, inbound::Core::SingBox, true)?,
        );
        let mut networks = Vec::new();
        if value.tcp {
            networks.push("tcp");
        }
        if value.udp {
            networks.push("udp");
        }
        output.insert("network".to_owned(), json!(networks));
        super::shadowsocks::authentication(source, users, &mut options, &mut output)?;
        if let Some(multiplex) = &value.multiplex {
            output.insert(
                "multiplex".to_owned(),
                super::multiplex::server(multiplex, inbound::Core::SingBox)?,
            );
        }
        options.finish(tr(
            "sing-box Shadowsocks inbound",
            "sing-box Shadowsocks 入站",
        ))?;
        return Ok(vec![output]);
    }
    if let Protocol::Forward(value) = &source.protocol {
        output.remove("users");
        if value.user_level.is_some() {
            return unsupported(tr(
                "sing-box fixed forwarding does not support user levels",
                "sing-box 固定转发入口没有用户等级配置",
            ));
        }
        let (server, port) = target.ok_or(tr(
            "Forwarding inbound has no next connection",
            "转发入口缺少后继连接",
        ))?;
        output.insert("type".to_owned(), json!("direct"));
        output.insert("override_address".to_owned(), json!(server));
        output.insert("override_port".to_owned(), json!(port));
        let mut networks = Vec::new();
        if value.tcp {
            networks.push("tcp");
        }
        if value.udp {
            networks.push("udp");
        }
        output.insert("network".to_owned(), json!(networks));
        return Ok(vec![output]);
    }
    let Protocol::Mixed(value) = &source.protocol else {
        unreachable!()
    };
    let mut options = Options::new(value)?;
    options.take("http");
    options.take("socks");
    options.take("udp");
    options.finish("sing-box HTTP/SOCKS")?;
    if value.socks.enabled {
        let mut options = Options::new(&value.socks)?;
        options.take("enabled");
        options.finish(tr("sing-box SOCKS inbound", "sing-box SOCKS 入站"))?;
    }
    if let Some(tls) = server_tls(source, store)? {
        if !value.http.enabled {
            return unsupported(tr(
                "SOCKS over TLS in sing-box requires a mixed inbound with HTTP enabled",
                "sing-box 的 SOCKS TLS 使用 Mixed 入口，需要同时启用 HTTP",
            ));
        }
        output.insert("tls".to_owned(), tls);
    }
    if !value.http.enabled {
        output.insert("type".to_owned(), json!("socks"));
        return Ok(vec![output]);
    }
    let versions: Vec<_> = value
        .http
        .versions
        .iter()
        .map(|version| match version {
            inbound::HttpVersion::Http1 => 1,
            inbound::HttpVersion::Http2 => 2,
            inbound::HttpVersion::Http3 => 3,
        })
        .collect();
    let mut options = Options::new(&value.http)?;
    options.take("enabled");
    options.take("versions");
    if !versions.is_empty() && !schema.supports("http", "version") {
        return unsupported(message!(
            "This sing-box build cannot select HTTP versions on inbound {}",
            "此版本的 sing-box 不支持在入站 {} 选择 HTTP 版本",
            source.name
        ));
    }
    if versions.contains(&3) && matches!(source.security, inbound::Security::None) {
        return unsupported(message!(
            "HTTP/3 on inbound {} requires TLS",
            "入站 {} 的 HTTP/3 需要 TLS",
            source.name
        ));
    }
    if value.socks.enabled {
        if !versions.is_empty() && (!versions.contains(&1) || !versions.contains(&2)) {
            return unsupported(tr(
                "sing-box mixed inbounds enable HTTP/1 and HTTP/2 together",
                "sing-box Mixed 的 HTTP/1 与 HTTP/2 共同启用",
            ));
        }
        output.insert("type".to_owned(), json!("mixed"));
        options.finish(tr("sing-box mixed HTTP", "sing-box Mixed 的 HTTP"))?;
    } else {
        output.insert("type".to_owned(), json!("http"));
        if !versions.is_empty() {
            output.insert("version".to_owned(), json!(versions));
        }
        http(&mut options, &mut output, value.http.singbox_version(false))?;
        options.finish(tr("sing-box HTTP inbound", "sing-box HTTP 入站"))?;
    }
    Ok(vec![output])
}

fn http(options: &mut Options, output: &mut Map<String, Value>, version: u8) -> Result<()> {
    if version == 1 {
        return Ok(());
    }
    if version == 3 {
        options.copy(
            output,
            &["initial_packet_size", "disable_path_mtu_discovery"],
        );
    }
    options.copy(
        output,
        &[
            "stream_receive_window",
            "connection_receive_window",
            "max_concurrent_streams",
        ],
    );
    options.durations(
        output,
        &[
            ("idle_timeout", "idle_timeout"),
            ("keep_alive", "keep_alive_period"),
        ],
        None,
    )
}

pub fn dialer(source: &connection::Network, output: &mut Map<String, Value>) -> Result<()> {
    let mut options = Options::new(source)?;
    dial_options(source, &mut options, output)?;
    options.finish(tr("sing-box connection", "sing-box 连接"))
}

pub(super) fn dial_options(
    source: &connection::Network,
    options: &mut Options,
    output: &mut Map<String, Value>,
) -> Result<()> {
    options.rename(
        output,
        &[
            ("interface", "bind_interface"),
            ("source_ipv4", "inet4_bind_address"),
            ("source_ipv6", "inet6_bind_address"),
            ("reuse_address", "reuse_addr"),
            ("namespace", "netns"),
            ("network_types", "network_type"),
            ("fallback_network_types", "fallback_network_type"),
        ],
    );
    options.copy(
        output,
        &[
            "bind_address_no_port",
            "protect_path",
            "routing_mark",
            "tcp_multi_path",
            "udp_fragment",
            "network_strategy",
        ],
    );
    options.invert(output, "tcp_keep_alive", "disable_tcp_keep_alive");
    options.durations(
        output,
        &[
            ("connect_timeout", "connect_timeout"),
            ("tcp_keep_alive_idle", "tcp_keep_alive"),
            ("tcp_keep_alive_interval", "tcp_keep_alive_interval"),
            ("fallback_delay", "fallback_delay"),
        ],
        None,
    )?;
    if let Some(value) = options.take("tcp_fast_open") {
        if !value.is_boolean() {
            return unsupported(tr(
                "sing-box expects a boolean for TCP Fast Open",
                "sing-box 的 TCP 快速打开使用开关",
            ));
        }
        output.insert("tcp_fast_open".to_owned(), value);
    }
    if options.take("address_strategy").is_some()
        && let Some(strategy) = source.address_strategy
    {
        let value = match strategy {
            AddressStrategy::AsIs => "",
            AddressStrategy::Ipv4Only => "ipv4_only",
            AddressStrategy::Ipv6Only => "ipv6_only",
            AddressStrategy::PreferIpv4 => "prefer_ipv4",
            AddressStrategy::PreferIpv6 => "prefer_ipv6",
            _ => {
                return unsupported(message!(
                    "Unsupported sing-box address strategy: {}",
                    "sing-box 无法表达地址策略：{}",
                    serde_json::to_value(strategy)?
                ));
            }
        };
        output.insert(
            "domain_resolver".to_owned(),
            json!({
                "server": "system",
                "strategy": value,
            }),
        );
    }
    Ok(())
}

fn fallbacks(
    source: &Inbound,
    rules: &[inbound::Fallback],
    output: &mut Map<String, Value>,
) -> Result<()> {
    let mut default = None;
    let mut protocols = Map::new();
    for rule in rules {
        let mut options = Options::new(rule)?;
        options.take("target");
        options.take("alpn");
        if rule.network.as_deref() == Some("tcp") {
            options.take("network");
        }
        if rule.proxy_protocol == Some(0) {
            options.take("proxy_protocol");
        }
        if rule.server_name.as_deref() == Some("") {
            options.take("server_name");
        }
        if rule.path.as_deref() == Some("") {
            options.take("path");
        }
        options.finish(tr("sing-box protocol fallback", "sing-box 协议回落"))?;
        let (host, port) = if let Ok(port) = rule.target.address().parse::<u16>() {
            ("localhost".to_owned(), port)
        } else {
            let address = url::Url::parse(&format!("tcp://{}", rule.target.address()))?;
            if address.path() != "" && address.path() != "/" {
                return unsupported(tr(
                    "sing-box fallback requires a TCP address",
                    "sing-box 回落使用 TCP 地址",
                ));
            }
            (
                crate::link::host(&address)?,
                address
                    .port()
                    .ok_or(tr("Fallback target is missing a port", "回落目标缺少端口"))?,
            )
        };
        if port == 0 {
            return Err(tr("Enter the fallback target port", "请填写回落目标端口").into());
        }
        let target = json!({"server": host, "server_port": port});
        if let Some(alpn) = rule.alpn.as_ref().filter(|value| !value.is_empty()) {
            match &source.security {
                inbound::Security::None => {}
                inbound::Security::Tls(_) => {
                    protocols.insert(alpn.clone(), target);
                }
                inbound::Security::Reality(_) => {
                    return unsupported(tr(
                        "sing-box REALITY does not report a negotiated ALPN",
                        "sing-box REALITY 不提供 ALPN 协商结果",
                    ));
                }
            }
        } else {
            default = Some(target);
        }
    }
    if let Some(default) = &default
        && !protocols.is_empty()
    {
        let mut alpn = source
            .security
            .tls()
            .map(|tls| tls.alpn.clone())
            .unwrap_or_default();
        match &source.transport {
            crate::transport::Transport::Http(_) => {
                if alpn.is_empty() {
                    alpn.push("http/1.1".to_owned());
                }
                alpn.push("h2".to_owned());
            }
            crate::transport::Transport::Grpc(_) => alpn.push("h2".to_owned()),
            crate::transport::Transport::HttpUpgrade(_) if alpn.is_empty() => {
                alpn.push("http/1.1".to_owned())
            }
            crate::transport::Transport::Quic if alpn.is_empty() => alpn.push("h3".to_owned()),
            _ => {}
        }
        for alpn in alpn {
            protocols.entry(alpn).or_insert_with(|| default.clone());
        }
    }
    if let Some(default) = default {
        output.insert("fallback".to_owned(), default);
    }
    if !protocols.is_empty() {
        output.insert("fallback_for_alpn".to_owned(), json!(protocols));
    }
    Ok(())
}

fn client_tls(
    security: &Security,
    input: super::parameters::Input<'_>,
    globals: &mut Map<String, Value>,
) -> Result<Value> {
    let source = match security {
        Security::None => return Ok(json!({})),
        Security::Tls(tls) => tls,
        Security::Reality(reality) => return super::reality::singbox(reality, input),
    };
    let mut options = Options::new(source)?;
    let mut output = Map::from_iter([("enabled".to_owned(), json!(true))]);
    options.copy(
        &mut output,
        &[
            "server_name",
            "engine",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "kernel_tx",
            "kernel_rx",
            "fragment",
            "record_fragment",
            "spoof",
            "spoof_method",
        ],
    );
    options.rename(&mut output, &[("curves", "curve_preferences")]);
    options.invert(&mut output, "send_sni", "disable_sni");
    options.invert(&mut output, "verify_certificate", "insecure");
    options.durations(
        &mut output,
        &[
            ("handshake_timeout", "handshake_timeout"),
            ("fragment_delay", "fragment_fallback_delay"),
        ],
        None,
    )?;
    if let Some(value) = options.take("fingerprint") {
        output.insert(
            "utls".to_owned(),
            json!({"enabled": true, "fingerprint": value}),
        );
    }
    identity(source, input.directory, &mut options, &mut output);
    for (name, destination, values) in [
        (
            "certificate_sha256",
            "certificate_sha256",
            &source.certificate_sha256,
        ),
        (
            "public_key_sha256",
            "certificate_public_key_sha256",
            &source.public_key_sha256,
        ),
    ] {
        if options.take(name).is_some() {
            output.insert(destination.to_owned(), json!(hashes(values)?));
        }
    }
    options.take("system_roots");
    options.take("certificates");
    let certs = &source.certificates;
    let system = source.system_roots.unwrap_or(certs.is_empty());
    if system && certs.is_empty() {
        globals.insert("certificate".into(), Value::Null);
    } else if !system
        && !certs.is_empty()
        && source.certificate_sha256.is_empty()
        && source.public_key_sha256.is_empty()
        && (certs.len() == 1 || certs.iter().all(|cert| cert.inline().is_some()))
    {
        if let [cert] = certs.as_slice() {
            output.insert(
                cert.field("certificate", "certificate_path").into(),
                cert.native(input.directory),
            );
        } else {
            certificates(
                &mut output,
                certs,
                "certificate",
                "certificate_path",
                input.directory,
            );
        }
    } else {
        let mut trust = Map::from_iter([(
            "store".into(),
            json!(if system { "system" } else { "none" }),
        )]);
        certificates(
            &mut trust,
            certs,
            "certificate",
            "certificate_path",
            input.directory,
        );
        globals.insert("certificate".to_owned(), json!(trust));
    }
    options.take("ech");
    if let Some(value) = &source.ech {
        let mut ech = Map::from_iter([("enabled".to_owned(), json!(true))]);
        if let Some(material) = &value.config {
            match material {
                crate::security::Material::Inline(text) => {
                    ech.insert(
                        "config".into(),
                        json!(crate::ech::pem(text, "ECH CONFIGS")?),
                    );
                }
                crate::security::Material::File(file) => {
                    ech.insert("config_path".into(), json!(input.directory.join(file)));
                }
            }
        }
        if let Some(value) = &value.query_name {
            ech.insert("query_server_name".to_owned(), json!(value));
        }
        output.insert("ech".to_owned(), json!(ech));
    }
    options.finish("sing-box TLS")?;
    Ok(json!(output))
}

pub(super) fn identity(
    source: &connection::Tls,
    directory: &std::path::Path,
    options: &mut Options,
    output: &mut Map<String, Value>,
) {
    for (name, file, value) in [
        (
            "client_certificate",
            "client_certificate_path",
            &source.client_certificate,
        ),
        ("client_key", "client_key_path", &source.client_key),
    ] {
        options.take(name);
        if let Some(value) = value {
            output.insert(value.field(name, file).into(), value.native(directory));
        }
    }
}

fn certificates(
    output: &mut Map<String, Value>,
    values: &[crate::security::Material],
    inline: &'static str,
    file: &'static str,
    directory: &std::path::Path,
) {
    for v in values {
        output
            .entry(v.field(inline, file))
            .or_insert(json!([]))
            .as_array_mut()
            .unwrap()
            .push(v.native(directory));
    }
}

fn server_tls(source: &Inbound, store: &Store) -> Result<Option<Value>> {
    let tls = match &source.security {
        inbound::Security::None => return Ok(None),
        inbound::Security::Tls(tls) => tls,
        inbound::Security::Reality(reality) => {
            if let Protocol::Mixed(protocol) = &source.protocol
                && protocol
                    .http
                    .versions
                    .contains(&inbound::HttpVersion::Http3)
            {
                return unsupported(tr(
                    "REALITY uses TCP and cannot provide an HTTP/3 listener",
                    "REALITY 握手使用 TCP，无法提供 HTTP/3 监听",
                ));
            }
            return super::reality::server(source, reality).map(Some);
        }
    };
    let mut options = Options::server_tls(tls)?;
    let (certificate, key) = certificate_paths(store, source)?;
    let mut output = Map::from_iter([
        ("enabled".to_owned(), json!(true)),
        ("certificate_path".to_owned(), json!(certificate)),
        ("key_path".to_owned(), json!(key)),
    ]);
    options.copy(
        &mut output,
        &[
            "server_name",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "kernel_tx",
            "kernel_rx",
        ],
    );
    options.rename(
        &mut output,
        &[
            ("curves", "curve_preferences"),
            ("client_auth", "client_authentication"),
        ],
    );
    options.durations(
        &mut output,
        &[("handshake_timeout", "handshake_timeout")],
        None,
    )?;
    options.take("client_certificates");
    if source.core.inline_trust(true, &tls.client_certificates) {
        return unsupported(tr(
            "sing-box inbound trust certificates must be all inline or all file paths",
            "sing-box 入站的客户端信任证书需同为正文或同为文件路径",
        ));
    }
    certificates(
        &mut output,
        &tls.client_certificates,
        "client_certificate",
        "client_certificate_path",
        &store.directory,
    );
    for (name, destination, values) in [
        (
            "client_certificate_sha256",
            "client_certificate_sha256",
            &tls.client_certificate_sha256,
        ),
        (
            "client_public_key_sha256",
            "client_certificate_public_key_sha256",
            &tls.client_public_key_sha256,
        ),
    ] {
        if options.take(name).is_some() {
            output.insert(destination.to_owned(), json!(hashes(values)?));
        }
    }
    options.take("ech");
    if let Some(value) = &tls.ech {
        let mut ech = Map::from_iter([("enabled".to_owned(), json!(true))]);
        ech.insert(
            value.key.field("key", "key_path").into(),
            crate::ech::server_key(value, &store.directory)?,
        );
        output.insert("ech".to_owned(), json!(ech));
    }
    options.finish(tr("sing-box server TLS", "sing-box 服务端 TLS"))?;
    Ok(Some(json!(output)))
}
