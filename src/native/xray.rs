use crate::language::text as tr;
use std::borrow::Cow;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::{
    Result,
    config::Store,
    connection::{self, AddressStrategy, Connection, SocksVersion},
    inbound::{self, Inbound, Protocol},
};

use super::{
    certificate_paths, hex_hashes, listener::Credential, options::Options, single_headers,
    transport, unsupported,
};

pub fn outbound(
    source: &Connection,
    input: super::parameters::Input<'_>,
) -> Result<Map<String, Value>> {
    let (kind, proxy, network) = match source {
        Connection::Direct(value) => ("freedom", None, &value.network),
        Connection::Http(value) => ("http", Some(&value.proxy), &value.network),
        Connection::Socks(value) => ("socks", Some(&value.proxy), &value.network),
        Connection::Vless(value) => ("vless", None, &value.network),
        Connection::Vmess(value) => ("vmess", None, &value.network),
        Connection::Trojan(value) => ("trojan", None, &value.network),
        Connection::Shadowsocks(value) => ("shadowsocks", None, &value.network),
        Connection::Hysteria2(value) => ("hysteria", None, &value.network),
        Connection::AnyTls(_) => {
            return unsupported(tr(
                "Xray does not support AnyTLS outbounds",
                "Xray 没有 AnyTLS 出站",
            ));
        }
        Connection::Warp(value) => ("masque", None, &value.network),
        Connection::Forward(value) => ("freedom", None, &value.network),
    };
    let mut output = Map::from_iter([("protocol".to_owned(), json!(kind))]);
    if let Some(multiplex) = source.multiplex() {
        output.insert(
            "mux".to_owned(),
            super::multiplex::client(multiplex, inbound::Core::Xray)?,
        );
    }
    let mut settings = Map::new();
    let mut stream = Map::new();
    let mut options = Options::new(network)?;
    if let Some(value) = source_address(&mut options)? {
        output.insert("sendThrough".to_owned(), value);
    }
    let sockopt = dialer(network, &mut options)?;
    options.finish(tr("Xray connection", "Xray 连接"))?;
    if !sockopt.is_empty() {
        stream.insert("sockopt".to_owned(), json!(sockopt));
    }
    if let Some(proxy) = proxy {
        settings.insert("address".to_owned(), json!(proxy.server));
        settings.insert("port".to_owned(), json!(proxy.port));
        if let Some(value) = &proxy.username {
            settings.insert("user".to_owned(), json!(value));
        }
        if let Some(value) = &proxy.password {
            settings.insert("pass".to_owned(), json!(value));
        }
    }
    let tls = match source {
        Connection::AnyTls(_) => unreachable!(),
        Connection::Warp(value) => {
            settings.insert("address".to_owned(), json!(value.server()));
            settings.insert("port".to_owned(), json!(value.port));
            if !value.warp.remote_dns.is_empty() {
                settings.insert("remoteDNS".to_owned(), json!(value.warp.remote_dns));
            }
            stream.extend(super::warp::xray(value, input)?);
            None
        }
        Connection::Hysteria2(value) => {
            settings.insert("version".to_owned(), json!(2));
            settings.insert("address".to_owned(), json!(value.server));
            settings.insert("port".to_owned(), json!(value.port()?));
            stream.extend(super::hysteria::client(value, inbound::Core::Xray)?);
            Some(Cow::Owned(connection::Security::Tls(value.tls.clone())))
        }
        Connection::Direct(_) => {
            settings.insert("finalRules".to_owned(), json!([{"action": "allow"}]));
            None
        }
        Connection::Forward(value) => {
            settings.insert(
                "redirect".to_owned(),
                json!(connection::address(&value.server, value.port)),
            );
            settings.insert("finalRules".to_owned(), json!([{"action": "allow"}]));
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Http(value) => {
            let mut options = Options::new(&value.http)?;
            if matches!(
                value.http.version,
                connection::HttpVersion::Auto | connection::HttpVersion::Http1
            ) {
                options.take("version");
                options.take("fixed_version");
            }
            options.rename(
                &mut settings,
                &[("user_level", "level"), ("user_label", "email")],
            );
            if options.take("headers").is_some() {
                settings.insert(
                    "headers".to_owned(),
                    json!(single_headers(&value.http.headers)?),
                );
            }
            options.finish("Xray HTTP")?;
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Socks(value) => {
            let mut options = Options::new(&value.socks)?;
            if value.socks.version != SocksVersion::V5 {
                return unsupported(tr(
                    "Xray SOCKS outbounds require SOCKS5",
                    "Xray SOCKS 出站使用 SOCKS5",
                ));
            }
            options.rename(
                &mut settings,
                &[("user_level", "level"), ("user_label", "email")],
            );
            options.take("tcp");
            options.take("udp");
            if source.multiplex().is_some_and(|mux| !mux.tcp_only) {
                options.take("udp_over_tcp");
            }
            options.finish("Xray SOCKS")?;
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Vless(value) => {
            if value.multiplex.is_some() && value.vless.flow == crate::vless::Flow::Vision {
                return unsupported(tr(
                    "Vision is incompatible with Mux.Cool TCP multiplexing",
                    "Vision 与 Mux.Cool TCP 流复用无法同时使用",
                ));
            }
            let mut options = input.vless(&value.vless, inbound::Core::Xray)?;
            settings.insert("address".to_owned(), json!(value.server));
            settings.insert("port".to_owned(), json!(value.port));
            settings.insert("id".to_owned(), json!(value.uuid));
            settings.insert(
                "encryption".to_owned(),
                json!(value.vless.encryption.as_deref().unwrap_or("none")),
            );
            options.take("encryption");
            options.take("flow");
            if value.vless.flow == crate::vless::Flow::Vision {
                settings.insert("flow".to_owned(), json!("xtls-rprx-vision-udp443"));
            }
            options.rename(
                &mut settings,
                &[
                    ("user_level", "level"),
                    ("user_label", "email"),
                    ("preconnect", "testpre"),
                    ("padding", "testseed"),
                ],
            );
            options.take("tcp");
            options.take("udp");
            options.take("packet_encoding");
            options.take("udp_concurrency");
            if value.multiplex.as_ref().is_none_or(|mux| mux.tcp_only) {
                if value.vless.packet_encoding == connection::PacketEncoding::Packet
                    && value.vless.flow == crate::vless::Flow::Vision
                {
                    return unsupported(tr(
                        "Native VLESS packets are incompatible with Vision",
                        "原生 VLESS 数据包与 Vision 无法同时使用",
                    ));
                }
                packets(
                    &mut output,
                    value.vless.packet_encoding,
                    value.vless.udp_concurrency,
                )?;
            }
            options.finish("Xray VLESS")?;
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Vmess(value) => {
            let mut options = Options::new(&value.vmess)?;
            settings.insert("address".to_owned(), json!(value.server));
            settings.insert("port".to_owned(), json!(value.port));
            settings.insert("id".to_owned(), json!(value.uuid));
            if !matches!(
                value.vmess.cipher,
                crate::vmess::Cipher::Auto
                    | crate::vmess::Cipher::Aes128Gcm
                    | crate::vmess::Cipher::Chacha20Poly1305
            ) {
                return unsupported(tr(
                    "Xray VMess requires AES-128-GCM or ChaCha20-Poly1305",
                    "Xray VMess 使用 AES-128-GCM 或 ChaCha20-Poly1305",
                ));
            }
            options.take("cipher");
            settings.insert(
                "security".to_owned(),
                serde_json::to_value(value.vmess.cipher.resolve())?,
            );
            if value.vmess.alter_id == Some(0) {
                options.take("alter_id");
            }
            if value.vmess.global_padding == Some(true) {
                options.take("global_padding");
            }
            options.take("authenticated_length");
            options.take("termination_signal");
            let mut experiments = String::new();
            if value.vmess.authenticated_length == Some(true) {
                experiments.push_str("AuthenticatedLength");
            }
            if value.vmess.termination_signal == Some(false) {
                experiments.push_str("NoTerminationSignal");
            }
            if !experiments.is_empty() {
                settings.insert("experiments".to_owned(), json!(experiments));
            }
            options.rename(
                &mut settings,
                &[("user_level", "level"), ("user_label", "email")],
            );
            options.take("tcp");
            options.take("udp");
            options.take("packet_encoding");
            options.take("udp_concurrency");
            if value.multiplex.as_ref().is_none_or(|mux| mux.tcp_only) {
                packets(
                    &mut output,
                    value.vmess.packet_encoding,
                    value.vmess.udp_concurrency,
                )?;
            }
            options.finish("Xray VMess")?;
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Trojan(value) => {
            let mut options = Options::new(&value.trojan)?;
            settings.insert("address".to_owned(), json!(value.server));
            settings.insert("port".to_owned(), json!(value.port));
            settings.insert("password".to_owned(), json!(value.password));
            options.rename(
                &mut settings,
                &[("user_level", "level"), ("user_label", "email")],
            );
            options.take("tcp");
            options.take("udp");
            options.finish("Xray Trojan")?;
            Some(Cow::Borrowed(&value.security))
        }
        Connection::Shadowsocks(value) => {
            let mut options = Options::new(&value.shadowsocks)?;
            settings.insert("address".to_owned(), json!(value.server));
            settings.insert("port".to_owned(), json!(value.port));
            settings.insert(
                "method".to_owned(),
                super::shadowsocks::cipher(value.shadowsocks.cipher, inbound::Core::Xray, false)?,
            );
            if let Some(password) =
                input.material(|| value.shadowsocks.cipher.password(&value.password))?
            {
                settings.insert("password".to_owned(), json!(password));
            }
            options.take("cipher");
            options.take("tcp");
            options.take("udp");
            if value.shadowsocks.cipher.key_size().is_none() {
                options.rename(
                    &mut settings,
                    &[("user_level", "level"), ("user_label", "email")],
                );
            }
            options.finish("Xray Shadowsocks")?;
            Some(Cow::Borrowed(&value.security))
        }
    };
    if let Some(tls) = &tls {
        let tls = source
            .transport()
            .map_or(Cow::Borrowed(tls.as_ref()), |transport| {
                transport.client_tls(tls)
            });
        if tls.reality().is_some() {
            reality_transport(source.transport().unwrap())?;
        }
        stream.extend(security(&tls, input)?);
    }
    if let Some(transport) = source.transport() {
        stream.extend(transport::xray(
            transport,
            false,
            input,
            tls.as_deref()
                .is_some_and(|tls| !matches!(tls, connection::Security::None)),
        )?);
    }
    output.insert("settings".to_owned(), json!(settings));
    if !stream.is_empty() {
        output.insert("streamSettings".to_owned(), json!(stream));
    }
    Ok(output)
}

fn packets(
    output: &mut Map<String, Value>,
    encoding: connection::PacketEncoding,
    concurrency: Option<u16>,
) -> Result<()> {
    use connection::PacketEncoding;
    if let Some(concurrency) = concurrency {
        i16::try_from(concurrency).map_err(|_| {
            tr(
                "Xray UDP concurrency exceeds the supported range",
                "Xray UDP 并发流数超过支持范围",
            )
        })?;
        if concurrency == 0 && encoding == PacketEncoding::Xudp {
            return Err(tr(
                "XUDP concurrency must be positive",
                "XUDP 并发流数需要大于零",
            )
            .into());
        }
    }
    match encoding {
        PacketEncoding::PacketAddr => {
            return unsupported(tr(
                "Xray does not support PacketAddr encoding",
                "Xray 没有 PacketAddr 编码配置",
            ));
        }
        PacketEncoding::Packet if concurrency.is_some() => {
            return unsupported(tr(
                "Native packets do not use XUDP concurrency",
                "原生数据包不使用 XUDP 并发配置",
            ));
        }
        _ => {}
    }
    if encoding == PacketEncoding::Xudp || concurrency.is_some() {
        let mux = output.entry("mux").or_insert_with(
            || json!({"enabled": true, "concurrency": -1, "xudpProxyUDP443": "allow"}),
        );
        if mux["xudpConcurrency"] == -1 {
            return unsupported(tr(
                "TCP-only multiplexing is incompatible with XUDP concurrency",
                "仅 TCP 流复用与 XUDP 并发配置无法同时使用",
            ));
        }
        mux["xudpConcurrency"] = json!(concurrency.unwrap_or(8));
    }
    Ok(())
}

pub fn listeners(
    source: &Inbound,
    users: &[(String, Credential)],
    store: &Store,
    target: Option<(&str, u16)>,
) -> Result<Vec<Map<String, Value>>> {
    if source.quic() && source.listen.socket.proxy_protocol {
        return unsupported(tr(
            "UDP listeners do not support PROXY protocol",
            "UDP 传输监听没有 PROXY protocol 支持",
        ));
    }
    let mut output = Map::from_iter([
        ("listen".to_owned(), json!(source.listen.address)),
        ("port".to_owned(), json!(source.listen.ports)),
    ]);
    let mut settings = Map::new();
    let mut stream = Map::new();
    if matches!(source.protocol, Protocol::Mixed(_)) && !users.is_empty() {
        settings.insert(
            "accounts".to_owned(),
            json!(
                users
                    .iter()
                    .map(|(name, credential)| {
                        json!({"user": name, "pass": credential.password})
                    })
                    .collect::<Vec<_>>()
            ),
        );
    }
    match &source.protocol {
        Protocol::Mixed(value) => {
            let mut options = Options::new(value)?;
            options.take("http");
            options.take("socks");
            options.take("udp");
            options.rename(&mut settings, &[("user_level", "userLevel")]);
            options.finish("Xray HTTP/SOCKS")?;
            if !value.http.enabled && value.socks.enabled {
                return unsupported(tr(
                    "Xray SOCKS inbounds also accept HTTP requests",
                    "Xray 的 SOCKS 入口同时接收 HTTP 请求",
                ));
            }
            let mut options = Options::new(&value.http)?;
            options.take("enabled");
            if value
                .http
                .versions
                .iter()
                .all(|version| *version == inbound::HttpVersion::Http1)
            {
                options.take("versions");
            }
            if value.socks.enabled {
                options.finish(tr(
                    "Xray HTTP/SOCKS HTTP settings",
                    "Xray HTTP/SOCKS 的 HTTP",
                ))?;
                output.insert("protocol".to_owned(), json!("socks"));
                settings.insert(
                    "auth".to_owned(),
                    json!(if users.is_empty() {
                        "noauth"
                    } else {
                        "password"
                    }),
                );
                settings.insert("udp".to_owned(), json!(value.udp));
                let mut options = Options::new(&value.socks)?;
                options.take("enabled");
                options.rename(&mut settings, &[("udp_address", "ip")]);
                options.finish(tr("Xray SOCKS inbound", "Xray SOCKS 入站"))?;
            } else {
                output.insert("protocol".to_owned(), json!("http"));
                options.rename(&mut settings, &[("transparent", "allowTransparent")]);
                options.finish(tr("Xray HTTP inbound", "Xray HTTP 入站"))?;
            }
        }
        Protocol::Vless(value) => {
            if users.is_empty() && value.fallbacks.is_empty() {
                return unsupported(tr(
                    "VLESS requires authenticated users",
                    "VLESS 入口需要认证用户",
                ));
            }
            output.insert("protocol".to_owned(), json!("vless"));
            let mut options = Options::new(value)?;
            options.take("flow");
            options.take("encryption");
            options.take("user_level");
            options.take("multiplex");
            if let Some(multiplex) = &value.multiplex {
                super::multiplex::server(multiplex, inbound::Core::Xray)?;
            }
            settings.insert(
                "decryption".to_owned(),
                json!(
                    value
                        .encryption
                        .as_ref()
                        .map(super::encryption::server)
                        .transpose()?
                        .unwrap_or_else(|| "none".to_owned())
                ),
            );
            settings.insert(
                "clients".to_owned(),
                json!(
                    users
                        .iter()
                        .map(|(name, _)| {
                            let mut user = Map::from_iter([
                                ("id".to_owned(), json!(name)),
                                ("email".to_owned(), json!(name)),
                            ]);
                            if value.flow == crate::vless::Flow::Vision {
                                user.insert("flow".to_owned(), json!("xtls-rprx-vision"));
                            }
                            if let Some(level) = value.user_level {
                                user.insert("level".to_owned(), json!(level));
                            }
                            user
                        })
                        .collect::<Vec<_>>()
                ),
            );
            options.rename(&mut settings, &[("padding", "testseed")]);
            options.take("fallbacks");
            if !value.fallbacks.is_empty() {
                if value.encryption.is_some() {
                    return unsupported(tr(
                        "VLESS Encryption is incompatible with protocol fallbacks",
                        "VLESS Encryption 与协议回落无法同时使用",
                    ));
                }
                settings.insert("fallbacks".to_owned(), fallbacks(&value.fallbacks)?);
            }
            options.finish(tr("Xray VLESS inbound", "Xray VLESS 入站"))?;
        }
        Protocol::Vmess(value) => {
            if users.is_empty() {
                return unsupported(tr(
                    "VMess requires authenticated users",
                    "VMess 入口需要认证用户",
                ));
            }
            output.insert("protocol".to_owned(), json!("vmess"));
            let mut options = Options::new(value)?;
            options.take("user_level");
            options.take("multiplex");
            if let Some(multiplex) = &value.multiplex {
                super::multiplex::server(multiplex, inbound::Core::Xray)?;
            }
            if value.alter_id == Some(0) {
                options.take("alter_id");
            }
            if let Some(level) = options.take("default_user_level") {
                settings.insert("default".to_owned(), json!({"level": level}));
            }
            settings.insert(
                "clients".to_owned(),
                json!(
                    users
                        .iter()
                        .map(|(name, _)| {
                            let mut user = Map::from_iter([
                                ("id".to_owned(), json!(name)),
                                ("email".to_owned(), json!(name)),
                            ]);
                            if let Some(level) = value.user_level {
                                user.insert("level".to_owned(), json!(level));
                            }
                            user
                        })
                        .collect::<Vec<_>>()
                ),
            );
            options.finish(tr("Xray VMess inbound", "Xray VMess 入站"))?;
        }
        Protocol::Trojan(value) => {
            if users.is_empty() && value.fallbacks.is_empty() {
                return unsupported(tr(
                    "Trojan requires authenticated users",
                    "Trojan 入口需要认证用户",
                ));
            }
            output.insert("protocol".to_owned(), json!("trojan"));
            let mut options = Options::new(value)?;
            options.take("user_level");
            options.take("fallbacks");
            options.take("multiplex");
            if let Some(multiplex) = &value.multiplex {
                super::multiplex::server(multiplex, inbound::Core::Xray)?;
            }
            settings.insert(
                "clients".to_owned(),
                json!(
                    users
                        .iter()
                        .map(|(name, credential)| {
                            let mut user = Map::from_iter([
                                ("email".to_owned(), json!(name)),
                                ("password".to_owned(), json!(credential.password)),
                            ]);
                            if let Some(level) = value.user_level {
                                user.insert("level".to_owned(), json!(level));
                            }
                            user
                        })
                        .collect::<Vec<_>>()
                ),
            );
            if !value.fallbacks.is_empty() {
                settings.insert("fallbacks".to_owned(), fallbacks(&value.fallbacks)?);
            }
            options.finish(tr("Xray Trojan inbound", "Xray Trojan 入站"))?;
        }
        Protocol::Shadowsocks(value) => {
            let method = super::shadowsocks::cipher(value.cipher, inbound::Core::Xray, true)?;
            let multi = super::shadowsocks::multi(source, users.len());
            if users.is_empty() || !multi && users.len() > 1 {
                return unsupported(tr(
                    "This Shadowsocks cipher requires a single inbound key",
                    "当前 Shadowsocks 算法的入站需要单个认证密钥",
                ));
            }
            output.insert("protocol".to_owned(), json!("shadowsocks"));
            let mut options = Options::new(value)?;
            for name in ["cipher", "tcp", "udp", "multiplex", "user_level"] {
                options.take(name);
            }
            settings.insert("method".to_owned(), method);
            let mut networks = Vec::new();
            if value.tcp {
                networks.push("tcp");
            }
            if value.udp {
                networks.push("udp");
            }
            settings.insert("network".to_owned(), json!(networks.join(",")));
            if let Some(multiplex) = &value.multiplex {
                super::multiplex::server(multiplex, inbound::Core::Xray)?;
            }
            if multi {
                if value.cipher.key_size().is_some() {
                    options.take("password");
                    settings.insert(
                        "password".to_owned(),
                        json!(value.password.as_ref().ok_or(tr(
                            "Missing shared Shadowsocks inbound key",
                            "缺少 Shadowsocks 入口共享密钥"
                        ))?),
                    );
                }
                settings.insert(
                    "clients".to_owned(),
                    json!(
                        users
                            .iter()
                            .map(|(name, credential)| {
                                let mut user = Map::from_iter([
                                    ("email".to_owned(), json!(name)),
                                    ("password".to_owned(), json!(credential.password)),
                                ]);
                                if value.cipher.key_size().is_none() {
                                    user.insert(
                                        "method".to_owned(),
                                        super::shadowsocks::cipher(
                                            credential.cipher.expect("Shadowsocks cipher missing"),
                                            inbound::Core::Xray,
                                            true,
                                        )?,
                                    );
                                }
                                if let Some(level) = credential.level {
                                    user.insert("level".to_owned(), json!(level));
                                }
                                Ok(user)
                            })
                            .collect::<Result<Vec<_>>>()?
                    ),
                );
            } else {
                settings.insert("email".to_owned(), json!(users[0].0));
                settings.insert("password".to_owned(), json!(users[0].1.password));
                if let Some(level) = users[0].1.level {
                    settings.insert("level".to_owned(), json!(level));
                }
            }
            options.finish(tr("Xray Shadowsocks inbound", "Xray Shadowsocks 入站"))?;
        }
        Protocol::AnyTls(_) => unreachable!("validated inbound core"),
        Protocol::Hysteria2(value) => {
            output.insert("protocol".to_owned(), json!("hysteria"));
            settings.insert("version".to_owned(), json!(2));
            settings.insert(
                "users".to_owned(),
                json!(
                    users
                        .iter()
                        .map(|(name, credential)| {
                            let mut user = Map::from_iter([
                                ("email".to_owned(), json!(name)),
                                ("auth".to_owned(), json!(credential.password)),
                            ]);
                            if let Some(level) = value.user_level {
                                user.insert("level".to_owned(), json!(level));
                            }
                            user
                        })
                        .collect::<Vec<_>>()
                ),
            );
            stream.extend(super::hysteria::server(value, inbound::Core::Xray, store)?);
        }
        Protocol::Forward(value) => {
            let (server, port) = target.ok_or(tr(
                "Forwarding inbound has no next connection",
                "转发入口缺少后继连接",
            ))?;
            output.insert("protocol".to_owned(), json!("tunnel"));
            settings.insert("address".to_owned(), json!(server));
            settings.insert("port".to_owned(), json!(port));
            let mut networks = Vec::new();
            if value.tcp {
                networks.push("tcp");
            }
            if value.udp {
                networks.push("udp");
            }
            settings.insert("network".to_owned(), json!(networks.join(",")));
            if let Some(level) = value.user_level {
                settings.insert("userLevel".to_owned(), json!(level));
            }
        }
    }
    let mut options = Options::new(&source.listen.socket)?;
    if matches!(source.protocol, Protocol::Hysteria2(_)) {
        options.durations(
            stream
                .get_mut("hysteriaSettings")
                .unwrap()
                .as_object_mut()
                .unwrap(),
            &[("udp_timeout", "udpIdleTimeout")],
            Some(Duration::from_secs(1)),
        )?;
    }
    options.take("interface");
    let mut sockopt = socket(&mut options)?;
    let mut custom = Vec::new();
    if source.listen.socket.tcp_keep_alive == Some(true)
        && !["tcpKeepAliveIdle", "tcpKeepAliveInterval"]
            .iter()
            .any(|name| {
                sockopt
                    .get(*name)
                    .and_then(Value::as_u64)
                    .is_some_and(|value| value > 0)
            })
    {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        ))]
        {
            #[cfg(unix)]
            use nix::libc::{SO_KEEPALIVE, SOL_SOCKET};
            #[cfg(windows)]
            use windows_sys::Win32::Networking::WinSock::{SO_KEEPALIVE, SOL_SOCKET};
            custom.push(json!({
                "network": "tcp", "level": SOL_SOCKET.to_string(),
                "opt": SO_KEEPALIVE.to_string(), "type": "int", "value": "1",
            }));
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )))]
        return unsupported(tr(
            "On this platform Xray requires a keepalive duration to enable TCP keepalive",
            "Xray 在此平台需要通过保活时间参数启用 TCP 保活",
        ));
    }
    if let Some(interface) = source
        .listen
        .socket
        .interface
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use nix::libc::{SO_BINDTODEVICE, SOL_SOCKET};
            custom.push(json!({
                "level": SOL_SOCKET.to_string(),
                "opt": SO_BINDTODEVICE.to_string(), "type": "str", "value": interface,
            }));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        return unsupported(crate::language::message!(
            "Xray cannot bind an inbound interface on this platform: {interface}",
            "Xray 在此平台无法绑定入站接口：{interface}"
        ));
    }
    if !custom.is_empty() {
        if let Some(Value::Array(values)) = sockopt.remove("customSockopt") {
            custom.extend(values);
        }
        sockopt.insert("customSockopt".to_owned(), json!(custom));
    }
    options.rename(
        &mut sockopt,
        &[
            ("proxy_protocol", "acceptProxyProtocol"),
            ("forwarded_sources", "trustedXForwardedFor"),
        ],
    );
    options.finish(tr("Xray listener", "Xray 监听"))?;
    if !sockopt.is_empty() {
        stream.insert("sockopt".to_owned(), json!(sockopt));
    }
    match &source.security {
        inbound::Security::None => {}
        inbound::Security::Tls(tls) => {
            stream.insert("security".to_owned(), json!("tls"));
            stream.insert("tlsSettings".to_owned(), server_tls(source, tls, store)?);
        }
        inbound::Security::Reality(reality) => {
            reality_transport(&source.transport)?;
            stream.insert("security".to_owned(), json!("reality"));
            stream.insert(
                "realitySettings".to_owned(),
                super::reality::server(source, reality)?,
            );
        }
    }
    if !matches!(source.protocol, Protocol::Hysteria2(_)) {
        stream.extend(transport::xray(
            &source.transport,
            true,
            store.into(),
            !matches!(source.security, inbound::Security::None),
        )?);
    }
    output.insert("settings".to_owned(), json!(settings));
    if !stream.is_empty() {
        output.insert("streamSettings".to_owned(), json!(stream));
    }
    Ok(vec![output])
}

pub(super) fn source_address(options: &mut Options) -> Result<Option<Value>> {
    let v4 = options.take("source_ipv4");
    let v6 = options.take("source_ipv6");
    if v4.is_some() && v6.is_some() {
        return unsupported(tr(
            "Xray sendThrough accepts one source address per outbound",
            "Xray 每个出站的 sendThrough 使用一个源地址",
        ));
    }
    Ok(v4.or(v6))
}

pub fn dialer(source: &connection::Network, options: &mut Options) -> Result<Map<String, Value>> {
    let mut output = socket(options)?;
    if options.take("address_strategy").is_some()
        && let Some(strategy) = source.address_strategy
    {
        let value = match strategy {
            AddressStrategy::AsIs => "AsIs",
            AddressStrategy::Resolve => "ForceIP",
            AddressStrategy::Ipv4Only => "ForceIPv4",
            AddressStrategy::Ipv6Only => "ForceIPv6",
            AddressStrategy::PreferIpv4 => "ForceIPv4v6",
            AddressStrategy::PreferIpv6 => "ForceIPv6v4",
            AddressStrategy::TryIp => "UseIP",
            AddressStrategy::TryIpv4 => "UseIPv4",
            AddressStrategy::TryIpv6 => "UseIPv6",
            AddressStrategy::TryIpv4Ipv6 => "UseIPv4v6",
            AddressStrategy::TryIpv6Ipv4 => "UseIPv6v4",
        };
        output.insert("domainStrategy".to_owned(), json!(value));
    }
    Ok(output)
}

fn socket(options: &mut Options) -> Result<Map<String, Value>> {
    let mut output = Map::new();
    options.rename(
        &mut output,
        &[
            ("routing_mark", "mark"),
            ("tcp_fast_open", "tcpFastOpen"),
            ("tcp_multi_path", "tcpMptcp"),
            ("tcp_congestion", "tcpCongestion"),
            ("tcp_window", "tcpWindowClamp"),
            ("tcp_max_segment", "tcpMaxSeg"),
            ("ipv6_only", "v6only"),
            ("address_port_strategy", "addressPortStrategy"),
        ],
    );
    options.copy(&mut output, &["interface"]);
    match options
        .take("tcp_keep_alive")
        .and_then(|value| value.as_bool())
    {
        Some(false) => {
            options.take("tcp_keep_alive_idle");
            options.take("tcp_keep_alive_interval");
            output.insert("tcpKeepAliveIdle".to_owned(), json!(-1));
        }
        _ => options.durations(
            &mut output,
            &[
                ("tcp_keep_alive_idle", "tcpKeepAliveIdle"),
                ("tcp_keep_alive_interval", "tcpKeepAliveInterval"),
            ],
            Some(Duration::from_secs(1)),
        )?,
    }
    options.durations(
        &mut output,
        &[("tcp_user_timeout", "tcpUserTimeout")],
        Some(Duration::from_millis(1)),
    )?;
    if let Some(Value::Object(mut values)) = options.take("happy_eyeballs") {
        let mut output_values = Map::new();
        for (source, destination) in [
            ("prefer_ipv6", "prioritizeIPv6"),
            ("interleave", "interleave"),
            ("concurrency", "maxConcurrentTry"),
        ] {
            if let Some(value) = values.remove(source).filter(|value| !value.is_null()) {
                output_values.insert(destination.to_owned(), value);
            }
        }
        if let Some(value) = values.remove("delay").filter(|value| !value.is_null()) {
            let duration = humantime::parse_duration(value.as_str().unwrap())?;
            if duration.as_nanos() % 1_000_000 != 0 {
                return unsupported(tr(
                    "Xray dual-stack attempt intervals require whole milliseconds",
                    "Xray 双栈尝试间隔使用整数毫秒",
                ));
            }
            output_values.insert(
                "tryDelayMs".to_owned(),
                json!(u64::try_from(duration.as_millis())?),
            );
        }
        output.insert("happyEyeballs".to_owned(), json!(output_values));
    }
    if let Some(Value::Array(values)) = options.take("socket_options") {
        let values: Vec<_> = values
            .into_iter()
            .map(|mut value| {
                let object = value.as_object_mut().unwrap();
                let option = object.remove("option").unwrap();
                let kind = object.remove("kind").unwrap();
                object.insert("opt".to_owned(), option);
                object.insert("type".to_owned(), kind);
                value
            })
            .collect();
        output.insert("customSockopt".to_owned(), json!(values));
    }
    Ok(output)
}

pub fn security(
    source: &connection::Security,
    input: super::parameters::Input<'_>,
) -> Result<Map<String, Value>> {
    let (kind, name, value) = match source {
        connection::Security::None => return Ok(Map::new()),
        connection::Security::Tls(tls) => ("tls", "tlsSettings", client_tls(tls, input.directory)?),
        connection::Security::Reality(reality) => (
            "reality",
            "realitySettings",
            super::reality::xray(reality, input)?,
        ),
    };
    Ok(Map::from_iter([
        ("security".to_owned(), json!(kind)),
        (name.to_owned(), value),
    ]))
}

fn fallbacks(source: &[inbound::Fallback]) -> Result<Value> {
    let mut fallbacks = Vec::new();
    for fallback in source {
        if fallback.target.address().is_empty() {
            return Err(tr("Enter a fallback target", "请填写回落目标").into());
        }
        let mut options = Options::new(fallback)?;
        let mut output = Map::new();
        options.copy(&mut output, &["alpn", "path"]);
        options.rename(
            &mut output,
            &[
                ("server_name", "name"),
                ("target", "dest"),
                ("network", "type"),
                ("proxy_protocol", "xver"),
            ],
        );
        options.finish(tr("Xray protocol fallback", "Xray 协议回落"))?;
        fallbacks.push(output);
    }
    Ok(json!(fallbacks))
}

fn reality_transport(source: &crate::transport::Transport) -> Result<()> {
    if source.xray_reality() {
        Ok(())
    } else {
        unsupported(tr(
            "Xray REALITY supports raw TCP, XHTTP and gRPC transport",
            "Xray REALITY 可用于原生 TCP、XHTTP 和 gRPC 传输",
        ))
    }
}

fn client_tls(source: &connection::Tls, directory: &std::path::Path) -> Result<Value> {
    let mut options = Options::new(source)?;
    let mut output = Map::new();
    options.copy(&mut output, &["alpn", "fingerprint"]);
    options.rename(
        &mut output,
        &[
            ("server_name", "serverName"),
            ("min_version", "minVersion"),
            ("max_version", "maxVersion"),
            ("curves", "curvePreferences"),
            ("session_resumption", "enableSessionResumption"),
            ("key_log", "masterKeyLog"),
        ],
    );
    if source.send_sni == Some(true) {
        options.take("send_sni");
    }
    if source.verify_certificate == Some(true) {
        options.take("verify_certificate");
    }
    if options.take("cipher_suites").is_some() {
        output.insert(
            "cipherSuites".to_owned(),
            json!(source.cipher_suites.join(":")),
        );
    }
    if options.take("verify_names").is_some() {
        output.insert(
            "verifyPeerCertByName".to_owned(),
            json!(source.verify_names.join(",")),
        );
    }
    if options.take("certificate_sha256").is_some() {
        output.insert(
            "pinnedPeerCertSha256".to_owned(),
            json!(hex_hashes(&source.certificate_sha256)?.join(",")),
        );
    }
    if let Some(enabled) = source.system_roots {
        options.take("system_roots");
        output.insert(
            if enabled {
                "useSystemCA"
            } else {
                "disableSystemRoot"
            }
            .to_owned(),
            json!(true),
        );
    }
    let mut certificates = Vec::new();
    options.take("certificates");
    for source in &source.certificates {
        let mut item = Map::from_iter([("usage".into(), json!("verify"))]);
        material(
            &mut item,
            source,
            "certificate",
            "certificateFile",
            directory,
        );
        certificates.push(json!(item));
    }
    let mut client = Map::new();
    for (name, value, inline, file) in [
        (
            "client_certificate",
            &source.client_certificate,
            "certificate",
            "certificateFile",
        ),
        ("client_key", &source.client_key, "key", "keyFile"),
    ] {
        options.take(name);
        if let Some(value) = value {
            material(&mut client, value, inline, file, directory);
        }
    }
    if !client.is_empty() {
        certificates.push(json!(client));
    }
    if !certificates.is_empty() {
        output.insert("certificates".to_owned(), json!(certificates));
    }
    options.take("ech");
    if let Some(ech) = &source.ech {
        if let Some(config) = &ech.config {
            let Some(config) = config.inline() else {
                return unsupported(tr(
                    "Xray requires inline ECH public configuration",
                    "Xray 的 ECH 公共参数使用正文，不支持文件路径",
                ));
            };
            output.insert(
                "echConfigList".to_owned(),
                json!(crate::ech::base64(config)?),
            );
        } else if let Some(name) = &ech.query_name {
            output.insert("echConfigList".to_owned(), json!(name));
        }
    }
    options.finish("Xray TLS")?;
    Ok(json!(output))
}

fn material(
    output: &mut Map<String, Value>,
    material: &crate::security::Material,
    inline: &'static str,
    file: &'static str,
    directory: &std::path::Path,
) {
    let value = match material.inline() {
        Some(text) => json!([text]),
        None => material.native(directory),
    };
    output.insert(material.field(inline, file).into(), value);
}

fn server_tls(source: &Inbound, tls: &inbound::Tls, store: &Store) -> Result<Value> {
    let mut options = Options::server_tls(tls)?;
    let (certificate, key) = certificate_paths(store, source)?;
    let mut output = Map::from_iter([(
        "certificates".to_owned(),
        json!([{
            "certificateFile": certificate,
            "keyFile": key,
        }]),
    )]);
    options.copy(&mut output, &["alpn"]);
    options.rename(
        &mut output,
        &[
            ("server_name", "serverName"),
            ("min_version", "minVersion"),
            ("max_version", "maxVersion"),
            ("curves", "curvePreferences"),
            ("session_resumption", "enableSessionResumption"),
            ("reject_unknown_sni", "rejectUnknownSni"),
            ("key_log", "masterKeyLog"),
        ],
    );
    if options.take("cipher_suites").is_some() {
        output.insert(
            "cipherSuites".to_owned(),
            json!(tls.cipher_suites.join(":")),
        );
    }
    options.take("ech");
    if let Some(ech) = &tls.ech {
        let Some(text) = ech.key.inline() else {
            return unsupported(tr(
                "Xray requires inline ECH server keys",
                "Xray 的 ECH 服务端密钥使用正文，不支持文件路径",
            ));
        };
        output.insert("echServerKeys".into(), json!(crate::ech::base64_key(text)?));
    }
    options.finish(tr("Xray server TLS", "Xray 服务端 TLS"))?;
    Ok(json!(output))
}
