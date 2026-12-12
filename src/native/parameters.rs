use crate::language::{message, text as tr};
use std::{collections::BTreeSet, sync::Arc};

use serde_json::Map;

use super::{mihomo, options::Options, schema::Schema, singbox, xray};
use crate::{
    Result,
    config::Store,
    connection::{Connection, Network},
    inbound::{Core, Inbound, Protocol},
    transport::{Grpc, Transport},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct Handshake {
    pub encryption: bool,
    pub signature: bool,
    pub ech: bool,
}

impl From<&Inbound> for Handshake {
    fn from(source: &Inbound) -> Self {
        Self {
            encryption: matches!(&source.protocol, Protocol::Vless(value) if value.encryption.is_some()),
            signature: source
                .security
                .reality()
                .is_some_and(|value| value.signature),
            ech: source.security.tls().is_some_and(|tls| tls.ech.is_some()),
        }
    }
}

/// Parameters may be selected before their authentication material is available.
#[derive(Clone, Copy)]
pub(crate) struct Input<'a> {
    pub directory: &'a std::path::Path,
    pub pending: Option<Handshake>,
}

impl<'a> From<&'a Store> for Input<'a> {
    fn from(store: &'a Store) -> Self {
        Self {
            directory: &store.directory,
            pending: None,
        }
    }
}

impl Input<'_> {
    pub(super) fn ech(self, core: Core, tls: Option<&crate::connection::Tls>) -> Result<()> {
        let Some(ech) = tls.and_then(|tls| tls.ech.as_ref()) else {
            return Ok(());
        };
        if ech.config.is_some() || self.pending.is_some_and(|pending| pending.ech) {
            return Ok(());
        }
        let resolver = ech
            .query_name
            .as_deref()
            .is_some_and(|name| name.contains("://"));
        match (core, resolver) {
            (Core::Xray, false) => super::unsupported(tr(
                "Xray requires a DNS server URL for ECH queries",
                "Xray 查询 ECH 需要 DNS 服务器地址",
            )),
            (Core::SingBox | Core::Mihomo, true) => super::unsupported(tr(
                "This core expects an ECH query name, not a DNS server URL",
                "此核心的 ECH 查询名称需填写域名",
            )),
            _ => Ok(()),
        }
    }

    pub(super) fn download(self) -> Self {
        Self {
            pending: self.pending.map(|_| Handshake::default()),
            ..self
        }
    }

    pub(super) fn reality(self, value: &crate::reality::Client) -> Result<Options> {
        self.material(|| value.validate())?;
        let mut options = Options::new(value)?;
        if self.pending.is_some_and(|handshake| handshake.signature) {
            options.require("signature_key");
        }
        Ok(options)
    }

    pub(super) fn vless(self, value: &crate::vless::ClientOptions, core: Core) -> Result<Options> {
        core.check_encryption(value.encrypted() || self.pending.is_some_and(|v| v.encryption))?;
        let mut options = Options::new(value)?;
        if self.pending.is_some_and(|handshake| handshake.encryption) {
            options.require("encryption");
        }
        Ok(options)
    }

    pub(super) fn material<T>(self, emit: impl FnOnce() -> Result<T>) -> Result<Option<T>> {
        match self.pending {
            Some(_) => Ok(None),
            None => emit().map(Some),
        }
    }
}

impl Core {
    pub(crate) fn vless_encryption(self) -> bool {
        self != Self::SingBox
    }

    pub(super) fn check_encryption(self, enabled: bool) -> Result<()> {
        if enabled && !self.vless_encryption() {
            return super::unsupported(tr(
                "sing-box does not support VLESS Encryption",
                "sing-box 不支持 VLESS Encryption",
            ));
        }
        Ok(())
    }

    pub(crate) fn ech_file(self, inbound: bool) -> bool {
        self == Self::SingBox || inbound && self == Self::Mihomo
    }

    pub(crate) fn inline_trust(self, inbound: bool, trust: &[crate::security::Material]) -> bool {
        let paths = trust.iter().filter(|v| v.inline().is_none()).count();
        paths > 0
            && match self {
                Self::Xray => false,
                Self::Mihomo => !inbound || trust.len() > 1,
                Self::SingBox => inbound && paths < trust.len(),
            }
    }
    pub(crate) fn paired_identity(self) -> bool {
        self == Self::Mihomo
    }

    pub(super) fn identity(self, tls: &crate::connection::Tls) -> Result<()> {
        if self.paired_identity()
            && let (Some(cert), Some(key)) = (&tls.client_certificate, &tls.client_key)
            && cert.inline().is_some() != key.inline().is_some()
        {
            return super::unsupported(tr(
                "Mihomo requires the client certificate and key to be both inline or both file paths",
                "Mihomo 的客户端证书与私钥需同为正文或同为文件路径",
            ));
        }
        Ok(())
    }

    pub(crate) fn parameters(
        self,
        value: &Connection,
        store: &Store,
        pending: Handshake,
        schema: &Schema,
    ) -> Result<()> {
        self.client(
            value,
            Input {
                directory: &store.directory,
                pending: Some(pending),
            },
            &mut Map::new(),
            schema,
        )
        .map(drop)
    }
}

/// A server uses its fixed implementation. Each exported peer may use any one
/// of its candidates, but all of that peer's settings go to the same candidate.
#[derive(Clone)]
pub(crate) struct Peers {
    pub server: Option<Core>,
    pub clients: Vec<Vec<Core>>,
    schema: Arc<Schema>,
}

impl Peers {
    pub(crate) fn available(&self) -> bool {
        !self.clients.is_empty() && self.clients.iter().all(|cores| !cores.is_empty())
    }

    pub(crate) fn paired_identity(&self) -> bool {
        self.available()
            && self
                .clients
                .iter()
                .any(|cores| cores.iter().all(|core| core.paired_identity()))
    }

    pub(crate) fn pin(&self, field: &str, reality: bool) -> bool {
        self.clients.iter().all(|cores| {
            cores.iter().any(|core| match core {
                Core::SingBox => !reality && self.schema.outbound.supports("tls", field),
                Core::Xray => !reality && field == "certificate_sha256",
                Core::Mihomo => field == "certificate_sha256",
            })
        })
    }

    pub(crate) fn transports<'a>(
        source: &Inbound,
        store: &'a Store,
    ) -> Result<impl Fn(&Transport) -> Self + use<'a>> {
        let pending = Handshake::from(source);
        let server = source.core;
        let clients = crate::profile::draft(source)?;
        let schema = Schema::current(store)?;
        Ok(move |transport: &Transport| Self {
            server: Some(server),
            schema: schema.clone(),
            clients: clients
                .iter()
                .cloned()
                .map(|mut client| {
                    if let Some(value) = client.transport_mut() {
                        *value = transport.clone();
                    }
                    client
                        .core()
                        .candidates(None)
                        .filter(|&core| core.parameters(&client, store, pending, &schema).is_ok())
                        .collect()
                })
                .collect(),
        })
    }

    pub(crate) fn client(cores: impl IntoIterator<Item = Core>, schema: Arc<Schema>) -> Self {
        Self {
            server: None,
            clients: vec![cores.into_iter().collect()],
            schema,
        }
    }

    pub(crate) fn grpc_fields(&self, value: &Grpc) -> BTreeSet<String> {
        let active = Options::new(value).expect("gRPC options serialize");
        let mut fields = self.fields(
            |core, inbound| core.grpc(value, inbound).is_ok(),
            Core::grpc_fields,
        );
        // Fields already in use stay editable when a supplied value needs correction.
        let supported = self.fields(|_, _| true, Core::grpc_fields);
        fields.extend(
            active
                .keys()
                .filter(|key| supported.contains(*key))
                .map(str::to_owned),
        );
        fields
    }

    pub(crate) fn fields(
        &self,
        supports: impl Fn(Core, bool) -> bool,
        names: impl Fn(Core, bool) -> BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut sets =
            self.server
                .into_iter()
                .map(|core| names(core, true))
                .chain(self.clients.iter().map(|cores| {
                    cores
                        .iter()
                        .filter(|&&core| supports(core, false))
                        .flat_map(|&core| names(core, false))
                        .collect()
                }));
        let Some(mut common) = sets.next() else {
            return BTreeSet::new();
        };
        for fields in sets {
            common.retain(|key| fields.contains(key));
        }
        common
    }
}

pub(crate) fn check_clients(source: &Inbound, store: &Store, schema: &Schema) -> Result<()> {
    if let Transport::Grpc(value) = &source.transport {
        source.core.grpc(value, true)?;
    }
    let pending = Handshake::from(source);
    for client in crate::profile::draft(source)? {
        let mut errors = Vec::new();
        if !client.core().candidates(None).any(|core| {
            match core.parameters(&client, store, pending, schema) {
                Ok(()) => true,
                Err(error) => {
                    errors.push(message!("{}: {error}", "{}：{error}", super::key(core)));
                    false
                }
            }
        }) {
            return Err(message!(
                "Cannot generate client settings for {}: {}",
                "{} 客户端参数无法生成：{}",
                client.summary(),
                errors.join(tr("; ", "；"))
            )
            .into());
        }
    }
    Ok(())
}

fn dial(core: Core, source: &Network, options: &mut Options) -> Result<()> {
    match core {
        Core::Xray => {
            xray::source_address(options)?;
            xray::dialer(source, options)?;
            Ok(())
        }
        Core::SingBox => singbox::dial_options(source, options, &mut Map::new()),
        Core::Mihomo => mihomo::dial_options(source, options, &mut Map::new(), &mut Map::new()),
    }
}

impl Core {
    pub(crate) fn grpc_fields(self, inbound: bool) -> BTreeSet<String> {
        Options::fields(|options| super::transport::grpc(self, inbound, options).map(drop))
    }

    pub(crate) fn grpc(self, value: &Grpc, inbound: bool) -> Result<()> {
        let mut options = Options::new(value)?;
        super::transport::grpc(self, inbound, &mut options)?;
        options.finish(&format!("{} gRPC", super::key(self)))
    }

    pub(crate) fn network_fields(self) -> BTreeSet<String> {
        Options::fields(|options| dial(self, &Network::default(), options))
    }

    pub(crate) fn network(self, value: &Network) -> Result<()> {
        let mut options = Options::new(value)?;
        dial(self, value, &mut options)?;
        options.finish(tr("Outbound network", "出站网络"))
    }
}
