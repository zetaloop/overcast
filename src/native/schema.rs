use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
};

use serde_json::{Map, Value};

use crate::{
    Result,
    component::Component,
    config::Store,
    language::{message, text as tr},
    resource::Resources,
    service::execute,
};

#[derive(Default)]
pub(crate) struct Schema {
    pub inbound: Fields,
    pub outbound: Fields,
}

#[derive(Default)]
pub(crate) struct Fields(BTreeMap<String, BTreeSet<String>>);

impl Schema {
    pub fn current(store: &Store) -> Result<Arc<Self>> {
        let _lock = store.lock()?;
        Self::selected(store, &Resources::load(store)?)
    }

    pub fn selected(store: &Store, resources: &Resources) -> Result<Arc<Self>> {
        let Some(installed) = resources.components.get(&Component::SingBox) else {
            return Ok(Arc::default());
        };
        let program = Component::SingBox.program(store, installed)?;
        if !program.try_exists()? {
            return Ok(Arc::default());
        }
        Self::read(program)
    }

    pub fn read(program: PathBuf) -> Result<Arc<Self>> {
        // Component paths include the release tag and asset ID.
        static CACHE: Mutex<Option<(PathBuf, Arc<Schema>)>> = Mutex::new(None);
        let mut cache = CACHE.lock().unwrap();
        if let Some((path, schema)) = &*cache
            && *path == program
        {
            return Ok(Arc::clone(schema));
        }
        let raw = execute(Command::new(&program).arg("schema"))?;
        let schema: Value = serde_json::from_str(&raw)?;
        let defs = &schema["$defs"];
        let schema = Arc::new(Self {
            inbound: Fields::read(defs, "Inbound")?,
            outbound: Fields::read(defs, "Outbound")?,
        });
        *cache = Some((program, Arc::clone(&schema)));
        Ok(schema)
    }
}

impl Fields {
    fn read(defs: &Value, direction: &str) -> Result<Self> {
        let invalid = tr("Invalid sing-box schema", "sing-box 配置定义无效");
        let mut fields = BTreeMap::<String, BTreeSet<String>>::new();
        let mut pending = vec![&defs[direction]];
        while let Some(variant) = pending.pop() {
            if let Some(choices) = variant["oneOf"].as_array() {
                pending.extend(choices);
                continue;
            }
            let properties = variant["properties"].as_object().ok_or(invalid)?;
            let name = variant["properties"]["type"]["const"]
                .as_str()
                .ok_or(invalid)?;
            fields
                .entry(name.into())
                .or_default()
                .extend(properties.keys().cloned());
        }
        let tls = defs[format!("{direction}TLSOptions")]["properties"]
            .as_object()
            .ok_or(invalid)?;
        fields.insert("tls".into(), tls.keys().cloned().collect());
        Ok(Self(fields))
    }

    pub fn known(&self) -> bool {
        !self.0.is_empty()
    }

    pub fn supports(&self, kind: &str, field: &str) -> bool {
        !self.known()
            || self
                .0
                .get(kind)
                .is_some_and(|fields| fields.contains(field))
    }

    pub fn connect_udp(&self) -> bool {
        // sing-box introduced CONNECT-UDP with the versioned HTTP proxy implementation.
        self.supports("http", "version")
    }

    pub fn check(&self, options: &Map<String, Value>) -> Result<()> {
        if !self.known() {
            return Ok(());
        }
        let kind = options["type"].as_str().unwrap();
        for (name, values) in [
            (kind, Some(options)),
            ("tls", options.get("tls").and_then(Value::as_object)),
        ] {
            if let Some(values) = values
                && let Some(field) = values.keys().find(|field| !self.supports(name, field))
            {
                return super::unsupported(message!(
                    "This sing-box build does not support {name}.{field}",
                    "此版本的 sing-box 不支持 {name}.{field}"
                ));
            }
        }
        Ok(())
    }
}
