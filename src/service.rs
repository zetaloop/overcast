use crate::language::{message, text as tr};
mod log;
#[cfg(target_os = "macos")]
mod macos;
mod startup;
#[cfg(all(unix, not(target_os = "macos")))]
mod systemd;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(all(unix, not(target_os = "macos")))]
use systemd as platform;
#[cfg(windows)]
use windows as platform;

pub(crate) use platform::running;

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::ErrorKind,
    path::PathBuf,
    process::Command,
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::{Duration, Instant},
};

use notify::{RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use termina::style::StyleExt;
use uuid::Uuid;

use crate::{
    Result, certificate,
    component::Component,
    config::{Config, Store},
    maintenance,
    native::{Instance, Prepared},
    progress::{Progress, Step},
    resource::Resources,
    tui::{Action, Item, Menu, Screen},
};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Deployment {
    pub id: Uuid,
    generator: String,
    pub config: Config,
    pub geodata: Option<u64>,
    pub ports: BTreeMap<String, u16>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    challenges: BTreeMap<String, certificate::Challenge>,
    pub coverage: crate::graph::Coverage,
    units: Vec<Unit>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Unit {
    component: Component,
    name: String,
    program: PathBuf,
    config: PathBuf,
    assets: Vec<String>,
    environment: BTreeMap<String, String>,
    certificates: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    acme_ports: BTreeSet<u16>,
}

#[derive(Default, Deserialize, Serialize)]
struct Status {
    id: Uuid,
    activity: Option<String>,
    error: Option<String>,
    #[serde(default)]
    restored: bool,
}

impl Status {
    fn read(store: &Store) -> Result<Option<Self>> {
        match fs::read(store.directory.join("status.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, store: &Store) -> Result<()> {
        store.write(&store.directory.join("status.json"), |file| {
            serde_json::to_writer(file, self)?;
            Ok(())
        })
    }
}

enum Event {
    Reload,
    Restart,
    Stop,
    Exited(String, u64),
    Maintained(Result<Option<crate::update::Installed>>),
}

enum Exit {
    Stop,
    Restart,
}

impl Deployment {
    fn current(&self) -> bool {
        self.generator == env!("CARGO_PKG_VERSION")
    }

    pub fn confirmed(store: &Store) -> Result<Self> {
        let _lock = store.lock()?;
        Self::load(store)
    }

    pub fn load(store: &Store) -> Result<Self> {
        let path = store.directory.join("deployment.json");
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                message!(
                    "Could not parse {}: {error}",
                    "无法解析 {}：{error}",
                    path.display()
                )
                .into()
            }),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn reuse(
        &self,
        store: &Store,
        config: &Config,
        resources: &Resources,
    ) -> Result<Option<Self>> {
        if !self.current()
            || self.config.runtime()? != config.runtime()?
            || self.geodata != resources.geodata
        {
            return Ok(None);
        }
        if !self.config.keys.iter().all(|(id, used)| {
            config
                .keys
                .get(id)
                .is_some_and(|cached| used.with_cache(cached) == *cached)
        }) {
            return Ok(None);
        }
        for unit in &self.units {
            let Some(installed) = resources.components.get(&unit.component) else {
                return Ok(None);
            };
            if unit.component.program(store, installed)? != unit.program
                || installed.cloudflare.is_some() != config.channel(unit.component).cloudflare()
            {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            config: Config {
                keys: self.config.keys.clone(),
                ..config.clone()
            },
            ..self.clone()
        }))
    }

    pub fn prepare(
        store: &Store,
        config: &Config,
        resources: &mut Resources,
        prepared: Option<&Prepared>,
        coverage: crate::graph::Coverage,
        previous: &Self,
        progress: &Progress,
    ) -> Result<Self> {
        let mut deployment = Self {
            generator: env!("CARGO_PKG_VERSION").to_owned(),
            config: Config {
                keys: prepared.map(|p| p.keys.clone()).unwrap_or_default(),
                ..config.clone()
            },
            geodata: resources.geodata,
            coverage,
            ..Self::default()
        };
        let Some(prepared) = prepared else {
            return Ok(deployment);
        };
        let state = &prepared.state;
        for Instance {
            component,
            file,
            assets,
            environment,
            certificates,
            acme_ports,
        } in &state.instances
        {
            component.ensure(
                store,
                config.channel(*component),
                resources,
                &progress.group(component.name()),
            )?;
            let config_file = prepared.directory().join(file);
            let stem = config_file
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy();
            let name = stem.into_owned();
            let installed = resources.components.get(component).ok_or_else(|| {
                message!("Missing {} executable", "缺少 {} 程序", component.name())
            })?;
            let mut unit = Unit {
                component: *component,
                name,
                program: component.program(store, installed)?,
                config: config_file,
                assets: assets.clone(),
                environment: environment.clone(),
                certificates: certificates.clone(),
                acme_ports: acme_ports.clone(),
            };
            if let Some(old) = previous.units.iter().find(|old| old.name == unit.name)
                && unit.equivalent(old)?
            {
                unit = old.clone();
            }
            deployment.units.push(unit);
        }
        deployment.ports = state.ports.clone();
        deployment.challenges = state.challenges.clone();
        Ok(deployment)
    }

    pub fn directories(&self) -> BTreeSet<PathBuf> {
        self.units
            .iter()
            .map(|unit| unit.config.parent().unwrap().to_owned())
            .collect()
    }

    pub fn schema(&self, store: &Store) -> Result<std::sync::Arc<crate::native::schema::Schema>> {
        use crate::native::schema::Schema;
        match self
            .units
            .iter()
            .find(|unit| unit.component == Component::SingBox)
        {
            Some(unit) => Schema::read(unit.program.clone()),
            None => Schema::selected(store, &Resources::load(store)?),
        }
    }

    fn certificates(&self) -> BTreeSet<String> {
        self.units
            .iter()
            .flat_map(|unit| unit.certificates.iter().cloned())
            .collect()
    }

    pub(crate) fn save(&self, store: &Store) -> Result<()> {
        store.write(&store.directory.join("deployment.json"), |file| {
            serde_json::to_writer_pretty(file, self)?;
            Ok(())
        })
    }

    fn caddy(&self) -> Option<&Unit> {
        self.units
            .iter()
            .find(|unit| unit.component == Component::Caddy)
    }
}

impl Unit {
    fn equivalent(&self, other: &Self) -> Result<bool> {
        if self.component != other.component
            || self.program != other.program
            || self.environment != other.environment
            || self.certificates != other.certificates
            || self.acme_ports != other.acme_ports
            || self.assets != other.assets
        {
            return Ok(false);
        }
        for (file, previous) in std::iter::once((self.config.clone(), other.config.clone())).chain(
            self.assets.iter().map(|name| {
                (
                    self.config.parent().unwrap().join(name),
                    other.config.parent().unwrap().join(name),
                )
            }),
        ) {
            let previous = match fs::read(previous) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            if fs::read(file)? != previous {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn arguments(&self, check: bool) -> Vec<OsString> {
        let directory = self.config.parent().unwrap();
        match self.component {
            Component::Usque | Component::Overcast => {
                unreachable!("maintenance program in deployment")
            }
            Component::Xray => {
                let mut args = vec![
                    "run".into(),
                    "-config".into(),
                    self.config.as_os_str().to_owned(),
                ];
                if check {
                    args.push("-test".into());
                }
                args
            }
            Component::SingBox => vec![
                if check { "check" } else { "run" }.into(),
                "--disable-color".into(),
                "-c".into(),
                self.config.as_os_str().to_owned(),
                "-D".into(),
                directory.as_os_str().to_owned(),
            ],
            Component::Mihomo => {
                let mut args = vec![
                    "-f".into(),
                    self.config.as_os_str().to_owned(),
                    "-d".into(),
                    directory.as_os_str().to_owned(),
                ];
                if check {
                    args.push("-t".into());
                }
                args
            }
            Component::Caddy => vec![
                if check { "validate" } else { "run" }.into(),
                "--config".into(),
                self.config.as_os_str().to_owned(),
            ],
        }
    }

    fn check(&self, progress: &Progress) -> Result<()> {
        progress.check()?;
        if let Err(error) = execute(&mut self.command(true)) {
            if self.component != Component::Caddy || self.environment.is_empty() {
                return Err(error);
            }
            let mut message = error.to_string();
            for token in self.environment.values() {
                let quoted = serde_json::to_string(token)?;
                message = message.replace(&quoted[1..quoted.len() - 1], "***");
                message = message.replace(token, "***");
            }
            return Err(message.into());
        }
        Ok(())
    }

    fn command(&self, check: bool) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(self.arguments(check))
            .envs(&self.environment)
            .current_dir(self.config.parent().unwrap());
        command
    }
}

fn log_paths(store: &Store) -> Result<Vec<PathBuf>> {
    let directory = store.directory.join("logs");
    let mut paths = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_file()
                    && (path.extension().is_some_and(|extension| extension == "log")
                        || path.as_os_str().as_encoded_bytes().ends_with(b".log.1"))
                {
                    paths.push(path);
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    paths.sort();
    Ok(paths)
}

pub fn logs(screen: &mut Screen, store: &Store) -> Result<()> {
    let mut paths = log_paths(store)?;
    let mut selected = 0;
    let mut notice = String::new();
    loop {
        if paths.is_empty() {
            return screen.view(tr("Logs", "日志"), || {
                Ok(std::io::Cursor::new(tr("No logs yet", "尚无日志")))
            });
        }
        let items: Vec<_> = paths
            .iter()
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                Item::new(name.clone().into_owned(), name.into_owned().stylized())
            })
            .chain(std::iter::once(Item::new(
                "back",
                tr("Back", "返回").stylized(),
            )))
            .collect();
        let menu = Menu {
            title: tr("Logs", "日志"),
            heading: "",
            items: &items,
            help: tr(
                "Arrow keys to select\nEnter to view\nEsc to go back",
                "方向键 选择\n回车键 查看\nEsc 返回",
            ),
        };
        match screen.select(&menu, &mut selected, &notice)? {
            Action::Back => return Ok(()),
            Action::Select if selected == paths.len() => return Ok(()),
            Action::Select => {
                let path = &paths[selected];
                let title = path.file_name().unwrap().to_string_lossy();
                notice = screen
                    .view(&title, || fs::File::open(path))
                    .err()
                    .map_or_else(String::new, |error| error.to_string());
                let current = log_paths(store)?;
                selected = current.binary_search(path).unwrap_or_else(|index| index);
                paths = current;
            }
            _ => {}
        }
    }
}

pub fn check(previous: &Deployment, target: &Deployment, progress: &Progress) -> Result<()> {
    for unit in target
        .units
        .iter()
        .filter(|unit| unit.certificates.is_empty() && !previous.units.contains(unit))
    {
        let step = progress.activity(message!(
            "Reading {} configuration",
            "读取 {} 配置",
            unit.component.name()
        ));
        unit.check(progress)?;
        step.finish(&unit.name);
    }
    progress.check()
}

pub(crate) fn switch(
    store: &Store,
    previous: &Deployment,
    target: &Deployment,
    progress: &Progress,
) -> Result<()> {
    if (previous.units != target.units || previous.config.maintenance != target.config.maintenance)
        && running()?
    {
        let step = progress.activity(tr("Applying services", "应用服务"));
        report(
            store,
            target.id,
            Some(tr("Loading configuration", "载入配置").to_owned()),
            None,
        )?;
        platform::reload()?;
        wait(store, target.id, progress, &step)?;
        step.finish(tr("Applied", "已应用"));
    }
    Ok(())
}

pub fn set_running(store: &Store, start: bool, progress: &Progress) -> Result<()> {
    let _lock = store.lock()?;
    progress.check()?;
    if start == running()? {
        return Ok(());
    }
    if start {
        let id = Deployment::load(store)?.id;
        let step = progress.activity(tr("Starting service", "启动服务"));
        report(
            store,
            id,
            Some(tr("Starting orchestrator", "启动编排器").to_owned()),
            None,
        )?;
        platform::install(store)?;
        match wait(store, id, progress, &step) {
            Ok(Some(warning)) => progress.warn("Overcast", &warning),
            Ok(None) => {}
            Err(error) => {
                platform::remove().map_err(|stop| {
                    message!(
                        "{error}; could not stop the service: {stop}",
                        "{error}；停止服务失败：{stop}"
                    )
                })?;
                return Err(error);
            }
        }
        step.finish(tr("Started", "已启动"));
    } else {
        let step = progress.activity(tr("Stopping service", "停止服务"));
        platform::remove()?;
        step.finish(tr("Stopped", "已停止"));
    }
    Ok(())
}

pub fn restart(store: &Store, id: Uuid, progress: &Progress) -> Result<()> {
    let step = progress.activity(tr("Restarting Overcast service", "重启 Overcast 服务"));
    report(
        store,
        id,
        Some(tr("Starting updated Overcast", "启动新版 Overcast").to_owned()),
        None,
    )?;
    platform::restart()?;
    if let Some(error) = wait(store, id, progress, &step)? {
        return Err(error.into());
    }
    step.finish(tr("Started", "已启动"));
    Ok(())
}

fn wait(store: &Store, id: Uuid, progress: &Progress, step: &Step) -> Result<Option<String>> {
    let changed = progress.clone();
    let mut watcher =
        notify::recommended_watcher(move |_: notify::Result<notify::Event>| changed.notify())?;
    watcher.watch(&store.directory, RecursiveMode::NonRecursive)?;
    let mut result = Ok(None);
    progress.until(|| {
        let Some(status) = Status::read(store)? else {
            return Ok(false);
        };
        if status.id != id && !(status.id.is_nil() && status.error.is_some()) {
            return Ok(false);
        }
        if let Some(activity) = status.activity {
            step.detail(activity);
            return Ok(false);
        }
        if status.restored {
            result = Ok(status.error);
        } else if let Some(error) = status.error {
            result = Err(error.into());
        }
        Ok(true)
    })?;
    result
}

pub fn run(store: Store) -> Result<()> {
    store.create_dir(&store.directory)?;
    #[cfg(unix)]
    {
        use nix::sys::signal::{SigSet, Signal};
        use std::os::unix::process::CommandExt;

        let program = crate::update::service_program()?;
        let mut signals = SigSet::empty();
        for signal in [
            Signal::SIGHUP,
            Signal::SIGUSR1,
            Signal::SIGTERM,
            Signal::SIGINT,
        ] {
            signals.add(signal);
        }
        signals.thread_block()?;
        let (sender, events) = mpsc::channel();
        let progress = Progress::default();
        let (notify, cancel) = (sender.clone(), progress.clone());
        thread::spawn(move || {
            while let Ok(signal) = signals.wait() {
                let event = match signal {
                    Signal::SIGHUP => Event::Reload,
                    Signal::SIGUSR1 => Event::Restart,
                    _ => {
                        cancel.cancel();
                        let _ = notify.send(Event::Stop);
                        return;
                    }
                };
                if notify.send(event).is_err() {
                    return;
                }
                cancel.notify();
            }
        });
        let result = match orchestrate(&store, sender, events, &progress) {
            Ok(Exit::Restart) => Err(Command::new(program).arg("--run").exec().into()),
            Ok(Exit::Stop) => Ok(()),
            Err(error) => Err(error),
        };
        finish(&store, result)
    }
    #[cfg(windows)]
    {
        windows::serve(store)
    }
}

struct Process {
    unit: Unit,
    pid: u32,
    generation: u64,
    started: Instant,
    done: Receiver<String>,
    logging: thread::JoinHandle<()>,
    exit: Option<String>,
}

struct Orchestrator<'a> {
    store: &'a Store,
    sender: Sender<Event>,
    progress: &'a Progress,
    running: BTreeMap<String, Process>,
    generation: u64,
}

const RESTART: Duration = Duration::from_secs(1);
const BACKOFF: Duration = Duration::from_secs(60);

fn orchestrate(
    store: &Store,
    sender: Sender<Event>,
    events: Receiver<Event>,
    progress: &Progress,
) -> Result<Exit> {
    let mut orchestrator = Orchestrator {
        store,
        sender,
        progress,
        running: BTreeMap::new(),
        generation: 0,
    };
    let mut deployment = orchestrator.boot()?;
    let mut retries: BTreeMap<String, Instant> = BTreeMap::new();
    let mut delays: BTreeMap<String, Duration> = BTreeMap::new();
    let mut maintenance = deployment
        .config
        .maintenance
        .next()?
        .map(|delay| Instant::now() + delay);
    let mut maintaining = false;
    loop {
        let deadline = retries.values().copied().chain(maintenance).min();
        let event = match deadline {
            Some(deadline) => {
                events.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => events.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match event {
            Ok(Event::Reload) => {
                if let Err(error) = crate::language::load(store) {
                    log(store, &error.to_string());
                }
                let target = Deployment::load(store)?;
                let id = target.id;
                let error = match orchestrator.transition(&target) {
                    Ok(()) => {
                        retries.clear();
                        delays.retain(|name, _| orchestrator.running.contains_key(name));
                        if deployment.config.maintenance != target.config.maintenance {
                            maintenance = target
                                .config
                                .maintenance
                                .next()?
                                .map(|delay| Instant::now() + delay);
                        }
                        deployment = target;
                        None
                    }
                    Err(error) => {
                        log(
                            store,
                            &message!(
                                "Could not apply deployment: {error}",
                                "应用部署失败：{error}"
                            ),
                        );
                        Some(error.to_string())
                    }
                };
                report(store, id, None, error)?;
            }
            Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(Exit::Stop),
            Ok(Event::Restart) => return Ok(Exit::Restart),
            Ok(Event::Exited(name, generation)) => {
                if orchestrator
                    .running
                    .get(&name)
                    .is_some_and(|process| process.generation == generation)
                {
                    let mut process = orchestrator.running.remove(&name).unwrap();
                    let delay = if process.started.elapsed() > BACKOFF {
                        RESTART
                    } else {
                        delays
                            .get(&name)
                            .map_or(RESTART, |delay| (*delay * 2).min(BACKOFF))
                    };
                    log(
                        store,
                        &message!(
                            "{name} exited: {}",
                            "{name} 退出：{}",
                            process.status().expect("missing exit status")
                        ),
                    );
                    let _ = process.logging.join();
                    delays.insert(name.clone(), delay);
                    retries.insert(name, Instant::now() + delay);
                }
            }
            Ok(Event::Maintained(result)) => {
                maintaining = false;
                match result {
                    Ok(Some(update)) => {
                        log(
                            store,
                            &message!(
                                "Updated Overcast to {}",
                                "Overcast 已更新至 {}",
                                update.version
                            ),
                        );
                        return Ok(Exit::Restart);
                    }
                    Ok(None) => {}
                    Err(error) => log(
                        store,
                        &message!("Scheduled update failed: {error}", "定时更新失败：{error}"),
                    ),
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                let due: Vec<_> = retries
                    .iter()
                    .filter(|(_, at)| **at <= now)
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in due {
                    retries.remove(&name);
                    let Some(unit) = deployment.units.iter().find(|unit| unit.name == name) else {
                        continue;
                    };
                    if let Err(error) = orchestrator.start(unit) {
                        log(
                            store,
                            &message!(
                                "Could not start {name}: {error}",
                                "{name} 启动失败：{error}"
                            ),
                        );
                        let delay = (delays[&name] * 2).min(BACKOFF);
                        delays.insert(name.clone(), delay);
                        retries.insert(name, now + delay);
                    }
                }
                if maintenance.is_some_and(|at| at <= now) {
                    if !maintaining {
                        maintaining = true;
                        let store = store.clone();
                        let sender = orchestrator.sender.clone();
                        thread::spawn(move || {
                            let result = maintenance::update(&store, &Progress::default());
                            let _ = sender.send(Event::Maintained(result));
                        });
                    }
                    maintenance = deployment
                        .config
                        .maintenance
                        .next()?
                        .map(|delay| now + delay);
                }
            }
        }
    }
}

impl Drop for Orchestrator<'_> {
    fn drop(&mut self) {
        let mut processes: Vec<_> = std::mem::take(&mut self.running).into_values().collect();
        processes.sort_by_key(|process| process.unit.component == Component::Caddy);
        for process in processes {
            process.stop();
        }
    }
}

impl Orchestrator<'_> {
    fn boot(&mut self) -> Result<Deployment> {
        let store = self.store;
        let lock = store.lock_file()?;
        let ownership = lock.try_lock();
        let previous = Deployment::load(store)?;
        let id = previous.id;
        if id.is_nil() || previous.current() {
            self.transition(&previous)?;
            report(store, id, None, None)?;
            return Ok(previous);
        }

        // A foreground start or restart holds the configuration lock until this request completes.
        match ownership {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock)
                if Status::read(store)?.is_some_and(|s| s.id == id && s.activity.is_some()) => {}
            Err(error) => return Err(error.into()),
        }
        report(
            store,
            id,
            Some(tr("Generating deployment", "生成部署").to_owned()),
            None,
        )?;
        let mut restored = None;
        let result = store.apply(
            &previous,
            id,
            self.progress,
            |_, _| Ok(()),
            |_, target, _| {
                let result = self.transition(target);
                restored = Some(result.is_ok() && !target.current());
                result
            },
        );
        let (deployment, warning) = match result {
            Ok(((), target)) => (target, None),
            Err(error) => {
                self.progress.check()?;
                let warning = match restored {
                    None => {
                        self.transition(&previous).map_err(|cause| {
                            message!(
                                "{error}; could not start the previous deployment: {cause}",
                                "{error}；无法启动此前部署：{cause}"
                            )
                        })?;
                        message!(
                            "Using the previous deployment: {error}",
                            "已沿用此前部署：{error}"
                        )
                    }
                    Some(true) => error.to_string(),
                    Some(false) => return Err(error),
                };
                log(store, &warning);
                (previous, Some(warning))
            }
        };
        Status {
            id,
            restored: warning.is_some(),
            error: warning,
            ..Default::default()
        }
        .save(store)?;
        Ok(deployment)
    }

    fn transition(&mut self, target: &Deployment) -> Result<()> {
        let changed: BTreeSet<_> = target
            .units
            .iter()
            .filter(|unit| {
                self.running
                    .get_mut(&unit.name)
                    .is_none_or(|process| process.unit != **unit || process.status().is_some())
            })
            .map(|unit| unit.name.clone())
            .collect();
        let mut obsolete: BTreeSet<_> = self
            .running
            .values()
            .filter(|process| {
                process.unit.component != Component::Caddy
                    && (changed.contains(&process.unit.name)
                        || !target
                            .units
                            .iter()
                            .any(|unit| unit.name == process.unit.name))
            })
            .map(|process| process.unit.name.clone())
            .collect();
        let caddy = self
            .running
            .values()
            .find(|process| process.unit.component == Component::Caddy)
            .map(|process| process.unit.name.clone());
        if let Some(unit) = target.caddy().filter(|unit| changed.contains(&unit.name)) {
            report(
                self.store,
                target.id,
                Some(tr("Preparing Caddy", "准备 Caddy").to_owned()),
                None,
            )?;
            unit.check(self.progress)?;
            for (name, challenge) in &target.challenges {
                let conflicts = |unit: &String| {
                    challenge
                        .ports()
                        .iter()
                        .any(|port| self.running[unit].unit.acme_ports.contains(port))
                };
                if certificate::public(name)
                    && obsolete.iter().any(conflicts)
                    && !certificate::ready(self.store, name)?
                {
                    let blocking: Vec<_> = obsolete.extract_if(.., conflicts).collect();
                    for name in blocking {
                        self.stop_proxy(target.id, &name)?;
                    }
                }
            }
            match caddy
                .as_ref()
                .and_then(|name| self.running.get_mut(name))
                .and_then(|process| process.status().is_none().then_some(process))
                .filter(|process| {
                    process.unit.program == unit.program
                        && process.unit.environment == unit.environment
                }) {
                Some(process) => {
                    reload(&process.unit, unit)?;
                    process.unit = unit.clone();
                }
                None => {
                    if let Some(name) = &caddy {
                        self.stop(name);
                    }
                    self.start(unit)?;
                }
            }
            let certificates = target.certificates();
            report(
                self.store,
                target.id,
                Some(message!(
                    "Preparing certificates: {}",
                    "准备证书：{}",
                    certificates
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(tr(", ", "、"))
                )),
                None,
            )?;
            let process = self.running.get_mut(&unit.name).unwrap();
            certificate::wait(self.store, &certificates, self.progress, || {
                process.check()?;
                Ok(Deployment::load(self.store)?.id == target.id)
            })?;
        } else if target.caddy().is_none()
            && let Some(name) = &caddy
        {
            self.stop(name);
        }
        for unit in target
            .units
            .iter()
            .filter(|unit| unit.component != Component::Caddy && changed.contains(&unit.name))
        {
            report(
                self.store,
                target.id,
                Some(message!(
                    "Checking {} configuration",
                    "检查 {} 配置",
                    unit.component.name()
                )),
                None,
            )?;
            unit.check(self.progress)?;
        }
        for name in obsolete {
            self.stop_proxy(target.id, &name)?;
        }
        for unit in target
            .units
            .iter()
            .filter(|unit| unit.component != Component::Caddy && changed.contains(&unit.name))
        {
            self.progress.check()?;
            report(
                self.store,
                target.id,
                Some(message!("Starting {}", "启动 {}", unit.component.name())),
                None,
            )?;
            self.start(unit)?;
        }
        for process in self.running.values_mut() {
            process.check()?;
        }
        Ok(())
    }

    fn start(&mut self, unit: &Unit) -> Result<()> {
        let logs = self.store.directory.join("logs");
        self.store.create_dir(&logs)?;
        let mut command = unit.command(false);
        let (mut startup, logging) = startup::Startup::prepare(
            unit,
            &mut command,
            logs.join(format!("{}.log", unit.name)),
            self.progress,
        )?;
        isolate(&mut command);
        let mut child = command.spawn().map_err(|error| {
            message!(
                "Could not start {}: {error}",
                "启动 {} 失败：{error}",
                unit.component.name()
            )
        })?;
        drop(command);
        self.generation += 1;
        let (finished, done) = mpsc::sync_channel(1);
        let (sender, name, generation) = (self.sender.clone(), unit.name.clone(), self.generation);
        let notify = self.progress.clone();
        let pid = child.id();
        thread::spawn(move || {
            let status = child.wait();
            let _ = finished.send(
                status
                    .as_ref()
                    .map_or_else(ToString::to_string, ToString::to_string),
            );
            notify.notify();
            let _ = sender.send(Event::Exited(name, generation));
        });
        let mut process = Process {
            unit: unit.clone(),
            pid,
            generation,
            started: Instant::now(),
            done,
            logging,
            exit: None,
        };
        let result = self.progress.until(|| {
            let desired = Deployment::load(self.store)?;
            if !desired.units.contains(unit) {
                return Err(std::io::Error::new(
                    ErrorKind::Interrupted,
                    tr("Deployment superseded", "部署已被替换"),
                )
                .into());
            }
            startup.ready(process.status())
        });
        drop(startup);
        if let Err(error) = result {
            process.stop();
            return Err(message!(
                "Could not start {}: {error}",
                "启动 {} 失败：{error}",
                unit.name
            )
            .into());
        }
        self.running.insert(unit.name.clone(), process);
        Ok(())
    }

    fn stop_proxy(&mut self, id: Uuid, name: &str) -> Result<()> {
        report(
            self.store,
            id,
            Some(message!("Stopping {name}", "停止 {name}")),
            None,
        )?;
        self.stop(name);
        Ok(())
    }

    fn stop(&mut self, name: &str) {
        if let Some(process) = self.running.remove(name) {
            process.stop();
        }
    }
}

impl Process {
    fn status(&mut self) -> Option<&str> {
        if self.exit.is_none() {
            self.exit = self.done.try_recv().ok();
        }
        self.exit.as_deref()
    }

    fn check(&mut self) -> Result<()> {
        if let Some(status) = self.status().map(str::to_owned) {
            return Err(
                message!("{} exited: {status}", "{} 已退出：{status}", self.unit.name).into(),
            );
        }
        Ok(())
    }

    fn stop(mut self) {
        if self.status().is_none() {
            terminate(self.pid);
            if let Err(RecvTimeoutError::Timeout) = self.done.recv_timeout(Duration::from_secs(10))
            {
                kill(self.pid);
                let _ = self.done.recv();
            }
        }
        let _ = self.logging.join();
    }
}

#[cfg(unix)]
fn isolate(command: &mut Command) {
    use nix::sys::signal::SigSet;
    use std::os::unix::process::CommandExt;

    unsafe {
        command.pre_exec(|| {
            SigSet::all().thread_unblock()?;
            #[cfg(target_os = "linux")]
            nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGTERM)?;
            Ok(())
        });
    }
}

#[cfg(windows)]
fn isolate(command: &mut Command) {
    windows::isolate(command);
}

#[cfg(unix)]
fn terminate(pid: u32) {
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGTERM,
    );
}

#[cfg(windows)]
fn terminate(pid: u32) {
    windows::terminate(pid);
}

#[cfg(unix)]
fn kill(pid: u32) {
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    );
}

#[cfg(windows)]
fn kill(pid: u32) {
    windows::kill(pid);
}

fn report(store: &Store, id: Uuid, activity: Option<String>, error: Option<String>) -> Result<()> {
    Status {
        id,
        activity,
        error,
        restored: false,
    }
    .save(store)
}

// Waiting clients learn from the status file when the service stops before applying their deployment.
fn finish(store: &Store, result: Result<()>) -> Result<()> {
    let error = match &result {
        Ok(()) => tr("Service stopped", "服务已停止").to_owned(),
        Err(error) => message!("Service stopped: {error}", "服务已停止：{error}"),
    };
    let id = Deployment::load(store).map_or_else(|_| Uuid::nil(), |deployment| deployment.id);
    let _ = report(store, id, None, Some(error));
    result
}

fn log(store: &Store, message: &str) {
    let logs = store.directory.join("logs");
    let time = humantime::format_rfc3339_seconds(std::time::SystemTime::now());
    let line = format!("{time} {message}\n");
    if let Err(error) = fs::create_dir_all(&logs)
        .and_then(|()| log::Log::open(logs.join("overcast.log")))
        .and_then(|mut log| log.append(line.as_bytes()))
    {
        eprintln!("{error}: {message}");
    }
}

fn reload(active: &Unit, unit: &Unit) -> Result<()> {
    let config: serde_json::Value = serde_json::from_slice(&fs::read(&active.config)?)?;
    let address = config["admin"]["listen"]
        .as_str()
        .ok_or(tr("Missing Caddy admin address", "缺少 Caddy 管理地址"))?;
    execute(
        Command::new(&unit.program)
            .args(["reload", "--config"])
            .arg(&unit.config)
            .args(["--address", address]),
    )?;
    Ok(())
}

pub(crate) fn execute(command: &mut Command) -> Result<String> {
    let output = command.output().map_err(|error| {
        message!(
            "Could not run {}: {error}",
            "执行 {} 失败：{error}",
            command.get_program().to_string_lossy()
        )
    })?;
    if !output.status.success() {
        let detail = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Err(message!(
            "{} failed: {}",
            "{} 执行失败：{}",
            command.get_program().to_string_lossy(),
            detail.trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}
