use crate::language::{message, text as tr};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::BufReader,
    path::{Path, PathBuf},
    process::Command,
    thread,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, tempdir_in};
use termina::style::StyleExt;
use ureq::Agent;

use crate::{
    Result,
    config::{Config, Store},
    progress::{Progress, Step},
    resource::{self, Asset, Release, Resources},
    tui::{Action, Item, Menu, Screen},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Component {
    Overcast,
    Xray,
    SingBox,
    Mihomo,
    Caddy,
    Usque,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Preview(bool),
    Cloudflare(bool),
}

impl Channel {
    fn label(self) -> &'static str {
        match self {
            Self::Preview(false) => tr("Stable", "稳定版"),
            Self::Preview(true) => tr("Include prereleases", "包含预览版"),
            Self::Cloudflare(false) => tr("Standard", "标准版"),
            Self::Cloudflare(true) => tr("Cloudflare", "Cloudflare 版"),
        }
    }

    fn toggle(self) -> Self {
        match self {
            Self::Preview(enabled) => Self::Preview(!enabled),
            Self::Cloudflare(enabled) => Self::Cloudflare(!enabled),
        }
    }

    pub fn cloudflare(self) -> bool {
        self == Self::Cloudflare(true)
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub tag: String,
    pub version: String,
    pub asset: u64,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<String>,
}

struct Candidate {
    release: Release,
    cloudflare: Option<String>,
}

impl Installed {
    pub fn directory(&self, store: &Store, component: Component) -> Result<PathBuf> {
        let parent = component.directory(store, &self.tag)?;
        Ok(match &self.cloudflare {
            Some(version) => {
                semver::Version::parse(version.trim_start_matches('v'))?;
                parent.join(format!("{}-cloudflare-{version}", self.asset))
            }
            None => parent.join(self.asset.to_string()),
        })
    }
}

struct Package<'a> {
    asset: &'a Asset,
    member: String,
    version: String,
}

enum Prepared {
    Program(Installed),
    Overcast(Option<crate::update::Update>),
}

impl Prepared {
    fn apply(
        self,
        store: &Store,
        component: Component,
        change: Option<Channel>,
        progress: &Progress,
    ) -> Result<Option<crate::update::Installed>> {
        let set_channel = |config: &mut Config| {
            change.and_then(|channel| config.components.insert(component, channel))
        };
        let update = match self {
            Self::Program(program) => {
                store.update(progress, |config, resources| {
                    set_channel(config);
                    resources.components.insert(component, program);
                    Ok(())
                })?;
                return Ok(None);
            }
            Self::Overcast(update) => update,
        };
        if change.is_none() {
            return update.map(|v| v.install(store, progress)).transpose();
        }
        let previous = store.update(progress, |config, _| Ok(set_channel(config)))?;
        match update.map(|v| v.install(store, progress)).transpose() {
            Ok(installed) => Ok(installed),
            Err(error) => {
                store.update(&Progress::default(), |config, _| {
                    if let Some(channel) = previous {
                        config.components.insert(component, channel);
                    } else {
                        config.components.remove(&component);
                    }
                    Ok(())
                })?;
                Err(error)
            }
        }
    }
}

impl Component {
    pub const ALL: [Self; 6] = [
        Self::Overcast,
        Self::Xray,
        Self::SingBox,
        Self::Mihomo,
        Self::Caddy,
        Self::Usque,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Overcast => "overcast",
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
            Self::Caddy => "caddy",
            Self::Usque => "usque",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Overcast => "Overcast",
            Self::Xray => "Xray",
            Self::SingBox => "sing-box",
            Self::Mihomo => "Mihomo",
            Self::Caddy => "Caddy",
            Self::Usque => "usque",
        }
    }

    fn repository(self) -> &'static str {
        match self {
            Self::Overcast => "zetaloop/overcast",
            Self::Xray => "XTLS/Xray-core",
            Self::SingBox => "SagerNet/sing-box",
            Self::Mihomo => "MetaCubeX/mihomo",
            Self::Caddy => "caddyserver/caddy",
            Self::Usque => "Diniboy1123/usque",
        }
    }

    fn binary(self) -> String {
        format!("{}{}", self.key(), env::consts::EXE_SUFFIX)
    }

    pub fn version(self, resources: &Resources) -> Option<&str> {
        match self {
            Self::Overcast => Some(env!("CARGO_PKG_VERSION")),
            _ => resources.components.get(&self).map(|v| v.version.as_str()),
        }
    }

    pub fn program(self, store: &Store, installed: &Installed) -> Result<PathBuf> {
        Ok(installed.directory(store, self)?.join(&installed.path))
    }

    pub fn ensure(
        self,
        store: &Store,
        channel: Channel,
        resources: &mut Resources,
        progress: &Progress,
    ) -> Result<()> {
        if let Some(installed) = resources.components.get(&self)
            && installed.cloudflare.is_some() == channel.cloudflare()
            && self.program(store, installed)?.try_exists()?
        {
            return Ok(());
        }
        let client = resource::client();
        let current = resources.components.get(&self);
        let release = self.release(&client, current, channel, progress)?;
        let program = self.install(store, &client, &release, current, progress)?;
        resources.components.insert(self, program);
        Ok(())
    }

    fn directory(self, store: &Store, version: &str) -> Result<PathBuf> {
        if version.is_empty()
            || Path::new(version)
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(tr(
                "The component version is not a valid release tag",
                "组件版本不是有效的发布标签",
            )
            .into());
        }
        Ok(store
            .directory
            .join("components")
            .join(self.key())
            .join(version))
    }

    fn release(
        self,
        client: &Agent,
        current: Option<&Installed>,
        channel: Channel,
        progress: &Progress,
    ) -> Result<Candidate> {
        let step = progress.activity(tr("Checking releases", "查询版本"));
        let url = url::Url::parse(&format!(
            "https://api.github.com/repos/{}/releases",
            self.repository()
        ))?;
        let release = if let Some(program) = current.filter(|_| !channel.cloudflare()) {
            let mut url = url.clone();
            url.path_segments_mut()
                .map_err(|_| tr("Invalid release URL", "版本地址格式不正确"))?
                .extend(["tags", &program.tag]);
            resource::json(client, url.as_str(), progress, &step)?
        } else if channel == Channel::Preview(true) {
            let mut releases: Vec<Release> = resource::json(client, url.as_str(), progress, &step)?;
            if self == Self::Mihomo
                && !releases
                    .iter()
                    .any(|release| release.tag_name == "Prerelease-Alpha")
            {
                let mut url = url.clone();
                url.path_segments_mut()
                    .map_err(|_| tr("Invalid release URL", "版本地址格式不正确"))?
                    .extend(["tags", "Prerelease-Alpha"]);
                releases.push(resource::json(client, url.as_str(), progress, &step)?);
            }
            releases
                .into_iter()
                .filter(|release| !release.draft)
                .map(|release| {
                    let published = release.published_at.as_deref().unwrap_or_default();
                    let date = self
                        .package(&release)
                        .map_or(published, |p| p.asset.updated_at.as_str().max(published))
                        .to_owned();
                    (date, release)
                })
                .max_by(|(left, _), (right, _)| left.cmp(right))
                .map(|(_, release)| release)
                .ok_or(tr("No releases found", "发布列表中没有已发布版本"))?
        } else {
            let mut url = url;
            url.path_segments_mut()
                .map_err(|_| tr("Invalid release URL", "版本地址格式不正确"))?
                .push("latest");
            resource::json(client, url.as_str(), progress, &step)?
        };
        let cloudflare = if channel.cloudflare() {
            #[derive(Deserialize)]
            struct Module {
                #[serde(rename = "Version")]
                version: String,
            }
            let module: Module = resource::json(
                client,
                "https://proxy.golang.org/github.com/caddy-dns/cloudflare/@latest",
                progress,
                &step,
            )?;
            semver::Version::parse(module.version.trim_start_matches('v'))?;
            Some(module.version)
        } else {
            None
        };
        let candidate = Candidate {
            release,
            cloudflare,
        };
        step.finish(self.version_label(&candidate)?);
        Ok(candidate)
    }

    fn version_label(self, candidate: &Candidate) -> Result<String> {
        let version = self.package(&candidate.release)?.version;
        Ok(match &candidate.cloudflare {
            Some(plugin) => format!("{version} + Cloudflare {plugin}"),
            None => version,
        })
    }

    fn package(self, release: &Release) -> Result<Package<'_>> {
        let architecture = match env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "x86" => "386",
            "loongarch64" => "loong64",
            "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
            "powerpc64" => "ppc64",
            architecture => architecture,
        };
        let system = env::consts::OS;
        let version = release.tag_name.trim_start_matches('v');
        let extension = if cfg!(windows) { "zip" } else { "tar.gz" };
        let (name, member) = match self {
            Self::Overcast => {
                let platform = match system {
                    "windows" => "pc-windows-msvc",
                    "linux" => "unknown-linux-musl",
                    "macos" => "apple-darwin",
                    _ => {
                        return Err(message!(
                            "No Overcast binary for {system}",
                            "没有提供 {system} 版 Overcast"
                        )
                        .into());
                    }
                };
                (
                    format!(
                        "overcast-{}-{platform}{}",
                        env::consts::ARCH,
                        env::consts::EXE_SUFFIX
                    ),
                    self.binary(),
                )
            }
            Self::Xray => {
                let architecture = match architecture {
                    "amd64" => "64",
                    "arm64" => "arm64-v8a",
                    "386" => "32",
                    architecture => architecture,
                };
                (format!("Xray-{system}-{architecture}.zip"), self.binary())
            }
            Self::SingBox => {
                let system = if system == "macos" { "darwin" } else { system };
                (
                    format!("sing-box-{version}-{system}-{architecture}.{extension}"),
                    self.binary(),
                )
            }
            Self::Mihomo => {
                let system = if system == "macos" { "darwin" } else { system };
                #[cfg(target_arch = "x86_64")]
                let architecture = amd64();
                let extension = if cfg!(windows) { "zip" } else { "gz" };
                let member = format!("mihomo-{system}-{architecture}{}", env::consts::EXE_SUFFIX);
                if release.tag_name == "Prerelease-Alpha" {
                    let prefix = format!("mihomo-{system}-{architecture}-");
                    let suffix = format!(".{extension}");
                    let (asset, version) = release
                        .assets
                        .iter()
                        .filter_map(|asset| {
                            let version =
                                asset.name.strip_prefix(&prefix)?.strip_suffix(&suffix)?;
                            version.starts_with("alpha-").then_some((asset, version))
                        })
                        .max_by_key(|(asset, _)| &asset.updated_at)
                        .ok_or_else(|| {
                            message!(
                                "No Mihomo Alpha binary for {system}/{architecture}",
                                "Mihomo Alpha 没有提供 {system}/{architecture} 程序"
                            )
                        })?;
                    return Ok(Package {
                        asset,
                        member,
                        version: version.to_owned(),
                    });
                }
                (
                    format!(
                        "mihomo-{system}-{architecture}-{}.{extension}",
                        release.tag_name
                    ),
                    member,
                )
            }
            Self::Caddy => {
                let system = if system == "macos" { "mac" } else { system };
                (
                    format!("caddy_{version}_{system}_{architecture}.{extension}"),
                    self.binary(),
                )
            }
            Self::Usque => {
                let system = if system == "macos" { "darwin" } else { system };
                (
                    format!("usque_{version}_{system}_{architecture}.zip"),
                    self.binary(),
                )
            }
        };
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .ok_or_else(|| {
                message!(
                    "{} {} does not include {name}",
                    "{} {} 没有提供 {name}",
                    self.name(),
                    release.tag_name
                )
            })?;
        Ok(Package {
            asset,
            member,
            version: release.tag_name.clone(),
        })
    }

    fn prepare(
        self,
        store: &Store,
        client: &Agent,
        candidate: &Candidate,
        current: Option<&Installed>,
        progress: &Progress,
    ) -> Result<Prepared> {
        match self {
            Self::Overcast => Ok(Prepared::Overcast(crate::update::Update::prepare(
                client,
                self.package(&candidate.release)?.asset,
                &candidate.release.tag_name,
                progress,
            )?)),
            _ => Ok(Prepared::Program(
                self.install(store, client, candidate, current, progress)?,
            )),
        }
    }

    fn install(
        self,
        store: &Store,
        client: &Agent,
        candidate: &Candidate,
        current: Option<&Installed>,
        progress: &Progress,
    ) -> Result<Installed> {
        let release = &candidate.release;
        let Package { asset, member, .. } = self.package(release)?;
        let mut installed = Installed {
            tag: release.tag_name.clone(),
            version: self.version_label(candidate)?,
            asset: asset.id,
            path: PathBuf::new(),
            cloudflare: candidate.cloudflare.clone(),
        };
        let directory = installed.directory(store, self)?;
        if !directory.try_exists()? {
            let parent = directory.parent().unwrap();
            store.create_dir(parent)?;
            let unpacked = tempdir_in(parent)?;
            if let Some(plugin) = &candidate.cloudflare {
                let base = current.map(|v| self.program(store, v)).transpose()?;
                let stage = tempdir_in(parent)?;
                let binary = if let Some(path) = base
                    && path.try_exists()?
                {
                    let copy = stage.path().join(&member);
                    fs::copy(path, &copy)?;
                    copy
                } else {
                    download(client, asset, &member, stage.path(), progress)?
                };
                let step = progress.activity(tr(
                    "Installing Caddy with Cloudflare",
                    "安装 Cloudflare 版 Caddy",
                ));
                cloudflare(&binary, &installed.tag, plugin)?;
                fs::rename(binary, unpacked.path().join(&member))?;
                step.finish(&installed.version);
            } else {
                download(client, asset, &member, unpacked.path(), progress)?;
            }
            for path in files(unpacked.path())? {
                progress.check()?;
                if path.symlink_metadata()?.is_file() {
                    OpenOptions::new().write(true).open(path)?.sync_all()?;
                }
            }
            match fs::rename(unpacked.path(), &directory) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
                    ) && directory.is_dir() => {}
                Err(error) => return Err(error.into()),
            }
        }
        installed.path = binary(&directory, &member)?
            .strip_prefix(&directory)?
            .to_owned();
        progress.check()?;
        let detail = format!("{} {}", self.name(), installed.version);
        progress.record(tr("Ready", "准备完成"), &detail);
        Ok(installed)
    }
}

fn binary(directory: &Path, member: &str) -> Result<PathBuf> {
    files(directory)?
        .into_iter()
        .find(|path| path.file_name().is_some_and(|name| name == member) && path.is_file())
        .ok_or_else(|| {
            message!(
                "{} does not contain {member}",
                "{} 中没有找到 {member}",
                directory.display()
            )
            .into()
        })
}

fn download(
    client: &Agent,
    asset: &Asset,
    member: &str,
    directory: &Path,
    progress: &Progress,
) -> Result<PathBuf> {
    let mut download = NamedTempFile::new_in(directory.parent().unwrap())?;
    asset.download(client, download.as_file_mut(), progress)?;
    let step = progress.activity(tr("Extracting binary", "展开程序"));
    unpack(
        download.as_file_mut(),
        &asset.name,
        member,
        directory,
        progress,
        &step,
    )?;
    progress.check()?;
    let path = binary(directory, member)?;
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    step.finish(member);
    Ok(path)
}

fn cloudflare(binary: &Path, version: &str, plugin: &str) -> Result<()> {
    use crate::service::execute;
    let installed = || -> Result<Option<String>> {
        let modules = execute(Command::new(binary).args([
            "list-modules",
            "--skip-standard",
            "--versions",
            "--json",
        ]))?;
        let modules: Vec<serde_json::Value> = serde_json::from_str(&modules)?;
        Ok(modules
            .iter()
            .find(|m| m["module_name"] == "dns.providers.cloudflare")
            .and_then(|m| m["version"].as_str())
            .map(str::to_owned))
    };
    let mut command = Command::new(binary);
    if installed()?.as_deref() == Some(plugin) {
        command.arg("upgrade");
    } else {
        command
            .arg("add-package")
            .arg(format!("github.com/caddy-dns/cloudflare@{plugin}"));
    }
    execute(command.arg("--keep-backup"))?;
    let actual = execute(Command::new(binary).arg("version"))?;
    if actual.split_whitespace().next() != Some(version) || installed()?.as_deref() != Some(plugin)
    {
        return Err(message!(
            "Caddy did not provide {version} with Cloudflare {plugin}",
            "Caddy 返回的程序与所需版本不符：Caddy {version}，Cloudflare {plugin}"
        )
        .into());
    }
    Ok(())
}

fn unpack(
    source: &mut File,
    name: &str,
    member: &str,
    destination: &Path,
    progress: &Progress,
    step: &Step,
) -> Result<()> {
    let source = resource::Reader { source, progress };
    if name.ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(source)?;
        archive.extract(destination)?;
    } else if name.ends_with(".tar.gz") {
        let mut archive = tar::Archive::new(GzDecoder::new(BufReader::new(source)));
        archive.unpack(destination)?;
        std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
    } else if name.ends_with(".gz") {
        resource::copy(
            &mut GzDecoder::new(BufReader::new(source)),
            &mut File::create(destination.join(member))?,
            progress,
            step,
        )?;
    } else {
        return Err(message!(
            "Unsupported package format: {name}",
            "不支持的程序包格式：{name}"
        )
        .into());
    }
    progress.check()
}

fn files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut directories = vec![directory.to_owned()];
    let mut paths = Vec::new();
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                directories.push(path.clone());
            }
            paths.push(path);
        }
    }
    Ok(paths)
}

#[cfg(target_arch = "x86_64")]
fn amd64() -> &'static str {
    let v2 = std::is_x86_feature_detected!("cmpxchg16b")
        && std::is_x86_feature_detected!("popcnt")
        && std::is_x86_feature_detected!("sse3")
        && std::is_x86_feature_detected!("ssse3")
        && std::is_x86_feature_detected!("sse4.1")
        && std::is_x86_feature_detected!("sse4.2")
        && std::arch::x86_64::__cpuid(0x8000_0001).ecx & 1 != 0;
    if !v2 {
        return "amd64-v1";
    }
    if std::is_x86_feature_detected!("avx")
        && std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("bmi1")
        && std::is_x86_feature_detected!("bmi2")
        && std::is_x86_feature_detected!("f16c")
        && std::is_x86_feature_detected!("fma")
        && std::is_x86_feature_detected!("lzcnt")
        && std::is_x86_feature_detected!("movbe")
    {
        "amd64-v3"
    } else {
        "amd64-v2"
    }
}

pub fn edit(
    screen: &mut Screen,
    store: &Store,
    client: &Agent,
    component: Component,
) -> Result<Option<crate::update::Installed>> {
    let mut selected = 0;
    let mut notice = String::new();
    let mut latest = String::new();
    loop {
        let config = store.load()?;
        let resources = Resources::load(store)?;
        let channel = config.channel(component);
        let installed = resources.components.get(&component);
        let own = component == Component::Overcast;
        let version = component
            .version(&resources)
            .unwrap_or(tr("Not installed", "未安装"));
        let package = if own { crate::update::channel()? } else { None };
        let mut heading = message!("Current version: {version}", "当前版本：{version}");
        if let Some(channel) = package.as_ref().map(|c| &c.name) {
            heading.push_str(&message!(
                " (installed via {channel})",
                "（{channel} 安装）"
            ));
        }
        let mut items = [
            Item::new(
                "install",
                tr("Install latest version", "安装最新版").stylized(),
            ),
            Item::new("check", tr("Check for updates", "检查更新").stylized()),
            Item::new("channel", tr("Update channel", "更新渠道").stylized()),
            Item::new("back", tr("Back", "返回").stylized()),
        ];
        items[0].value.clone_from(&latest);
        items[2].value = channel.label().to_owned();
        items[2].show_value = true;
        let menu = Menu {
            title: component.name(),
            heading: &heading,
            items: &items,
            help: tr(
                "Arrow keys to select\nEnter to confirm\nEsc to go back",
                "方向键 选择\n回车键 确定\nEsc 返回",
            ),
        };
        match screen.select(&menu, &mut selected, &notice)? {
            Action::Back => return Ok(None),
            Action::Select => {}
            _ => continue,
        }
        let result = match items[selected].key.as_str() {
            "check" => screen
                .work(
                    tr("Checking releases", "查询版本"),
                    component.name(),
                    |progress| {
                        let candidate = component.release(client, None, channel, progress)?;
                        component.version_label(&candidate)
                    },
                )
                .map(|version| {
                    latest = version;
                }),
            "channel" if !own && installed.is_none() => screen
                .work(component.name(), "", |progress| {
                    store.update(progress, |config, _| {
                        config.components.insert(component, channel.toggle());
                        Ok(())
                    })
                })
                .map(|()| latest.clear()),
            "install" | "channel" => {
                let switching = items[selected].key == "channel";
                let target = if switching { channel.toggle() } else { channel };
                if let Some(channel) = package.as_ref().map(|c| &c.name) {
                    let mut selected = 0;
                    let choices = [
                        Item::new("back", tr("Back", "返回").stylized()),
                        Item::new("replace", tr("Update anyway", "仍然更新").stylized()),
                    ];
                    let heading = message!(
                        "This will replace the executable installed by {channel}.",
                        "当前程序由 {channel} 安装，此操作会替换它。"
                    );
                    let menu = Menu {
                        title: tr("Update Overcast", "更新 Overcast"),
                        heading: &heading,
                        items: &choices,
                        help: menu.help,
                    };
                    if !matches!(screen.select(&menu, &mut selected, "")?, Action::Select)
                        || selected == 0
                    {
                        continue;
                    }
                }
                let result = screen.work(
                    tr("Installing component", "安装组件"),
                    component.name(),
                    |progress| {
                        let candidate = component.release(client, None, target, progress)?;
                        let version = component.version_label(&candidate)?;
                        let prepared =
                            component.prepare(store, client, &candidate, installed, progress)?;
                        let updated = prepared.apply(
                            store,
                            component,
                            switching.then_some(target),
                            progress,
                        )?;
                        Ok((version, updated))
                    },
                );
                match result {
                    Ok((_, Some(update))) => return Ok(Some(update)),
                    Ok((version, None)) => {
                        latest = version;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            _ => return Ok(None),
        };
        notice = result
            .err()
            .map_or_else(String::new, |error| error.to_string());
    }
}

pub fn update(
    store: &Store,
    config: &crate::config::Config,
    resources: &mut Resources,
    progress: &Progress,
) -> Result<Option<crate::update::Update>> {
    let client = resource::client();
    let standalone = crate::update::channel()?.is_none();
    let prepared = thread::scope(|scope| {
        let tasks: Vec<_> = Component::ALL
            .into_iter()
            .filter(|component| match component {
                Component::Overcast => standalone,
                _ => resources.components.contains_key(component),
            })
            .map(|component| {
                let progress = progress.group(component.name());
                let client = &client;
                let channel = config.channel(component);
                let installed = resources.components.get(&component);
                scope.spawn(move || {
                    let result = component
                        .release(client, None, channel, &progress)
                        .and_then(|candidate| {
                            component.prepare(store, client, &candidate, installed, &progress)
                        });
                    if let Err(error) = &result {
                        progress.fail(&error.to_string());
                    }
                    result.map(|value| (component, value))
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| {
                task.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let mut update = None;
    for (component, value) in prepared {
        match value {
            Prepared::Program(installed) => {
                resources.components.insert(component, installed);
            }
            Prepared::Overcast(program) => update = program,
        }
    }
    Ok(update)
}
