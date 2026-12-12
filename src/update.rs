use crate::language::{message, text as tr};
use std::{
    env,
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

use semver::Version;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use ureq::Agent;

use crate::{Result, config::Store, progress::Progress, resource::Asset, service};

fn program() -> io::Result<PathBuf> {
    env::current_exe()?.canonicalize()
}

#[derive(serde::Deserialize)]
pub struct Channel {
    pub name: String,
    executable: Option<PathBuf>,
}

fn read_channel(program: &Path) -> Result<Option<Channel>> {
    let path = program.with_extension("channel");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display()).into()),
    };
    let channel: Channel =
        serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    if channel.name.trim().is_empty() {
        return Err(tr("Installation channel name is empty", "安装渠道名称为空").into());
    }
    if channel
        .executable
        .as_ref()
        .is_some_and(|p| !p.is_absolute())
    {
        return Err(tr(
            "The service executable path must be absolute",
            "服务程序需要使用绝对路径",
        )
        .into());
    }
    Ok(Some(channel))
}

pub fn channel() -> Result<Option<Channel>> {
    read_channel(&program()?)
}

pub fn service_program() -> Result<PathBuf> {
    let exe = env::current_exe()?;
    Ok(read_channel(&exe.canonicalize()?)?
        .and_then(|c| c.executable)
        .unwrap_or(exe))
}

fn digest(mut file: impl io::Read) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    let mut text = String::from("sha256:");
    for byte in hash.finalize() {
        write!(text, "{byte:02x}")?;
    }
    Ok(text)
}

pub struct Update {
    target: PathBuf,
    download: NamedTempFile,
    version: String,
}

pub struct Installed {
    pub version: String,
    running: Option<uuid::Uuid>,
    _lock: fs::File,
}

impl Installed {
    pub fn activate(self, store: &Store, progress: &Progress) -> Result<String> {
        if let Some(id) = self.running {
            service::restart(store, id, progress).map_err(|error| {
                message!(
                    "Overcast {} was installed; {error}",
                    "Overcast {} 已安装；{error}",
                    self.version
                )
            })?;
        }
        Ok(self.version)
    }
}

impl Update {
    pub fn prepare(
        client: &Agent,
        asset: &Asset,
        tag: &str,
        progress: &Progress,
    ) -> Result<Option<Self>> {
        let candidate = Version::parse(tag.strip_prefix('v').ok_or(tr(
            "Overcast release tag is missing its v prefix",
            "Overcast 发布标签缺少 v 前缀",
        ))?)?;
        let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
        if candidate.cmp_precedence(&current).is_lt()
            && (current.pre.is_empty() || !candidate.pre.is_empty())
        {
            return Ok(None);
        }
        let expected = asset
            .digest
            .as_deref()
            .filter(|s| s.starts_with("sha256:"))
            .ok_or(tr(
                "Release asset is missing its SHA-256 digest",
                "发布文件缺少 SHA-256 摘要",
            ))?;
        let target = program()?;
        if candidate == current && digest(fs::File::open(&target)?)? == expected {
            progress.record(tr("Current version", "当前版本"), tag);
            return Ok(None);
        }
        let mut download = NamedTempFile::new_in(target.parent().unwrap())?;
        asset.download(client, download.as_file_mut(), progress)?;
        if digest(download.as_file())? != expected {
            return Err(message!(
                "Contents of {} do not match the release digest",
                "{} 的内容与发布文件摘要不符",
                asset.name
            )
            .into());
        }
        #[cfg(unix)]
        download
            .as_file()
            .set_permissions(fs::metadata(&target)?.permissions())?;
        download.as_file().sync_all()?;
        Ok(Some(Self {
            target,
            download,
            version: tag.to_owned(),
        }))
    }

    pub fn install(self, store: &Store, progress: &Progress) -> Result<Installed> {
        let lock = store.lock()?;
        let running = if service::running()? {
            Some(service::Deployment::load(store)?.id)
        } else {
            None
        };
        progress.check()?;
        let step = progress.activity(tr("Update Overcast", "更新 Overcast"));
        let candidate = self.download.into_temp_path();
        #[cfg(unix)]
        fs::rename(&candidate, &self.target)?;
        #[cfg(windows)]
        {
            let retired = self.target.with_added_extension("replaced");
            fs::rename(&self.target, &retired)?;
            if let Err(error) = fs::rename(&candidate, &self.target) {
                fs::rename(&retired, &self.target).map_err(|restore| {
                    message!("Could not install the update: {error}; previous executable at {}: {restore}", "安装新版失败：{error}；旧程序位于 {}：{restore}",
                        retired.display()
                    )
                })?;
                return Err(error.into());
            }
        }
        step.finish(&self.version);
        Ok(Installed {
            version: self.version,
            running,
            _lock: lock,
        })
    }
}

#[cfg(windows)]
pub fn cleanup() -> io::Result<()> {
    match fs::remove_file(program()?.with_added_extension("replaced")) {
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || matches!(error.raw_os_error(), Some(5 | 32)) =>
        {
            Ok(())
        }
        result => result,
    }
}
