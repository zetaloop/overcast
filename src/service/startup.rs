use crate::language::{message, text as tr};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::Duration,
};

use notify::{RecursiveMode, Watcher};
use serde::Deserialize;
use tempfile::TempPath;

use super::{Unit, log::Log};
use crate::{Result, component::Component, progress::Progress};

pub(super) struct Startup {
    signal: Signal,
    received: Receiver<Result<()>>,
}

enum Signal {
    Message,
    Caddy(Pingback),
    Mihomo {
        receipt: TempPath,
        _watch: notify::RecommendedWatcher,
        errors: Receiver<notify::Error>,
        writer: Option<io::PipeWriter>,
    },
}

impl Startup {
    pub fn prepare(
        unit: &Unit,
        command: &mut Command,
        log: PathBuf,
        progress: &Progress,
    ) -> Result<(Self, thread::JoinHandle<()>)> {
        let mut output = Log::open(log)?;
        let (reader, writer) = io::pipe()?;
        command
            .stdin(Stdio::null())
            .stdout(writer.try_clone()?)
            .stderr(writer.try_clone()?);
        let (send, received) = mpsc::channel();
        let changed = progress.clone();
        let report = move |result| {
            if send.send(result).is_ok() {
                changed.notify();
            }
        };
        let mut names = BTreeSet::new();
        let component = unit.component;
        let signal = match component {
            Component::Xray | Component::SingBox => Signal::Message,
            Component::Caddy => Signal::Caddy(Pingback::listen(command, report.clone())?),
            Component::Mihomo => {
                #[derive(Deserialize)]
                struct Listeners {
                    listeners: Vec<Listener>,
                }
                #[derive(Deserialize)]
                struct Listener {
                    name: String,
                }
                let config: Listeners =
                    serde_json::from_reader(BufReader::new(File::open(&unit.config)?))?;
                names.extend(config.listeners.into_iter().map(|entry| entry.name));
                let directory = unit.config.parent().unwrap();
                let receipt = tempfile::NamedTempFile::new_in(directory)?.into_temp_path();
                let filename = receipt.file_name().unwrap().to_str().unwrap();
                command
                    .arg("-post-up")
                    .arg(format!("echo ready > {filename}"));
                let (send, errors) = mpsc::channel();
                let changed = progress.clone();
                let path = receipt.to_path_buf();
                let mut watch =
                    notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                        match event {
                            Ok(event) if !event.kind.is_access() && event.paths.contains(&path) => {
                            }
                            Err(error) => {
                                let _ = send.send(error);
                            }
                            _ => return,
                        }
                        changed.notify();
                    })?;
                watch.watch(directory, RecursiveMode::NonRecursive)?;
                Signal::Mihomo {
                    receipt,
                    _watch: watch,
                    errors,
                    writer: Some(writer),
                }
            }
            Component::Usque | Component::Overcast => {
                unreachable!("maintenance program in deployment")
            }
        };
        let pingback = match &signal {
            Signal::Caddy(pingback) => Some(pingback.finished.clone()),
            _ => None,
        };
        let logging = thread::Builder::new().spawn(move || {
            let mut reader = BufReader::new(reader);
            let result = message(
                component,
                &mut reader,
                &mut output,
                names,
                pingback.as_deref(),
            );
            if pingback.is_none() || result.is_err() {
                report(result);
            }
            if let Err(error) = output.copy(&mut reader) {
                eprintln!("{}: {error}", component.name());
                // A failed log write must not close the running core's output pipe.
                let _ = io::copy(&mut reader, &mut io::sink());
            }
        })?;
        Ok((Self { signal, received }, logging))
    }

    pub fn ready(&mut self, exited: Option<&str>) -> Result<bool> {
        if let Signal::Mihomo {
            receipt,
            errors,
            writer,
            ..
        } = &mut self.signal
        {
            if let Ok(error) = errors.try_recv() {
                return Err(error.into());
            }
            if exited.is_some() {
                writer.take();
            } else if receipt.metadata()?.len() > 0
                && let Some(mut pipe) = writer.take()
            {
                // Queue the post-up receipt behind all listener messages, even during rotation.
                pipe.write_all(POST_UP)?;
            }
        }
        match self.received.try_recv() {
            Ok(result) => result?,
            Err(TryRecvError::Empty) => return Ok(false),
            Err(TryRecvError::Disconnected) => {
                return Err(tr("Startup status channel closed", "启动结果通道已关闭").into());
            }
        }
        if let Some(status) = exited {
            return Err(message!(
                "Process exited during startup: {status}",
                "进程在启动时退出：{status}"
            )
            .into());
        }
        Ok(true)
    }
}

const POST_UP: &[u8] = b"\0\n";

fn message(
    component: Component,
    reader: &mut impl BufRead,
    output: &mut Log,
    expected: BTreeSet<String>,
    pingback: Option<&AtomicBool>,
) -> Result<()> {
    let mut missing = expected.clone();
    let mut listening = Ok(());
    let mut line = Vec::new();
    let mut last = String::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)?;
        if pingback.is_some_and(|done| done.load(Ordering::Acquire)) {
            if read != 0 {
                output.append(&line)?;
            }
            return Ok(());
        }
        if read == 0 {
            return Err(if last.is_empty() {
                tr(
                    "Process closed its output before reporting startup",
                    "进程在发出启动结果前关闭了输出",
                )
                .into()
            } else {
                last.into()
            });
        }
        if component == Component::Mihomo && line == POST_UP {
            listening?;
            if !missing.is_empty() {
                return Err(message!(
                    "No startup status for listeners: {}",
                    "以下监听没有返回启动结果：{}",
                    missing.into_iter().collect::<Vec<_>>().join(tr(", ", "、"))
                )
                .into());
            }
            return Ok(());
        }
        output.append(&line)?;
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        let ready = match component {
            Component::Xray => text.rsplit_once("core: Xray ").is_some_and(|(_, tail)| {
                tail.strip_suffix(" started")
                    .is_some_and(|v| !v.is_empty() && !v.contains(char::is_whitespace))
            }),
            Component::SingBox => text.contains("sing-box started (") && text.ends_with("s)"),
            Component::Mihomo => {
                if listening.is_ok() {
                    listening = listener(&expected, &mut missing, text);
                }
                false
            }
            Component::Caddy => false,
            _ => unreachable!(),
        };
        if ready {
            return Ok(());
        }
        if !text.is_empty() {
            last.clear();
            last.push_str(text);
        }
    }
}

fn listener(expected: &BTreeSet<String>, missing: &mut BTreeSet<String>, line: &str) -> Result<()> {
    let message = line
        .split_once("msg=")
        .map_or(line, |(_, text)| text.trim_matches('"'));
    if let Some(text) = message.strip_prefix("Listener ")
        && let Some((name, _)) = text.split_once(" listen err: ")
        && expected.contains(name)
    {
        return Err(message.to_owned().into());
    }
    if let Some((prefix, _)) = message.split_once("proxy listening at: ")
        && let Some((_, name)) = prefix.split_once('[')
        && let Some((name, _)) = name.split_once(']')
    {
        missing.remove(name);
    }
    Ok(())
}

struct Pingback {
    address: SocketAddr,
    finished: Arc<AtomicBool>,
}

impl Pingback {
    fn listen(
        command: &mut Command,
        report: impl FnOnce(Result<()>) + Send + 'static,
    ) -> Result<Self> {
        let listener = TcpListener::bind(
            &[
                SocketAddr::from(([127, 0, 0, 1], 0)),
                SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
            ][..],
        )?;
        let address = listener.local_addr()?;
        let mut token = [0; 32];
        getrandom::fill(&mut token).map_err(|error| {
            message!(
                "Could not generate Caddy startup acknowledgement: {error}",
                "生成 Caddy 启动回执失败：{error}"
            )
        })?;
        let (input, mut writer) = io::pipe()?;
        writer.write_all(&token)?;
        command
            .arg("--pingback")
            .arg(address.to_string())
            .stdin(input);
        let finished = Arc::new(AtomicBool::new(false));
        let closed = finished.clone();
        thread::Builder::new().spawn(move || {
            let result = (|| -> Result<()> {
                loop {
                    let (mut peer, _) = listener.accept()?;
                    if closed.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    peer.set_read_timeout(Some(Duration::from_secs(1)))?;
                    let mut bytes = [0; 32];
                    if peer.read_exact(&mut bytes).is_ok() && bytes == token {
                        return Ok(());
                    }
                }
            })();
            closed.store(true, Ordering::Release);
            report(result);
        })?;
        Ok(Self { address, finished })
    }
}

impl Drop for Pingback {
    fn drop(&mut self) {
        if !self.finished.swap(true, Ordering::AcqRel) {
            let _ = TcpStream::connect(self.address);
        }
    }
}
