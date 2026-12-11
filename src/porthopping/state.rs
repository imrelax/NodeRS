//! 规则状态管理：保证「进程挂了但规则还在」能被发现并清理。
//!
//! 每个实例在 `/run/xboard-node/port-hopping/<owner>.json` 落一份记录，
//! 记录里带 pid、boot id 和规则描述。启动时扫描目录，把「进程已死」的
//! 记录对应规则删掉——这是避免 SOP §7.5「跳跃规则指向空端口」的关键。

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use super::Spec;
use super::backend::{self, Backend};

/// 一条规则记录
///
/// 字段名保持 PascalCase 以兼容 xboard-node（Go 版）的遗留记录，
/// 否则 `cleanup_stale` 会跳过它们，残留规则（指向已关闭端口）就清不掉。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Record {
    owner: String,
    pid: u32,
    boot: String,
    backend: Backend,
    active: Spec,
    /// Go 版记录的进程身份，本实现不使用，仅用于兼容读取
    #[serde(default, skip_serializing_if = "Option::is_none")]
    process: Option<String>,
    /// Go 版切换中的规则，本实现不使用
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Spec>,
}

/// 端口跳跃管理器
pub struct Manager {
    owner: String,
    dir: PathBuf,
}

impl Manager {
    /// `identity` 通常是「实例名 + 配置路径」，用来派生稳定的 owner 标识。
    pub fn new(identity: &str) -> Self {
        let digest = Sha256::digest(identity.as_bytes());
        let owner = digest[..10]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Self {
            owner,
            dir: state_dir(),
        }
    }

    /// 应用规则：先清理旧规则，再建新规则，最后落记录。
    pub fn apply(&self, spec: &Spec) -> Result<()> {
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("创建状态目录失败: {}", self.dir.display()))?;
        let _guard = LockGuard::acquire(&self.dir.join(".lock"))?;

        if let Some(old) = self.load()? {
            let _ = backend::remove(old.backend, &old.owner, &old.active);
        }

        let backend = Backend::detect();
        backend::add(backend, &self.owner, spec).context("创建端口跳跃规则失败")?;

        let record = Record {
            owner: self.owner.clone(),
            pid: std::process::id(),
            boot: boot_id(),
            backend,
            active: spec.clone(),
            process: None,
            pending: None,
        };
        self.save(&record)?;
        Ok(())
    }

    /// 清理自己的规则与记录（幂等）。
    pub fn cleanup(&self) -> Result<()> {
        if !self.dir.exists() {
            return Ok(());
        }
        let _guard = LockGuard::acquire(&self.dir.join(".lock"))?;
        if let Some(record) = self.load()? {
            let _ = backend::remove(record.backend, &record.owner, &record.active);
        }
        match fs::remove_file(self.record_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).context("删除状态记录失败"),
        }
    }

    /// 启动时清理「进程已死」的残留规则。
    pub fn cleanup_stale() -> Result<()> {
        let dir = state_dir();
        tracing::info!(dir = %dir.display(), "port-hopping: cleanup_stale start");
        if !dir.exists() {
            tracing::info!("port-hopping: state dir absent, skip");
            return Ok(());
        }
        let _guard = LockGuard::acquire(&dir.join(".lock"))?;

        let mut failures = Vec::new();
        for entry in fs::read_dir(&dir).context("读取状态目录失败")? {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(_) => continue,
            };
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let record: Record = match fs::read_to_string(&path)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
            {
                Some(record) => record,
                None => {
                    let _ = fs::remove_file(&path);
                    continue;
                }
            };
            let is_alive = alive(&record);
            tracing::info!(owner = %record.owner, pid = record.pid, boot = %record.boot, alive = is_alive, "port-hopping: record scanned");
            if is_alive {
                continue;
            }
            if let Err(err) = backend::remove(record.backend, &record.owner, &record.active) {
                failures.push(format!("{}: {err}", record.owner));
                continue;
            }
            let _ = fs::remove_file(&path);
        }

        if !failures.is_empty() {
            bail!("部分残留规则清理失败: {}", failures.join("; "));
        }
        Ok(())
    }

    fn record_path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.owner))
    }

    fn load(&self) -> Result<Option<Record>> {
        match fs::read_to_string(self.record_path()) {
            Ok(text) => Ok(serde_json::from_str(&text).ok()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).context("读取状态记录失败"),
        }
    }

    fn save(&self, record: &Record) -> Result<()> {
        let text = serde_json::to_string(record).context("序列化状态记录失败")?;
        let tmp = self.record_path().with_extension("json.tmp");
        fs::write(&tmp, text).context("写入状态记录失败")?;
        fs::rename(&tmp, self.record_path()).context("提交状态记录失败")?;
        Ok(())
    }
}

/// 状态目录，可用环境变量覆盖（测试用）。
fn state_dir() -> PathBuf {
    std::env::var("XBOARD_NODE_PORT_HOPPING_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/run/xboard-node/port-hopping"))
}

/// 当前开机标识，用于识别 PID 复用。
fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// 记录对应的进程是否还活着（同一次开机 + /proc/<pid> 存在）。
fn alive(record: &Record) -> bool {
    if !record.boot.is_empty() && record.boot != boot_id() {
        return false;
    }
    Path::new(&format!("/proc/{}", record.pid)).exists()
}

/// 目录级排它锁，drop 时自动释放。
struct LockGuard {
    _file: File,
}

impl LockGuard {
    fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("打开锁文件失败: {}", path.display()))?;
        // SAFETY: fd 来自 File，调用期间保持有效；flock 只依赖 fd。
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            bail!("获取状态目录锁失败: {}", std::io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // SAFETY: 同上，fd 仍然有效；解锁失败无可挽回，忽略。
        unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[allow(dead_code)]
fn read_all(path: &Path) -> Result<String> {
    let mut buf = String::new();
    File::open(path)?.read_to_string(&mut buf)?;
    Ok(buf)
}
