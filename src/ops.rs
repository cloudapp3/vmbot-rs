//! Systemd service inspection, control (`start`/`stop`/`restart`/`SIGHUP`),
//! 1-click hardened service installation,journal log tailing with secret redaction,
//! and HTTP `/healthz` probes shared by `wizard`, `tui`, and `status`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::envfile::{
    DEFAULT_INSTALL_BIN_PATH, DEFAULT_SYSTEM_ENV_PATH, DEFAULT_SYSTEMD_UNIT_PATH, EnvDraft,
    render_systemd_unit, write_text_atomic,
};

pub const SYSTEMD_UNIT_NAME: &str = "vmbot-rs";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdAction {
    Start,
    Stop,
    Restart,
    ReloadHup,
}

/// Live service runtime status queried by `vmbot-rs tui` and `vmbot-rs status`.
#[derive(Debug, Clone, Default)]
pub struct ServiceState {
    pub systemd_available: bool,
    pub unit_installed: bool,
    pub active_state: String,
    pub sub_state: String,
    pub enabled: bool,
    pub main_pid: u32,
    pub memory_bytes: Option<u64>,
    pub local_health_ok: Option<bool>,
}

impl ServiceState {
    pub fn is_running(&self) -> bool {
        self.active_state == "active"
    }
}

/// Result of the 1-click systemd installation in Step 5 of the setup wizard.
#[derive(Debug, Clone)]
pub struct InstallReport {
    pub bin_path: PathBuf,
    pub env_path: PathBuf,
    pub unit_path: PathBuf,
    pub active: bool,
}

/// Check whether the current process is running as `root` (`euid == 0`).
pub fn is_root_user() -> bool {
    #[cfg(unix)]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let mut cols = rest.split_whitespace();
                    let _real = cols.next();
                    if let Some(eff) = cols.next() {
                        return eff == "0";
                    }
                }
            }
        }
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Check whether `systemctl` is available on a systemd-booted Linux host.
pub fn is_systemd_host() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Query systemd unit properties and optional local webhook `/healthz` status.
pub async fn query_service_state(unit: &str, webhook_addr: Option<&str>) -> ServiceState {
    let mut state = ServiceState {
        systemd_available: is_systemd_host(),
        active_state: "standalone".to_owned(),
        ..ServiceState::default()
    };

    if state.systemd_available
        && let Some(raw) = run_cmd_timeout(
            "systemctl",
            &[
                "show",
                unit,
                "--no-pager",
                "-p",
                "LoadState,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent",
            ],
            Duration::from_secs(2),
        )
        .await
    {
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let val = v.trim();
            match k.trim() {
                "LoadState" => state.unit_installed = val == "loaded",
                "ActiveState" => state.active_state = val.to_owned(),
                "SubState" => state.sub_state = val.to_owned(),
                "UnitFileState" => state.enabled = val.starts_with("enabled"),
                "MainPID" => state.main_pid = val.parse::<u32>().unwrap_or(0),
                "MemoryCurrent" => {
                    if let Ok(bytes) = val.parse::<u64>()
                        && bytes < u64::MAX
                        && bytes > 0
                    {
                        state.memory_bytes = Some(bytes);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(addr) = webhook_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let host_port = if let Some(port) = addr.strip_prefix("0.0.0.0:") {
            format!("127.0.0.1:{port}")
        } else if let Some(port) = addr.strip_prefix("[::]:") {
            format!("127.0.0.1:{port}")
        } else {
            addr.to_owned()
        };
        let url = format!("http://{host_port}/healthz");
        state.local_health_ok = Some(probe_healthz_url(&url, Duration::from_millis(800)).await);
    }

    state
}

/// Probe an HTTP or HTTPS `/healthz` endpoint and verify HTTP `200`.
pub async fn probe_healthz_url(url: &str, timeout: Duration) -> bool {
    let Ok(client) = reqwest::Client::builder().timeout(timeout).build() else {
        return false;
    };
    match client.get(url).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

/// Fetch recent `journalctl` lines for `vmbot-rs`, redacting any sensitive tokens.
pub async fn fetch_recent_logs(unit: &str, max_lines: usize, secrets: &[String]) -> Vec<String> {
    if !is_systemd_host() {
        return vec!["当前非 systemd 环境（独立进程模式运行中）。".to_owned()];
    }
    let count = max_lines.to_string();
    let Some(out) = run_cmd_timeout(
        "journalctl",
        &["-u", unit, "-n", &count, "--no-pager", "-o", "short-iso"],
        Duration::from_secs(2),
    )
    .await
    else {
        return vec!["暂无 journalctl 日志（可能尚未安装服务或权限不足）。".to_owned()];
    };

    let mut lines: Vec<String> = out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| redact_line(line, secrets))
        .collect();
    if lines.is_empty() {
        lines.push("暂无日志输出。".to_owned());
    }
    lines
}

fn redact_line(raw: &str, secrets: &[String]) -> String {
    let mut out = raw.to_owned();
    for s in secrets {
        let trimmed = s.trim();
        if trimmed.len() >= 8 && out.contains(trimmed) {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    out
}

/// Trigger `start`, `stop`, `restart`, or `SIGHUP` hot-reload on `vmbot-rs.service`.
pub async fn control_systemd_service(unit: &str, action: SystemdAction) -> Result<(), String> {
    if !is_systemd_host() {
        return Err("当前主机未运行 systemd".to_owned());
    }
    let args: Vec<&str> = match action {
        SystemdAction::Start => vec!["start", unit],
        SystemdAction::Stop => vec!["stop", unit],
        SystemdAction::Restart => vec!["restart", unit],
        SystemdAction::ReloadHup => vec!["kill", "-s", "HUP", unit],
    };

    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("systemctl")
            .args(&args)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| format!("systemctl {} 超时", args[0]))?
    .map_err(|e| format!("调用 systemctl 失败: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if stderr.is_empty() {
            format!("systemctl {:?} 退出码 {:?}", args, output.status.code())
        } else {
            stderr
        })
    }
}

/// 1-click installer: creates `vmbot` system user, installs binary to `/usr/local/bin/vmbot-rs`,
/// writes `/etc/vmbot/vmbot.env` (`0640 root:vmbot`), writes `/etc/systemd/system/vmbot-rs.service`,
/// prepares `/var/lib/vmbot`, reloads systemd, and enables + starts `vmbot-rs`.
pub async fn install_systemd_service(draft: &EnvDraft) -> Result<InstallReport, String> {
    if !is_systemd_host() {
        return Err("当前环境不是 systemd Linux 主机，请选择生成本地 .env 模式".to_owned());
    }
    if !is_root_user() {
        return Err(
            "安装 systemd 系统服务需要 root 权限（请使用 sudo ./vmbot-rs init）".to_owned(),
        );
    }

    // 1. Ensure system user `vmbot` exists.
    let has_user = Command::new("id")
        .args(["-u", "vmbot"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    if !has_user {
        let status = Command::new("useradd")
            .args([
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "vmbot",
            ])
            .stdin(Stdio::null())
            .status()
            .await
            .map_err(|e| format!("创建系统用户 vmbot 失败: {e}"))?;
        if !status.success() {
            return Err("useradd 创建系统用户 vmbot 返回非零状态".to_owned());
        }
    }

    // 2. Copy current binary atomically to `/usr/local/bin/vmbot-rs` if running from elsewhere.
    let bin_path = PathBuf::from(DEFAULT_INSTALL_BIN_PATH);
    let current_exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| format!("定位当前可执行文件路径失败: {e}"))?;
    let same_file = fs::canonicalize(&bin_path)
        .map(|dst| dst == current_exe)
        .unwrap_or(false);

    if !same_file {
        if let Some(parent) = bin_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建 {} 失败: {e}", parent.display()))?;
        }
        let tmp_bin = bin_path.with_extension(format!("new.{}", std::process::id()));
        fs::copy(&current_exe, &tmp_bin)
            .map_err(|e| format!("复制二进制到 {} 失败: {e}", tmp_bin.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("设置二进制执行权限失败: {e}"))?;
        }
        fs::rename(&tmp_bin, &bin_path)
            .map_err(|e| format!("原子替换 {} 失败: {e}", bin_path.display()))?;
    }

    // 3. Prepare `/etc/vmbot` (`0750 root:vmbot`) and `/var/lib/vmbot` (`0750 vmbot:vmbot`).
    let env_path = PathBuf::from(DEFAULT_SYSTEM_ENV_PATH);
    if let Some(etc_dir) = env_path.parent() {
        fs::create_dir_all(etc_dir).map_err(|e| format!("创建 {} 失败: {e}", etc_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(etc_dir, fs::Permissions::from_mode(0o750));
        }
        let _ = Command::new("chown")
            .args(["root:vmbot", &etc_dir.to_string_lossy()])
            .status()
            .await;
    }

    write_text_atomic(&env_path, &draft.render(), 0o640)?;
    let _ = Command::new("chown")
        .args(["root:vmbot", &env_path.to_string_lossy()])
        .status()
        .await;

    let state_dir = Path::new("/var/lib/vmbot");
    fs::create_dir_all(state_dir).map_err(|e| format!("创建 /var/lib/vmbot 失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o750));
    }
    let _ = Command::new("chown")
        .args(["-R", "vmbot:vmbot", "/var/lib/vmbot"])
        .status()
        .await;

    // 4. Write `/etc/systemd/system/vmbot-rs.service` and reload + enable + restart.
    let unit_path = PathBuf::from(DEFAULT_SYSTEMD_UNIT_PATH);
    let unit_body = render_systemd_unit(&bin_path, &env_path);
    write_text_atomic(&unit_path, &unit_body, 0o644)?;

    for step_args in [
        &["daemon-reload"][..],
        &["enable", SYSTEMD_UNIT_NAME][..],
        &["restart", SYSTEMD_UNIT_NAME][..],
    ] {
        let out = Command::new("systemctl")
            .args(step_args)
            .output()
            .await
            .map_err(|e| format!("执行 systemctl {:?} 失败: {e}", step_args))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(format!("systemctl {:?} 失败: {err}", step_args));
        }
    }

    tokio::time::sleep(Duration::from_millis(800)).await;
    let st = query_service_state(SYSTEMD_UNIT_NAME, None).await;
    Ok(InstallReport {
        bin_path,
        env_path,
        unit_path,
        active: st.is_running(),
    })
}

async fn run_cmd_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let child = cmd.spawn().ok()?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) if out.status.success() => {
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        _ => None,
    }
}
