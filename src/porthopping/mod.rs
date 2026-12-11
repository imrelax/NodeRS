//! HY2 端口跳跃：用 nftables / iptables 把范围端口重定向到监听端口。
//!
//! 背景：Hysteria2 协议本身不支持端口范围监听，业界通行做法是用防火墙把
//! 范围内其余端口的 UDP 流量重定向到实际监听端口。参考实现是 xboard-node-u
//! 的 internal/porthopping（Go），这里按其语义移植。
//!
//! 三条硬约束：
//! 1. `port_range` 的起始端口必须等于 `server_port`（实际监听端口）；
//! 2. 转发范围是 `start+1 ..= end`，不含监听端口本身，避免自己转自己；
//! 3. 规则必须可回收：进程异常退出后由下一次启动的 `cleanup_stale` 清理。

mod backend;
mod state;

pub use state::Manager;

use anyhow::{Result, bail};

/// 端口跳跃规则的最小描述
///
/// 字段名用 PascalCase，是为了兼容 xboard-node（Go 版）留下的状态记录：
/// 它的 record 形如 `{"Owner":..,"Active":{"Listen":..,"Start":..,"End":..,"Target":..}}`，
/// 不兼容会导致 `cleanup_stale` 读不出来，残留规则就清不掉。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Spec {
    /// 监听地址（0.0.0.0 / :: / 具体 IP）
    pub listen: String,
    /// 范围起始，同时也是实际监听端口
    pub start: u16,
    /// 范围结束（含）
    pub end: u16,
    /// 重定向目标端口；Go 版会单独记录，自己的规则用 `start` 即可
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u16>,
}

impl Spec {
    /// 从面板下发的 `port_range` 构造规则描述。
    ///
    /// - `port_range` 为空 → 返回 `Ok(None)`，表示不做端口跳跃；
    /// - 起始端口与 `listen_port` 不一致 → 报错（节点端会拒绝启动）。
    pub fn parse(listen: &str, port_range: &str, listen_port: u16) -> Result<Option<Self>> {
        let value = port_range.trim();
        if value.is_empty() {
            return Ok(None);
        }

        let (start, end) = parse_range(value)?;
        if start != listen_port {
            bail!(
                "hy2_settings.port_range 必须以 server_port ({listen_port}) 开头，当前为 {start}"
            );
        }

        let listen = if listen.trim().is_empty() {
            "::"
        } else {
            listen.trim()
        };
        Ok(Some(Self {
            listen: listen.to_string(),
            start,
            end,
            target: None,
        }))
    }

    /// 实际需要转发的端口区间（排除监听端口本身）
    pub fn redirect_range(&self) -> (u16, u16) {
        (self.start.saturating_add(1), self.end)
    }
}

/// 解析 `"30000-39999"`，要求升序、两端都在 1..=65535。
pub fn parse_range(value: &str) -> Result<(u16, u16)> {
    let value = value.trim();
    let (head, tail) = value
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("端口范围必须是「起始-结束」形式，例如 30000-39999"))?;

    let start: u16 = head
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("端口范围起始值非法: {}", head.trim()))?;
    let end: u16 = tail
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("端口范围结束值非法: {}", tail.trim()))?;

    // u16 天然不超过 65535，只需挡住 0
    if start < 1 {
        bail!("端口范围必须落在 1-65535 之间");
    }
    if start >= end {
        bail!("端口范围结束值必须大于起始值（单端口请留空 port_range）");
    }

    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_range() {
        assert_eq!(parse_range("30000-39999").unwrap(), (30000, 39999));
        assert_eq!(parse_range(" 20000-20001 ").unwrap(), (20000, 20001));
    }

    #[test]
    fn reject_bad_ranges() {
        for bad in [
            "",
            "30000",
            "30000-",
            "-39999",
            "39999-30000",
            "30000-30000",
            "0-100",
            "60000-70000",
        ] {
            assert!(parse_range(bad).is_err(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn spec_requires_start_equals_listen_port() {
        let ok = Spec::parse("0.0.0.0", "30000-39999", 30000)
            .unwrap()
            .unwrap();
        assert_eq!(ok.redirect_range(), (30001, 39999));

        assert!(Spec::parse("0.0.0.0", "30000-39999", 31000).is_err());
        assert!(Spec::parse("0.0.0.0", "", 30000).unwrap().is_none());
    }
}
