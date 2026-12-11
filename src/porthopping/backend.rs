//! 规则后端：优先 nftables，回退 iptables / ip6tables。
//!
//! 所有命令都不经过 shell，参数只由「已校验的地址 + 数字端口 + 内部生成的
//! owner 标识」拼装，避免命令注入。

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

use super::Spec;

/// 规则后端
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Nft,
    Iptables,
}

impl Backend {
    /// 探测可用后端：能列出 nft 表就用 nftables，否则用 iptables。
    pub fn detect() -> Self {
        let nft_ok = Command::new("nft")
            .args(["list", "tables"])
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if nft_ok { Self::Nft } else { Self::Iptables }
    }
}

/// 执行外部命令；`input` 非空时通过 stdin 传脚本（nft / iptables-restore 用）。
fn run(input: Option<&str>, program: &str, args: &[&str]) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("启动 {program} 失败（是否缺少权限或未安装？）"))?;

    if let Some(script) = input {
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(script.as_bytes())
                .context("写入命令标准输入失败")?;
        }
    }

    let output = child.wait_with_output().context("等待命令结束失败")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{program} 执行失败: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// nftables 表名（inet 族），长度受限，用 owner 前 16 位保证唯一。
fn nft_table(owner: &str) -> String {
    format!("xbhy2_{}", &owner[..owner.len().min(16)])
}

/// iptables 自定义链名，同样由 owner 派生。
fn ipt_chain(owner: &str) -> String {
    format!("XBHY2_{}", &owner[..owner.len().min(16)])
}

/// 目标地址匹配条件：未指定地址用 local，否则按 IP 族精确匹配。
fn address_match(listen: &str) -> (String, bool) {
    match listen {
        "" | "::" => ("fib daddr type local".to_string(), true),
        "0.0.0.0" => ("meta nfproto ipv4 fib daddr type local".to_string(), true),
        ip => {
            let family = if ip.contains(':') { "ip6" } else { "ip" };
            (format!("{family} daddr {ip}"), ip.contains(':'))
        }
    }
}

/// 创建重定向规则
pub fn add(backend: Backend, owner: &str, spec: &Spec) -> Result<()> {
    match backend {
        Backend::Nft => add_nft(owner, spec),
        Backend::Iptables => add_iptables(owner, spec),
    }
}

/// 删除重定向规则（幂等：规则不存在也视为成功）
pub fn remove(backend: Backend, owner: &str, spec: &Spec) -> Result<()> {
    match backend {
        Backend::Nft => remove_nft(owner),
        Backend::Iptables => remove_iptables(owner, spec),
    }
}

fn add_nft(owner: &str, spec: &Spec) -> Result<()> {
    let table = nft_table(owner);
    let (address, _) = address_match(&spec.listen);
    let (from, to) = spec.redirect_range();

    // 先删同名的旧表，保证幂等（表不存在时 delete 会失败，忽略即可）
    let _ = run(
        Some(&format!("delete table inet {table}\n")),
        "nft",
        &["-f", "-"],
    );

    let script = format!(
        "add table inet {table}\n\
         add chain inet {table} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}\n\
         add rule inet {table} prerouting {address} udp dport {from}-{to} counter redirect to :{listen} comment \"xboard-node HY2\"\n",
        listen = spec.start,
    );
    run(Some(&script), "nft", &["-f", "-"]).context("nftables 添加端口跳跃规则失败")?;
    Ok(())
}

fn remove_nft(owner: &str) -> Result<()> {
    let table = nft_table(owner);
    // 表不存在时 nft 返回非零，这里视为已清理
    let _ = run(
        Some(&format!("delete table inet {table}\n")),
        "nft",
        &["-f", "-"],
    );
    Ok(())
}

fn add_iptables(owner: &str, spec: &Spec) -> Result<()> {
    let chain = ipt_chain(owner);
    let comment = format!("xbhy2:{owner}");
    let (from, to) = spec.redirect_range();
    let destination = match spec.listen.as_str() {
        "" | "::" | "0.0.0.0" => "-m addrtype --dst-type LOCAL".to_string(),
        ip => format!("-d {ip}"),
    };

    for binary in families(&spec.listen) {
        let script = format!(
            "*nat\n:{chain} - [0:0]\n-F {chain}\n-A {chain} {destination} -p udp --dport {from}:{to} -j REDIRECT --to-ports {listen}\nCOMMIT\n",
            listen = spec.start,
        );
        let restore = format!("{binary}-restore");
        run(Some(&script), &restore, &["--wait", "5", "--noflush"])
            .with_context(|| format!("{restore} 写入规则失败"))?;

        // PREROUTING 跳转：-C 检查存在性，不存在才 -A
        let mut jump: Vec<&str> = vec![
            "-w",
            "5",
            "-t",
            "nat",
            "PREROUTING",
            "-p",
            "udp",
            "-m",
            "comment",
            "--comment",
            &comment,
            "-j",
            &chain,
        ];
        let mut check = vec!["-C"];
        check.append(&mut jump.clone());
        if run(None, binary, &check).is_err() {
            let mut add = vec!["-A"];
            add.append(&mut jump);
            run(None, binary, &add)
                .with_context(|| format!("{binary} 添加 PREROUTING 跳转失败"))?;
        }
    }
    Ok(())
}

fn remove_iptables(owner: &str, spec: &Spec) -> Result<()> {
    let chain = ipt_chain(owner);
    let comment = format!("xbhy2:{owner}");
    for binary in families(&spec.listen) {
        let jump: Vec<&str> = vec![
            "-w",
            "5",
            "-t",
            "nat",
            "PREROUTING",
            "-p",
            "udp",
            "-m",
            "comment",
            "--comment",
            &comment,
            "-j",
            &chain,
        ];
        let mut delete = vec!["-D"];
        delete.extend_from_slice(&jump);
        let _ = run(None, binary, &delete);
        let _ = run(None, binary, &["-w", "5", "-t", "nat", "-F", &chain]);
        let _ = run(None, binary, &["-w", "5", "-t", "nat", "-X", &chain]);
    }
    Ok(())
}

/// 需要处理的 iptables 二进制：双栈时同时处理 ipv4 / ipv6。
fn families(listen: &str) -> Vec<&'static str> {
    match listen {
        "0.0.0.0" => vec!["iptables"],
        ip if ip.contains(':') => vec!["ip6tables"],
        _ => vec!["iptables", "ip6tables"],
    }
}
