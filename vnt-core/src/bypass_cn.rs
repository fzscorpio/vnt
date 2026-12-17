//! 绕过大陆（bypass CN）分流支持。
//!
//! 数据文件使用 v2rayN 内置的 `geoip.dat` / `geosite.dat`（v2fly protobuf
//! 格式，源自 Loyalsoldier/v2ray-rules-dat）。这里手写最小 protobuf 解码器，
//! 不引入 protoc 构建依赖。
//!
//! 分流方式为“系统路由表分流”：全流量模式（input 含 `0.0.0.0/0`）下，
//! 不把默认路由整体指向 TUN，而是计算“非大陆前缀集合”
//! （全 IPv4 空间减去 geoip 大陆前缀、geoip:private 私有/保留段，
//! 再减去调用方给出的排除段），逐条把这些前缀路由进 TUN；
//! 大陆 IP 不进 TUN，走物理网卡默认路由真直连。核心包转发路径零改动。
//!
//! 域名分流限制：vnt 在 TUN 层只看到 IP 包，要按域名分流必须拦截
//! DNS 查询做嗅探并动态下发主机路由，侵入包路径且涉及物理网关探测，
//! 本期不落地动态域名分流；这里只提供 geosite 解析与域名匹配，
//! 供后续实现或外部工具使用。IP 分流完整生效。

use crate::context::config::BypassCnConfig;
use crate::nat::NetInput;
use anyhow::{Context, bail};
use ipnet::Ipv4Net;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::Path;

/// geoip.dat 中解析出的一个条目（某个 country_code）。
#[derive(Debug, Clone, Default)]
pub struct GeoIpEntry {
    /// IPv4 网段（已按前缀长度归一化网络地址）
    pub nets: Vec<Ipv4Net>,
    /// 跳过的 IPv6 网段数量（子网出口仅支持 IPv4）
    pub ipv6_skipped: usize,
    /// v2fly 语义：为 true 时，条目所列网段是“不匹配”集合
    pub inverse_match: bool,
}

/// geosite 域名规则类型，对应 v2fly Domain.Type。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoDomainKind {
    /// 关键词包含匹配
    Plain,
    /// 正则匹配（本实现不引入正则引擎，匹配时跳过并计数）
    Regex,
    /// 域名后缀匹配（含子域名）
    Domain,
    /// 完整域名精确匹配
    Full,
    /// 未知类型，匹配时跳过
    Unknown(u64),
}

#[derive(Debug, Clone)]
pub struct GeoDomain {
    pub kind: GeoDomainKind,
    pub value: String,
}

/// 加载并解析后的绕过大陆数据。
#[derive(Debug, Clone, Default)]
pub struct BypassData {
    /// 直连网段：geoip 指定代码（如 cn）+ geoip:private 私有/保留段。
    /// 若 geoip 条目 inverse_match 为 true，这里已换算为实际直连集合。
    pub direct_nets: Vec<Ipv4Net>,
    /// geoip 指定代码条目的 IPv4 网段数（换算前）
    pub geoip_nets_count: usize,
    /// private 网段数（来自 geoip.dat 的 private 条目或内置列表）
    pub private_nets_count: usize,
    /// private 是否来自 geoip.dat（false 表示用了内置列表）
    pub private_from_file: bool,
    /// geoip 条目是否为 inverse_match
    pub inverse_match: bool,
    /// 跳过的 IPv6 网段总数
    pub ipv6_skipped: usize,
    /// geosite 域名规则（未配置 geosite_path 时为空）
    pub geosite_domains: Vec<GeoDomain>,
    /// geosite 中正则规则数量（本期不参与匹配）
    pub geosite_regex_count: usize,
}

/// 路由安装计划：核心按此逐条安装系统路由。
#[derive(Debug, Clone)]
pub struct RoutePlan {
    pub routes: Vec<NetInput>,
    /// 绕过大陆是否实际生效（启用且存在 0.0.0.0/0 input 规则）
    pub bypass_active: bool,
    /// 需要提示用户的警告（如启用了但没有默认 input 规则）
    pub warnings: Vec<String>,
    /// 生效时进 TUN 的非大陆前缀条数
    pub tun_prefix_count: usize,
}

/// input 中是否存在默认路由规则 0.0.0.0/0。
pub fn has_default_input(input: &[NetInput]) -> bool {
    input.iter().any(|x| x.net.prefix_len() == 0)
}

/// 读取并解析 geoip.dat（及可选的 geosite.dat）。
///
/// 文件缺失、解析失败、找不到指定代码条目时返回 Err 并指明文件，
/// 调用方应让启动失败，避免用户以为分流生效其实没有。
pub fn load_bypass_data(cfg: &BypassCnConfig) -> anyhow::Result<BypassData> {
    let geoip_path = cfg
        .geoip_path
        .as_deref()
        .unwrap_or_else(|| Path::new("geoip.dat"));
    let geoip_bytes = std::fs::read(geoip_path).with_context(|| {
        format!(
            "绕过大陆已启用，但读取 geoip 数据文件失败: {}（请把 v2rayN 的 geoip.dat 放到该路径，或用 geoip_path 配置指定）",
            geoip_path.display()
        )
    })?;
    let code = cfg.geoip_code.trim().to_ascii_lowercase();
    if code.is_empty() {
        bail!("geoip_code 不能为空");
    }
    let entries = parse_geoip_entries(&geoip_bytes, &[code.as_str(), "private"])
        .with_context(|| format!("解析 geoip 数据文件失败: {}", geoip_path.display()))?;
    let mut geoip_entry = None;
    let mut private_entry = None;
    for (entry_code, entry) in entries {
        if entry_code == code {
            geoip_entry = Some(entry);
        } else if entry_code == "private" {
            private_entry = Some(entry);
        }
    }
    let geoip_entry = geoip_entry.ok_or_else(|| {
        anyhow::anyhow!(
            "geoip 数据文件 {} 中找不到代码为 '{}' 的条目",
            geoip_path.display(),
            code
        )
    })?;
    if geoip_entry.nets.is_empty() && !geoip_entry.inverse_match {
        bail!(
            "geoip 数据文件 {} 中 '{}' 条目没有 IPv4 网段",
            geoip_path.display(),
            code
        );
    }

    // private 段优先用 geoip.dat 自带条目（与 v2rayN 的 geoip:private 一致），
    // 没有时用内置列表兜底。
    let (private_nets, private_from_file, private_ipv6_skipped) = match private_entry {
        Some(entry) if !entry.nets.is_empty() => (entry.nets, true, entry.ipv6_skipped),
        _ => (builtin_private_nets(), false, 0),
    };

    // 直连集合 = 大陆段（inverse_match 时取补集）∪ private 段
    let direct_nets = if geoip_entry.inverse_match {
        let complement =
            intervals_to_prefixes(&complement_intervals(&nets_to_intervals(&geoip_entry.nets)));
        let mut nets = complement;
        nets.extend(private_nets.iter().copied());
        nets
    } else {
        let mut nets = geoip_entry.nets.clone();
        nets.extend(private_nets.iter().copied());
        nets
    };

    let mut data = BypassData {
        geoip_nets_count: geoip_entry.nets.len(),
        private_nets_count: private_nets.len(),
        private_from_file,
        inverse_match: geoip_entry.inverse_match,
        ipv6_skipped: geoip_entry.ipv6_skipped + private_ipv6_skipped,
        direct_nets,
        ..Default::default()
    };

    if let Some(geosite_path) = cfg.geosite_path.as_deref() {
        let geosite_bytes = std::fs::read(geosite_path).with_context(|| {
            format!(
                "读取 geosite 数据文件失败: {}（请把 v2rayN 的 geosite.dat 放到该路径，或移除 geosite_path 配置）",
                geosite_path.display()
            )
        })?;
        let site_code = cfg.geosite_code.trim().to_ascii_lowercase();
        if site_code.is_empty() {
            bail!("geosite_code 不能为空");
        }
        let domains = parse_geosite_entries(&geosite_bytes, &site_code)
            .with_context(|| format!("解析 geosite 数据文件失败: {}", geosite_path.display()))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "geosite 数据文件 {} 中找不到代码为 '{}' 的条目",
                    geosite_path.display(),
                    site_code
                )
            })?;
        data.geosite_regex_count = domains
            .iter()
            .filter(|d| d.kind == GeoDomainKind::Regex)
            .count();
        data.geosite_domains = domains;
    }

    Ok(data)
}

/// 根据 input 规则与绕过大陆数据生成系统路由安装计划。
///
/// - 未启用：原样返回 input，行为与原版完全一致。
/// - 启用但没有 0.0.0.0/0 规则：原样返回并给出警告（不生效）。
/// - 启用且有 0.0.0.0/0 规则：第一条默认规则展开为非大陆前缀集合
///   （网关仍为该规则的出口节点虚拟 IP）；其余非默认规则保持原样，
///   且其网段会从非大陆集合中排除，避免与更具体的规则冲突；
///   多余的默认规则丢弃并警告。`exclusions` 为调用方额外排除段
///   （如虚拟网段、服务端 IP 的 /32），同样不进 TUN。
pub fn plan_routes(
    input: &[NetInput],
    cfg: &BypassCnConfig,
    data: Option<&BypassData>,
    exclusions: &[Ipv4Net],
) -> RoutePlan {
    if !cfg.enabled {
        return RoutePlan {
            routes: input.to_vec(),
            bypass_active: false,
            warnings: Vec::new(),
            tun_prefix_count: 0,
        };
    }
    let Some(default_idx) = input.iter().position(|x| x.net.prefix_len() == 0) else {
        return RoutePlan {
            routes: input.to_vec(),
            bypass_active: false,
            warnings: vec![
                "绕过大陆已启用，但 input 中没有 0.0.0.0/0 全流量规则，分流不生效，其余行为不变"
                    .to_string(),
            ],
            tun_prefix_count: 0,
        };
    };
    let Some(data) = data else {
        return RoutePlan {
            routes: input.to_vec(),
            bypass_active: false,
            warnings: vec!["绕过大陆已启用，但数据未加载，分流不生效".to_string()],
            tun_prefix_count: 0,
        };
    };

    // 进 TUN 集合 = 全空间 - 直连段 - 调用方排除段 - 其他 input 规则网段
    let mut excluded: Vec<Ipv4Net> = data.direct_nets.clone();
    excluded.extend(exclusions.iter().copied());
    for (i, rule) in input.iter().enumerate() {
        if i != default_idx && rule.net.prefix_len() != 0 {
            excluded.push(rule.net);
        }
    }
    let tun_prefixes = intervals_to_prefixes(&complement_intervals(&nets_to_intervals(&excluded)));
    let tun_prefix_count = tun_prefixes.len();

    let mut warnings = Vec::new();
    let mut routes = Vec::with_capacity(input.len() + tun_prefix_count);
    for (i, rule) in input.iter().enumerate() {
        if rule.net.prefix_len() == 0 {
            if i == default_idx {
                for net in &tun_prefixes {
                    routes.push(NetInput {
                        net: *net,
                        target_ip: rule.target_ip,
                    });
                }
            } else {
                warnings.push(format!(
                    "input 中有多条 0.0.0.0/0 规则，仅第一条（出口 {}）参与绕过大陆分流，忽略出口 {} 的默认规则",
                    input[default_idx].target_ip, rule.target_ip
                ));
            }
        } else {
            routes.push(rule.clone());
        }
    }

    RoutePlan {
        routes,
        bypass_active: true,
        warnings,
        tun_prefix_count,
    }
}

/// 判断域名是否命中 geosite 规则（大陆域名）。
/// Plain 为关键词包含、Domain 为后缀（含子域名）、Full 为精确匹配；
/// Regex 与未知类型跳过（不引入正则引擎，见模块说明）。
pub fn domain_matches(domains: &[GeoDomain], host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    domains.iter().any(|d| {
        let value = d.value.trim().trim_end_matches('.').to_ascii_lowercase();
        match d.kind {
            GeoDomainKind::Plain => !value.is_empty() && host.contains(&value),
            GeoDomainKind::Domain => {
                host == value
                    || host
                        .strip_suffix(&value)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            GeoDomainKind::Full => host == value,
            GeoDomainKind::Regex | GeoDomainKind::Unknown(_) => false,
        }
    })
}

/// 内置私有/保留地址段，与 v2fly geoip:private 的 IPv4 部分一致，
/// 仅在 geoip.dat 没有 private 条目时兜底。
fn builtin_private_nets() -> Vec<Ipv4Net> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    ]
    .iter()
    .map(|s| s.parse().expect("内置 private 网段应可解析"))
    .collect()
}

// ---------- IPv4 区间集合运算（u64 闭区间，避免 255.255.255.255 溢出） ----------

fn net_interval(net: &Ipv4Net) -> (u64, u64) {
    let start = u32::from(net.network()) as u64;
    let end = u32::from(net.broadcast()) as u64;
    (start, end)
}

/// 网段集合转合并后的区间集合（排序 + 合并重叠/相邻）。
fn nets_to_intervals(nets: &[Ipv4Net]) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = nets.iter().map(net_interval).collect();
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        match merged.last_mut() {
            Some(last) if start <= last.1 + 1 => {
                last.1 = last.1.max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// 已合并区间集合在全 IPv4 空间中的补集。
fn complement_intervals(merged: &[(u64, u64)]) -> Vec<(u64, u64)> {
    const MAX: u64 = u32::MAX as u64;
    let mut out = Vec::with_capacity(merged.len() + 1);
    let mut next = 0u64;
    for &(start, end) in merged {
        if start > next {
            out.push((next, start - 1));
        }
        next = next.max(end + 1);
        if next > MAX {
            return out;
        }
    }
    if next <= MAX {
        out.push((next, MAX));
    }
    out
}

/// 区间集合分解为最少数量的 CIDR 前缀（聚合）。
fn intervals_to_prefixes(intervals: &[(u64, u64)]) -> Vec<Ipv4Net> {
    let mut out = Vec::new();
    for &(start, end) in intervals {
        let mut cur = start;
        while cur <= end {
            // cur 处最大对齐块大小（cur 为 0 时可取整个空间）
            let align = if cur == 0 {
                1u64 << 32
            } else {
                cur & cur.wrapping_neg()
            };
            let remaining = end - cur + 1;
            let mut size = align;
            while size > remaining {
                size >>= 1;
            }
            let prefix_len = 32 - size.trailing_zeros() as u8;
            out.push(Ipv4Net::new_assert(Ipv4Addr::from(cur as u32), prefix_len));
            cur += size;
        }
    }
    out
}

// ---------- 最小 protobuf 解码（仅 wire format，不依赖 protoc） ----------

struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> anyhow::Result<u64> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| anyhow::anyhow!("protobuf 数据截断（varint）"))?;
            self.pos += 1;
            if shift == 63 && byte > 1 {
                bail!("protobuf varint 溢出");
            }
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                bail!("protobuf varint 过长");
            }
        }
    }

    /// 读取下一个字段的 (field_number, wire_type)，到末尾返回 None。
    fn next_tag(&mut self) -> anyhow::Result<Option<(u32, u32)>> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u32;
        if field == 0 {
            bail!("protobuf 字段号为 0");
        }
        Ok(Some((field, wire)))
    }

    fn bytes(&mut self) -> anyhow::Result<&'a [u8]> {
        let len = self.varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("protobuf 长度溢出"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| anyhow::anyhow!("protobuf 数据截断（bytes）"))?;
        self.pos = end;
        Ok(slice)
    }

    fn string(&mut self) -> anyhow::Result<String> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }

    fn skip(&mut self, wire: u32) -> anyhow::Result<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.advance(8)?,
            2 => {
                self.bytes()?;
            }
            5 => self.advance(4)?,
            _ => bail!("不支持的 protobuf wire type: {wire}"),
        }
        Ok(())
    }

    fn advance(&mut self, n: usize) -> anyhow::Result<()> {
        self.pos = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.buf.len())
            .ok_or_else(|| anyhow::anyhow!("protobuf 数据截断（fixed）"))?;
        Ok(())
    }
}

/// 解析 geoip.dat，只保留 wanted 中的代码（大小写不敏感）。
/// 结构：GeoIPList{ repeated GeoIP entry = 1 }，
/// GeoIP{ string country_code = 1; repeated CIDR cidr = 2; bool inverse_match = 3 }，
/// CIDR{ bytes ip = 1; uint32 prefix = 2 }。
pub fn parse_geoip_entries(
    data: &[u8],
    wanted: &[&str],
) -> anyhow::Result<Vec<(String, GeoIpEntry)>> {
    let wanted: HashSet<String> = wanted.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut reader = PbReader::new(data);
    let mut out = Vec::new();
    while let Some((field, wire)) = reader.next_tag()? {
        if field == 1 && wire == 2 {
            let entry_bytes = reader.bytes()?;
            if let Some((code, entry)) = parse_geoip_entry(entry_bytes, &wanted)? {
                out.push((code, entry));
            }
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(out)
}

fn parse_geoip_entry(
    data: &[u8],
    wanted: &HashSet<String>,
) -> anyhow::Result<Option<(String, GeoIpEntry)>> {
    let mut reader = PbReader::new(data);
    let mut code = String::new();
    let mut entry = GeoIpEntry::default();
    // country_code 可能出现在 cidr 之后，先缓冲本条目的网段再决定是否保留
    let mut nets = Vec::new();
    let mut ipv6_skipped = 0usize;
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, 2) => code = reader.string()?,
            (2, 2) => {
                let cidr_bytes = reader.bytes()?;
                match parse_cidr(cidr_bytes)? {
                    Some(net) => nets.push(net),
                    None => ipv6_skipped += 1,
                }
            }
            (3, 0) => entry.inverse_match = reader.varint()? != 0,
            _ => reader.skip(wire)?,
        }
    }
    let code = code.trim().to_ascii_lowercase();
    if !wanted.contains(&code) {
        return Ok(None);
    }
    entry.nets = nets;
    entry.ipv6_skipped = ipv6_skipped;
    Ok(Some((code, entry)))
}

/// 解析一条 CIDR；IPv6 返回 None（由调用方计数）。
fn parse_cidr(data: &[u8]) -> anyhow::Result<Option<Ipv4Net>> {
    let mut reader = PbReader::new(data);
    let mut ip: &[u8] = &[];
    let mut prefix: u64 = 0;
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, 2) => ip = reader.bytes()?,
            (2, 0) => prefix = reader.varint()?,
            _ => reader.skip(wire)?,
        }
    }
    match ip.len() {
        4 => {
            if prefix > 32 {
                bail!("geoip CIDR 前缀长度非法: {prefix}");
            }
            let addr = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            Ok(Some(Ipv4Net::new_assert(addr, prefix as u8)))
        }
        16 => Ok(None),
        n => bail!("geoip CIDR IP 字节长度非法: {n}"),
    }
}

/// 解析 geosite.dat 中指定代码的域名规则（大小写不敏感），找不到返回 None。
/// 结构：GeoSiteList{ repeated GeoSite entry = 1 }，
/// GeoSite{ string country_code = 1; repeated Domain domain = 2 }，
/// Domain{ Type type = 1; string value = 2; repeated Attribute attribute = 3 }。
pub fn parse_geosite_entries(
    data: &[u8],
    wanted_code: &str,
) -> anyhow::Result<Option<Vec<GeoDomain>>> {
    let wanted = wanted_code.trim().to_ascii_lowercase();
    let mut reader = PbReader::new(data);
    let mut found = None;
    while let Some((field, wire)) = reader.next_tag()? {
        if field == 1 && wire == 2 {
            let entry_bytes = reader.bytes()?;
            if let Some(domains) = parse_geosite_entry(entry_bytes, &wanted)? {
                found = Some(domains);
            }
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(found)
}

fn parse_geosite_entry(data: &[u8], wanted: &str) -> anyhow::Result<Option<Vec<GeoDomain>>> {
    let mut reader = PbReader::new(data);
    let mut code = String::new();
    let mut domains = Vec::new();
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, 2) => code = reader.string()?,
            (2, 2) => {
                let domain_bytes = reader.bytes()?;
                domains.push(parse_geo_domain(domain_bytes)?);
            }
            _ => reader.skip(wire)?,
        }
    }
    if code.trim().eq_ignore_ascii_case(wanted) {
        Ok(Some(domains))
    } else {
        Ok(None)
    }
}

fn parse_geo_domain(data: &[u8]) -> anyhow::Result<GeoDomain> {
    let mut reader = PbReader::new(data);
    let mut kind = GeoDomainKind::Plain;
    let mut value = String::new();
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, 0) => {
                kind = match reader.varint()? {
                    0 => GeoDomainKind::Plain,
                    1 => GeoDomainKind::Regex,
                    2 => GeoDomainKind::Domain,
                    3 => GeoDomainKind::Full,
                    other => GeoDomainKind::Unknown(other),
                }
            }
            (2, 2) => value = reader.string()?,
            // attribute 等其余字段跳过
            _ => reader.skip(wire)?,
        }
    }
    Ok(GeoDomain { kind, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- 构造 protobuf 样本的辅助函数 ----
    fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }
    fn pb_tag(field: u32, wire: u32, out: &mut Vec<u8>) {
        pb_varint(((field as u64) << 3) | wire as u64, out);
    }
    fn pb_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
        pb_tag(field, 2, out);
        pb_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }
    fn pb_string(field: u32, s: &str, out: &mut Vec<u8>) {
        pb_bytes(field, s.as_bytes(), out);
    }
    fn pb_u32(field: u32, v: u64, out: &mut Vec<u8>) {
        pb_tag(field, 0, out);
        pb_varint(v, out);
    }
    fn cidr_msg(ip: &[u8], prefix: u64) -> Vec<u8> {
        let mut out = Vec::new();
        pb_bytes(1, ip, &mut out);
        pb_u32(2, prefix, &mut out);
        out
    }
    fn geoip_entry(code: &str, cidrs: &[(&[u8], u64)], inverse: bool) -> Vec<u8> {
        let mut out = Vec::new();
        pb_string(1, code, &mut out);
        for (ip, prefix) in cidrs {
            pb_bytes(2, &cidr_msg(ip, *prefix), &mut out);
        }
        if inverse {
            pb_u32(3, 1, &mut out);
        }
        out
    }
    fn geoip_list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            pb_bytes(1, entry, &mut out);
        }
        out
    }

    fn sample_geoip() -> Vec<u8> {
        geoip_list(&[
            geoip_entry(
                "CN",
                &[
                    (&[1, 0, 1, 0], 24),
                    (&[223, 5, 5, 0], 24),
                    // IPv6 应被跳过并计数
                    (&[0x24, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32),
                ],
                false,
            ),
            geoip_entry("US", &[(&[8, 8, 8, 0], 24)], false),
            geoip_entry(
                "private",
                &[(&[192, 168, 0, 0], 16), (&[10, 0, 0, 0], 8)],
                false,
            ),
        ])
    }

    #[test]
    fn parse_geoip_filters_code_and_counts_ipv6() {
        let entries = parse_geoip_entries(&sample_geoip(), &["cn", "private"]).unwrap();
        assert_eq!(entries.len(), 2);
        let cn = &entries.iter().find(|(c, _)| c == "cn").unwrap().1;
        assert_eq!(cn.nets.len(), 2);
        assert_eq!(cn.ipv6_skipped, 1);
        assert!(!cn.inverse_match);
        assert!(cn.nets.contains(&"1.0.1.0/24".parse().unwrap()));
    }

    #[test]
    fn parse_geoip_rejects_truncated() {
        let mut data = sample_geoip();
        data.truncate(data.len() - 3);
        assert!(parse_geoip_entries(&data, &["cn"]).is_err());
    }

    fn geosite_list() -> Vec<u8> {
        let domain = |kind: u64, value: &str| {
            let mut out = Vec::new();
            pb_u32(1, kind, &mut out);
            pb_string(2, value, &mut out);
            // attribute 子消息应被跳过
            let mut attr = Vec::new();
            pb_string(1, "cn", &mut attr);
            pb_bytes(3, &attr, &mut out);
            out
        };
        let mut cn = Vec::new();
        pb_string(1, "cn", &mut cn);
        for d in [
            domain(2, "baidu.com"),
            domain(3, "full.example.cn"),
            domain(0, "keyword"),
            domain(1, "^.*\\.regex\\.cn$"),
        ] {
            pb_bytes(2, &d, &mut cn);
        }
        let mut us = Vec::new();
        pb_string(1, "us", &mut us);
        pb_bytes(2, &domain(2, "google.com"), &mut us);
        let mut out = Vec::new();
        pb_bytes(1, &cn, &mut out);
        pb_bytes(1, &us, &mut out);
        out
    }

    #[test]
    fn parse_geosite_and_match() {
        let domains = parse_geosite_entries(&geosite_list(), "CN")
            .unwrap()
            .expect("应找到 cn 条目");
        assert_eq!(domains.len(), 4);
        assert!(domain_matches(&domains, "www.baidu.com"));
        assert!(domain_matches(&domains, "baidu.com"));
        assert!(!domain_matches(&domains, "notbaidu.com"));
        assert!(domain_matches(&domains, "full.example.cn"));
        assert!(!domain_matches(&domains, "www.full.example.cn"));
        assert!(domain_matches(&domains, "a-keyword-b.example.org"));
        // 正则规则不参与匹配
        assert!(!domain_matches(&domains, "x.regex.cn"));
        assert!(
            parse_geosite_entries(&geosite_list(), "jp")
                .unwrap()
                .is_none()
        );
    }

    fn contains(nets: &[Ipv4Net], ip: &str) -> bool {
        let ip: Ipv4Addr = ip.parse().unwrap();
        nets.iter().any(|n| n.contains(&ip))
    }

    #[test]
    fn complement_excludes_direct_and_private() {
        let direct: Vec<Ipv4Net> = vec![
            "1.0.1.0/24".parse().unwrap(),
            "223.5.5.0/24".parse().unwrap(),
        ];
        let mut excluded = direct.clone();
        excluded.extend(builtin_private_nets());
        let tun = intervals_to_prefixes(&complement_intervals(&nets_to_intervals(&excluded)));
        // 大陆与私有段不进 TUN
        assert!(!contains(&tun, "1.0.1.5"));
        assert!(!contains(&tun, "223.5.5.5"));
        assert!(!contains(&tun, "192.168.1.1"));
        assert!(!contains(&tun, "10.26.0.6"));
        assert!(!contains(&tun, "127.0.0.1"));
        assert!(!contains(&tun, "100.64.0.3"));
        // 非大陆进 TUN
        assert!(contains(&tun, "8.8.8.8"));
        assert!(contains(&tun, "1.1.1.1"));
        assert!(contains(&tun, "1.0.2.1"));
        // 聚合后条数应远小于逐 /24 展开
        assert!(tun.len() < 200, "tun prefixes: {}", tun.len());
    }

    #[test]
    fn complement_of_empty_is_default() {
        let tun = intervals_to_prefixes(&complement_intervals(&nets_to_intervals(&[])));
        assert_eq!(tun, vec!["0.0.0.0/0".parse::<Ipv4Net>().unwrap()]);
    }

    fn input(rules: &[&str]) -> Vec<NetInput> {
        rules.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn plan_disabled_is_identical() {
        let rules = input(&["0.0.0.0/0,10.26.0.6", "192.168.5.0/24,10.26.0.7"]);
        let cfg = BypassCnConfig::default();
        assert!(!cfg.enabled);
        let plan = plan_routes(&rules, &cfg, None, &[]);
        assert!(!plan.bypass_active);
        assert_eq!(plan.routes, rules);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn plan_enabled_without_default_warns_and_unchanged() {
        let rules = input(&["192.168.5.0/24,10.26.0.7"]);
        let cfg = BypassCnConfig {
            enabled: true,
            ..Default::default()
        };
        let plan = plan_routes(&rules, &cfg, Some(&BypassData::default()), &[]);
        assert!(!plan.bypass_active);
        assert_eq!(plan.routes, rules);
        assert_eq!(plan.warnings.len(), 1);
    }

    #[test]
    fn plan_enabled_expands_default_and_keeps_other_rules() {
        let rules = input(&["0.0.0.0/0,10.26.0.6", "203.0.113.0/24,10.26.0.7"]);
        let cfg = BypassCnConfig {
            enabled: true,
            ..Default::default()
        };
        let mut data = BypassData::default();
        data.direct_nets = vec!["1.0.1.0/24".parse().unwrap()];
        data.direct_nets.extend(builtin_private_nets());
        // 服务端 IP 排除（/32）
        let exclusions: Vec<Ipv4Net> = vec!["203.0.114.9/32".parse().unwrap()];
        let plan = plan_routes(&rules, &cfg, Some(&data), &exclusions);
        assert!(plan.bypass_active);
        let tun_nets: Vec<Ipv4Net> = plan
            .routes
            .iter()
            .filter(|r| r.target_ip == "10.26.0.6".parse::<Ipv4Addr>().unwrap())
            .map(|r| r.net)
            .collect();
        assert_eq!(tun_nets.len(), plan.tun_prefix_count);
        assert!(!contains(&tun_nets, "1.0.1.5")); // 大陆直连
        assert!(!contains(&tun_nets, "192.168.1.1")); // 私有直连
        assert!(!contains(&tun_nets, "203.0.113.5")); // 其他 input 规则网段不重复进 TUN
        assert!(!contains(&tun_nets, "203.0.114.9")); // 服务端 IP 排除
        assert!(contains(&tun_nets, "8.8.8.8")); // 非大陆经出口
        // 其他规则原样保留
        assert!(plan.routes.contains(&rules[1]));
        // 不再有 0.0.0.0/0 路由
        assert!(plan.routes.iter().all(|r| r.net.prefix_len() != 0));
    }

    #[test]
    fn load_missing_file_errors_with_path() {
        let cfg = BypassCnConfig {
            enabled: true,
            geoip_path: Some("/nonexistent/geoip.dat".into()),
            ..Default::default()
        };
        let err = load_bypass_data(&cfg).unwrap_err();
        assert!(format!("{err:?}").contains("/nonexistent/geoip.dat"));
    }

    #[test]
    fn load_from_temp_files_and_inverse_match() {
        let dir = std::env::temp_dir().join(format!("vnt-bypass-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let geoip_path = dir.join("geoip.dat");
        // cn 条目 inverse_match：所列 8.0.0.0/8 为“非大陆”，其余皆直连
        let data = geoip_list(&[geoip_entry("cn", &[(&[8, 0, 0, 0], 8)], true)]);
        std::fs::write(&geoip_path, &data).unwrap();
        let geosite_path = dir.join("geosite.dat");
        std::fs::write(&geosite_path, geosite_list()).unwrap();
        let cfg = BypassCnConfig {
            enabled: true,
            geoip_path: Some(geoip_path),
            geosite_path: Some(geosite_path),
            ..Default::default()
        };
        let loaded = load_bypass_data(&cfg).unwrap();
        assert!(loaded.inverse_match);
        // 无 private 条目时用内置列表
        assert!(!loaded.private_from_file);
        assert!(contains(&loaded.direct_nets, "1.0.1.5"));
        assert!(!contains(&loaded.direct_nets, "8.8.8.8"));
        assert_eq!(loaded.geosite_domains.len(), 4);
        assert_eq!(loaded.geosite_regex_count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
