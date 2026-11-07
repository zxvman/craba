# craba 改进计划

本文把前期设计评审和配置文件设计合并成一份可执行的计划。配置格式一步到位迁移到 TOML，不再保留行式 DSL（旧文件给出告警与迁移命令）。

## 0. 背景与目标

craba 的定位：给容器和虚拟机做 Linux 上的 NAT 与包过滤底座，**不进入主机 netfilter**，从而不与主机防火墙（iptables/nftables）争抢表和规则。

已经做对的部分：

- 用 TC eBPF 做数据面，天然绕开 netfilter，不污染主机的 nat/filter/mangle 表。
- 一份 BPF 对象、一份 map 对应一块出口网卡，实例之间隔离。
- 文件即配置，常驻进程通过 inotify + netlink 自动重读、重配。
- 本机自身发出的流量不改写，SSH 与主机服务不受影响。
- 端到端测试覆盖 netns、真实外网、抓包三档。

改进围绕四个方向：

1. **正确性**：ICMP、分片、SNAT 范围、conntrack 生命周期。
2. **过滤**：项目目标里的“包过滤”目前为空，需要补一层独立策略。
3. **配置**：一步迁移到 TOML，表达力覆盖 NAT 策略、过滤、路由。
4. **工程化**：单实例、稳定优先级、动态控制面、可观测性。

---

## 1. 现状评估

| 项目 | 评价 |
| --- | --- |
| TC 而非 netfilter | 方向正确，是“不扰乱防火墙”的关键 |
| 每网卡独立 BPF 实例 | 隔离好，但 map 不共享，多出口一致性需另设计 |
| 地址/事件驱动重配 | 体验好，500ms 兜底 |
| NAT 基本路径 | TCP/UDP/ICMP echo 的 SNAT/DNAT 主路径正确 |
| 过滤 | **缺失** |
| conntrack | 无超时、无 GC，LRU 会淘汰活跃流 |
| ICMP | 有 id 串流、无差错报文处理 |
| 分片 | 直接放行，不 NAT |
| 配置 | 行式 DSL，无法表达 NAT 策略与过滤 |

---

## 2. 问题清单

### P0 — 会实际出错

1. **ICMP id 串流**（`bpf/craba.bpf.c:300` 附近）
   反向 key 是 `(远端IP, ext_ip, id, id, icmp)`。两个容器同时 ping 同一目标且 id 相同时，反查项互相覆盖，回包送错主机。需要为 echo 分配唯一外部 id 并映射回来（参考 landscape 的 `napt_icmp_ids`）。

2. **ICMP 差错报文未处理**
   `parse()` 把 ICMP id 当端口，ingress 又直接放行 ICMP（`:383`）。dest-unreachable / time-exceeded 里内嵌的原始包不会被翻译，UDP/TCP 被中间设备拒绝时五元组错误。需要按类型解析内嵌 IP/L4 头并重写。

3. **分片绕过 NAT**（`:138`）
   `bpf_ntohs(frag) & 0x3fff` 命中就原样放行。大 UDP/ICMP 一旦分片就失去 SNAT，回包也对不上。至少做首片建流、后续片按 `(src,dst,ip_id,proto)` 重写；否则在文档明确列为限制。

4. **全量 masquerade 会错误 NAT 内网互访**（`:312`）
   只要是从别的口转发、从本口出去就无条件 SNAT。主机若在同一物理口上承载多网段做内网路由，内网 A→B 也会被伪造。需要 SNAT 范围策略（`masq_from` / `nomask_to` / `nomask_from`）。

5. **改 `map` 打断已建立 DNAT 连接**（`src/main.rs:204`）
   `addr` 或 `maps` 任一变化都 `gen++`，ct 项带 gen 校验（`:300`/`:374`），于是加/删一行端口映射会让所有正在进行的端口转发失效。应只在 `ext_ip` 变化时 bump gen 并清 ct；`maps` 变化只更新 `dnat_map` 并清理被删项的 ct。

### P1 — 设计缺口

6. **conntrack 无超时/GC**
   16k LRU（`:87`）会淘汰活跃流，且流结束后长期残留。加 `last_seen` + 用户态 GC，或 BPF timer；容量可配并调大。参考值：TCP 600s、UDP 300s、SYN 6s。

7. **过滤完全缺失**
   当前只有 NAT，转发流量全通。需要独立于主机防火墙的策略层（见第 4 节）。

8. **VLAN / 非以太网头偏移写死**
   `link.rs` 仅按 `/sys/class/net/x/type == 1` 定 `l3_off = 14`。802.1Q/QinQ/PPPoE 会解析错乱。改为读 ethertype 动态算偏移，并保留 `l3` 覆盖项。

9. **校验和 / offload 边界**
   `l4_csum_ok` 用“UDP csum != 0”判断，在 `CHECKSUM_PARTIAL`（GSO）下可能误判导致坏包。需要区分 partial checksum，并检查 GSO 处理。

10. **本机流量判定**
    `skb->ingress_ifindex == 0` 是启发式。改用 `bpf_fib_lookup` 判断是本地生成还是转发、以及出口方向，为多网卡打基础。

### P2 — 工程化

11. **配置入口单一**：只能改文件，容器重建 IP 变化要手改。加 unix socket 控制面。
12. **rule 优先级不稳定**：`assign_rules` 按排序序号分配 `pref`（`route.rs:27`），中间插入导致后续全部移位。改为 `(iface,cidr,table)` 派生稳定 pref。
13. **所有权边界太宽**：`sweep_startup`（`route.rs:98`）删除整个 netns 里 20000–20999 的 rule 和所有 `proto 200` 路由，同 netns 多实例会互相清。加单实例 flock + 明确的 owner 标记。
14. **错误隔离**：任一网卡 attach 失败导致整轮 `Err`，其它网卡不处理。改为按网卡收集错误。
15. **`ip` 子进程**：`Command::new("ip")` 依赖 PATH（root 下有劫持风险），`ip -j` 输出跨版本易碎。用绝对路径或 rtnetlink。
16. **map 定义陈旧**：`struct bpf_map_def SEC("maps")` 是 libbpf 1.0 前写法。迁到 BTF 风格 `SEC(".maps")` + `__uint(...)`，开 `-g`。
17. **统计**：普通 ARRAY + 原子加，多核争用；只有 4 个全局计数。改 per-CPU，按规则维度统计，drop 与 err 分开。

---

## 3. 配置格式：一步迁移到 TOML

### 3.1 决策

- 彻底使用 TOML，删除行式 DSL 解析器。
- 文件名规则：`<iface>.toml`，去掉尾部 `.toml` 得到网卡名。网卡名可含 `.`（如 `eth0.100`），按“去最后一个 `.toml`”拆分。
- 一份文件对应一块出口网卡；文件存在即启用，删除即卸载。
- `craba@<ns>` 仍读取 `/etc/craba/<ns>/`，子目录在默认路径下忽略。
- 隐藏文件（`.` 开头）忽略。
- 旧的无扩展名文件：检测到即打印告警 + 迁移提示，不加载（一步迁移，行为明确）。

新增依赖：`serde = { version = "1", features = ["derive"] }`、`toml = "0.8"`。

### 3.2 完整示例

```toml
# /etc/craba/enp2s0.toml

version = 1

addr = "auto"     # "auto" 或固定 "192.168.5.15"
l3 = "auto"       # auto | ether | raw

[nat]
masquerade = true                    # 默认 true，保持旧行为
masq_from = ["10.10.10.0/24", "10.20.20.0/24"]
nomask_from = []
nomask_to = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.10.10.20:9000"

# 端口段（后续支持）：ext = "8000-8004", dst = "10.10.10.20:80-84"

[policy]
egress = "allow"    # allow | deny
ingress = "deny"

[[filter]]
action = "allow"
dir = "egress"
proto = "tcp"
from = "10.10.10.0/24"
to = "0.0.0.0/0"
dport = ["443", "80"]

[[filter]]
action = "allow"
dir = "egress"
proto = "udp"
from = "10.10.10.0/24"
dport = ["53", "123"]

[[filter]]
action = "deny"
dir = "egress"
from = "10.10.10.0/24"
to = "169.254.0.0/16"

[[filter]]
action = "allow"
dir = "ingress"
from = "192.168.5.0/24"
to = "10.10.10.0/24"

[[rule]]
from = "10.20.20.0/24"
table = 110
# pref = 20010        # 可选，须在 20000-20999

[[route]]
dst = "0.0.0.0/0"
via = "192.168.5.1"
table = 110

[[route]]
dst = "10.2.0.0/24"
table = 110          # 省略 via = 设备路由（dev 固定为本文件网卡）
```

### 3.3 Schema

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `version` | int | 1 | 目前只接受 1 |
| `addr` | string | `"auto"` | `auto` 取网卡第一个 IPv4；或固定 IP |
| `l3` | string | `"auto"` | `auto`/`ether`/`raw`，覆盖头偏移推断 |
| `nat.masquerade` | bool | true | 是否启用 SNAT |
| `nat.masq_from` | string[] | `[]` | 非空时只伪装命中源段 |
| `nat.nomask_from` | string[] | `[]` | 命中源段不伪装 |
| `nat.nomask_to` | string[] | `[]` | 命中目的段不伪装（优先级最高） |
| `[[map]].proto` | string | — | `tcp`/`udp` |
| `[[map]].ext` | string | — | 外部端口/端口段（字符串） |
| `[[map]].dst` | string | — | `ip:port` 或 `ip:start-end` |
| `policy.egress` | string | `allow` | 链尾动作 |
| `policy.ingress` | string | `allow` | 链尾动作 |
| `[[filter]].action` | string | — | `allow`/`deny` |
| `[[filter]].dir` | string | — | `egress`/`ingress` |
| `[[filter]].from` | string | `0.0.0.0/0` | 源网段 |
| `[[filter]].to` | string | `0.0.0.0/0` | 目的网段 |
| `[[filter]].proto` | string | any | `tcp`/`udp`/`icmp` |
| `[[filter]].sport` | string[] | any | 端口/端口段 |
| `[[filter]].dport` | string[] | any | 端口/端口段 |
| `[[rule]].from` | string | — | 源网段 |
| `[[rule]].table` | int | — | 路由表号，禁 0 和 253–255 |
| `[[rule]].pref` | int | 派生 | 20000–20999，省略时稳定派生 |
| `[[route]].dst` | string | — | 目的网段 |
| `[[route]].via` | string | — | 下一跳；省略为设备路由 |
| `[[route]].table` | int | — | 路由表号 |
| `[[route]].pref` | int | 派生 | 20000–20999 |

**校验规则（加载即校验，失败只影响该文件）：**

- `deny_unknown_fields`：未知键直接报错，避免拼写错误静默生效。
- 端口 0 非法；`ext` 与 `dst` 端口段长度必须相等。
- 重复 `(proto, ext_port)` 报错。
- CIDR 必须是网络地址（host bits 为 0），前缀 ≤ 32。
- `table ∉ {0, 253, 254, 255}`；`pref ∈ [20000, 20999]`。
- `version != 1` 报错。
- 网卡名（文件名去 `.toml`）长度 ≤ 15 字节。

### 3.4 语义

**NAT（egress）**

- `masquerade = false`：关闭 SNAT，只做过滤与路由。
- `masq_from` 非空：只有命中这些源段的转发包进入 SNAT 候选。
- `nomask_to` / `nomask_from`：命中即直通，优先级高于 `masq_from`。
- 本机自身发出的包不改写（后续用 `bpf_fib_lookup` 判定）。
- `ext_ip` 变化才 bump generation 并清 conntrack；`map` 变化不 bump。

**DNAT（ingress）**

- 命中 `[[map]]` 的入站流自动放行，并建立双向 conntrack。
- ICMP echo 也走 map（若配置了映射），ICMP 差错报文重写内嵌头。

**过滤**

- 只作用于转发流量，不碰主机本地流量。
- `policy` 是链尾默认动作；`[[filter]]` 自上而下首次命中。
- 已建立连接的反向包由 conntrack 放行，不再查策略。
- 拒绝时 `TC_ACT_SHOT`，计入独立 `drop` 计数（不与 `err` 混用）。

**路由**

- `pref` 省略时由 `(iface, from/dst, table)` 稳定派生到 20000–20999，避免插入导致整体移位。
- 显式 `pref` 必须落在同区间，保证可被 sweep 回收。
- `route` 的 `dev` 恒为本文件网卡；`via` 可选。

### 3.5 旧格式迁移

旧文件（无扩展名）：

```conf
map tcp 8080 10.10.10.20 80
from 10.20.20.0/24 table 110
route 0.0.0.0/0 via 192.168.5.1 table 110
```

对应 TOML：

```toml
addr = "auto"
l3 = "auto"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[rule]]
from = "10.20.20.0/24"
table = 110

[[route]]
dst = "0.0.0.0/0"
via = "192.168.5.1"
table = 110
```

建议加子命令 `craba migrate <dir>`：读取旧行式文件，输出 `<iface>.toml`，原文件改名为 `<iface>.bak`。迁移期加载器检测到无扩展名文件时打印上述提示并跳过。

### 3.6 Rust 数据结构

```rust
use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IfaceConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub addr: AddrMode,
    #[serde(default)]
    pub l3: L3Mode,
    #[serde(default)]
    pub nat: NatConfig,
    #[serde(default, rename = "map")]
    pub maps: Vec<PortMap>,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default, rename = "filter")]
    pub filters: Vec<FilterRule>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<FromRule>,
    #[serde(default, rename = "route")]
    pub routes: Vec<OwnedRoute>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum AddrMode { Auto(AutoAddr), Fixed(Ipv4Addr) }
// 序列化/自定义 Deserialize 处理 "auto" 与 IP 两态

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum L3Mode { Auto, Ether, Raw }

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NatConfig {
    pub masquerade: bool,        // true
    pub masq_from: Vec<String>,  // []
    pub nomask_from: Vec<String>,
    pub nomask_to: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortMap {
    pub proto: Proto,
    pub ext: PortRange,          // "8080" 或 "8000-8004"
    pub dst: Endpoint,           // "ip:port" 或 "ip:start-end"
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub egress: Action,          // Allow
    pub ingress: Action,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterRule {
    pub action: Action,
    pub dir: Direction,
    #[serde(default = "any_cidr")]
    pub from: String,
    #[serde(default = "any_cidr")]
    pub to: String,
    pub proto: Option<Proto>,
    pub sport: Option<Vec<PortRange>>,
    pub dport: Option<Vec<PortRange>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FromRule {
    pub from: String,
    pub table: u32,
    pub pref: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedRoute {
    pub dst: String,
    pub via: Option<Ipv4Addr>,
    pub table: u32,
    pub pref: Option<u32>,
}
```

`PortRange` / `Endpoint` 实现 `FromStr`，统一做范围与端口合法性校验。加载流程：读文件 → `toml::from_str::<IfaceConfig>` → 语义校验 → 编译成与当前 `IfaceSpec` 等价的内部模型，尽量少改动 `reconcile`。

### 3.7 BPF map 对应关系

| TOML | BPF 侧 |
| --- | --- |
| `addr` / `l3` | `cfg_map`（ext_ip、gen、l3_off） |
| `[[map]]` | `dnat_map`（proto+ext_port → ip:port） |
| `[[rule]]` | `ip rule` + `ip route table`（用户态） |
| `[[route]]` | 路由表 `proto 200`（用户态） |
| `nat.masq_from` | 新增 LPM trie `masq_src`，egress 命中才 SNAT |
| `nat.nomask_from/to` | 新增 LPM trie `nomask_src` / `nomask_dst`，命中直通 |
| `policy` / `[[filter]]` | 新增策略 map：按方向 + LPM + proto/port；缺省动作用单值数组 |
| 统计 | per-CPU array；`snat/dnat/rev/drop/err` 分开 |

过滤 map 建议结构：LPM trie 以 `(dir, src_prefix)` 为 key，value 指向规则组；组内线性比对 `proto/port/to`，规则数量设上限（如 256），BPF 侧有界循环。实现前先用 ping-pong 方案对比 hash 精确匹配与 LPM。

---

## 4. 包过滤设计要点

- 独立于主机防火墙，仍然只在 TC 上做，不动 netfilter。
- 只处理转发流量，保证 SSH、主机服务零影响。
- 两个方向：`egress`（离开本出口的转发包）、`ingress`（进入并要转发的包）。
- 优先级：conntrack 反查 → DNAT map → 过滤链 → 默认动作。
- DNAT 命中即视为已授权，避免为每个发布端口再写一条 `allow ingress`。
- 默认策略显式化（`policy`），默认 `allow` 保持向后兼容。
- 拒绝计数单独统计，便于排障。

---

## 5. 分阶段落地

### M0 — 配置层迁移（不改数据面行为）

- [x] 引入 `serde` + `toml`，实现 `IfaceConfig` 与校验。
- [x] 文件名改为 `<iface>.toml`，兼容旧名告警。
- [x] `craba migrate <dir>` 子命令。
- [x] 重写 `config.rs` 单元测试，覆盖合法/非法样例。
- [x] 更新 README、systemd 文档、`tests/*.sh` 改用 TOML。
- 验收：现有三套测试用 TOML 配置全绿，行为不变。

### M1 — NAT 正确性与过滤主路径

- [x] SNAT 策略：`masq_from` / `nomask_from` / `nomask_to` + 新增 LPM map。
- [x] `addr` 变化才 bump gen 并清 ct；`map` 变化不 bump。
- [x] ICMP echo id 改写与反向映射。
- [x] 过滤链 + 默认策略 + 独立 drop 计数。
- [x] per-CPU 统计。
- 验收：netns 覆盖同 id 双源 ping、`nomask_to` 不伪装、egress deny。

### M2 — 协议边界

- [x] ICMP 差错报文内嵌头重写。
- [x] IPv4 分片（首片建流 + 后续片按 ip_id 重写）。
- [x] conntrack `last_seen` + GC/timer，容量可配。
- [x] VLAN/QinQ 动态 L3 偏移；`l3` 覆盖项。
- [x] GSO：`gso_segs != 0` 时跳过 L4 校验和改写。
- 验收：主路径在 netns 全绿；分片/差错/VLAN/GSO 在 BPF 落地，未单独做抓包套件。

### M3 — 工程化

- [x] unix socket 控制面：`LIST` / `MAP ADD` / `MAP DEL`（文件仍是基线）。
- [x] 单实例 flock。
- [x] 稳定 `pref` 派生 + 显式 `pref`。
- [x] `sweep` 仍用协议号 200 + 20000–20999；flock 保证同 netns 单实例。
- [x] 按网卡错误隔离。
- [x] `ip` 用 `/usr/sbin/ip` 等绝对路径。
- [x] BTF `SEC(".maps")` + clang `-g`；aya 仍为 0.13.1。
- [x] `bpf_fib_lookup` 与 `ingress_ifindex == 0` 一起判断本机流量。

### M4 — 扩展

- [x] 端口段 1:1 展开。
- [x] Hairpin：出口上**转发**且目的是出口地址的包按 `[[map]]` 改写。容器访问本机 WAN IP 会走本机投递，不经过这块网卡的 TC egress。
- [x] IPv6 SNAT + `[[map6]]`。不做 IPv6 分片和 ICMP6 差错。
- [x] 多出口 conntrack：每块网卡一份 map，不共享。跨网卡共享要 pin 到 bpffs，和“一份对象对应一块出口”冲突，维持隔离。

---

## 6. 文档需要补的语义

TC 钩子顺序（影响“不扰乱防火墙”的预期）：

- **ingress TC 早于 netfilter PREROUTING**：主机防火墙看到的是已 DNAT 成内网地址的入站包。
- **egress TC 晚于 POSTROUTING**：主机 netfilter 看到的是 NAT 前的内网源地址。
- netfilter conntrack 里没有 craba 的 NAT 状态，线上地址与 conntrack 记录不一致。
- `rp_filter`、conntrack helper、基于外部地址的防火墙规则行为会与 iptables NAT 不同。

建议在 README 单列一节说明，并评估对 de-NAT 转发流设置 `notrack` 或打标，避免被主机 conntrack/规则误伤。

---

## 7. 风险

| 风险 | 缓解 |
| --- | --- |
| TOML 迁移破坏现有部署 | `craba migrate` + 兼容告警 + M0 行为不变验收 |
| LPM 策略 map 在旧内核不可用 | 目标内核 ≥ 5.x，加载时探测并回退到 hash 精确匹配 |
| conntrack 容量/超时引入回归 | 先保持 LRU，只加时间戳与用户态 GC，分阶段替换 |
| BPF 改动难以回归 | 每阶段补 netns 测试，保留真实外网与抓包测试 |
