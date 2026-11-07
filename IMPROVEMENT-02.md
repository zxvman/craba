# craba 改进分析 · 第 2 轮

> 本轮针对 craba 完成 M1–M4 并改名后的代码做复核。约定：每轮复盘的改进建议单独成文，本文为第 2 轮。
> 上一轮见 `IMPROVEMENT.md`。

## 0. 验证情况

| 项目 | 结果 |
| --- | --- |
| `cargo build` | ✅ 通过（本机 cargo 源配置缺 `cernet`，用临时 `--config` 指向镜像后编译成功） |
| `cargo test` | ✅ 11 个单测全过（含 `migrate` 端口段合并） |
| `tests/netns.sh` | ✅ 输出 `ok`：v4 NAT/过滤、ingress 本机放行、ping6 伪装、`redirect_from` hairpin、tun、detach |
| 手工回归：ingress 过滤 | ❌ 复现 P0（见 2.1） |
| 手工回归：IPv6 | ⚠️ veth 上可 ping 通，但仓库无 v6 测试 |
| `tests/external.sh` / `capture.sh` | 未跑（依赖 192.168.5.x 真实主机环境） |

`netns.sh` 中确认生效的新用例：

- `icmp ids unique`（同 id 双容器不再串流）
- `nomask_to leaves intranet source`（内网互访不被 NAT）
- `egress deny drops forwarded ping`（egress 过滤生效）
- `adding a map does not bump gen`（改 map 不再断连）

## 1. 对照上一轮计划的完成度

| 计划项 | 状态 | 备注 |
| --- | --- | --- |
| TOML 配置 + 迁移 + 校验 | ✅ | `craba migrate` 有单测 |
| SNAT 范围 `masq_from` / `nomask_*` | ✅ v4 | 已测 |
| ICMP id 唯一化 | ✅ v4 | 已测 |
| 过滤链 | ✅ v4 | 引入一个 P0，见 2.1 |
| 分片 / ICMP 差错 | ✅ v4 代码 | 无测试 |
| conntrack 超时 | ✅ v4 | 仅在 v4；GC 策略需优化 |
| VLAN / QinQ 动态偏移 | ✅ | `l3_offset()` |
| unix 控制面 / flock / 稳定 pref / ip 绝对路径 / BTF map / fib | ✅ | 基本落地 |
| IPv6 | ⚠️ 半成品 | 缺口大、默认开启、无测试 |
| 端口段 / hairpin | ⚠️ 端口段 ✅，hairpin 基本走不到 | |

总体：M0–M3 完成度高，架构方向正确。下面按优先级列剩余问题。

## 2. P0 — 已复现，建议立即修

### 2.1 `policy ingress = "deny"` 会丢掉发往宿主机自己的流量（SSH 会断）

入口过滤没有区分“转发”还是“本机接收”。`craba_ingress` 在非 DNAT 分支直接 `goto filter`：

- `bpf/craba.bpf.c:857`：`if (t.dst != cfg->ext_ip) goto filter;`
- `bpf/craba.bpf.c:903`：`filter:` 标签后调用 `filter_decide(cfg, &t, DIR_INGRESS)`

而 README 的过滤示例正是 `ingress = "deny"`。结果是宿主机自身端口（SSH、管理面）在 TC ingress 就被 `TC_ACT_SHOT`。

复现（veth，两个 netns）：

1. 宿主侧 `h-eth = 10.9.0.1/24`，对端 `w-eth = 10.9.0.2/24`。
2. 宿主在 `10.9.0.1:18000` 起 HTTP 服务。
3. 配置 `h-eth.toml` 为 `[policy] ingress = "deny"`，挂上 craba。
4. 从对端 `connect 10.9.0.1:18000` → 超时；挂 craba 前是 200。

修复建议：ingress 侧进入过滤前先判断是否本机目的：

```c
int rc = bpf_fib_lookup(...);  /* 目的为本机时返回 BPF_FIB_LKUP_RET_NOT_FWDED */
if (rc == BPF_FIB_LKUP_RET_NOT_FWDED)
    return TC_ACT_OK;          /* 本机流量一律不经过 craba 的策略 */
```

egress 侧已经在 `bpf/craba.bpf.c:698` 用 `is_forwarded()` 做了，ingress 漏了。修复后补一个 netns 用例：`ingress=deny` 时宿主机端口仍可访问。

### 2.2 控制面 unix socket 依赖 umask，且不校验对端身份

- `src/control.rs:22`：直接 `UnixListener::bind`，权限由 umask 决定。
- 本机 umask `0002` 时实测 socket 为 `0775`，同组用户即可连接。
- `src/control.rs:80`：`MAP ADD/DEL` 无需鉴权，等于任意发布/重定向端口。
- `src/control.rs:51`：`read_line` 无长度上限，可被超大行打爆内存。

修复建议：

- `bind` 后显式 `chmod 0600`（`fs::set_permissions`）。
- 用 `SO_PEERCRED` 校验 `uid == 0`。
- 限制单行长度（如 4 KiB），超限断开。

## 3. P1 — 功能 / 正确性缺口

### 3.1 IPv6 是“看起来支持、实际缺口很大”

- **默认悄悄开启**：`masquerade6 = cfg.nat.masquerade`（`src/config.rs:356`）。只想 v4 伪装，只要出口网卡有全局 v6 就会被一起 NAT，且没有独立开关。
- **策略不覆盖 v6**：`masq_from` / `nomask_from` / `nomask_to` 只作用于 v4；v6 是“所有转发都伪装”。
- **过滤不管 v6**：`craba6`（`bpf/craba.bpf.c:981`）没有任何 `filter_decide`，`[policy]` / `[[filter]]` 对 v6 静默失效。
- **ICMPv6 id 未唯一化**：`bpf/craba.bpf.c:1025`、`:1064`，仍是老问题。
- **无 ICMPv6 差错改写、无扩展头/分片**：`parse6`（`:916`）只看直接 next header。
- **`ct6_map` 无 GC**：`src/dataplane.rs:349` 只遍历 `ct_map`。
- **校验和未显式更新**：`apply6`（`:954`）不改 L4 校验和，依赖内核在 TC 之后补算；对 checksum 已 finalized 的路径（tun、关闭 rx offload 的网卡）有坏包风险。

建议：

1. 先加独立开关 `masquerade6`（默认 `false`），并标注实验性。
2. 补齐 v6 过滤、ICMPv6 id、`ct6` 的 GC。
3. 补 v6 的 netns / 抓包测试，否则不要在文档里宣称支持。

### 3.2 删除/修改 `[[map]]` 不清理对应 conntrack

`src/main.rs:300-307` 已做到“只有 addr 变化才 bump gen”，修好了“改 map 断连”。代价是：删除一条映射后，已建立流仍被 ct 翻译到旧内网，直到超时（TCP 600s / UDP 300s）。新连接会停，老连接不断。

建议：明确这是预期 NAT 语义并写进 README，或提供“删映射时顺带清对应 ct / bump 局部 generation”。

### 3.3 GC 每轮 reconcile 全量扫 32k 表

- `src/main.rs:333`：每轮 reconcile（500ms + 任意 netlink 事件）对每个网卡调用 `gc`。
- `src/dataplane.rs:349`：`ct.keys()` 逐项 `get_next_key` + `get`。

满载时是每秒数万次 syscall。建议 GC 单独节流（如 30s），或改用 BPF timer / 增量队列。

### 3.4 已发布端口无法做来源过滤

DNAT 命中后直接放行并绕过 `filter_decide`（`bpf:857-901`）。想实现“8080 只允许 `192.168.5.0/24`”目前做不到。

建议：`[[map]]` 增加 `allow_from = [...]`，或让 DNAT 也进入 ingress 过滤但默认隐式 allow。

### 3.5 `addr = "固定 IP"` 仍要求网卡上已有 IPv4

`inspect()` 只有存在 IPv4 才返回 `Ready`（`src/link.rs:31-45`），固定地址在 `src/main.rs:256` 才覆盖。网卡没有地址时，即使写了 `addr` 也不会挂载。若固定地址语义是“不依赖网卡现有地址”，需要在 `Fixed` 时也能 `Ready`。

### 3.6 每轮每个网卡仍 spawn 4 次 `ip`

`reconcile` 对每个 spec 调两次 `inspect`（`src/main.rs:212`、`:231`），每次 `inspect` 跑 `ip link` + `ip addr`，共 4 个子进程，且 500ms 一轮加事件驱动。

建议：每网卡只跑一次 `ip -j addr show`（已含 link 信息），或改 rtnetlink。

### 3.7 规则/路由所有权仍是“整个 netns”

- `src/route.rs:28` 已用稳定 hash pref（进步）。
- 但 `sweep_startup`（`src/route.rs:100`）仍删除整个 netns 里 20000–20999 的 rule 和所有 `proto 200` 路由。
- 不同目录的两个实例在同一 netns 仍会互相清。
- 显式 `pref` 与 hash pref 可能重复，未处理冲突。

建议：给 rule/route 打明确 owner 标记（如独立 proto 值或注释化 pref 段），或至少文档化“一个 netns 只跑一个实例”。

### 3.8 未知分片直接 `TC_ACT_SHOT`

`parse4` 对没有首片记录的非首片返回 `-2`（`bpf/craba.bpf.c:401`），egress/ingress 都 `SHOT`（`:674`、`:828`）。首片丢失、乱序、`frag_map` 被 LRU 淘汰时整条流被黑洞。

建议：放行并计数，或扩大/延长 `frag_map`。

## 4. P2 — 风险 / 体验

- **GSO 校验和**：`csum_partial` 用 `gso_segs != 0` 就跳过 L4 校验和更新（`bpf:446-462`）。对 `CHECKSUM_PARTIAL`，正确做法通常是调用 `bpf_l4_csum_replace`，建议核对大包/GSO 场景。
- **hairpin 基本走不到**：`bpf:709-748` 只在“转发包目的等于出口地址”时触发；文档中的 `ext_ip` 是网卡本机地址，会被本机路由接管、不走 egress。要么删掉/改名，要么在 prerouting 或本地发出路径实现真正 hairpin。
- **IPv6 源地址选择**：`first_ipv6`（`src/link.rs`）取第一个非 link-local，可能是隐私临时地址，轮换后 SNAT 源会变。建议优先 `permanent` / 非 `temporary`。
- **日志刷屏**：旧格式文件每个 reconcile（约 500ms）打一条 `skip ... old line file`。建议去重或只在首次/变化时打。
- **超时写死**：TCP/UDP/SYN 超时固定在 `src/config.rs:367`，上一轮计划里说可配置，尚未接 TOML。
- **`migrate` 细节**：生成的 TOML 忽略 `pref` 等字段；端口段会逐端口展开成多条 `[[map]]`（可接受，但可优化为区间）。

## 5. 本轮已做

- [x] P0-2.1 ingress 对本机目的（含 `dst == ext_ip` 且未命中 map）直接放过；netns 覆盖 `ingress=deny` 时宿主机端口仍可访问。
- [x] P0-2.2 socket `0600` + `SO_PEERCRED` uid 0 + 单行 4 KiB。
- [x] `masquerade6` 独立开关，默认 `false`。
- [x] v6 应用 `[policy]` deny；ICMPv6 id 按源地址搅动；`ct6` 纳入 GC。
- [x] GC 改为每网卡至少 30 秒一次。
- [x] 未知分片改为放行并计入 `frag`。
- [x] `[[map]] allow_from`。
- [x] `addr = "固定 IP"` 在网卡尚无 IPv4 时也能挂载。
- [x] 每个网卡每轮只跑一次 `ip -j addr show`。
- [x] 显式 `pref` 冲突时改用下一个空位并打日志。
- [x] 旧文件告警去重。
- [x] TCP/UDP/SYN 超时可写在 `[nat]`。
- [x] `STATUS` 列出正在做 NAT/重定向的出口和映射。
- [x] README 写明删 map 不断已有连接、一个 netns 一份实例、IPv6 实验性。
- [x] 删 `[[map]]` 时清对应 conntrack。
- [x] `ip rule` 打上 `proto 200`。
- [x] IPv6：独立 `masquerade6`、`masq_from`/`nomask_*` 的 v6 LPM、ICMPv6 echo 的 L4 校验和、netns ping6。扩展头/分片/差错改写为过 verifier 未装进 `parse6`（只处理 TCP/UDP/ICMPv6 echo）。
- [x] GSO 不再跳过 `bpf_l4_csum_replace`（仍跳过 UDP checksum 0）。
- [x] `redirect_from` hairpin：LAN 口 ingress 只 DNAT，egress 再 SNAT 到该口自己的地址；netns 从 `klan` curl `10.2.0.1:8080` 返回 200。
- [x] `migrate` 把连续端口收成一段。

## 6. 下一轮建议顺序

1. 修 P0-2.1（ingress 排除本机流量）+ netns 用例。
2. 修 P0-2.2（socket `0600` + `SO_PEERCRED` + 行长度上限）。
3. IPv6：加独立开关默认关闭，补过滤 / ICMPv6 id / `ct6` GC / v6 测试，或明确标注实验性。
4. GC 节流；未知分片放行；DNAT 来源过滤。
5. 每网卡只 inspect 一次 / rtnetlink；收敛 sweep 所有权。

## 7. 结论

架构方向正确，M0–M3 落地质量不错。当前最需要处理两点：

1. **过滤功能误伤本机流量**（已复现，属回归，优先级最高）。
2. **IPv6 “看似支持、实际缺口大且默认开启”**（建议默认关闭并标注实验性）。

其余为性能、所有权边界和边界条件，可在后续轮次逐步收敛。
