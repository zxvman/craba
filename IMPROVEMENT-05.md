# craba 改进分析 · 第 5 轮

> 本文基于当前最新工作树复核。约定：每轮复盘单独成文；历史见 `IMPROVEMENT.md`、`IMPROVEMENT-02.md`、`IMPROVEMENT-03.md`、`IMPROVEMENT-04.md`。
>
> **总原则：能抄就抄。** 同目录 `landscape`（`landscape-ebpf/src/bpf`）和 `cilium`（`bpf/lib`、`pkg/`）里的实现优先借鉴。

## 0. 验证情况

| 项目 | 结果 |
| --- | --- |
| `cargo test` | ✅ 19 个单测全过 |
| `cargo build`（含 BPF 编译） | ✅ 通过，`clang` 编译 `bpf/craba.bpf.c` 成功 |
| `tests/netns.sh` | 本轮未重跑（静态复核；上一轮已跑通） |
| 当前工作树 | 已含第 4 轮修复：v4 ICMP 外层校验和、`frag6_map` key 带 `proto`、`purge_ct`/`purge_ct6` 精确匹配、redirect 子挂载清空 `maps6` |

前几轮的 P0/P1 已基本清零。本轮新发现集中在两个方向：**协议边界**（不解析的 L4 会绕过 NAT）和**重配置一致性**（改映射、redirect 目标变化时不清理旧状态）。

## 1. 本轮新发现

### 1.1 P1 `[v4]` 非 TCP/UDP/ICMP 的转发流量绕过 SNAT，内网源地址泄漏

`parse4()` 只认 TCP/UDP/ICMP，其它协议直接 `return -1`（`bpf/craba.bpf.c:597`）：

```c
if (proto != CRABA_TCP && proto != CRABA_UDP && proto != CRABA_ICMP)
    return -1;
```

`craba_egress()` 对 `rc < 0` 一律 `TC_ACT_OK`（`bpf:1049`）。也就是说 `masquerade = true` 时，转发出去的 SCTP（132）、GRE（47）、ESP（50）、其它原始协议都**不带 SNAT 原样出网**：容器里的 `10.10.10.x` 直接出现在物理口上，回包没有对应路由，双向都不通，同时泄漏内网地址。

IPv6 同理：`parse6()` 对不支持的 next header 返回 `-2`（ESP/NONE 也是 `-2`），`craba6()` 的 `prc < 0` 分支只受 `egress/ingress deny` 影响（`bpf:1683-1697`），不开 deny 就原样转发。

预期行为应是「需要伪装但解析不了 → 丢弃或做地址-only SNAT」，而不是静默放行。

- **最小修法**：egress 侧在 `want_snat()` 为真、但 L4 协议不在支持集合时 `stat_inc(ST_DROP)` + `TC_ACT_SHOT`（fail-closed），先消除泄漏。
- **完整修法**：为未知 L4 建 3 元组 CT（`src,dst,proto`，端口置 0），只改地址、不动端口；这样 GRE/ESP/SCTP 也能伪装的地址部分。
- **抄法**：cilium `bpf/lib/nat.h` 的 `snat_v4_nat` 协议分派、`bpf/lib/conntrack.h` 的 generic tuple；landscape `nat_v4/` 的 `tc_nat` 协议分支。

### 1.2 P1 改同一 `ext_port` 的 `dst`（换后端）不清旧 conntrack

`write_dnat()` 只为「key 不再存在」的映射收集 `removed`（`src/dataplane.rs:430-437`）：

```rust
for key in &self.dnat_keys {
    if !next.contains(key) {            // 只看 key 有没有被删
        if let Ok(val) = dnat.get(key, 0) { removed.push((*key, val.ip, val.port)); }
        let _ = dnat.remove(key);
    }
}
self.dnat_keys = next;
```

`dnat_key` 只有 `(proto, ext_port)`。把 `dst` 从 `10.10.10.20:80` 改成 `10.10.10.21:80`（`ext_port` 不变）时 key 仍在 `next` 里，旧 CT 不会被 purge：已建立的客户端继续被打到旧容器，直到 600s/300s 超时。运维上「换后端」最常发生，这个坑很实际。

`allow_from` 收紧同理：CT 命中在 DNAT 之前，`dnat_src_ok()` 只在建立 DNAT 时检查（`bpf:1205-1209`），已存在的流不会被新策略切断。

**修法**：`write_dnat` / `write_dnat6` 在插入前先把旧值取出来，与 `next` 的新值比较；`(ip, port, nfrom, from_net, from_mask)` 任一变化就把旧 tuple 放进 `removed` 走现有精确 purge。v4/v6 各一份。

### 1.3 P1 redirect 目标「转正」后旧挂载不摘

若某块 LAN 网卡先作为 `redirect_from` 目标被挂载，后来配置里又给它单独写了 `[[iface]]`，`sync_redirects()` 只是打印并跳过（`src/main.rs:424-427`）：

```rust
if enrolled.contains(ifname) {
    eprintln!("craba: skip redirect {ifname}: has its own takeover file");
    continue;
}
```

但此时 `item.redirects` 里的旧 `Attached` 已被 `retain` 保留，仍挂在同一块网卡上——结果是「自己的接管」和「别人的 redirect」两套 BPF 同时处理同一网卡。另外 `sync_redirects()` 只在 `if need` 分支里调用（`main.rs:322-361`），如果 owner 的 spec 没变，`need` 为 false，根本不会重新检查，旧 redirect 会一直留着。

**修法**：把 redirect 协调移出 `need` 分支，每次 reconcile 都做；目标已 enrolled 或已从 `redirect_from` 移除时，从 `item.redirects` 删除（drop 即 detach）。

### 1.4 P2 只用网卡第一个 IPv4 做 SNAT

`link::first_ipv4()` 取 `addr_info` 里第一条 `inet`（`src/link.rs:48-60`）。出口有多个 IPv4（主地址 + secondary / 多网段）或路由优选源地址不是第一条时，SNAT 会用错地址，回包走不回来。

**建议**：按实际路由选源地址（`bpf_fib_lookup` 的 `ipv4_src` 回填，或用户态 `ip route get`），或至少在多地址时告警并在 README 明确「只用第一个 IPv4」。

### 1.5 P2 `[[iface.map6]]` 不校验重复 `ext_port`

v4 展开端口段时会拒绝重复（`src/config.rs:546-549`），v6（`src/config.rs:566-592`）没有同样的检查，末尾直接 `spec.maps6.push(...)`。两个 `[[iface.map6]]` 撞同一 `ext_port` 时 `write_dnat6` 后者覆盖前者，静默丢配置。

**修法**：v6 循环内加与 v4 相同的 `already contains` 检查。

### 1.6 P2 v6 转发的后续包统计成 `rev`

`craba6()` 的 CT 命中分支无条件 `stat_inc(ST_REV)`（`bpf:1710`），但该分支在 egress 上通常是「正向已建流、后续包再 SNAT」，对应 v4 是 `found->do_src ? SNAT : REV`（`bpf:1067`）。结果 v6 的 `stats` 里 `snat` 偏低、`rev` 偏高，排障时会误判。

**修法**：按 `found->do_src` 区分，和 v4 对齐。

### 1.7 P2 `addr = "固定IP"` 不校验地址是否在网卡上

`reconcile()` 直接 `info.addr = Some(ip)`（`src/main.rs:239-241`），不确认这个地址真的配在网卡上。SNAT 到一个本机不拥有的地址时，回包因 `rp_filter` / 无本地地址被丢，现象是「配置成功但就是不通」。建议 attach 时检查并告警（`STATUS` 也可标出来）。

### 1.8 P2 控制面缺参数校验

`MAP ADD`（`src/control.rs:211-249`）：`ext`/`port` 允许 0；`iface` 拼错会静静加进 overlay 而永不生效。建议拒绝端口 0，并在 `MAP ADD` 时校验 `iface` 当前已被接管（或至少 `STATUS` 给出 warning）。

## 2. P3 — 工程化

### 2.1 锁按配置目录而非网络命名空间

`take_lock()` 默认锁 `/run/craba.lock`，自定义目录锁 `<dir>/.craba.lock`（`src/main.rs:185-205`）。两个不同目录的实例在同一 netns 会各自跑起来，而 `sweep_startup()` 会删掉优先级 20000–20999 的全部 rule 和 `proto 200` 路由（`src/route.rs:135-144`），于是一个实例启动/退出就把另一个的规则清掉，之后两边 500ms 互相打架。

**建议**：加 netns 级锁（如按 netns inode 命名 `/run/craba/<netns-inode>.lock`），或在启动时检测已有 craba 路由并拒绝双实例。

### 2.2 `build.rs` 写死架构和头文件路径

`build.rs:16-30` 硬编码 `linux-headers-$(uname -r)/.../libbpf/include`、`-D__TARGET_ARCH_x86`、`/usr/include/x86_64-linux-gnu`。换架构、换发行版或 CI 环境就编不过。

**建议**：按 `CARGO_CFG_TARGET_ARCH` 生成 `-D__TARGET_ARCH_*`，探测/内置 libbpf 头，或改用自带头文件的方案。

### 2.3 无 clippy / rustfmt / CI

仓库没有 `rustfmt.toml`、没有 CI 配置，`cargo clippy` 也没接进流程。`tests/netns.sh` 需要 root + netns，可作为带权限的 CI job（容器 `--privileged` 或 VM）跑起来。

### 2.4 每 500ms 固定 spawn `ip`（第二轮遗留，仍在）

主循环每轮都会 `reconcile()`（`src/main.rs:96-117`），而 `reconcile()` 对每个 spec 调 `inspect()`（一次 `ip -j addr show dev`），再调 `sync()`（`ip -j rule show` + `ip -j route show ... proto 200`）。即使没有任何事件，也稳定每秒 ~4 次进程启动。第二轮 3.6 提过，当前仍在。

**建议**：`sync` 只在有 rule/route 输入或收到路由 netlink 事件时才跑；`inspect` 改走 netlink 或缓存 `ifindex`/地址，只在链路/地址事件后刷新。

### 2.5 BPF map 容量写死

`ct_map` 32768、`dnat_map` 256、`filter_map` 64 等都在 BPF 里写死（map 定义在 `bpf:220-329`）。大流量或大量映射场景只能改源码重编。可在 `[nat]` 下暴露容量（map 在加载前创建），至少文档说明上限。

## 3. 第 4 轮遗留（仍未做）

- **v6 不应用 `[[filter]]`**：`craba6()`（`bpf:1627-1808`）只处理 `F_EGRESS_DENY` / `F_INGRESS_DENY`，`filter_decide()` 的 `filter_map` 在 v6 无人读取。上一轮试过线性 128-bit 规则表，verifier 卡死，需换 `bpf_loop` / LPM trie / tail-call 结构。
- **v6 ICMPv6 差错不更新内嵌 TCP/UDP 校验和**：`rewrite_icmp6_error()`（`bpf:1466`）更新外层 ICMPv6 校验和和内嵌地址，但不重算被引用包的 L4 校验和。
- **ICMP 外部 id 仍是碰撞探测**：`pick_icmp_id` / `pick_icmp6_id`（`bpf:739`、`:763`）用 XOR 试 16 次，没并入端口池。
- **README 测试覆盖列表偏旧**（`README.md:337-362`）。

## 4. 参考实现对照（能抄就抄）

| 能力 / 问题 | 优先抄 | 位置 |
| --- | --- | --- |
| 非 TCP/UDP/ICMP 协议 SNAT / 丢弃 | cilium | `bpf/lib/nat.h`（`snat_v4_nat` 协议分派）、`bpf/lib/conntrack.h` |
| 映射变更精确清理 CT | cilium / landscape | `pkg/maps/ctmap/ctmap.go`、`nat_v4/nat4_ct_timer.h` |
| 源地址选择 | cilium | `bpf/lib/nodeport.h` / `bpf_fib_lookup` 用法 |
| v6 过滤（结构改造） | cilium | `bpf/lib/policy.h`、`bpf/lib/lpm.h`；或 `bpf_loop` |
| ICMPv6 内嵌 L4 校验和 | landscape | `nat/tc_nat6.h` 的 `inner_l4_checksum_offset` |
| ICMP id 分配 | landscape / cilium | `nat_v4/tc_modify_head.h`、`nat.h` 的 `to_sport` 分配 |

## 5. 建议补充的测试

1. **非 TCP/UDP/ICMP 转发**：容器/对端用 raw socket 发 proto 47/132，断言挂 craba 后出口源地址被改（或按 fail-closed 被丢），回包能回来。当前测试只覆盖 ICMP/TCP/UDP。
2. **改后端不清 CT**：把现有「map delete purges conntrack」扩展成「同 `ext_port` 改 `dst` 后旧连接立即失效、新连接打到新后端」。
3. **redirect 目标转正**：同一份 `config.toml` 同时声明目标网卡和 `redirect_from`，断言目标上只有一套挂载、`STATUS` 里 `redirect` 不再包含它。
4. **map6 重复 `ext_port`**：配置应报错而不是静默覆盖。
5. **双 IPv4 出口**：主地址之外加一个 secondary，验证 SNAT 选的是路由对应的源地址（或至少行为与文档一致）。

## 6. 结论与建议顺序

当前代码的 NAT/过滤主路径、IPv4/IPv6 边界、重配置与测试覆盖已经比较完整，`cargo test` 19 项通过、BPF 版本可编译。本轮不需要架构级返工，问题集中在边角一致性。

建议修复顺序：

1. **1.1** 非 TCP/UDP/ICMP 绕过 SNAT（地址泄漏 + 回包不通，最该先修，最小改法是 fail-closed）。
2. **1.2** 改 `dst` / 收紧 `allow_from` 不清旧 CT（换后端场景一定会踩）。
3. **1.3** redirect 目标转正后旧挂载不摘（双实例冲突）。
4. **1.4–1.8** 源地址选择、map6 去重、v6 统计、固定地址告警、控制面校验。
5. **2.x** netns 锁、`build.rs` 可移植、clippy/CI、减少每轮 `ip` 调用。
6. 第 4 轮遗留里的 **v6 filter** 需要单独排期（结构改造），其余为可选一致性改进。
