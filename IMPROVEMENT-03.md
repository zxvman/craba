# craba 改进分析 · 第 3 轮（复核版 · 2）

> 本文是第 3 轮在工作树的最新状态下的再次复核。约定：每轮复盘单独成文；前两轮见 `IMPROVEMENT.md`、`IMPROVEMENT-02.md`。
>
> **总原则：能抄就抄。** 同目录 `landscape`（`landscape-ebpf/src/bpf`）和 `cilium`（`bpf/lib`、`pkg/`）里的实现优先借鉴。

## 0. 验证情况

| 项目 | 结果 |
| --- | --- |
| `cargo test` | ✅ 12 个单测全过（新增 `coalesce_does_not_overflow_last_port`） |
| `cargo build`（含 BPF 编译） | ✅ 通过；本机 `~/.cargo/config.toml` 的 `source.crates-io.replace-with = "cernet"` 未定义，需临时 `--config` 指向 `mirror` |
| `tests/netns.sh` | 本轮未在本机跑（非 root，无法建 netns/挂 TC）；本轮新增用例见第 5 节 |
| 当前工作树 | 已包含 IPv6 扩展头/分片/ICMPv6 差错、`[[map6]].allow_from`、`STATUS` 列 `redirect`、纯 v6 挂载等 |

## 1. 范围现状（相较上一版的变化）

上一版把下面这些记为「刻意不做 / 收尾缩范围 / 测试暂缓」，当前工作树已经把它们实现了：

- **IPv6 扩展头 / 分片 / ICMPv6 差错**：`parse6` walker（`bpf/craba.bpf.c:1235`）、`frag6_map`（`:313`）、`rewrite_icmp6_error`（`:1347`）。
- **`[[map6]].allow_from`**：`src/config.rs:485-498`、`src/dataplane.rs:505-520`、`dnat6_src_ok`（`bpf:798`）。
- **`STATUS` 列 `redirect` 和 v6 映射**：`src/control.rs:26-40`、`:130-171`；`src/main.rs:387-398`。
- **测试 3–9**：`tests/netns.sh` 已加 v6 扩展头、非零 IID、ICMP 差错、删 map 清 CT、`configure` 失败重试、v6 地址后补、纯 v6 出口等。

所以第 3 轮的 P0/P1/P2 清单已基本清零。本轮复核重点转为**新代码的正确性**。

## 2. 新代码复核结论

以下路径复核后认为实现正确（或已被测试覆盖）：

- **v6 扩展头**：固定上界 `IPV6_MAX_HEADERS = 4`（`bpf:24`），处理 Hop/Routing/Dest/Auth/Fragment（`bpf:1258-1301`），符合 cilium 的 bounded-unroll 思路。
- **v6 分片**：首片把端口/proto 写入 `frag6_map`（`bpf:1329-1340`），后续分片按 `(src,dst,id)` 复用（`bpf:1304-1319`）。
- **ICMPv6 差错**：`parse6_ports` 对 type 1/2/3/4 返回 -4（`bpf:1228-1229`），`rewrite_icmp6_error` 交换内嵌元组查 `ct6_map` 并改内嵌+外层（`bpf:1347-1414`）。注意外层 ICMPv6 校验和**有**更新（`fix6_addr(skb, l4 + 2, ...)`，`:1372/:1387/:1393`）。
- **v6 DNAT 来源过滤**：`dnat6_src_ok`（`bpf:798-818`）按 4 个前缀比对，`Dnat6Val.from_net[16]/from_mask[16]`（`bpf:118-125`）与 Rust 布局一致。
- **v6 地址后补 / 纯 v6**：`Live.addr6` + `addr_changed`（`main.rs:313`）、`ready` 允许仅 v6（`main.rs:242`）、`v4 = UNSPECIFIED`（`main.rs:265`）。
- **配置重试**：`configure` 成功后才提交 `addr/addr6/spec/extra/extra6`（`main.rs:326-344`）。
- **CT 清理**：删 v4/v6 map 都 `purge_ct`/`purge_ct6`（`dataplane.rs:432-435`、`:533-536`）。
- **CT 超时**：v4/v6 都按 TCP/UDP/SYN 区分（`dataplane.rs:577-586`、`:607-616`）。
- **`CT_SYN` 清除**：非 SYN 包上清标记（`bpf:940`、`:1066`、`:1347`）。
- **`coalesce_maps` 溢出**：`checked_add`（`config.rs:702-703`）+ 单测。
- **`redirect_from` 防重复挂载**：目标已有自己的接管文件时跳过（`main.rs:263,424-427`）。

## 3. 仍然存在的问题

### 3.1 P1 `[v4]` ICMP 差错改写没有更新外层 ICMP 校验和

`bpf/craba.bpf.c:820-891` 的 `rewrite_icmp_error()`：

- 会更新**内嵌** IPv4 头校验和（`:846/:875`）和内嵌 L4 校验和（`fix_l4_ip`/`fix_l4_port`）；
- 会更新**外层** IPv4 头校验和（`:860/:867`）；
- 但**从未更新外层 ICMP 校验和**（`outer->l4 + 2`）。而 ICMPv4 校验和覆盖“ICMP 头 + 内嵌 IP 头 + 前 8 字节 L4”。

后果：

- 内嵌是 UDP 且端口/地址被改时，`fix_l4_ip` 会改内嵌 UDP 校验和，外层 ICMP 校验和随之失效；
- 内嵌 TCP 只引用 8 字节时，端口变化（DNAT 反解）也没有补偿；
- 目的端内核校验 ICMP 校验和失败，会把翻译后的差错丢掉。现有 `tests/netns.sh:520`（`icmp dest-unreach inner source is snat`）只检查线上内嵌源地址，不检查校验和，所以覆盖不到。

**抄法**：

- **landscape**：`landscape-ebpf/src/bpf/nat_v4/tc_modify_head.h:149-226` 的 `napt_modify_icmp_error()` 最后重算并写回 `icmp->checksum`。
- **cilium**：`bpf/lib/nat.h:541` 的 `snat_v4_calc_icmp_error_csum_diff()` 计算外层 ICMP 校验和增量（区分内嵌 L4 校验和是否被引用），再应用到外层；v6 版在 `:1675`。

**建议**：在 `rewrite_icmp_error()` 里对每一处内嵌修改，用 `bpf_l4_csum_replace(skb, outer->l4 + 2, old, new, 0)` 同步外层 ICMP 校验和；或照 landscape 直接重算。

> 对比：v6 的 `rewrite_icmp6_error()` 已经这样做（`bpf:1372/1387/1393`），v4 是漏网。

### 3.2 P2 v6 仍未应用 `[[filter]]`

`craba6`（`bpf:1508-1689`）只检查 `F_EGRESS_DENY` / `F_INGRESS_DENY`，没有调用 `filter_decide`；`dataplane.rs` 写入的 `filter_map` 在 v6 路径上无人读取。等于 v6 只有 `[policy]` 默认动作，没有细粒度规则。

**抄法**：把 v6 的 `(src,dst,sport,dport,proto)` 填进可复用的 `struct tuple`（`src/dst` 用 v4 版字段不适用，可新增 `tuple6` 或按 cilium `policy.h` 的 v6 分支单独实现）。cilium 的 `bpf/lib/policy.h:220-245` 对 ICMP type 也有专门处理。

### 3.3 P2 `frag6_map` 的 key 不带 proto/方向，且未知后续分片直接丢弃

- `struct frag6_key { src[4]; dst[4]; id; }`（`bpf:137-141`）没有 proto，也没有方向。两个不同协议、相同 `(src,dst,id)` 的碎片会互相覆盖。cilium 的 `struct ipv6_frag_id` 带 `proto`（`cilium/bpf/lib/ipv6.h:45-51`），landscape 用 LAN/WAN 两张 map（`landscape/frag/tc_frag6.h`）。
- `craba6` 对 `prc == -3` 直接 `TC_ACT_SHOT`（`bpf:1528-1531`）。README 已写明“没有缓存的后续分片丢掉”，但 v4 对同类情况是放行（`bpf:929-932`），两者行为不一致。建议至少加计数并文档化，或按 cilium `enable_ipv6_fragments` 开关决定放行/丢弃。

### 3.4 P2 `parse6` 扩展头总偏移上限偏紧

`if (off > l3 + 256) return -1;`（`bpf:1267-1268`）。单个扩展头最长可达 2048 字节，两个较大扩展头叠加就会超过 256。cilium 用 `IPV6_MAX_HEADERS=4` 控制层数、不额外卡 256；landscape 用 `IP6_SCAN_MAX_OFFSET=20480`。建议把上界改到与“4 层最大长度”一致的量级（例如 `l3 + 4 * 2048` 或 landscape 的 20480），仍保持有界即可。

### 3.5 P2 v6 ICMPv6 差错未更新内嵌 L4 校验和

`rewrite_icmp6_error` 更新了内嵌 IPv6 地址、外层 ICMPv6 校验和，但没有更新被引用包里的 TCP/UDP 校验和。外层 ICMPv6 校验和是对的（所以目的地不会因为 ICMP 校验和丢包），但内嵌 L4 校验和会与被改过的地址/端口不一致。landscape 会一起改（`nat/tc_nat6.h:171-241` 的 `inner_l4_checksum_offset`）。属于可选的一致性改进。

### 3.6 P2 `purge_ct` / `purge_ct6` 仍是端口近似匹配

`src/dataplane.rs:438-463`、`:539-564` 仍按 `key.proto == rk.proto && (key.dport == rk.port || (val.do_src && val.new_sport == rk.port))` 删除，可能误删“同协议、同端口、不同流”的 CT。

**抄法**：cilium 的 NAT/CT 按精确 tuple 建表，`PurgeOrphanNATEntries` 按 orphan 精确删（`pkg/maps/ctmap/ctmap.go:623+`）；landscape 用映射引用计数/端口队列精确回收（`nat_v4/nat4_ct_timer.h`）。

### 3.7 P3 ICMP 外部 id 仍是碰撞探测

`pick_icmp_id` / `pick_icmp6_id`（`bpf:657-705`）用 XOR 探测 16 次，能工作但不是端口池分配，也不与 TCP/UDP 端口空间统一。

**抄法**：landscape 把 echo id 当端口走端口队列（`nat_v4/tc_modify_head.h:82-90`）；cilium 用 `snat_v4_new_mapping` 分配 `to_sport`（`nat.h:255-340`）。

### 3.8 P3 `redirect_from` 的 v6 语义未定义

`sync_redirects` 把主网卡的 `addr6` 传给 redirect 子挂载（`main.rs:454-456`），而 `rspec.masquerade6 = false`。v6 hairpin 没有定义，重定向口上的 v6 DNAT 会用主网卡地址做匹配。建议明确“v6 不做 hairpin”，或在 `sync_redirects` 里关掉子挂载的 `maps6`。

### 3.9 P3 README 测试覆盖列表略旧

`README.md:312` 仍只列了早期 netns 覆盖项，未提新增的 v6 扩展头/分片/ICMP 差错/纯 v6/配置重试。建议同步，避免文档与脚本不一致。

## 4. 参考实现对照（能抄就抄）

| 能力 / 问题 | 优先抄 | 位置 |
| --- | --- | --- |
| v4 ICMP 差错校验和 | landscape / cilium | `landscape/nat_v4/tc_modify_head.h:149-226`；`cilium/bpf/lib/nat.h:541` |
| v6 过滤规则 | cilium | `cilium/bpf/lib/policy.h:220-245` |
| v6 分片 key/方向 | cilium / landscape | `cilium/bpf/lib/ipv6.h:45-51`；`landscape/frag/tc_frag6.h` |
| 扩展头上界 | cilium / landscape | `cilium/bpf/lib/ipv6.h:18`；`landscape/base/ipv6.h:47-48` |
| ICMPv6 内嵌 L4 校验和 | landscape | `landscape/nat/tc_nat6.h:171-241` |
| 精确 purge | cilium / landscape | `cilium/pkg/maps/ctmap/ctmap.go:623+`；`landscape/nat_v4/nat4_ct_timer.h` |
| ICMP id 分配 | landscape / cilium | `landscape/nat_v4/tc_modify_head.h:82-90`；`cilium/bpf/lib/nat.h:255-340` |
| CT 生命周期/GC | cilium / landscape | `cilium/bpf/lib/conntrack.h:237-257`、`pkg/maps/ctmap/gc/gc.go`；`landscape/nat_v4/nat4_ct_timer.h` |

## 5. 测试现状与建议补充

### 5.1 已覆盖（`tests/netns.sh`）

- 双源同 ICMP id：两边都收到回包（`:182-252`）。
- `ingress=deny` 时 v6 第二地址仍可达（`:397-415`）。
- v6 Destination Options 扩展头仍能伪装（`:446-515`）。
- v6 非零 IID 地址 ping（`:516-519`）。
- v4 ICMP dest-unreach 内嵌源地址（`:520-555`）。
- `egress=deny` 时不生成/不透传 ICMP 差错（`:556-577`）。
- 删 map 清 conntrack（`:578-631`）。
- `configure` 失败下一轮重试（`:632-651`）。
- v6 地址后补后 `masquerade6` 生效（`:652-663`）。
- 纯 v6 出口挂载（`:664-684`）。

### 5.2 建议补充

1. **ICMP 差错端到端送达**：不要只抓线上字段，在客户端实际 `recv` 到 ICMP 差错（能抓住 3.1 的校验和问题）。
2. **v6 `[[filter]]`**：`[[filter]]` 对 v6 生效（当前必然失败，因为没接）。
3. **`frag6_map` 冲突**：不同 proto/方向相同 `(src,dst,id)` 不串。
4. **大扩展头**：两个较大 Dest Options 头叠加不被 256 上限误伤。
5. **`[[map6]].allow_from` 拒绝/放行**：非允许来源被 `SHOT`，允许来源可通。

## 6. 结论

当前工作树已经把第 3 轮列出的 P0/P1/P2 以及上一版记为“刻意不做/缩范围”的项基本补齐，`cargo test` 12 项全过。

本轮复核新发现的最重要问题是 **v4 ICMP 差错翻译后外层 ICMP 校验和没有更新**（3.1），现有 netns 用例只查字段、查不出；其次是 **v6 仍未应用 `[[filter]]`**（3.2）和 **`frag6_map` key 缺 proto/方向**（3.3）。这三项建议优先处理，其余（扩展头上界、内嵌 L4 校验和、精确 purge、ICMP id 分配）可按参考实现逐步收敛。
