# craba 改进分析 · 第 4 轮

> 本文基于当前最新工作树复核。约定：每轮复盘单独成文；历史见 `IMPROVEMENT.md`、`IMPROVEMENT-02.md`、`IMPROVEMENT-03.md`。
>
> **总原则：能抄就抄。** 同目录 `landscape`（`landscape-ebpf/src/bpf`）和 `cilium`（`bpf/lib`、`pkg/`）里的实现优先借鉴。

## 0. 验证情况

| 项目 | 结果 |
| --- | --- |
| `cargo test` | ✅ 12 个单测全过（含 `coalesce_does_not_overflow_last_port`） |
| `cargo build`（含 BPF 编译） | ✅ 通过；本机 `~/.cargo/config.toml` 的 `source.crates-io.replace-with = "cernet"` 未定义，需临时 `--config` 指向 `mirror` |
| `tests/netns.sh` | 本轮未在本机跑（非 root，无法建 netns/挂 TC）；脚本已扩充，见第 4 节 |
| 当前工作树 | 已包含 IPv6 扩展头/分片/ICMPv6 差错、`[[map6]].allow_from`、`STATUS` 列 `redirect`、纯 v6 挂载等 |

## 1. 第 3 轮遗留项的落地情况

第 3 轮列出的 P0/P1/P2，以及当时记为「刻意不做 / 收尾缩范围 / 测试暂缓」的项，当前工作树基本都已实现：

- **IPv6 扩展头**：`parse6` 固定 `IPV6_MAX_HEADERS = 4`（`bpf/craba.bpf.c:24`、`:1258-1301`）。
- **IPv6 分片**：`frag6_map`（`bpf:313`），首片写端口/proto（`:1329-1340`），后续分片复用（`:1304-1319`）。
- **ICMPv6 差错**：`parse6_ports` 识别 type 1/2/3/4（`:1228-1229`），`rewrite_icmp6_error` 按 wire 元组查 `ct6_map` 并改内嵌/外层（`:1347-1414`）。
- **`[[map6]].allow_from`**：`config.rs:485-498`、`dataplane.rs:505-520`、`dnat6_src_ok`（`bpf:798-818`）。
- **`STATUS` 列 `redirect` / v6 映射**：`control.rs:26-40`、`:130-171`；`main.rs:387-398`。
- **v6 地址跟踪 / 纯 v6 挂载**：`main.rs:313`、`:242`、`:265`；`watch.rs` 订阅 v6 netlink 组。
- **配置重试**：`configure` 成功后才提交状态（`main.rs:326-344`）。
- **删 map 清 CT / CT 超时 / `CT_SYN` 清除 / `coalesce` 溢出**：均已落地。
- **测试 3–9**：`tests/netns.sh` 已加 v6 扩展头、非零 IID、ICMP 差错、删 map 清 CT、`configure` 失败重试、v6 地址后补、纯 v6 出口等。

因此本轮不再重复第 3 轮清单，只复核新代码并列出仍然存在的问题。

## 2. 本轮新发现与剩余问题

### 2.1 P1 `[v4]` ICMP 差错改写没有更新外层 ICMP 校验和

`bpf/craba.bpf.c:820-891` 的 `rewrite_icmp_error()`：

- 更新**内嵌** IPv4 头校验和（`:846`、`:875`）和内嵌 L4 校验和（`fix_l4_ip` / `fix_l4_port`）；
- 更新**外层** IPv4 头校验和（`:860`、`:867`）；
- 但**从未更新外层 ICMP 校验和**（`outer->l4 + 2`）。

ICMPv4 校验和覆盖「ICMP 头 + 内嵌 IP 头 + 前 8 字节 L4」，所以：

- 内嵌 UDP 的地址/端口被改时，`fix_l4_ip` 会改内嵌 UDP 校验和，外层 ICMP 校验和随之失效；
- 内嵌 TCP 只引用 8 字节时，DNAT 反解的端口变化也没有补偿；
- 目的端内核校验失败会丢弃翻译后的差错。

现有 `tests/netns.sh:520`（`icmp dest-unreach inner source is snat`）只检查线上内嵌源地址，不检查校验和，覆盖不到。对比之下，v6 的 `rewrite_icmp6_error()` 已经更新外层 ICMPv6 校验和（`bpf:1372`、`:1387`、`:1393`），v4 是漏网。

**抄法（优先）**：

- **landscape**：`landscape-ebpf/src/bpf/nat_v4/tc_modify_head.h:149-226` 的 `napt_modify_icmp_error()` 在结尾重算并写回 `icmp->checksum`。
- **cilium**：`bpf/lib/nat.h:541` 的 `snat_v4_calc_icmp_error_csum_diff()` 计算外层 ICMP 校验和增量（区分内嵌 L4 校验和是否被引用），再应用到外层；v6 版在 `:1675`。

**建议**：对每一处内嵌修改，用 `bpf_l4_csum_replace(skb, outer->l4 + 2, old, new, 0)` 同步外层；或照 landscape 直接重算。

### 2.2 P2 v6 仍未应用 `[[filter]]`

`craba6`（`bpf:1508-1689`）只检查 `F_EGRESS_DENY` / `F_INGRESS_DENY`，没有调用 `filter_decide`；`dataplane.rs` 写入的 `filter_map` 在 v6 路径无人读取。等于 v6 只有 `[policy]` 默认动作，没有细粒度规则。

**抄法**：把 v6 五元组填入可复用的结构（新增 `tuple6` 或按 cilium `bpf/lib/policy.h:220-245` 的 v6 分支单独实现）。

### 2.3 P2 `frag6_map` key 不带 proto/方向，且未知后续分片直接丢弃

- `struct frag6_key { src[4]; dst[4]; id; }`（`bpf:137-141`）没有 proto、也没有方向。不同协议、相同 `(src,dst,id)` 的碎片会互相覆盖。cilium 的 `struct ipv6_frag_id` 带 `proto`（`cilium/bpf/lib/ipv6.h:45-51`），landscape 用 LAN/WAN 两张 map（`landscape/frag/tc_frag6.h`）。
- `craba6` 对 `prc == -3` 直接 `TC_ACT_SHOT`（`bpf:1528-1531`）。README 已写明「没有缓存的后续分片丢掉」，但 v4 同类情况是放行（`bpf:929-932`），行为不一致。建议至少加计数，或按 cilium `enable_ipv6_fragments` 开关决定放行/丢弃。

### 2.4 P2 `parse6` 扩展头总偏移上限偏紧

`if (off > l3 + 256) return -1;`（`bpf:1267-1268`）。单个扩展头最长可达 2048 字节，两个较大扩展头叠加就会超过 256。cilium 用 `IPV6_MAX_HEADERS=4` 控制层数、不额外卡 256；landscape 用 `IP6_SCAN_MAX_OFFSET=20480`。建议把上界改到与「4 层最大长度」一致的量级，仍保持有界即可。

### 2.5 P2 v6 ICMPv6 差错未更新内嵌 L4 校验和

`rewrite_icmp6_error` 更新了内嵌 IPv6 地址和外层 ICMPv6 校验和，但没有更新被引用包里的 TCP/UDP 校验和。外层 ICMPv6 校验和是对的（目的地不会因此丢包），但内嵌 L4 校验和会与被改过的地址/端口不一致。landscape 会一起改（`nat/tc_nat6.h:171-241` 的 `inner_l4_checksum_offset`）。属于可选的一致性改进。

### 2.6 P2 `purge_ct` / `purge_ct6` 仍是端口近似匹配

`dataplane.rs:438-463`、`:539-564` 仍按 `key.proto == rk.proto && (key.dport == rk.port || (val.do_src && val.new_sport == rk.port))` 删除，可能误删「同协议、同端口、不同流」的 CT。

**抄法**：cilium 的 NAT/CT 按精确 tuple 建表，`PurgeOrphanNATEntries` 按 orphan 精确删（`pkg/maps/ctmap/ctmap.go:623+`）；landscape 用映射引用计数/端口队列精确回收（`nat_v4/nat4_ct_timer.h`）。

### 2.7 P3 ICMP 外部 id 仍是碰撞探测

`pick_icmp_id` / `pick_icmp6_id`（`bpf:657-705`）用 XOR 探测 16 次，能工作但不是端口池分配，也不与 TCP/UDP 端口空间统一。**抄法**：landscape 把 echo id 当端口走端口队列（`nat_v4/tc_modify_head.h:82-90`）；cilium 用 `snat_v4_new_mapping` 分配 `to_sport`（`nat.h:255-340`）。

### 2.8 P3 `redirect_from` 的 v6 语义未定义

`sync_redirects` 把主网卡的 `addr6` 传给 redirect 子挂载（`main.rs:454-456`），而 `rspec.masquerade6 = false`。v6 hairpin 没有定义，重定向口上的 v6 DNAT 会用主网卡地址做匹配。建议明确「v6 不做 hairpin」，或在 `sync_redirects` 里关掉子挂载的 `maps6`。

### 2.9 P3 README 测试覆盖列表略旧

`README.md:312` 仍只列早期 netns 覆盖项，未提新增的 v6 扩展头/分片/ICMP 差错/纯 v6/配置重试。建议同步，避免文档与脚本不一致。

## 3. 参考实现对照（能抄就抄）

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

## 4. 测试现状与建议补充

### 4.1 已覆盖（`tests/netns.sh`）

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

### 4.2 建议补充

1. **ICMP 差错端到端送达**：在客户端实际 `recv` 到 ICMP 差错，验证外层校验和（能抓住 2.1）。
2. **v6 `[[filter]]`**：`[[filter]]` 对 v6 生效（当前必然失败）。
3. **`frag6_map` 冲突**：不同 proto/方向相同 `(src,dst,id)` 不串。
4. **大扩展头**：两个较大 Dest Options 头叠加不被 256 上限误伤。
5. **`[[map6]].allow_from`**：非允许来源被 `SHOT`，允许来源可通。

## 5. 结论

当前工作树已经把第 3 轮列出的项基本补齐，`cargo test` 12 项全过。

本轮最需要处理的是 **v4 ICMP 差错翻译后的外层 ICMP 校验和**（2.1），现有 netns 用例只查字段、查不出；其次是 **v6 仍未应用 `[[filter]]`**（2.2）和 **`frag6_map` key 缺 proto/方向**（2.3）。其余（扩展头上界、内嵌 L4 校验和、精确 purge、ICMP id 分配）可按参考实现逐步收敛。
