# craba 改进分析 · 第 4 轮

> 本文基于当前最新工作树复核。约定：每轮复盘单独成文；历史见 `IMPROVEMENT.md`、`IMPROVEMENT-02.md`、`IMPROVEMENT-03.md`。
>
> **总原则：能抄就抄。** 同目录 `landscape`（`landscape-ebpf/src/bpf`）和 `cilium`（`bpf/lib`、`pkg/`）里的实现优先借鉴。

## 0. 验证情况

| 项目 | 结果 |
| --- | --- |
| `cargo test` | ✅ 19 个单测全过（含 `coalesce_does_not_overflow_last_port` 与 `config.toml` book 相关） |
| `cargo build`（含 BPF 编译） | ✅ 通过；本机 `~/.cargo/config.toml` 的 `source.crates-io.replace-with = "cernet"` 未定义，需临时 `--config` 指向 `mirror` |
| `tests/netns.sh` | ✅ 已用免密 sudo 跑通（含 v6 扩展头/分片/ICMP、配置重试、纯 v6、以及新增的 ICMP 差错端到端用例）；BPF verifier 通过 |
| 当前工作树 | 已包含 IPv6 扩展头/分片/ICMPv6 差错、`[[map6]].allow_from`、`STATUS` 列 `redirect`、纯 v6 挂载等 |

## 1. 第 3 轮遗留项的落地情况

第 3 轮列出的 P0/P1/P2，以及当时记为「刻意不做 / 收尾缩范围 / 测试暂缓」的项，当前工作树基本都已实现：

- **IPv6 扩展头**：`parse6` 固定 `IPV6_MAX_HEADERS = 4`（`bpf/craba.bpf.c:24`、`:1258-1301`）。
- **IPv6 分片**：`frag6_map`（`bpf:313`），首片写端口/proto（`:1329-1340`），后续分片复用（`:1304-1319`）。
- **ICMPv6 差错**：`parse6_ports` 识别 type 1/2/3/4（`:1228-1229`），`rewrite_icmp6_error` 按 wire 元组查 `ct6_map` 并改内嵌/外层（`:1347-1414`）。
- **`[[iface.map6]].allow_from`**（配置已迁到 `config.toml` / `[[iface]]`）：`config.rs`、`dataplane.rs`、`dnat6_src_ok`（`bpf:803-823`）。
- **`STATUS` 列 `redirect` / v6 映射**：`control.rs:26-40`、`:130-171`；`main.rs:387-398`。
- **v6 地址跟踪 / 纯 v6 挂载**：`main.rs:313`、`:242`、`:265`；`watch.rs` 订阅 v6 netlink 组。
- **配置重试**：`configure` 成功后才提交状态（`main.rs:326-344`）。
- **删 map 清 CT / CT 超时 / `CT_SYN` 清除 / `coalesce` 溢出**：均已落地。
- **测试 3–9**：`tests/netns.sh` 已加 v6 扩展头、非零 IID、ICMP 差错、删 map 清 CT、`configure` 失败重试、v6 地址后补、纯 v6 出口等。

因此本轮不再重复第 3 轮清单，只复核新代码并列出仍然存在的问题。

## 2. 本轮新发现与剩余问题

### 2.1 P1 `[v4]` ICMP 差错改写没有更新外层 ICMP 校验和 —— 已修复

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

**本次修复（已落地）**：在 `rewrite_icmp_error()` 里按 cilium 的抵消规则同步外层 ICMP 校验和：

- 内嵌 UDP 校验和非 0 / TCP 引用长度 ≥ 18：只补地址增量；
- 否则只补端口增量；
- 内嵌是 ICMP 时不动（与 cilium `snat_v4_calc_icmp_error_csum_diff` 一致）。

代码：`bpf/craba.bpf.c:832-921` 的 `inner_has_l4_csum` + 四处 `bpf_l4_csum_replace(skb, outer->l4 + 2, ...)`。`cargo test` 通过；已在 `tests/netns.sh` 补 `icmp error reaches client end to end`，本次运行得到 `icmp-e2e refused`，端到端验证通过（校验和错误时该用例会 timeout）。

### 2.2 P2 v6 仍未应用 `[[filter]]`

`craba6`（`bpf:1508-1689`）只检查 `F_EGRESS_DENY` / `F_INGRESS_DENY`，没有调用 `filter_decide`；`dataplane.rs` 写入的 `filter_map` 在 v6 路径无人读取。等于 v6 只有 `[policy]` 默认动作，没有细粒度规则。

**抄法**：把 v6 五元组填入可复用的结构（新增 `tuple6` 或按 cilium `bpf/lib/policy.h:220-245` 的 v6 分支单独实现）。

**本轮尝试与结论**：试过线性 v6 规则表（`filter6_map` + `filter_decide6`，128-bit 比较）。在当前“单 classifier、全内联”的结构下，BPF verifier 对 128-bit 比较 × 规则数状态爆炸：即使只放 4 条规则，`craba_egress6` 的 `BPF_PROG_LOAD` 也会长时间不返回；把规则匹配换成单次 lookup / 2 个比较则立刻通过。已回退。要做需要换结构：`bpf_loop`（5.17+）、LPM trie，或把 v6 策略拆成独立 tail-call 程序。

### 2.3 P2 `frag6_map` key 不带 proto/方向（已补 proto），未知后续分片仍直接丢弃

- `struct frag6_key { src[4]; dst[4]; id; }`（`bpf:137-141`）没有 proto、也没有方向。不同协议、相同 `(src,dst,id)` 的碎片会互相覆盖。cilium 的 `struct ipv6_frag_id` 带 `proto`（`cilium/bpf/lib/ipv6.h:45-51`），landscape 用 LAN/WAN 两张 map（`landscape/frag/tc_frag6.h`）。
- `craba6` 对 `prc == -3` 直接 `TC_ACT_SHOT`。README 已写明「没有缓存的后续分片丢掉」，但 v4 同类情况是放行，行为不一致。建议至少加计数，或按 cilium `enable_ipv6_fragments` 开关决定放行/丢弃。

**本次修复（已落地）**：`struct frag6_key` 增加 `proto`（`bpf:139-145`），`parse6` 首片与后续片都用 `frag_proto` 组 key；「未知后续分片直接丢」保持现状（README 已声明）。

### 2.4 P2 `parse6` 扩展头总偏移上限偏紧 —— 已修复

`if (off > l3 + 256) return -1;` 单个扩展头最长可达 2048 字节，两个较大扩展头叠加就会超过 256。cilium 用 `IPV6_MAX_HEADERS=4` 控制层数、不额外卡 256；landscape 用 `IP6_SCAN_MAX_OFFSET=20480`。

**本次修复（已落地）**：改为 `off > l3 + IP6_SCAN_MAX_OFFSET`，`IP6_SCAN_MAX_OFFSET = 20480`（与 landscape 一致，循环仍是 4 层有界）。

### 2.5 P2 v6 ICMPv6 差错未更新内嵌 L4 校验和

`rewrite_icmp6_error` 更新了内嵌 IPv6 地址和外层 ICMPv6 校验和，但没有更新被引用包里的 TCP/UDP 校验和。外层 ICMPv6 校验和是对的（目的地不会因此丢包），但内嵌 L4 校验和会与被改过的地址/端口不一致。landscape 会一起改（`nat/tc_nat6.h:171-241` 的 `inner_l4_checksum_offset`）。属于可选的一致性改进。

### 2.6 P2 `purge_ct` / `purge_ct6` 仍是端口近似匹配 —— 已修复

原实现按 `key.proto == rk.proto && (key.dport == rk.port || (val.do_src && val.new_sport == rk.port))` 删除，可能误删「同协议、同端口、不同流」的 CT。

**本次修复（已落地）**：`Attached` 记录 `ext_ip`/`ext_ip6`，删除映射时同时取出被删的 `(ext_port, internal_ip, internal_port)`（`dataplane.rs` 的 `remove` 前 `get`），purge 按精确 tuple 匹配：

- forward：`key.dport == ext_port && key.dst == ext_ip && val.new_dst == internal_ip && val.new_dport == internal_port`；
- reverse：`val.do_src && key.src == internal_ip && key.sport == internal_port && val.new_src == ext_ip && val.new_sport == ext_port`。

`tests/netns.sh` 的「map delete purges conntrack」在新逻辑下通过。参考：cilium `pkg/maps/ctmap/ctmap.go:623+`、landscape `nat_v4/nat4_ct_timer.h`。

### 2.7 P3 ICMP 外部 id 仍是碰撞探测

`pick_icmp_id` / `pick_icmp6_id`（`bpf:657-705`）用 XOR 探测 16 次，能工作但不是端口池分配，也不与 TCP/UDP 端口空间统一。**抄法**：landscape 把 echo id 当端口走端口队列（`nat_v4/tc_modify_head.h:82-90`）；cilium 用 `snat_v4_new_mapping` 分配 `to_sport`（`nat.h:255-340`）。

### 2.8 P3 `redirect_from` 的 v6 语义未定义 —— 已处理

`sync_redirects` 把主网卡的 `addr6` 传给 redirect 子挂载，而 v6 hairpin 没有实现。本轮在 `sync_redirects` 里对 redirect 子挂载清空 `rspec.maps6`（`main.rs`），明确「v6 不做 hairpin」，不再用主网卡地址在 LAN 口做半套 v6 DNAT。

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
- v4 ICMP 差错端到端送达：客户端 connected UDP 收到 `ECONNREFUSED`（新增，验证外层校验和）。
- `egress=deny` 时不生成/不透传 ICMP 差错。
- 删 map 清 conntrack（`:578-631`）。
- `configure` 失败下一轮重试（`:632-651`）。
- v6 地址后补后 `masquerade6` 生效（`:652-663`）。
- 纯 v6 出口挂载（`:664-684`）。

### 4.2 建议补充

1. ~~**ICMP 差错端到端送达**~~ ✅ 已补并跑通（`icmp-e2e refused`）。
2. **v6 `[[filter]]`**：`[[filter]]` 对 v6 生效（当前必然失败）。
3. **`frag6_map` 冲突**：不同 proto 相同 `(src,dst,id)` 不串（2.3 已补 proto，值得补测）。
4. **大扩展头**：两个较大 Dest Options 头叠加不被上限误伤（2.4 已放宽）。
5. **`[[iface.map6]].allow_from`**：非允许来源被 `SHOT`，允许来源可通。

## 5. 结论

当前工作树已经把第 3 轮列出的项基本补齐，`cargo test` 19 项全过；`tests/netns.sh` 已用免密 sudo 跑通（EXIT=0），BPF verifier 通过，新增的 ICMP 差错端到端用例得到 `icmp-e2e refused`。

本轮已修复：

- **2.1** v4 ICMP 差错外层 ICMP 校验和（`rewrite_icmp_error`，按 cilium 抵消规则）；
- **2.3** `frag6_map` key 补 `proto`（未知后续分片仍按 README 丢弃）；
- **2.4** `parse6` 扩展头偏移上限放宽到 `IP6_SCAN_MAX_OFFSET`（20480）；
- **2.6** `purge_ct`/`purge_ct6` 改为按 `ext_ip`/`ext_ip6` + 内网 ip/port 精确匹配；
- **2.8** redirect 子挂载清空 `maps6`，明确 v6 不做 hairpin。

仍建议后续处理：

- **2.2** v6 `[[filter]]`：本轮试过线性 v6 规则表，单 classifier 里 128-bit 比较会让 verifier 卡死（4 条规则都过不去），已回退；需要换 `bpf_loop` / LPM trie / 拆 tail call 的结构。
- **2.5** v6 ICMPv6 差错的内嵌 L4 校验和（可选，对齐 landscape）。
- **2.7** ICMP 外部 id 并入端口池。
- **2.9** 同步 README 测试覆盖列表。

本轮最终状态：`cargo test` 19 项全过；`tests/netns.sh` 用免密 sudo 跑通（EXIT=0，含新增的 `icmp-e2e refused` 端到端用例）。v6 filter 的尝试与回退已在上文记录，未留在代码里。
