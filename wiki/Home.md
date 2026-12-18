# craba

<p align="center"><img src="../logo.svg" width="180" alt="craba"></p>

名字取自 crab（Rust 的螃蟹）和底座。它给 Podman、nerdctl 这类容器运行时当网络底座：运行时把桥、veth、tun 建出来，伪装、静态端口转发、过滤、限速和打标交给 craba。定位接近单机上的 mini Cilium / Calico。实现上受到 bpfilter、Calico、Cilium、honk、Landscape、XDP-Firewall 的启发，地址见 [README](../README.md#感谢)。

地址仍由创建网卡的人管理。craba 不拨 VPN、不跑 DHCP、不创建网卡。在 `config.toml` 里用 `[rules.<id>]` 写规则后，它按规则的 `iif` / `oif` 自动挂载到网卡，读网卡现有的地址，按规则做伪装、端口映射、过滤、限速和打标。

规则按数字 ID 升序匹配，风格类似 sing-box / xray：命中终结动作即停。规则里的 `oif` 通常是物理口、WireGuard、tun 或 veth；`iif` 可以是容器桥。挂载点完全由规则自动推断。

## 目录

| 页 | 内容 |
| --- | --- |
| [安装](安装.md) | 编译、systemd、前台调试、TUI |
| [配置](配置.md) | `config.toml`、`[rules.<id>]`、字段表、动作、自动挂载 |
| [示例](示例.md) | SNAT、DNAT、过滤、限速、打标的完整配置 |
| [伪装](伪装.md) | `snat` / `masquerade`、源网段/入接口、IPv6 |
| [端口映射](端口映射.md) | `dnat`、端口段、来源限制 |
| [过滤](过滤.md) | accept / drop / reject / limit / mark、ct_state |
| [策略路由](策略路由.md) | mark + `ip rule`、redirect 动作 |
| [双接口容器](双接口容器.md) | 桥 + macvlan 同时接入 |
| [VPN 命名空间](VPN命名空间.md) | `craba@vpn` |
| [控制面](控制面.md) | unix socket：STATUS / STATS / SNAPSHOT / RELOAD / MAP + 命令行子命令 |
| [日志](日志.md) | journal 行含义、事件聚合、TUI、stats 排错 |
| [防火墙](防火墙.md) | 和主机 netfilter 的先后顺序 |
| [构建与测试](构建与测试.md) | 依赖、netns、外网脚本 |

## 文档约定

- 每页只有一个一级标题，和文件名一致。
- 二级标题分节，三级标题分步骤或变体。
- 代码块标明语言：`bash` / `toml` / `text`。
- 配置字段用表格，默认值和取值写在同一行。
- 页与页用相对链接，例如 `[过滤](过滤.md)`。
- 示例网段用 `10.10.10.0/24`。
- 页脚链到目录和相邻页。

---

[下一页：安装](安装.md)
