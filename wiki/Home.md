# craba

<p align="center"><img src="../logo.png" width="180" alt="craba"></p>

名字取自 crab（Rust 的螃蟹）和底座。它给 Podman、nerdctl 这类容器运行时当网络底座：运行时把桥、veth、tun 建出来，伪装、静态端口转发、过滤，以及文件里声明的策略路由，交给 craba。定位接近单机上的 mini Cilium / Calico。实现上受到 bpfilter、Calico、Cilium、honk、Landscape、XDP-Firewall 的启发，地址见 [README](../README.md#感谢)。

地址仍由创建网卡的人管理。craba 不拨 VPN、不跑 DHCP、不创建网卡。在 `config.toml` 里用 `[[iface]] name = "..."` 声明出口之后，它读这块网卡上已经有的地址，把转发出去的包源地址改成它，回来的包改回去，并按配置做端口映射和过滤。

写进 `[[iface]]` 的是出口：物理口、WireGuard、tun，或者想让流量从它出去的 veth。容器桥留着直连路由，不要写进 `[[iface]]`。

## 目录

| 页 | 内容 |
| --- | --- |
| [安装](安装.md) | 编译、systemd、前台调试 |
| [配置](配置.md) | `config.toml`、字段表、迁移 |
| [示例](示例.md) | NAT、redirect、过滤的完整配置 |
| [伪装](伪装.md) | SNAT、masq_from / ifaces / nomask_*、IPv6 |
| [端口映射](端口映射.md) | `[[map]]` / `[[map6]]`、hairpin、allow_from |
| [过滤](过滤.md) | allow / deny / mark，fwmark |
| [策略路由](策略路由.md) | `[[rule]]` / `[[route]]`、`steer_from` |
| [双接口容器](双接口容器.md) | 桥 + macvlan 同时接入 |
| [VPN 命名空间](VPN命名空间.md) | `craba@vpn` |
| [控制面](控制面.md) | unix socket：STATUS / MAP |
| [日志](日志.md) | journal 行含义、stats 排错 |
| [防火墙](防火墙.md) | 和主机 netfilter 的先后顺序 |
| [构建与测试](构建与测试.md) | 依赖、netns、外网脚本 |

## 文档约定

- 每页只有一个一级标题，和文件名一致。
- 二级标题分节，三级标题分步骤或变体。
- 代码块标明语言：`bash` / `toml` / `text`。
- 配置字段用表格，默认值和取值写在同一行。
- 页与页用相对链接，例如 `[过滤](过滤.md)`。
- 示例网段用 `10.10.10.0/24`（容器桥）和出口上的现有地址；`ext` 不用 `22`、`80`。
- 页脚链到目录和相邻页。

---

[下一页：安装](安装.md)
