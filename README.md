# craba

<p align="center"><img src="logo.svg" width="180" alt="craba"></p>

craba 是一个基于 Rust 与 TC eBPF 的单机网络数据面，参考并借鉴了 [Calico](https://github.com/projectcalico/calico) 与 [Cilium](https://github.com/cilium/cilium) 的设计与实现。它面向 NAS、家庭服务器等单机运行多类容器与虚拟化服务的场景，用一份配置在出口上做伪装、静态端口发布、过滤和策略路由，对应 Calico / Cilium 在单机节点上的这一层数据面。

## 背景

Docker、Podman、nerdctl、LXC、Incus、libvirtd、systemd-nspawn、kiri 等容器与虚拟化工具，在为容器或虚拟机创建网卡时，通常会同时写入大量防火墙、NAT、转发与重定向规则。这些规则数量多、来源分散，并随运行时的操作不断变化，容易让宿主机网络变得复杂，也可能覆盖或干扰管理员精心设计的规则。

在单机同时运行多类服务的环境中，这一问题尤为突出：每个运行时都试图管理同一套宿主机网络，规则之间相互影响，最终难以维护。

## 设计

craba 将数据面从各运行时中解耦出来。容器与虚拟化工具仍然负责创建网卡、分配地址、建立桥接与直连路由；craba 不创建、不管理虚拟网卡，只在网卡就绪后，按一份 `config.toml` 对经过指定网卡的流量执行处理。

```text
运行时 / 虚拟化            craba
─────────────────         ─────────────────────────────
创建桥、veth、tap         接管出口网卡，读取已有地址
分配 IP、配置直连路由      NAT / 端口转发 / 过滤 / 策略路由
```

因此，网络设备的生命周期由创建方掌握，策略则由 craba 集中管理。两者通过网卡这一明确边界解耦，互不接管对方的职责。

## 特性

- **出口接管**：通过 `[[iface]] name = "..."` 声明出口，在其上挂载 TC eBPF 程序。
- **IPv4 / IPv6 伪装**：按源网段、目的网段或入接口选择性 SNAT，支持分片与 ICMP 差错报文。
- **端口转发**：TCP/UDP 端口或端口段映射，支持来源限制与 hairpin（内网访问发布端口）。
- **过滤与标记**：按方向、协议、源/目的网段、端口和 fwmark 顺序匹配，执行放行、丢弃或写入 mark。
- **策略路由**：按来源网段生成 `ip rule` 与 `ip route`，优先级固定在 20000–20999。`steer_from` 在进接口上 `bpf_redirect` 到本段出口，不写 `from` 规则。
- **动态配置**：监听配置文件与网卡变化，增删配置无需重启进程。
- **控制面**：通过 Unix socket 查询状态、在运行时增删映射。

## 工作边界

craba 不创建网卡、不分配地址，也不运行 DHCP 或 VPN。容器桥保留直连路由，不写入 `[[iface]]`。craba 只接管配置中声明的出口网卡，读取其现有地址：转发出去的包做伪装，打到这块网卡自己地址上的端口做映射；`redirect_from` 会在列出的 LAN 口上为这份映射做 hairpin；`steer_from` 在列出的进接口上把转发送到这段出口。本机自己发出的包不改写。未声明的网卡不会被挂载程序。

## 构建与安装

构建需要 Rust 工具链、clang，以及 libbpf 头文件（`linux-headers` 或 `libbpf-dev`）。运行需要 root 权限，出口网卡应已有地址和路由，并开启 `net.ipv4.ip_forward=1`。

```bash
cargo build --release
# 跨发行版静态包（需 rustup target 与 musl-tools）：
# cargo build --release --target x86_64-unknown-linux-musl
sudo install -m 755 target/release/craba /usr/local/bin/craba
sudo mkdir -p /usr/local/etc/craba
sudo install -m 644 config.example.toml /usr/local/etc/craba/config.toml
sudo install -m 644 systemd/craba.service /etc/systemd/system/craba.service
sudo systemctl enable --now craba
```

配置文件优先读取 `/usr/local/etc/craba/config.toml`，不存在时回退到 `/etc/craba/config.toml`。

## 配置示例

```toml
[[iface]]
name = "enp2s0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"
```

`ext` 为外部端口，应避免使用 `80`、`22` 等常用端口。字段说明、过滤与 mark、双接口容器、VPN 命名空间等完整用法见 [wiki](wiki/Home.md)，完整示例见 [`config.example.toml`](config.example.toml)。

## 测试

```bash
cargo test
sudo CRABA=target/debug/craba tests/netns.sh
```

`tests/netns.sh` 使用 network namespace 覆盖 NAT、端口映射、过滤与策略路由等场景。`tests/external.sh` 与 `tests/capture.sh` 需要可访问外网且 nftables 为空的机器，默认不运行。

## 文档

用户教程与故障排查见 [wiki](wiki/Home.md)。

## 许可证

`bpf/craba.bpf.c` 采用 GPL-2.0-only。

## 致谢

craba 的协议处理与数据面实现参考了以下项目：

- [bpfilter](https://github.com/meta/bpfilter)
- [Calico](https://github.com/projectcalico/calico)
- [Cilium](https://github.com/cilium/cilium)
- [honk](https://github.com/daeuniverse/honk)
- [Landscape](https://github.com/ThisSeanZhang/landscape)
- [XDP-Firewall](https://github.com/gamemann/XDP-Firewall)
