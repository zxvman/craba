# craba

<p align="center"><img src="logo.svg" width="180" alt="craba"></p>

craba 是一个基于 Rust 与 TC eBPF 的单机网络数据面，参考并借鉴了 [Calico](https://github.com/projectcalico/calico) 与 [Cilium](https://github.com/cilium/cilium) 的设计与实现。它面向 NAS、家庭服务器等单机运行多类容器与虚拟化服务的场景，用一份规则配置按 `[rules.<id>]` 对数据包做伪装、端口映射、过滤、限速和标记，风格接近 sing-box / xray 的规则模型，对应 Calico / Cilium 在单机节点上的这一层数据面。

## 背景

Docker、Podman、nerdctl、LXC、Incus、libvirtd、systemd-nspawn、kiri 等容器与虚拟化工具，在为容器或虚拟机创建网卡时，通常会同时写入大量防火墙、NAT、转发与重定向规则。这些规则数量多、来源分散，并随运行时的操作不断变化，容易让宿主机网络变得复杂，也可能覆盖或干扰管理员精心设计的规则。

在单机同时运行多类服务的环境中，这一问题尤为突出：每个运行时都试图管理同一套宿主机网络，规则之间相互影响，最终难以维护。

## 设计

craba 将数据面从各运行时中解耦出来。容器与虚拟化工具仍然负责创建网卡、分配地址、建立桥接与直连路由；craba 不创建、不管理虚拟网卡，只在网卡就绪后，按规则对经过指定网卡的流量执行处理。

```text
运行时 / 虚拟化            craba
─────────────────         ─────────────────────────────
创建桥、veth、tap         按规则自动挂载 TC eBPF
分配 IP、配置直连路由      伪装 / 端口映射 / 过滤 / 限速 / 标记
```

因此，网络设备的生命周期由创建方掌握，策略则由 craba 集中管理。两者通过网卡这一明确边界解耦，互不接管对方的职责。

## 特性

- **规则驱动**：规则写在 `[rules.<id>]`，按数字 ID 升序匹配；支持 `iif` / `oif` / `saddr` / `daddr` / `proto` / `sport` / `dport` / `ct_state`，规则 ID 显示在日志、STATS 和 TUI。
- **自动挂载**：按规则里的 `iif` / `oif` 自动在对应网卡挂载 TC eBPF 程序；没有接口字段时回退到默认路由出口。
- **伪装**：`snat` / `masquerade` 动作支持按来源网段或入接口选择性 SNAT，支持分片与 ICMP 差错报文。
- **端口映射**：`dnat` 动作支持 TCP/UDP 端口、端口段、来源限制和 IPv6；命中 DNAT 的入站包自动放行。
- **过滤与限速**：`accept` / `drop` / `reject` / `mark` / `limit`；`limit` 使用 per-CPU 令牌桶，超限丢弃并单独计数。
- **动态配置**：监听配置文件与网卡变化，增删配置无需重启进程。
- **TUI 与观测**：Ring Buffer 聚合 `drop` / `reject` / `limit` 事件（文本或 `--format json`）；交互终端里的 `craba status` 或前台 `craba run` 显示 htop 风格面板。
- **命令**：`craba check` / `status` / `stats [--json]` / `reload` 快捷子命令。

## 工作边界

craba 不创建网卡、不分配地址，也不运行 DHCP 或 VPN。规则里的 `oif` 通常是物理口、WireGuard、tun 或 veth；`iif` 可以是容器桥。craba 只接管规则涉及到的网卡，读取其现有地址：转发出去的包按规则做 SNAT/DNAT/过滤/打标，打到被接管网卡地址上的端口按 DNAT 规则映射；本机自己发出的包不改写。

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
version = 1

[rules.200]
tag = "web-dnat"
iif = "enp2s0"
proto = "tcp"
dport = [8080, 8443]
action = { type = "dnat", to = "10.10.10.20:80" }

[rules.500]
tag = "masq"
oif = "enp2s0"
saddr = "10.10.10.0/24"
action = { type = "snat", mode = "masquerade" }

[rules.9999]
tag = "default"
action = "drop"
```

规则写在 `[rules.<id>]` 里，按数字 ID 升序匹配；挂载的网卡和方向从规则的 `iif` / `oif` 自动推断（`iif` 入方向、`oif` 出方向，都没有时用默认出口）。支持匹配 `iif` / `oif` / `saddr` / `daddr` / `proto` / `sport` / `dport` / `ct_state`，动作支持 `accept` / `drop` / `reject` / `limit` / `mark` / `snat` / `masquerade` / `dnat` / `redirect`。字段说明见 [wiki](wiki/Home.md)，完整示例见 [`config.example.toml`](config.example.toml)。

## TUI

有终端时，前台 `craba run` 或 `craba status`（连接正在运行的守护进程）会进入 TUI；`--no-tui` 输出纯文本。常用按键：

```text
↑↓ / j k     移动选中项
PgUp / PgDn  翻页
1 2 3        切换 Traffic / Rules / Events 面板
Enter        查看详情
/            过滤当前面板
s            切换 Rules 排序（ID / HITS / BYTES / LAST）
p            暂停 / 继续数据采集
r            立即刷新
?            帮助
q            退出
```

## 测试

```bash
cargo test
sudo CRABA=target/debug/craba tests/netns.sh
```

`tests/netns.sh` 使用 network namespace 覆盖 NAT、端口映射、过滤、限速、拒绝、策略路由、IPv6 和 TUI/控制面相关场景。`tests/external.sh` 与 `tests/capture.sh` 需要可访问外网且 nftables 为空的机器，默认不运行。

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
