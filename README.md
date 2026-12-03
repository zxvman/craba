# craba

<p align="center"><img src="logo.png" width="180" alt="craba"></p>

名字取自 crab（Rust 的螃蟹）和底座。它给 Podman、nerdctl 这类容器运行时当网络底座：运行时把桥、veth、tun 建出来，伪装、静态端口转发、过滤，以及文件里声明的策略路由，交给 craba。定位接近单机上的 mini Cilium / Calico——TC eBPF 挂在出口上搬包，一份 `config.toml` 说清楚策略。实现上受到这些项目的启发，见[感谢](#感谢)。

地址仍由创建网卡的人管理。在 `config.toml` 里用 `[[iface]] name = "..."` 声明出口之后，craba 只搬包。写进 `[[iface]]` 的是出口；容器桥留着直连路由。

教程在 [wiki/](wiki/Home.md)。

```bash
cargo build --release
sudo install -m 755 target/release/craba /usr/local/bin/craba
sudo mkdir -p /usr/local/etc/craba
sudo install -m 644 config.example.toml /usr/local/etc/craba/config.toml
sudo install -m 644 systemd/craba.service /etc/systemd/system/craba.service
sudo systemctl enable --now craba
```

配置文件优先 `/usr/local/etc/craba/config.toml`，没有再读 `/etc/craba/config.toml`：

```toml
[[iface]]
name = "enp2s0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"
```

`ext` 不要写成 `80` 或 `22`。字段说明、过滤 / mark、双接口容器、VPN 命名空间见 wiki。完整示例见 `config.example.toml`。

```bash
sudo CRABA=target/debug/craba tests/netns.sh
```

`bpf/craba.bpf.c` 是 GPL-2.0-only。

## 感谢

- [bpfilter](https://github.com/meta/bpfilter)
- [Calico](https://github.com/projectcalico/calico)
- [Cilium](https://github.com/cilium/cilium)
- [honk](https://github.com/daeuniverse/honk)
- [Landscape](https://github.com/ThisSeanZhang/landscape)
- [XDP-Firewall](https://github.com/gamemann/XDP-Firewall)
