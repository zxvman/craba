# VPN 命名空间

主机上这份 craba 看不到另一个网络命名空间里的 `wg0`。再开一份，让它进那个命名空间。

`vpn` 这个命名空间要先在。连进命名空间的那对 veth 不要写进任何一份规则。

```bash
sudo mkdir -p /usr/local/etc/craba
sudo tee /usr/local/etc/craba/vpn.toml >/dev/null <<'TOML'
version = 1

[rules.200]
tag = "web-dnat"
iif = "wg0"
proto = "tcp"
dport = [8080]
action = { type = "dnat", to = "10.10.10.20:80" }

[rules.500]
tag = "masq"
oif = "wg0"
saddr = "10.10.10.0/24"
action = { type = "snat", mode = "masquerade" }
TOML
sudo install -m 644 systemd/craba@.service /etc/systemd/system/craba@.service
sudo systemctl daemon-reload
sudo systemctl enable --now craba@vpn
```

`craba@vpn` 使用 `NetworkNamespacePath=/run/netns/vpn`，读 `/usr/local/etc/craba/vpn.toml`，接管的是命名空间里面的 `wg0`。主机那份继续读 `/usr/local/etc/craba/config.toml`。

---

[目录](Home.md) · [上一页：双接口容器](双接口容器.md) · [下一页：控制面](控制面.md)
