# VPN 命名空间

主机上这份 craba 看不到另一个网络命名空间里的 `wg0`。再开一份，让它进那个命名空间。

`vpn` 这个命名空间要先在。连进命名空间的那对 veth 不要写进任何一份配置。

```bash
sudo mkdir -p /etc/craba/vpn
sudo tee /etc/craba/vpn/config.toml >/dev/null <<'EOF'
[[iface]]
name = "wg0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"
EOF
sudo install -m 644 systemd/craba@.service /etc/systemd/system/craba@.service
sudo systemctl daemon-reload
sudo systemctl enable --now craba@vpn
```

`craba@vpn` 使用 `NetworkNamespacePath=/run/netns/vpn`，只读 `/etc/craba/vpn/` 里的文件，接管的是命名空间里面的 `wg0`。主机那份继续读 `/etc/craba/config.toml`，子目录会被忽略。

---

[目录](Home.md) · [上一页：双接口容器](双接口容器.md) · [下一页：控制面](控制面.md)
