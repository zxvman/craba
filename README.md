# craba

<p align="center"><img src="logo.png" width="180" alt="craba"></p>

名字取自 crab（Rust 的螃蟹）和底座。容器运行时只把网络建出来，比如桥或 veth。伪装、静态端口转发，以及文件里声明的策略路由，交给 craba。

craba 不分配地址，不拨 VPN，不跑 DHCP，也不创建网卡。地址归创建这块网卡的人。在 `config.toml` 里用 `[[iface]] name = "..."` 声明出口之后，craba 只搬包：读网卡上已经有的 IPv4，把从这块网卡转发出去的包源地址改成它，回来的包改回去，并按这份配置做端口映射。

写进 `[[iface]]` 的是出口，例如物理口、WireGuard、tun，或者想让流量从它出去的 veth。容器桥不要写进去。桥上的直连路由留着。桥也被接管的话，发往桥内地址的包会被改成桥自己的地址。

## 用法

下面是 unas 上现在的接法。进程要 root。平时不用手敲命令：systemd 把 craba 拉成常驻进程，它盯着 `/etc/craba` 和本网络命名空间里的网卡。网卡出现、地址变了，或者目录里的文件变了，它马上再处理一次；没有这些事件时，大约每 500 毫秒再看一眼。

开始之前，这些已经在机器上，craba 不负责创建：

- 出口网卡 `enp2s0`，地址 `192.168.5.15/24`，默认路由经 `192.168.5.1` 出去
- 桥 `br-svc`，地址 `10.10.10.1/24`，podman 网络 `svc-br`
- nextcloud 的桥地址 `10.10.10.20`，容器里听 80；macvlan 地址是 `192.168.5.55`
- immich-server 的桥地址 `10.10.10.10`，听 2283；macvlan 地址是 `192.168.5.54`
- jellyfin 的桥地址 `10.10.10.7`，听 8096；macvlan 地址是 `192.168.5.56`
- `sysctl net.ipv4.ip_forward` 的结果是 `1`

这三个容器同时接着 macvlan 和桥。默认路由留在 macvlan 上，走 `192.168.5.1`。从桥地址发出的应答必须回到桥上，否则客户端等的是 `192.168.5.15` 的回包，包却从 macvlan 走了。在容器自己的网络命名空间里加策略路由，优先级不要用 craba 的 20000 段。桥上网卡的名字以容器里实际的为准：

```bash
ip route replace 10.10.10.0/24 dev eth0 scope link table 110
ip route replace default via 10.10.10.1 dev eth0 table 110
ip rule add from 10.10.10.20 lookup 110 pref 50
```

immich、jellyfin 同样处理，`from` 换成各自的桥地址。容器重建后桥地址可能变，这条规则和下面的 `map` 都要跟着改。

只接桥、没有默认路由的容器，要自己补一条 `default via 10.10.10.1`。`svc-br` 这种 internal 网络不会自己加。

### 装成常驻进程

```bash
cargo build --release
sudo install -m 755 target/release/craba /usr/bin/craba
sudo install -m 644 systemd/craba.service /etc/systemd/system/craba.service
sudo systemctl daemon-reload
sudo systemctl enable --now craba
```

服务起来后日志里有 `watching /etc/craba`。停服务时改写卸掉，桥、容器和地址都还在。

```bash
sudo systemctl stop craba
```

临时看一次、或者测试脚本里，仍可以前台跑某个目录，Ctrl-C 就退出：

```bash
sudo craba run /tmp/craba
sudo craba migrate /etc/craba
```

### 写文件

目录里放一份 `config.toml`，用 `[[iface]]` 声明要监听的出口。每块网卡自己的 `[iface.nat]`、`[[iface.map]]`、`[iface.policy]`。没有写进 `[[iface]]` 的网卡不会挂 TC。这里只接管出口 `enp2s0`，不要给 `br-svc` 写一段。daemon 已经在跑，改文件即可，不用再启动一次。

网卡名写在 `name` 里。不要写成 `[iface.enp2s0]`，`vlan.100` 这种带点的名字会被 TOML 拆开。

没有 `config.toml` 时，仍可读 `<网卡>.toml`（文件名即网卡名）。两份同时在的话只认 `config.toml`。

旧的无扩展名文件不会加载。目录里如果还有这种文件，跑一次：

```bash
sudo craba migrate /etc/craba
```

会写出 `<网卡>.toml`，原文改名为 `<网卡>.bak`。已经有 `config.toml` 时，把迁出来的内容拷进对应的 `[[iface]]`。

```bash
sudo tee /etc/craba/config.toml >/dev/null <<'EOF'
[[iface]]
name = "enp2s0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[iface.map]]
proto = "tcp"
ext = "2283"
dst = "10.10.10.10:2283"

[[iface.map]]
proto = "tcp"
ext = "8096"
dst = "10.10.10.7:8096"
EOF
```

这三段是：

- 连到 `192.168.5.15:8080` 的 TCP，送到 nextcloud 的 `10.10.10.20:80`。对外不用 80，容器里面仍是 80。
- `192.168.5.15:2283` 送到 immich 的 `10.10.10.10:2283`。
- `192.168.5.15:8096` 送到 jellyfin 的 `10.10.10.7:8096`。

不要把 `ext` 写成 `80` 或 `22`。80 不拿来做这台机器的入口，22 是 SSH。

出口地址不用写。craba 自己读 `enp2s0` 上现有的 `192.168.5.15`。

`journalctl -u craba -f` 里出现这两行就可以用了：

```text
craba: attached enp2s0 addr=192.168.5.15 l3_off=14
craba: config enp2s0 addr=192.168.5.15 gen=1 maps=3
```

`maps=3` 就是文件里那三行。`l3_off=14` 表示这块网卡有以太网头。tun、WireGuard 会显示 `l3_off=0`，文件写法一样。

从局域网另一台机器访问：

- http://192.168.5.15:8080/ 打开 nextcloud，并跳到 http://192.168.5.15:8080/login
- http://192.168.5.15:2283/ 打开 immich
- http://192.168.5.15:8096/web/ 打开 jellyfin

容器自己的地址是第二条路，不经过 craba：http://192.168.5.55/ 、http://192.168.5.54:2283/ 、http://192.168.5.56:8096/web/ 。

nextcloud 会核对 Host。`192.168.5.15:8080` 要写进它的 `trusted_domains`，否则页面是 400。实例如果把协议固定成 https，而容器只听 80，直接访问会被转到没有人听的 443。把这项改写限制到来自反向代理的连接上，局域网这两条地址就停在 http。unas 上反向代理是 `192.168.5.29`，`overwritecondaddr` 用 `^192\.168\.5\.29$`。

容器里 `ping 223.5.5.5` 能通。桥上看到的是容器桥地址，网上看到的是 `192.168.5.15`。

从 `config.toml` 里删掉这段 `[[iface]]`，这块网卡上的改写就卸掉。daemon 继续跑，下一次把这段写回去会再挂上。

### VPN 在另一个网络命名空间

主机上这份 craba 看不到那个命名空间里的 `wg0`。再开一份，让它进那个命名空间：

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

`craba@vpn` 使用 `NetworkNamespacePath=/run/netns/vpn`，所以 `vpn` 这个命名空间要先在。它只读 `/etc/craba/vpn/` 里的文件，接管的是命名空间里面的 `wg0`。主机那份继续读 `/etc/craba/config.toml`，子目录会被忽略。不要把连进命名空间的那对 veth 写进任何一份配置。

### 包的两边

容器访问外网：

```text
容器发出    10.10.10.20 -> 223.5.5.5
离开 enp2s0  192.168.5.15 -> 223.5.5.5
应答回来    223.5.5.5  -> 192.168.5.15
送回容器    223.5.5.5  -> 10.10.10.20
```

外面访问发布出来的端口：

```text
局域网来的包   192.168.5.100:任意端口 -> 192.168.5.15:8080
改写后送进桥   192.168.5.100:任意端口 -> 10.10.10.20:80
nextcloud 的应答离开 enp2s0 时，源地址改回 192.168.5.15，源端口改回 8080
```

这台机器自己发出的包不改，所以 SSH 还在。不要映射 `ext = "22"`。

### 再加一条

在这块网卡下面再加一段 `[[iface.map]]` 就行，不用重启。daemon 重读后，日志里的 `maps=` 变成新的条数。删掉一段，这一条转发就没了。两个容器出去的包，源地址都改成 `192.168.5.15`。

另一块出口用另一段 `[[iface]]`，策略互不影响：

```toml
[[iface]]
name = "enp2s0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[iface]]
name = "wg0"

[iface.nat]
masquerade = true
masq_from = ["10.10.10.0/24"]
```

### 只上外网，不发布端口

只声明网卡、不写 `[[iface.map]]`：

```toml
[[iface]]
name = "enp2s0"
```

容器能访问外网。外面没有 `8080` 这种入口。

UDP 同样写一段，比如把外面的 `9000` 送到容器的 `9000`：

```toml
[[iface.map]]
proto = "udp"
ext = "9000"
dst = "10.10.10.20:9000"
```

只伪装某几段、或内网互访不要改写：

```toml
[iface.nat]
masquerade = true
masq_from = ["10.10.10.0/24"]
nomask_to = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

过滤只作用于**转发**流量。发往这块网卡自己地址、又没有命中 `[[iface.map]]` 的包（SSH、本机服务）一律放过，`ingress = "deny"` 不会掐死 SSH。

```toml
[iface.policy]
egress = "allow"
ingress = "deny"

[[iface.filter]]
action = "allow"
dir = "ingress"
from = "192.168.5.0/24"
to = "10.10.10.0/24"
```

某条发布端口只允许指定来源：

```toml
[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"
allow_from = ["192.168.5.0/24"]
```

删掉一条 `[[iface.map]]` 后，对应的 conntrack 会清掉，这条映射上的已建立连接马上失效。其它映射的连接不受影响。超时（默认 TCP 600 秒、UDP 300 秒、SYN 6 秒）只清过期项。

IPv6 伪装默认关闭。要开的话写 `masquerade6 = true`。`masq_from` / `nomask_*` 里可以混写 v4 和 v6 网段。IPv6 会跳过最多 4 层扩展头（Hop-by-hop / Routing / Dest / Auth）。首片把端口记进 `frag6_map`，后续分片按这份缓存改地址；没有缓存的后续分片丢掉。ICMPv6 差错（1/2/3/4）按 wire 五元组查反向 conntrack，再改内嵌头。

从容器访问出口自己的发布端口，需要让 LAN 口也做 DNAT（不要把 LAN 口当成伪装出口）：

```toml
[iface.nat]
redirect_from = ["r-lan"]
```

`redirect_from` 在这些网卡上做发布端口的 hairpin：进来时只改目的地址，出去时把源改成这块网卡自己的地址，回包才能再走 NAT。不要把 unas 的 `enp1s0` 写进去。

运行时看哪些出口在做 NAT / 重定向，或临时加一条映射（socket 仅 root，进程退出后 overlay 消失）：

```bash
echo STATUS | sudo socat - UNIX-CONNECT:/run/craba.sock
echo 'MAP ADD enp2s0 tcp 18080 10.10.10.20 80' | sudo socat - UNIX-CONNECT:/run/craba.sock
```

`STATUS` 会列出正在接管的网卡、地址、`redirect_from` 附件，以及每条 `tcp/udp` 映射（v6 映射写成 `tcp6` / `udp6`）。`MAP ADD` 的内部地址可以是 v4 或 v6。只有 `config.toml` 里声明了的出口才会挂 TC；容器桥不要写进去。

`[[iface.map6]]` 同样可以写 `allow_from`，最多 4 个前缀。

### 日志

```text
craba: stats enp2s0 snat=2 dnat=1 rev=3 err=0
```

`snat` 是出去时改了源地址。`dnat` 是按 `map` 新建了一条进来的转发。`rev` 是回来的包被改了回去。`err` 不是 0 就说明有包没改成功。

### 策略路由

主机已经有默认路由时，上面的文件就够了，不用写路由。

只有某一段来源必须走另一张表时才加。例如 `10.20.20.0/24` 查表 `110`，这张表的默认路由从 `enp2s0` 经 `192.168.5.1` 出去。写在这块网卡自己的 `[[iface]]` 里：

```toml
[[iface]]
name = "enp2s0"

[[iface.map]]
proto = "tcp"
ext = "8080"
dst = "10.10.10.20:80"

[[iface.rule]]
from = "10.20.20.0/24"
table = 110

[[iface.route]]
dst = "0.0.0.0/0"
via = "192.168.5.1"
table = 110
```

`from` 变成 `ip rule`，优先级从 20000 起。`route` 变成协议号 200 的路由。进程退出或文件删掉后，只删这些。表号不要用 0 和 253–255。网段要写网络地址，`10.20.20.0/24` 可以，`10.20.20.2/24` 不行。

`#` 后面到行尾是注释。craba 大约每 500 毫秒重读目录。网卡还没出现就先跳过。写了 `addr = "固定 IP"` 时，网卡上还没有 IPv4 也能挂载。只有全局 IPv6、没有 IPv4 的出口也会挂上，只做 v6。

## 和主机防火墙的关系

TC ingress 早于 netfilter PREROUTING，主机防火墙看到的入站包已经是 DNAT 之后的内网地址。TC egress 晚于 POSTROUTING，主机 netfilter 看到的还是 NAT 前的内网源地址。craba 的连接状态不在 nf_conntrack 里。`rp_filter`、conntrack helper、按外部地址写的 nft 规则，行为会和 iptables NAT 不一样。

本机自己发出的包（`ingress_ifindex == 0`，或 `bpf_fib_lookup` 判定非转发）不改写。SSH 还在。

每块出口一份 conntrack。两块网卡之间不共享，避免一份 BPF 对象绑两块出口。一个网络命名空间里只跑一份 craba；启动时会清掉这个 netns 里优先级 20000–20999 的 rule 和 `proto 200` 的路由。

## 构建

在编译机上安装 rustc、clang，以及当前内核带的 libbpf 头文件：

```text
/usr/src/linux-headers-$(uname -r)/tools/bpf/resolve_btfids/libbpf/include
```

`build.rs` 按 x86_64 编译 BPF，并把它打进二进制。

```bash
cargo build
# 二进制在 target/debug/craba
```

目标机不需要 rustc 或 clang。下面的 arch 和 unas 都是把这台 Ubuntu 上编出来的二进制拷过去跑的，glibc 2.43 的二进制可以在 glibc 2.44 上跑。

## 测试

三次都用 root。craba 只挂出口，不改出口地址，也不挂容器桥。

### 隔离网络命名空间

在开发机单独的路由命名空间里跑，不碰主机的 nftables，也不改全局转发开关。

```bash
sudo CRABA=target/debug/craba tests/netns.sh
```

覆盖了伪装后的 ping、双源 ICMP 回包、TCP/UDP 映射、ingress deny 仍达本机（含 v6 第二地址）、`redirect_from` hairpin、策略路由的添加和删除、tun（`l3_off=0`），以及卸下之后同一条 ping 失败。脚本打印 `ok`。

### arch 上的真实外网

`arch` 是 192.168.5.80，Arch Linux，内核 7.3，转发已经打开，nftables 为空。上面没有 rustc。客户端网段不由主机伪装；主机只把 craba 的出口地址再做一次出口伪装。这样 ping 能通，并且抓包能看到源地址被改写，才能说明是 craba 做的。

```bash
sudo CRABA=/tmp/craba-arch/craba tests/external.sh
sudo CRABA=/tmp/craba-arch/craba tests/capture.sh
```

bridge、veth、tun 三种都对 `223.5.5.5` 做了 ICMP、TCP `18080` 和 UDP。`tcpdump` 同时看客户端一侧和出口一侧，ICMP id 和 TCP 序列号两边一致。`capture.sh` 结束时 `fails=0`。

tun 和以太网用的是同一套程序，差别只是 `l3_off`。测试里的 tun 中继要自己把校验和算完再写入 tun，否则对端会丢掉校验和还没填完的 TCP。

没有测 IPv6 和 IP 分片，也没有把 craba 挂到 arch 的 `eth0` 上。

### unas 上的 podman

`unas` 是 192.168.5.15，Ubuntu 26.04，内核 7.0，podman 5.7。`/etc/containers/containers.conf` 里 `firewall_driver` 是 `none`，转发已经打开，没有 nat 表。管理地址在 `enp2s0`。已有桥 `br-svc` 是 `10.10.10.1/24`，podman 网络 `svc-br` 用这块桥，模式是 unmanaged。测试没有改 `enp1s0`，也没有停已经在跑的容器。

`nginx:alpine` 从 `docker.1ms.run` 拉取。Docker Hub 经 `192.168.5.107:20080` 时最后一层会停住，直连这个镜像站可以拉完。没有改 containers 的代理配置。

桥：

- 容器只加入 `svc-br`，地址 `10.10.10.5/24`，容器里补上 `default via 10.10.10.1`。`svc-br` 是 internal，podman 不会替它加默认路由。
- 接管目录里只有 `enp2s0`，内容是 `map tcp 18080 10.10.10.5 80`。
- 没挂 craba 时，容器里 ping `223.5.5.5` 两个包都丢失。
- 挂上之后两个包都回来，约 20.5 ms。`br-svc` 上源地址是 `10.10.10.5`，`enp2s0` 上是 `192.168.5.15`，ICMP id 相同。
- 局域网另一台机器访问 `http://192.168.5.15:18080/`，得到 nginx 欢迎页。出口上是 `192.168.5.15:18080`，进桥后是容器的 `80`，TCP 序列号相同。

veth：

- 主机侧 `crabav0` 为 `10.20.20.1/24`，对端放进 netns `craba-veth`，地址 `10.20.20.2/24`，默认路由指向 `10.20.20.1`。
- 第二个 nginx 用 `podman run --network ns:/run/netns/craba-veth` 接进这个命名空间。
- 同一份 `enp2s0` 文件加上 `map tcp 18081 10.20.20.2 80`。craba 重读后日志是 `gen=2 maps=2`。
- 容器里 `ping 223.5.5.5` 成功，`wget http://www.baidu.com/` 拿到首页。ICMP id `40285` 在 veth 上是 `10.20.20.2`，在 `enp2s0` 上是 `192.168.5.15`。
- 访问 `http://192.168.5.15:18081/` 得到欢迎页。序列号 `966303690`，出口端口 `18081`，veth 上是 `10.20.20.2:80`。原来的 `18080` 仍然返回 200。计数 `err=0`。

测完已停掉 craba，删掉 `enp2s0` 上的 clsact、两个测试容器、这对 veth、netns 和测试镜像。`br-svc` 与 `enp2s0` 的地址未改，原来的容器仍在运行，`18080` 和 `18081` 已关闭。

## 许可

`bpf/craba.bpf.c` 是 GPL-2.0-only。
