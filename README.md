# keel

容器运行时只把网络建出来，比如桥或 veth。伪装、静态端口转发，以及文件里声明的策略路由，交给 keel。

keel 不分配地址，不拨 VPN，不跑 DHCP，也不创建网卡。地址归创建这块网卡的人。网卡名放进接管目录之后，keel 只搬包：读网卡上已经有的 IPv4，把从这块网卡转发出去的包源地址改成它，回来的包改回去，并按文件做端口映射。

放进目录的是出口，例如物理口、WireGuard、tun，或者想让流量从它出去的 veth。容器桥不要放进去。桥上的直连路由留着。桥也被接管的话，发往桥内地址的包会被改成桥自己的地址。

## 用法

下面就是 unas 上那次 nginx 的接法。进程要 root。平时不用手敲命令：systemd 把 keel 拉成常驻进程，它盯着 `/etc/keel` 和本网络命名空间里的网卡。网卡出现、地址变了，或者目录里的文件变了，它马上再处理一次；没有这些事件时，大约每 500 毫秒再看一眼。

开始之前，这些已经在机器上，keel 不负责创建：

- 出口网卡 `enp2s0`，地址 `192.168.5.15/24`，默认路由经 `192.168.5.1` 出去
- 桥 `br-svc`，地址 `10.10.10.1/24`
- nginx 容器接在这张桥上，地址 `10.10.10.5/24`
- `sysctl net.ipv4.ip_forward` 的结果是 `1`

容器里还要有一条默认路由，否则包出不了容器。`svc-br` 这种 internal 网络不会自己加：

```bash
nsenter -t "$(podman inspect -f '{{.State.Pid}}' keel-probe)" -n \
    ip route replace default via 10.10.10.1
```

### 装成常驻进程

```bash
cargo build --release
sudo install -m 755 target/release/keel /usr/bin/keel
sudo install -m 644 systemd/keel.service /etc/systemd/system/keel.service
sudo systemctl daemon-reload
sudo systemctl enable --now keel
```

服务起来后日志里有 `watching /etc/keel`。停服务时改写卸掉，桥、容器和地址都还在。

```bash
sudo systemctl stop keel
```

临时看一次、或者测试脚本里，仍可以前台跑某个目录，Ctrl-C 就退出：

```bash
sudo keel run /tmp/keel
```

### 写文件

一个文件对应一块网卡，文件名就是网卡名。这里只接管出口 `enp2s0`，不要建 `br-svc` 这个文件。daemon 已经在跑，把文件放进 `/etc/keel` 即可，不用再启动一次。

```bash
sudo tee /etc/keel/enp2s0 >/dev/null <<'EOF'
map tcp 18080 10.10.10.5 80
EOF
```

这一行就是：别人连到 `enp2s0` 上的 TCP `18080`，改送到 `10.10.10.5` 的 `80`。

出口地址不用写。keel 自己读 `enp2s0` 上现有的 `192.168.5.15`。

`journalctl -u keel -f` 里出现这两行就可以用了：

```text
keel: attached enp2s0 addr=192.168.5.15 l3_off=14
keel: config enp2s0 addr=192.168.5.15 gen=1 maps=1
```

`maps=1` 就是文件里那一行。`l3_off=14` 表示这块网卡有以太网头。tun、WireGuard 会显示 `l3_off=0`，文件写法一样。

然后：

- 容器里 `ping 223.5.5.5` 能通。桥上看到的是 `10.10.10.5 -> 223.5.5.5`，网上看到的是 `192.168.5.15 -> 223.5.5.5`。
- 局域网另一台机器打开 `http://192.168.5.15:18080/`，打开的是容器里的 nginx。

删掉 `/etc/keel/enp2s0`，这块网卡上的改写就卸掉。daemon 继续跑，下一次把文件放回去会再挂上。

### VPN 在另一个网络命名空间

主机上这份 keel 看不到那个命名空间里的 `wg0`。再开一份，让它进那个命名空间：

```bash
sudo mkdir -p /etc/keel/vpn
sudo tee /etc/keel/vpn/wg0 >/dev/null <<'EOF'
map tcp 18080 10.10.10.5 80
EOF
sudo install -m 644 systemd/keel@.service /etc/systemd/system/keel@.service
sudo systemctl daemon-reload
sudo systemctl enable --now keel@vpn
```

`keel@vpn` 使用 `NetworkNamespacePath=/run/netns/vpn`，所以 `vpn` 这个命名空间要先在。它只读 `/etc/keel/vpn/` 里的文件，接管的是命名空间里面的 `wg0`。主机那份继续读 `/etc/keel/` 下的文件，子目录会被忽略。不要把连进命名空间的那对 veth 放进任何一份目录。

### 包的两边

容器访问外网：

```text
容器发出    10.10.10.5  -> 223.5.5.5
离开 enp2s0  192.168.5.15 -> 223.5.5.5
应答回来    223.5.5.5  -> 192.168.5.15
送回容器    223.5.5.5  -> 10.10.10.5
```

外面访问发布出来的端口：

```text
局域网来的包   192.168.5.100:任意端口 -> 192.168.5.15:18080
改写后送进桥   192.168.5.100:任意端口 -> 10.10.10.5:80
nginx 的应答离开 enp2s0 时，源地址改回 192.168.5.15，源端口改回 18080
```

这台机器自己发出的包不改，所以 SSH 还在。不要写 `map tcp 22 ...`。

### 加第二个容器

veth 那次是再加一行，不用重启。容器地址是 `10.20.20.2`，对外端口用 `18081`，避免和 `18080` 撞车：

```text
map tcp 18080 10.10.10.5 80
map tcp 18081 10.20.20.2 80
```

文件一改，daemon 就会重读。日志变成 `maps=2`。`http://192.168.5.15:18081/` 进第二个容器。两个容器出去的包，源地址都改成 `192.168.5.15`。

删掉一行，这一条转发就没了。

### 只上外网，不发布端口

文件可以是空的。daemon 在跑的时候：

```bash
sudo touch /etc/keel/enp2s0
```

容器能访问外网。外面没有 `18080` 这种入口。

UDP 同样写一行，比如把外面的 `9000` 送到容器的 `9000`：

```text
map udp 9000 10.10.10.5 9000
```

### 日志

```text
keel: stats enp2s0 snat=2 dnat=1 rev=3 err=0
```

`snat` 是出去时改了源地址。`dnat` 是按 `map` 新建了一条进来的转发。`rev` 是回来的包被改了回去。`err` 不是 0 就说明有包没改成功。

### 策略路由

主机已经有默认路由时，上面的文件就够了，不用写路由。

只有某一段来源必须走另一张表时才加。例如 `10.20.20.0/24` 查表 `110`，这张表的默认路由从 `enp2s0` 经 `192.168.5.1` 出去。还是写在 `enp2s0` 这个文件里：

```text
map tcp 18081 10.20.20.2 80
from 10.20.20.0/24 table 110
route 0.0.0.0/0 via 192.168.5.1 table 110
```

`from` 变成 `ip rule`，优先级从 20000 起。`route` 变成协议号 200 的路由。进程退出或文件删掉后，只删这些。表号不要用 0 和 253–255。网段要写网络地址，`10.20.20.0/24` 可以，`10.20.20.2/24` 不行。

`#` 后面到行尾是注释。keel 大约每 500 毫秒重读目录。网卡还没出现就先跳过；网卡在但还没有 IPv4 时，路由会装上，包改写要等地址出现。

## 构建

在编译机上安装 rustc、clang，以及当前内核带的 libbpf 头文件：

```text
/usr/src/linux-headers-$(uname -r)/tools/bpf/resolve_btfids/libbpf/include
```

`build.rs` 按 x86_64 编译 BPF，并把它打进二进制。

```bash
cargo build
# 二进制在 target/debug/keel
```

目标机不需要 rustc 或 clang。下面的 arch 和 unas 都是把这台 Ubuntu 上编出来的二进制拷过去跑的，glibc 2.43 的二进制可以在 glibc 2.44 上跑。

## 测试

三次都用 root。keel 只挂出口，不改出口地址，也不挂容器桥。

### 隔离网络命名空间

在开发机单独的路由命名空间里跑，不碰主机的 nftables，也不改全局转发开关。

```bash
sudo KEEL=target/debug/keel tests/netns.sh
```

覆盖了伪装后的 ping、TCP 映射、UDP 映射、策略路由的添加和删除、tun（`l3_off=0`），以及卸下之后同一条 ping 失败。脚本打印 `ok`。

### arch 上的真实外网

`arch` 是 192.168.5.80，Arch Linux，内核 7.3，转发已经打开，nftables 为空。上面没有 rustc。客户端网段不由主机伪装；主机只把 keel 的出口地址再做一次出口伪装。这样 ping 能通，并且抓包能看到源地址被改写，才能说明是 keel 做的。

```bash
sudo KEEL=/tmp/keel-arch/keel tests/external.sh
sudo KEEL=/tmp/keel-arch/keel tests/capture.sh
```

bridge、veth、tun 三种都对 `223.5.5.5` 做了 ICMP、TCP `18080` 和 UDP。`tcpdump` 同时看客户端一侧和出口一侧，ICMP id 和 TCP 序列号两边一致。`capture.sh` 结束时 `fails=0`。

tun 和以太网用的是同一套程序，差别只是 `l3_off`。测试里的 tun 中继要自己把校验和算完再写入 tun，否则对端会丢掉校验和还没填完的 TCP。

没有测 IPv6 和 IP 分片，也没有把 keel 挂到 arch 的 `eth0` 上。

### unas 上的 podman

`unas` 是 192.168.5.15，Ubuntu 26.04，内核 7.0，podman 5.7。`/etc/containers/containers.conf` 里 `firewall_driver` 是 `none`，转发已经打开，没有 nat 表。管理地址在 `enp2s0`。已有桥 `br-svc` 是 `10.10.10.1/24`，podman 网络 `svc-br` 用这块桥，模式是 unmanaged。测试没有改 `enp1s0`，也没有停已经在跑的容器。

`nginx:alpine` 从 `docker.1ms.run` 拉取。Docker Hub 经 `192.168.5.107:20080` 时最后一层会停住，直连这个镜像站可以拉完。没有改 containers 的代理配置。

桥：

- 容器只加入 `svc-br`，地址 `10.10.10.5/24`，容器里补上 `default via 10.10.10.1`。`svc-br` 是 internal，podman 不会替它加默认路由。
- 接管目录里只有 `enp2s0`，内容是 `map tcp 18080 10.10.10.5 80`。
- 没挂 keel 时，容器里 ping `223.5.5.5` 两个包都丢失。
- 挂上之后两个包都回来，约 20.5 ms。`br-svc` 上源地址是 `10.10.10.5`，`enp2s0` 上是 `192.168.5.15`，ICMP id 相同。
- 局域网另一台机器访问 `http://192.168.5.15:18080/`，得到 nginx 欢迎页。出口上是 `192.168.5.15:18080`，进桥后是容器的 `80`，TCP 序列号相同。

veth：

- 主机侧 `keelv0` 为 `10.20.20.1/24`，对端放进 netns `keel-veth`，地址 `10.20.20.2/24`，默认路由指向 `10.20.20.1`。
- 第二个 nginx 用 `podman run --network ns:/run/netns/keel-veth` 接进这个命名空间。
- 同一份 `enp2s0` 文件加上 `map tcp 18081 10.20.20.2 80`。keel 重读后日志是 `gen=2 maps=2`。
- 容器里 `ping 223.5.5.5` 成功，`wget http://www.baidu.com/` 拿到首页。ICMP id `40285` 在 veth 上是 `10.20.20.2`，在 `enp2s0` 上是 `192.168.5.15`。
- 访问 `http://192.168.5.15:18081/` 得到欢迎页。序列号 `966303690`，出口端口 `18081`，veth 上是 `10.20.20.2:80`。原来的 `18080` 仍然返回 200。计数 `err=0`。

测完已停掉 keel，删掉 `enp2s0` 上的 clsact、两个测试容器、这对 veth、netns 和测试镜像。`br-svc` 与 `enp2s0` 的地址未改，原来的容器仍在运行，`18080` 和 `18081` 已关闭。

## 许可

`bpf/keel.bpf.c` 是 GPL-2.0-only。
