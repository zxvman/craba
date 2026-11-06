# keel

容器运行时只把网络建出来，比如桥或 veth。伪装、静态端口转发，以及文件里声明的策略路由，交给 keel。

keel 不分配地址，不拨 VPN，不跑 DHCP，也不创建网卡。地址归创建这块网卡的人。网卡名放进接管目录之后，keel 只搬包：读网卡上已经有的 IPv4，把从这块网卡转发出去的包源地址改成它，回来的包改回去，并按文件做端口映射。

放进目录的是出口，例如物理口、WireGuard、tun，或者想让流量从它出去的 veth。容器桥不要放进去。桥上的直连路由留着。桥也被接管的话，发往桥内地址的包会被改成桥自己的地址。

## 用法

需要 root。内核要能挂 TC（6.6 及以上用 TCX，否则用 clsact）。转发开关 `net.ipv4.ip_forward` 由系统自己打开，keel 不改它。

```bash
keel run <接管目录>
```

目录里一个文件对应一块网卡，文件名就是网卡名，最长 15 个字符。空文件表示只做伪装。`#` 起头到行尾是注释。大约每 500 毫秒重读一次目录。`SIGINT` 或 `SIGTERM` 时卸下挂在网上的程序，并删掉 keel 自己安装的策略路由。

```text
map tcp 18080 10.10.10.5 80
map udp 9000  10.10.10.5 9000
from 10.20.20.0/24 table 110
route 0.0.0.0/0 via 192.168.5.1 table 110
route 10.2.0.0/24 dev table 110
```

| 行 | 作用 |
|---|---|
| `map tcp\|udp <外部端口> <内部地址> <内部端口>` | 进入这块网卡、目的端口是外部端口的新连接，改到内部地址和端口 |
| `from <网段> table <表号>` | 源地址落在该网段的包查找这张路由表 |
| `route <网段> dev table <表号>` | 在该表里加一条从本网卡出去的路由 |
| `route <网段> via <下一跳> table <表号>` | 同上，下一跳写成给出的地址 |

约定：

- 协议只有 `tcp` 和 `udp`。端口不能为 0。同一协议的外部端口不能重复。
- CIDR 不能带着主机位。`0.0.0.0/0` 可以。
- 表号不能是 0，也不能是 253–255。
- `from` 使用优先级 20000–20999。`route` 使用协议号 200。删除文件或进程退出时只撤这两类。
- 网卡还不存在就跳过。网卡在、但还没有 IPv4 时，声明的路由会装上，包改写要等地址出现。
- 地址或映射变了会换一代连接跟踪，旧记录不再使用。

日志写到标准错误：

```text
keel: ready
keel: attached enp2s0 addr=192.168.5.15 l3_off=14
keel: config enp2s0 addr=192.168.5.15 gen=1 maps=1
keel: stats enp2s0 snat=2 dnat=1 rev=3 err=0
keel: detached enp2s0
keel: stopped
```

`l3_off` 为 14 表示以太网头（物理口、veth、桥），为 0 表示没有以太网头（tun、WireGuard）。`snat` 是出口改源地址，`dnat` 是新建的端口映射，`rev` 是按连接跟踪把回来的包改回，`err` 是改写失败。

本机自己产生的包原样通过。挂在 SSH 所在的网卡上时，不要映射 22。分片原样通过。IPv4 的 UDP 校验和为 0 时不改它。目前只处理 IPv4。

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
