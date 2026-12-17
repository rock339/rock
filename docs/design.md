# rock 方案（v0.1 设计稿）

> 状态：方案评审稿；实现决策已于 2026-12-15 确认：GPL-3.0、fakeip 不进 v1、
> OpenWrt 最低 24.10 且 doctor 硬检查 BTF、出站先做 direct/socks5/ss2022、
> API 采用 api-standardize 子集、UI 在 Debian 随包而 OpenWrt 单独包。
> 日期：2026-12-15
> 范围：类 dae 的透明流量分流 + DNS 分流软件 `rock`，目标平台 Debian 与 OpenWrt。
> 阅读方式：第 1 章交代取证方式，第 2 章是 dae 的事实拆解，第 3 章起才是 rock 的设计。只想看结论可直接读下面的「结论摘要」与 2.8、6.1。

---

## 结论摘要

1. **数据面必须复刻的骨架只有五件事**：tc 挂载点分流、`skb->mark` + 策略路由 + `bpf_sk_assign` 的透明劫持三件套、连接状态缓存、DNS 应答到「IP→域名位图」的回填、以及版本化规则热切换。其余（netns 名、设备名、端口、mark 值、map 类型、TCP offload、netkit）都是实现细节。
2. **dae 没有 fakeip，这是一条明确事实**。全仓库 `fakeip` 零命中，文档还专门论证 fakeip「无法按 IP 分流、缓存污染严重」（`dae:docs/zh/how-it-works.md:24`）。rock 采用 **realip 默认、fakeip 可选**，并把 fakeip 的语义边界写死（见 3.7.4）。
3. **dae 的域名分流本质是「DNS 参与 + 内核位图」**：DNS 应答落缓存时把域名编译成位图，按目的 IP 写入 `domain_routing_map`，内核 `route()` 用目的 IP 查位图判断 `domain(...)` 是否命中（`dae:control/control_plane.go:1337-1347`、`dae:control/kern/tproxy.c:1734-1767`）。
4. **热更新用的是「双 slot + 一个 active 选择器」**：`ROUTING_EPOCH_SLOT_NUM=2`，规则/LPM/域名位图都带 slot 前缀，发布只改 `active_routing_epoch_map[0]`，失败可回滚（`dae:control/kern/tproxy.c:71-76`、`dae:control/routing_epoch.go:356-408`）。rock 沿用这个协议，但把 ABI 版本号写进 map。
5. **dae 自己的 reload 是「热切换代」**，而 daed 当前形态（daed 前端 + dae-wing 后端 + 内嵌 dae）的 reload 是**冷重启控制面**，注释明确说会丢已建立流、数据面中断约一秒（`wing:dae/run.go:131-144`）。rock 必须做前者，否则「reload 不掉连接」这条验收无法达成。
6. **控制面与数据面用独立 netns 隔离**：`daens` + `dae0`/`dae0peer`，tproxy 在 `daens` 内监听 12345，主机侧只看到 mark 与重定向（`dae:control/netns_utils.go:28-33`、`dae:docs/zh/troubleshooting.md:36`）。rock 保留这个模型，名字和端口可配。
7. **平台门槛是硬约束**：dae 要求内核 ≥ 5.17（`bpf_loop`），并要求 `CONFIG_DEBUG_INFO_BTF=y` 等一组配置（`dae:docs/zh/README.md:11-50`、`dae:docs/zh/troubleshooting.md:103-107`）。OpenWrt 官方内核默认不带 BTF、且会裁掉部分配置（`dae:docs/zh/README.md:23` + OpenWrt 论坛/immortalwrt wiki，见 4.2），这是 rock 在 OpenWrt 上最大的落地风险。
8. **控制面 API 直接对齐 `api-standardize` 契约**：该契约已经定义 discovery、auth setup/login/logout、config sources、runtime、datapath、connections、flows、DNS、SSE 等端点与错误码（`api-standardize:source/openapi.yaml:53-6094`、`:7418-7443`）。rock 实现其子集即可被 daed/doona 这类前端复用，同时满足「API 有鉴权与文档」。
9. **rock 不照抄 daed 的前端技术选择**：daed 现版本是 React + Radix/shadcn 的 pnpm monorepo（`daed:apps/web/package.json:1-50`），与团队「Vue3 + 原生 JS + 手写 CSS + 只用 --ds-*」的规范冲突。rock 前端自建，UI 与后端同仓、`go:embed` 进单二进制。
10. **许可必须清洁室**：dae / dae-wing 是 AGPL-3.0，daed 前端是 MIT，`api-standardize` 是契约文本。rock 只复刻**行为与语义**，不复制代码；若要借 `daeuniverse/outbound` 快速补协议，等于把 rock 变成 AGPL 衍生作品，需先确认 rock 的许可目标。

### 需要评审确认的决策点

| # | 决策 | 本方案默认 | 备选 |
|---|---|---|---|
| D1 | rock 的许可证 | 未定（按清洁室推进） | 若允许 AGPL，可直接复用 outbound 协议库 |
| D2 | fakeip 是否进 v1 | 进，但默认关闭、`scope=proxy` | 推迟到 P7 |
| D3 | OpenWrt 最低版本 | 24.10（内核 6.6，需 BTF） | 只支持 25.12 |
| D4 | 出站协议范围 | 内置 direct/block/socks5/http/ss + 外部进程 | v1 就接 outbound 库 |
| D5 | 控制面 API | 实现 api-standardize 子集 | 自定义 REST（放弃现成前端生态） |
| D6 | Web UI 是否随包 | Debian 带，OpenWrt 默认 `noui` | 全部带 UI |

---

## 1. 调研范围与取证方式

### 1.1 拉取的仓库与版本

用 `git clone --depth 1` 直连 GitHub（本环境可直连，无需镜像；镜像只作为备用）：

| 仓库 | 本地路径 | commit | 日期 | 作用 |
|---|---|---|---|---|
| daeuniverse/dae | `.research/dae` | `0d85246c7aec30ca02bf82fcae213587f162de5c` | 2026-11-21 | eBPF 数据面、DNS、配置、原生 API、文档正文 |
| daeuniverse/daed | `.research/daed` | `be4ef873c352a9ec930c877a3a821163f4b4ac0a` | 2026-09-24 | Web 面板（当前为前端 monorepo，后端以子模块指向 dae-wing） |
| daeuniverse/dae-wing | `.research/wing` | `b089b568649f03f909477adb6c7db25535a58782` | 2026-09-23 | 真正的控制面后端：GraphQL + SQLite + 内嵌 dae |
| daeuniverse/api-standardize | `.research/api-standardize` | `fa89b60b288021ef81e1a6bbc97ef0fc5fd7ad8f` | 2026-12-14 | HTTP 控制面契约（OpenAPI） |

`daeuniverse.org` 的文档正文与 dae 仓库 `docs/en`、`docs/zh` 同源；本次直接读仓库内 Markdown 并给行号，避免站点渲染差异，读者可用站点对照阅读。

### 1.2 关键取证点

- 数据面：`dae:control/kern/tproxy.c`（148 KB 单文件，含全部 tc/cgroup 程序与 map 定义）、`dae:control/kern/ebpf_sync_defs.h`（用户态/内核共享枚举）。
- 规则编译：`dae:control/routing_matcher_builder.go`、`dae:component/routing/*`、`dae:cmd/validate.go`。
- 热更新：`dae:control/routing_epoch.go`、`dae:control/routing_epoch_execution.go`、`dae:control/control_plane_dns.go`。
- DNS：`dae:control/dns*.go`、`dae:component/dns/*`、`dae:component/dnstransport/*`、`dae:component/daedns/*`。
- 平台门槛：`dae:docs/zh/README.md`、`dae:docs/zh/user-guide/kernel-parameters.md`、`dae:docs/zh/troubleshooting.md`。
- 控制面形态：`wing:cmd/run.go`、`wing:dae/run.go`、`wing:graphql/service/*/schema.go`、`wing:db/*.go`。

### 1.3 本机环境与不可验证项（先声明，不伪造）

本任务环境是 Debian 13 容器，内核 6.18.5，普通用户 uid=1000，**没有** `/sys/kernel/btf/vmlinux`，**没有** clang/llvm/bpftool，也没有 `CAP_BPF`/`CAP_NET_ADMIN`。因此以下项目本次**没有实测**，方案中标注为「待验证」：

- eBPF 程序的编译、verifier 通过、tc/TCX 挂载与真实转发（需要特权 + BTF + clang）。
- tc 分流对 pps/延迟/内存的实际影响。
- OpenWrt 上 opkg/apk 包名、依赖解析、procd 行为、fw4 flow offload 的实际影响。
- Debian 13 上 systemd-resolved 是否默认启用（安装器可选，rock 必须运行时探测而非假设）。

已验证的是：仓库结构、常量、文档语义、CLI/配置/API 形状、平台版本信息（见 4.1、4.2 的引用）。

### 1.4 许可与清洁室边界

- `dae` 与 `dae-wing`：AGPL-3.0-only（各自文件头、`LICENSE`）。
- `daed` 前端：MIT（`daed:README.md` 末尾许可段）。
- `api-standardize`：契约与文档，按其仓库许可使用；rock 只实现其描述的 HTTP 形状。

**规则**：rock 的实现人员可以读 dae 的文档与代码来理解语义，但不得逐行搬运 C/Go 代码、常量表、注释与测试。凡「复刻」均指行为等价，代码独立编写。若确需复用 `github.com/daeuniverse/outbound`（协议库），须由项目负责人先决定 rock 的许可证；本方案默认**不依赖**它。

---

## 2. dae 数据面拆解

### 2.1 总体路径

dae 把 eBPF 程序挂在 tc（流量控制）挂载点，在流量进入 TCP/IP 协议栈之前完成分流（`dae:docs/zh/how-it-works.md:3`）：

- 命中代理：改写以太头/记录回程信息，`bpf_redirect` 到 `dae0`，进入 dae 私有 netns，被 tproxy 监听器接住，交由用户态 relay。
- 命中直连：直接放行，由内核三层转发；不打 SNAT（`dae:docs/zh/how-it-works.md:67-69`）。
- 命中阻断：`TC_ACT_SHOT`。
- 53 端口 DNS：即使规则命中 `direct`，也要先交用户态 DNS 模块处理（`must` 例外），因为域名分流依赖 DNS（`dae:docs/zh/configuration/routing.md:10-15`）。

### 2.2 命名空间与设备模型

| 项 | 值 | 来源 |
|---|---|---|
| 私有 netns | `daens` | `dae:control/netns_utils.go:29` |
| 主机侧 veth | `dae0` | `:30` |
| ns 内 veth | `dae0peer` | `:31` |
| tproxy 端口 | 12345（默认） | `dae:config/config.go:20` |
| 劫持 mark | `0x8000000` | `dae:control/kern/tproxy.c:97` |
| 策略路由表 | 2023 | `dae:control/kern/tproxy.c:2970-2979` |
| 设备类型 | veth，内核 ≥ 6.7 且补丁齐全时可用 netkit | `dae:control/netns_utils.go:370`、`dae:control/netns_utils.go:113-128` |

工作方式（`dae:docs/zh/how-it-works.md:50-55`）：LAN ingress 上只改以太头（目的 MAC 改为 `dae0peer`），记录 `redirect_track`，把 `skb->cb[0]` 置为 `TPROXY_MARK`，然后 `bpf_redirect` 到 `dae0`；回程从 `dae0` ingress 恢复原 MAC 并以 `BPF_F_INGRESS` 送回原接口入口队列。`dae0peer` ingress 丢弃没有 `TPROXY_MARK` 的包，并设置 `skb->mark`，靠 `fwmark 0x8000000/0x8000000 table 2023` + `local default dev lo` 把包送到本地 socket，再用 `bpf_sk_assign` 关联到 tproxy 监听器。目的地址、端口、校验和全程不变。

> 关键设计含义：这套模型让「代理流量」绕开主机 netfilter 的 INPUT 链（`dae:docs/zh/troubleshooting.md:36`），因此不需要为主机防火墙加 tproxy 放行规则；但主机防火墙仍会看到 dae 自己的出站连接和回注 WAN 的应答包。

### 2.3 eBPF 程序类型与挂载点

`tproxy.c` 的 SEC 名称就是挂载矩阵（`dae:control/kern/tproxy.c:2910-4313`）：

| SEC | 触发点 | 作用 |
|---|---|---|
| `tc/lan_egress_l2` / `_l3` | LAN 接口 egress | 主机发往 LAN 的流量（本机作为 LAN 客户端） |
| `tc/lan_ingress_l2` / `_l3` | LAN 接口 ingress | LAN 客户端流量，主力分流点 |
| `tc/wan_ingress_l2` / `_l3` | WAN ingress | 回程/入站 |
| `tc/wan_lan_ingress_*` | 双角色接口 ingress | LAN/WAN 同口的合并入口 |
| `tc/wan_egress_l2` / `_l3` | WAN egress | 本机程序流量，主力分流点 |
| `tc/lan_wan_egress_*` | 双角色接口 egress | 合并出口 |
| `tc/dae0peer_ingress` | ns 内对端 ingress | 校验 mark、设置 fwmark、`bpf_sk_assign` |
| `tc/dae0_ingress` | 主机侧 dae0 ingress | 回程恢复 MAC 并以 ingress 方式送回原接口 |
| `cgroup/sock_create`、`cgroup/sock_release` | cgroup v2 | 进程名（`pname`）跟踪，走 `cookie_pid_map` |

补充事实：

- **TCX**：内核 ≥ 6.6 优先用 TCX 链接，否则回退 classic `cls_bpf` 过滤器（`dae:control/direct_stats.go:133-159`、`dae:common/consts/ebpf.go:94-95`）。TCX 的好处是位置稳定、桥成员口不需要 clsact qdisc。
- **cgroup 程序只用于取进程名**：`bpf_get_current_task`/cookie → `cookie_pid_map`（`dae:control/kern/tproxy.c:403-417`、`:4253-4299`）。文档解释了为什么比扫 procfs 快（`dae:docs/zh/how-it-works.md:17`）。
- **TCP offload（实现细节）**：`fast_sock` 是 `SOCKHASH`，配 `sk_skb` stream-verdict 程序在两颗用户态 socket 之间直接搬数据，避免二次拷贝（`dae:control/kern/tproxy.c:248-287`）。这是 dae 2026 版本的性能优化，不是语义必需品。
- **直连流量观测**：`direct_stats` 是独立只读 tc 程序，挂在与 tproxy 相邻的位置，不改 mark、不改判决（`dae:docs/zh/configuration/api.md:114-139`、`dae:control/kern/direct_stats.c`）。

### 2.4 连接跟踪与四元组匹配

核心 map（`dae:control/kern/tproxy.c`）：

| map | 类型 | key → value | 容量 | 用途 |
|---|---|---|---|---|
| `conn_state_map` | HASH, `BPF_F_NO_PREALLOC`，可按名 pin | `struct tuples_key`（sip/dip/sport/dport/l4proto）→ `struct conn_state` | 65536×4 | TCP/UDP 流状态 + 内嵌路由结果 |
| `redirect_track` | HASH, NO_PREALLOC | `{sip,dip}` → `{ifindex, smac, dmac, from_wan, last_seen_ns}` | 65536 | 回程改回原 MAC/接口 |
| `routing_handoff_map` | HASH | 五元组 → `{last_seen_ns, routing_result}` | 65536 | 首包把内核判决交给用户态，避免用户态重算 |
| `cookie_pid_map` | HASH | socket cookie → `{pid, pname, last_seen}` | 65536 | `pname(...)` 匹配 |
| `listen_socket_map` | SOCKMAP | 0=tcp4 1=udp 2=tcp6 → fd | 3 | `bpf_sk_assign` 目标 |
| `outbound_connectivity_map` | ARRAY | `outbound*6+domain*2+ipver` → bool | 1536 | 出站健康状态（内核侧快速失败） |
| `bpf_stats_map` | PERCPU_ARRAY | 统计键 → u64 | 13 | 溢出/降级可观测性 |

值得注意的细节：

- **key 是「五元组」而非四元组**：`tuples_key` 含 `l4proto`（`dae:control/kern/tproxy.c:196-207`），`struct tuples` 还带 `dscp`。文档讲「四元组匹配」是口语，实现上必须能区分 TCP/UDP，且 DSCP 参与规则匹配与缓存键。
- **路由结果内嵌进 conn_state**（`union routing_meta`，8 字节打包 outbound/mark/must/dscp/has_routing），避免每包二次查表（`:419-463`、`:519`）。
- **发布顺序**：先写 mac/pname/pid 等旁路字段，再 `barrier()` 后一次性写 `routing_meta.raw`，用 `has_routing` 做发布标志（`:444-463`）。弱内存序下接受一个「读到标志但旁路字段略旧」的窗口，注释写明了取舍。
- **状态老化在用户态**：`conn_state_janitor.go`、`datapath_janitor.go` 周期性清理，不靠 LRU 静默淘汰，避免活跃流被误删；溢出用 `bpf_stats_map` 计数并触发告警（`:556-596`）。

### 2.5 路由/分流决策执行点

`route()`（`dae:control/kern/tproxy.c:2005-2099`）是唯一的决策函数：

1. 从 `active_routing_epoch_map[0]` 取当前 slot，从 `routing_meta_map[slot]` 取该 slot 的规则条数。
2. `bpf_loop(active_rules_len, route_loop_cb, ...)` 顺序遍历 `routing_map[slot*MAX_MATCH_SET_LEN + i]`（`:1952-2003`）。
3. 每个 `match_set` 是「一个子条件」，字段为 `{value[16], not, type, outbound, must, mark}`（`:337-361`）。`type` 枚举见 `dae:control/kern/ebpf_sync_defs.h:14-29`（DomainSet/IpSet/SourceIpSet/Port/SourcePort/L4Proto/IpVersion/Mac/ProcessName/Dscp/Fallback/MustRules/Upstream/QType）。
4. 条件求值（`route_eval_match`，`:1769-1880`）：
   - IP/MAC → 查该 match_set 专属的 LPM trie（`lpm_array_map` 是 `ARRAY_OF_MAPS`，索引 `slot*MAX_MATCH_SET_LEN+index`，`:1695-1722`、`:306-320`）。
   - 域名 → 用目的 IP 查 `domain_routing_map`，取 32 位字，判断第 `index%32` 位（`:1734-1767`）。
   - 端口/协议/IP 版本/DSCP/进程名 → 直接比较。
5. 子规则用 `outbound=OUTBOUND_LOGICAL_OR(0xFE)` 串起来；`not` 在子规则结束时取反；`route_finalize_match` 在规则尾判定是否命中并返回 `(outbound | mark<<8 | must<<40)`（`:1882-1949`）。
6. **DNS 特判**：若 `dport==53 && (tcp|udp)`，`route_state` 置 `DNS_QUERY`；命中规则的 `must=false` 时返回 `OUTBOUND_CONTROL_PLANE_ROUTING(0xFD)`，即「先交用户态 DNS，再由用户态决定出站」（`:1916-1936`、`:2042-2047`）。
7. 无命中返回 `-EPERM`（`fallback` 由编译期补成最后一条 `MatchType_Fallback`）。

`tproxy_lan_ingress` 的分支（`:2966-3310`）是理解行为的关键：

- 已建立 TCP 非 SYN：只查 `conn_state`；无状态则原样放行（重启后旧流的兼容行为），有状态则按缓存 outbound 走 direct/block/redirect（`:2981-3031`）。
- 新连接：先 `mark_tcp_seen`/`mark_udp_seen` 建状态，再 `route()`；`OUTBOUND_DIRECT` 设 `skb->mark` 后 `TC_ACT_OK`；`OUTBOUND_BLOCK` 返回 `TC_ACT_SHOT`；其余 `redirect_lan_packet_to_control_plane`（`:3033-3100`）。
- UDP 在路由前还会做一次 `bpf_sk_lookup_udp`，判断目的地址是否本机精确绑定的服务（NAT 回环），是则放行（`:3103-3146`）。

### 2.6 DNS 拦截、域名回填与 fakeip

**拦截方式**：dae 不单独监听 53。53 端口包被 `route()` 判定为 `DNS_QUERY`，若规则不是 `must`，就返回 `OUTBOUND_CONTROL_PLANE_ROUTING`，被重定向到 `dae0` → tproxy → 用户态；用户态 UDP/TCP ingress 看到 53 端口就交给 `DnsController`（`dae:control/udp_ingress_task.go:196-246`）。`dns.bind` 可额外显式监听一个本地地址（`dae:config/config.go:148`、`dae:control/dns_listener.go:70-98`），但默认路径是透明拦截。

**域名回填**：DNS 应答进缓存时，`routingMatcher.domainMatcher.MatchDomainBitmap(fqdn)` 把域名匹配成与规则等宽的位图，写进 `DnsCache.DomainBitmap`（`dae:control/control_plane.go:1337-1347`）；再由 `BatchUpdateDomainRouting` 按应答里的每个 IP 写入 `domain_routing_map`，key 是 `{slot, addr}`（`dae:control/control_plane_dns.go:117-160`、`dae:control/kern/tproxy.c:379-395`）。因此内核匹配 `domain(...)` 时**只用目的 IP 查位图**，不知道域名本身。

这条链路有几个必须理解的限制（都写在文档里）：

- DNS 不经过 dae，域名分流就失效（`dae:docs/zh/how-it-works.md:28`）。
- 同一 IP 多域名会误判（共享 CDN）（`:21`）。
- 分片 UDP DNS 只处理首片（`dae:docs/zh/configuration/dns.md:5`）。
- 位图 map 满时，新域名退化为用户态路由，直到缓存过期（`dae:control/control_plane.go:1284-1301`）。

**dae 没有 fakeip**：全仓库 grep `fakeip` 零命中；文档明确把 fakeip 当作对照方案并指出缺陷（`dae:docs/zh/how-it-works.md:24`）。所以「dae 的 fakeip 机制」这个提法在事实上不成立，rock 需要自己设计（见 3.7.4）。

**DNS 路由**：`dns.routing.request` 按 `qname`/`qtype` 选上游，内置 `asis`/`reject`；`response` 按 `qname`/`qtype`/`upstream`/`ip` 决定接受还是换上游重查（`dae:docs/zh/configuration/dns.md:116-171`）。`asis` 的语义很细：沿用客户端的目的地址/端口，但总是用 UDP 查，且不重试 TCP（`:70`）。

**缓存**：`fixed_domain_ttl`、`optimistic_cache`（默认 true）、`optimistic_cache_ttl`（60s）、`optimistic_stale_reply_ttl`（30s）、`max_cache_size`（65536），以及截断响应按 RFC 7766 升级 TCP 重试（`dae:docs/zh/configuration/dns.md:68`、`:179`、`dae:config/config.go:143-155`）。

### 2.7 规则与 map 热更新

编译侧：规则经 optimizer（alias、geoip/geosite 展开、合并排序、参数去重）后 lower 成 `RulesBuilder`，再由 `RoutingMatcherBuilder` 产出 `bpfMatchSet` 序列、每个 IP 集合一个 LPM trie、以及域名匹配器（`dae:cmd/validate.go:79-146`、`dae:control/routing_matcher_builder.go:795-900`）。

写入侧（`buildRoutingKernspaceForSlot`）：

- 规则写 `routing_map[slot*MAX_MATCH_SET_LEN ...]`，条数写 `routing_meta_map[slot]`。
- 每个 LPM 集合写进 `lpm_array_map` 的一个子 map，索引做环形分配并重写规则里的 `index`（`dae:control/routing_matcher_builder.go:775-793`）。
- LPM 子 map 由所有 generation 共享，构建时加全局锁串行化，避免回滚覆盖别人刚写入的条目（`:817-821`）。

切换侧（`dae:control/routing_epoch.go`）：

- 两个 slot（`routingEpochSlotCount=2`），发布 = `ActiveRoutingEpochMap.Update(0, slot)`（`:356-379`）。
- 回滚 = 写回切换前的 slot（`:383-408`）。
- 发布后清旧 slot 的规则元数据与域名投影，失败重试 5 次、退避 25–200ms（`:18-31`、`:410-420`）。
- 用户态对 active slot 有 50ms 缓存，reload 窗口内可能读到旧值，靠 slot/generation 标记在下游过滤（`:24-30`）。

DNS 缓存也要跟着迁移：新代把旧代缓存克隆/流式投影到新 slot 的 `domain_routing_map`，位图可按策略哈希复用（`dae:control/control_plane_dns.go:117-188`、`dae:control/dns_controller_cache.go:239-267`）。

reload 的两种形态：

- **dae 自身**：同端口 reload 会保留存活的 `conn_state_map`（`dae:config/desc.go:79`），配合 epoch 切换，已建立连接不断。
- **dae-wing**：冷重启控制面，旧代 abort + close，新代重建，明确会丢流、数据面中断约一秒，只继承 DNS 缓存与 dialer 健康快照（`wing:dae/run.go:131-144`）。这是 daed 形态的已知取舍，不是 dae 的能力上限。

### 2.8 语义 / 实现细节分界

**必须复刻（否则不叫「类 dae」）**

| 语义 | 为什么 |
|---|---|
| 透明劫持不改目的地址/端口/校验和 | 否则应用层看到的目标变了，TLS/QUIC/游戏都会坏 |
| mark + 策略路由 + `bpf_sk_assign` 三件套 | 这是把包交给本地 tproxy socket 的标准路径 |
| 直连不过用户态、不 SNAT | dae 的核心性能主张（`how-it-works.md:61-69`） |
| DNS 参与域名分流（应答 → IP → 位图） | 没有它，`domain()` 规则只能靠嗅探 |
| `direct` 与 `must_direct` 的区别 | 前者仍劫持 DNS，后者完全放行，是防环的关键 |
| 规则自上而下、first-match、`!`/`&&`/多值 OR | 用户配置的语义基础 |
| reload 不断已建立连接 | 家庭网关的基本体验要求 |
| 控制面与数据面 netns 隔离 | 避免 tproxy 端口暴露在主机 INPUT 链 |
| realip 路径可独立工作 | 不依赖 fakeip 也能按域名分流 |

**可以另做（只要行为等价）**

| 细节 | rock 的选择 |
|---|---|
| netns/设备/端口/mark 的具体值 | 可配置，默认 `rockns`/`rock0`/`rock0peer`/12345/`0x8000000` |
| map 类型与容量 | 自定 ABI，容量随平台预设（见 3.5.2） |
| LPM 环形分配 | 改为 `(epoch,index)` 直接索引，去掉环形游标 |
| 双缓冲实现 | 保留 2 slot，但增加 ABI 版本与 CRC |
| TCP offload / netkit | 列为后续可选优化，不进 P0–P4 |
| 规则 optimizer 的内部算法 | 自写，输出等价即可 |
| 出站协议实现 | 内置少量 + 外部进程扩展（见 3.8） |
| DNS 上游传输 | 可用标准库/自写，不要求与 dae 同库 |
| 配置语法 | 保留 dae 风格函数语法，但加 `version`、强类型 section |
| API | 对齐 api-standardize 子集，不照抄 daed GraphQL |

**不建议照搬**

- dae 的 700+ 个测试文件与内部 `routing epoch execution owner` 机制：那是为多代并存与观测一致性付的复杂度，rock v1 用「单写者 + 短临界区」即可。
- daed 的 GraphQL + `select` 组运行时 pin：rock v1 用 REST + 简单组策略，避免过早引入图查询复杂度。
- dae-wing 的「冷重启 reload」：直接违反第 7 条语义。

---

## 3. rock 设计

### 3.1 目标与非目标

**目标**

1. 单二进制 `rock`，`rock run -c /etc/rock/rock.conf` 开箱可用；Debian 与 OpenWrt 都能装。
2. 透明分流：LAN 网关模式 + 本机 WAN 模式，TCP/UDP，IPv4/IPv6。
3. 域名分流可用：DNS 拦截 + realip 默认，fakeip 可选。
4. 规则热更新不中断已建立连接；配置错误不落盘、不切换。
5. 完整控制面：账户、鉴权、REST API（OpenAPI 文档）、Web 控制台、连接/日志/DNS 观测。
6. 可测：eBPF 可注入测试、无特权 CI 有明确降级路径、性能基准有口径。

**非目标（v1 明确不做）**

- 订阅管理与协议全家桶（v1 只内置 direct/block/SOCKS5/HTTP/SS，其余走外部进程）。
- 图形化规则调试器、流量排行、多用户租户。
- XDP 挂载（见 3.5.1 的理由）。
- 硬件 offload / 内核旁路（splice、netkit、TCP offload）——列为 P7 可选。

### 3.2 设计原则

1. **语义优先于实现**：先保证 2.8 的九条语义，再谈性能。
2. **单写者**：任何时刻只有一个 generation 能写规则 slot；发布是一次 map 写入。
3. **可回滚**：prepare → verify → commit → retire，任一步失败都不改变线上行为。
4. **可观测的降级**：所有「做不到」都要有计数器/日志/API 字段，不静默。
5. **平台差异收敛在 `internal/platform`**：Debian/OpenWrt 的探测、依赖、服务管理不污染核心。

### 3.3 进程模型与网络模型

**单进程、多子系统**：

```
rock (pid 1 in container / systemd or procd child)
├─ config watcher (SIGHUP / API / file mtime)
├─ ctrl.generation manager  ── 拥有 datapath、dns、outbound、api 的当前代
├─ datapath                 ── eBPF 对象、map、tc 挂载、janitor
├─ dns                      ── 监听、缓存、上游、fakeip
├─ outbound                 ── dialer 注册表、组、健康检查
├─ api                      ── HTTP/JSON + SSE + 静态 UI
└─ store                    ── SQLite（账户、设置、fakeip 持久化、审计）
```

**网络模型**（与 dae 同构，名字可配）：

```
host netns                          rockns
┌──────────────┐   veth pair   ┌────────────────────┐
│ eth0 (WAN)   │               │ rock0peer           │
│ br-lan (LAN) │──rock0────────│  tproxy :12345      │
│ tc hooks     │               │  policy route 2023  │
└──────────────┘               └────────────────────┘
```

- `rockns` 用 named netns（`/run/netns/rockns`），启动时清理残留挂载点并给出可操作错误（参考 `dae:docs/zh/troubleshooting.md:11-26` 的失败模式，rock 要显式检测 `MNT_LOCKED`）。
- tproxy 只监听 `rockns` 内，主机 INPUT 链看不到，避免「tproxy 端口被外部扫到」。
- 策略路由固定三条：`fwmark 0x8000000/0x8000000 table 2023`、`local default dev lo table 2023`、IPv6 同理；rock 启动时检查是否存在冲突规则并拒绝启动（比默默覆盖安全）。

**线程/协程边界**：eBPF map 读取与 janitor 独立 goroutine；DNS 每查询一个 goroutine（带并发上限）；控制面 reload 串行化（`sync.Mutex` + 状态机），API 读操作不阻塞 reload。

### 3.4 目录结构（cmd/ + internal/）

```
rock/
├─ cmd/
│  ├─ rock/main.go              # 唯一入口，signal 处理，子命令注册
│  ├─ run.go                    # run：加载配置 → 建代 → serve → 等信号
│  ├─ validate.go               # validate：语法/语义/规则编译/资源预算，全部 dry-run
│  ├─ doctor.go                 # doctor：内核版本、BTF、cap、tc、map 预算、端口占用
│  ├─ reload.go                 # reload [pid]：SIGHUP + 进度文件
│  ├─ suspend.go                # suspend/resume：摘钩子/恢复
│  ├─ status.go                 # status：读 /run/rock/status.json
│  ├─ trace.go                  # trace：单条五元组在用户态镜像里跑规则，输出每步
│  ├─ export.go                 # export：把配置规范化后输出（便于 diff/备份）
│  ├─ passwd.go                 # passwd：重置本地管理员（离线）
│  └─ version.go
├─ internal/
│  ├─ config/                   # 词法/语法/AST/schema/默认值/include/规范化/revision
│  │  ├─ parser/                # 手写递归下降，错误带行列
│  │  ├─ schema/                # section 定义、字段类型、必填/默认、版本迁移
│  │  └─ normalize/             # 排序、去重、别名展开、canonical hash
│  ├─ compiler/                 # 规则 IR → 内核匹配集/LPM 集/域名位图
│  │  ├─ ir/                    # Rule/Subrule/MatchSet，稳定 ID
│  │  ├─ lower/                 # 域名/端口/IP/进程名/DSCP/MAC 的编码
│  │  ├─ lpm/                   # CIDR → LPM key，集合去重与预算
│  │  └─ bitmap/                # 域名 → 位图（与规则顺序严格对应）
│  ├─ policy/                   # 用户态规则求值（与内核同一 IR），供 trace/API 使用
│  ├─ matcher/                  # 域名匹配器（suffix/keyword/regex/full）、geo 数据读取
│  ├─ datapath/
│  │  ├─ bpf/                   # C 源码 + vmlinux.h + bpf2go 生成物
│  │  ├─ loader/                # 对象加载、常量注入、map 复用/pin、verifier 日志
│  │  ├─ attach/                # TCX/cls_bpf、桥成员展开、netlink 监听
│  │  ├─ maps/                  # map ABI、批量更新、容量预算、健康检查
│  │  ├─ conntrack/             # janitor、溢出处理、状态快照
│  │  └─ stats/                 # 计数器、per-CPU 汇总、事件 ringbuf 消费
│  ├─ netns/                    # rockns 生命周期、veth/netkit、sysctl、策略路由
│  ├─ dns/
│  │  ├─ listener/              # UDP/TCP 监听、EDNS、截断
│  │  ├─ cache/                 # LRU+TTL、乐观缓存、负缓存、singleflight
│  │  ├─ upstream/              # udp/tcp/dot/doh/doq，健康与回退
│  │  ├─ routing/               # request/response 规则求值
│  │  └─ fakeip/                # 分配器、持久化、回收
│  ├─ outbound/                 # Dialer 接口、direct/block、socks5/http/ss、external
│  ├─ group/                    # 组、选择策略、健康检查、连接复用
│  ├─ ctrl/                     # generation 状态机、reload 事务、epoch 发布/回滚
│  ├─ api/                      # 路由、中间件、鉴权、错误码、OpenAPI、SSE
│  ├─ store/                    # SQLite schema、迁移、账户/设置/审计
│  ├─ observe/                  # 结构化日志、指标、事件总线
│  ├─ platform/                 # 发行版探测、systemd/procd、fw4/nft 检查
│  └─ testutil/                 # netns/veth 夹具、包注入、golden、map dump
├─ pkg/
│  ├─ ebpfabi/                  # 由 C 头生成的 Go 常量（唯一真相源）
│  └─ log/                      # 轻量日志封装
├─ web/                         # Vue3 + 原生 JS + 手写 CSS，构建产物 embed
│  ├─ src/{pages,components,styles,api}/
│  └─ dist/
├─ packaging/
│  ├─ debian/                   # control/postinst/prerm、unit、sysctl.d
│  └─ openwrt/                  # Makefile、files/rock.init、fw4 说明
├─ docs/                        # 用户文档 + openapi.yaml
├─ test/
│  ├─ integration/              # netns 集成测试（build tag: integration）
│  └─ benchmark/                # pps/延迟/内存脚本与基线
├─ Makefile
└─ go.mod
```

约束：

- `cmd/` 只做参数解析与装配，不写业务逻辑；每个子命令 ≤ 150 行。
- `internal/` 之间依赖单向：`config → compiler → datapath`，`dns → outbound`，`ctrl` 依赖全部但反向禁止。
- C 与 Go 共享的常量（match type、outbound id、map 名）只允许从 `pkg/ebpfabi` 生成，CI 校验双向一致（dae 用 `common/consts/ebpf_sync_spec.json` + 生成器做同样的事，`dae:control/kern/ebpf_sync_defs.h:1`）。

### 3.5 数据面设计

#### 3.5.1 eBPF 程序类型与挂载点

**只选 tc，不用 XDP**。理由：

- XDP 在驱动收包点，拿不到「本机发出的包」，而 rock 必须覆盖 WAN 本机流量（dae 同样只做 tc，`dae:docs/zh/how-it-works.md:3`）。
- XDP 不能直接做 `bpf_sk_assign`，也拿不到完整的 skb 元数据（mark、cgroup cookie）。
- tc 的 egress 能覆盖本机 socket 发出的包，ingress 能覆盖转发与本地投递前的包。

**程序清单**（`internal/datapath/bpf/`）：

| 程序 | 类型 | 挂载 | 职责 |
|---|---|---|---|
| `rock_lan_ingress` | tc ingress | LAN 接口（含桥成员） | 主力：解析 → 查状态/路由 → direct/block/redirect |
| `rock_wan_egress` | tc egress | WAN 接口 | 本机流量主力 |
| `rock_wan_ingress` | tc ingress | WAN 接口 | 回程状态刷新、入站直连观测 |
| `rock_lan_egress` | tc egress | LAN 接口 | 本机访问 LAN 目标 |
| `rock_dual_ingress` / `rock_dual_egress` | tc | 双角色接口 | 一次解析、两角色执行 |
| `rock0peer_ingress` | tc ingress | `rock0peer` | 校验 `cb[0]==TPROXY_MARK`、设 fwmark、`bpf_sk_assign` |
| `rock0_ingress` | tc ingress | `rock0` | 回程恢复 MAC，`bpf_redirect(..., BPF_F_INGRESS)` |
| `rock_sock_create` / `rock_sock_release` | cgroup/sock | cgroup v2 | 进程名跟踪 |
| `rock_direct_stats` | tc ingress/egress | 可选 | 只读观测，不改判决 |

**挂载策略**：

- 内核 ≥ 6.6：TCX（`bpf_link`），升级/替换是原子的，进程退出自动摘除（dae 的 `tc_hook_set.go` 同样以 TCX 优先，`dae:control/tc_hook_set.go:100-151`）。
- 5.17–6.5：classic `cls_bpf` + `clsact` qdisc，需要处理已有 filter 优先级；rock 启动时把自身 filter 放在固定优先级并检测冲突。
- 桥：优先挂桥 master；对 `direct_stats` 这类需要按成员口统计的，通过 netlink 监听成员增删并逐个挂（dae 的 `api.direct_stats` 明确这么做，`dae:docs/zh/configuration/api.md:118-120`）。
- 每个挂载点写入 `hook_meta_map`（ifindex → 角色位图、方向、generation），程序入口用 ifindex 取角色，避免为每种组合编译一份（这是 rock 相对 dae 的简化；dae 用不同 SEC 入口避免查表，`dae:control/kern/tproxy.c:2910-2920`）。

#### 3.5.2 map 清单（rock ABI v1）

所有 key/value 都是显式定长、显式对齐；`pkg/ebpfabi` 生成 Go 侧镜像并在 CI 里做大小/偏移断言。

| map | 类型 | key | value | 默认容量 | 写入者 |
|---|---|---|---|---|---|
| `rock_params` | ARRAY(1) / .rodata | — | `{tproxy_port, rock0_ifindex, generation, so_mark, flags}` | 1 | 加载时 |
| `rock_ifindex` | ARRAY(1) | u32 | u32 | 1 | 用户态（设备重建时热修） |
| `rock_hook_meta` | HASH | ifindex | `{role_bits, generation}` | 256 | 用户态 |
| `rock_listen_sock` | SOCKMAP | 0/1/2 | fd | 3 | 用户态 |
| `rock_conn_state` | HASH(NO_PREALLOC) | 五元组 | `{state, last_seen, meta, mac[6], pname[16], pid, gen}` | 见预算 | 内核 |
| `rock_redirect_track` | HASH(NO_PREALLOC) | `{sip,dip}` | `{ifindex, smac[6], dmac[6], from_wan, last_seen}` | 64k | 内核 |
| `rock_handoff` | HASH | 五元组 | `{last_seen, result}` | 64k | 内核（首包） |
| `rock_cookie_pid` | HASH | cookie | `{pid, pname[16], last_seen}` | 64k | cgroup 程序 |
| `rock_rules` | ARRAY(2×N) | slot*N+i | `struct rock_match_set`(32B) | 2×1024 | 用户态 |
| `rock_rules_meta` | ARRAY(2) | slot | u32 count | 2 | 用户态 |
| `rock_active_slot` | ARRAY(1) | 0 | u32 slot | 1 | 用户态（发布点） |
| `rock_lpm` | ARRAY_OF_MAPS | `slot*MAX_FACTS + fact` | LPM_TRIE | 2×1024 | 用户态 |
| `rock_domain_bitmap` | HASH(NO_PREALLOC) | `{slot, addr}` | `u8[128]` | 可配 | 用户态 |
| `rock_stats` | PERCPU_ARRAY | enum | u64 | 16 | 内核 |
| `rock_events` | RINGBUF | — | 事件 | 256 KB | 内核 |
| `rock_outbound_state` | ARRAY | `outbound*6+domain*2+ipver` | `{alive, since}` | 1536 | 用户态 |
| `rock_scratch_*` | PERCPU_ARRAY | 0 | 解析/路由上下文（480B/CPU） | 1/CPU | 内核 |

`struct rock_match_set`（32 字节）：

```
u8  value[16];   // 端口范围 / l4proto 位 / ipversion 位 / pname / dscp / fact id
u8  not;
u8  type;        // 与 pkg/ebpfabi 的 enum 严格一致
u8  outbound;    // 0=direct 1=block 0xFC=must_rules 0xFD=control_plane 0xFE=or
u8  must;
u32 mark;
u32 reserved;    // 对齐 + 未来扩展
```

#### fact 去重与 per-packet 缓存

`dip()`/`sip()` 的 LPM 集合与 `domain()` 的 pattern 集合在编译期 intern（`internal/compiler` 的 `interner`）：内容相同的集合只保留一份，`Artifact.LPM`/`Artifact.Domains` 的下标就是 **fact id**，写进 `MatchSet.Value[0:4]`。`pkg/ebpfabi` 里对应 `FactID`、`MaxFacts=1024`、`FactAt`/`PutFactID`/`LPMFactKey`。

- 语义等价：同一 fact 的规则必然同真同假，位图位与 fact id 相同；`rock compile` 会打印 `facts: N LPM, M domain`。
- 内核侧：`route_ctx` 增加 `lpm_hit`/`lpm_miss` 各 32 个 u32（每位一个 fact）与 `domain_ready` + 128B 位图。`evaluate()` 先查缓存，命中/未命中都记位，所以同一 fact 每包最多一次 `rock_lpm` 查找；域名位图每包最多一次哈希查找。
- 槽位隔离保留：`rock_lpm` 的 key 仍是 `slot*MAX_FACTS + fact`，热更新只写非活动 slot，不打扰活动代的子 map。
- 代价：per-CPU scratch 从 88B 涨到 480B（48 核约 23KB，可忽略）；收益是规则数越多、集合复用越多，省下的内核 map 查找越多。用户态 `policy.Evaluate` 用同样的缓存，`BenchmarkEvaluateSharedLPM` 显示 200 条共用 LPM 的规则从 ~9.2µs/包降到 ~1.8µs/包（约 5 倍）。内核侧真实 pps 收益本机无法测（无特权），未计入。


容量预算（这是 OpenWrt 能否跑起来的关键，必须可配）：

| 平台档 | conn_state | redirect_track | domain_bitmap | 位图宽度 | 估算内核内存 |
|---|---|---|---|---|---|
| `server`（Debian x86_64） | 262144 | 65536 | 65536 | 1024 bit | ~35–50 MB |
| `router`（OpenWrt aarch64，256MB+ RAM） | 65536 | 16384 | 16384 | 512 bit | ~10–15 MB |
| `lite`（OpenWrt 128MB RAM） | 16384 | 4096 | 4096 | 256 bit | ~3–5 MB |

注：dae 默认 `MAX_CONN_STATE_NUM = 65536*4`、`MAX_DOMAIN_ROUTING_NUM=65536`、位图按 `MAX_MATCH_SET_LEN/32` 个 u32（1024 bit = 128B）（`dae:control/kern/tproxy.c:75-78`、`:379-395`）。rock 默认取 `router` 档，`rock doctor` 会打印预估内存并按可用 RAM 拒绝过大的配置。

#### 3.5.3 包处理流程（以 LAN ingress 为例）

```
tc ingress (LAN)
  ├─ 解析 L2/L3/L4（IPv4/IPv6 + 扩展头），失败 → PASS 并计数
  ├─ IP 分片且非首片 → PASS 并计数（与 dae 一致，dae:dns.md:5）
  ├─ 查 conn_state
  │   ├─ 已建立 TCP（非 SYN）→ 用缓存判决：direct/block/redirect
  │   └─ 新流 → 建状态、取 pname/dscp、调 route()
  ├─ route() 遍历 rock_rules[active_slot]
  │   ├─ direct → skb->mark = rule.mark；PASS
  │   ├─ block → SHOT；ringbuf 事件（限速）
  │   ├─ must_* → 跳过 DNS 劫持，按普通判决
  │   └─ 其他 → 准备重定向
  ├─ 重定向：改 dmac=rock0peer、写 redirect_track、cb[0]=TPROXY_MARK、写 handoff、bpf_redirect(rock0)
  └─ 回程：rock0 ingress → 查 redirect_track → 恢复 smac/dmac → bpf_redirect(原 ifindex, BPF_F_INGRESS)
```

`rock0peer_ingress`：

```
if (cb[0] != TPROXY_MARK) drop;
skb->mark = 0x8000000;
if (l4==TCP) bpf_sk_assign(tcp listener)   // 仅 SYN 需要；已建立由本地路由送达
else         bpf_sk_assign(udp listener)
```

#### 3.5.4 连接跟踪与 janitor

- `rock_conn_state` 的 key 是**方向无关的规范五元组**：LAN 侧 `(sip,dip,sport,dport,proto)`，WAN 回程用反向 key；`is_wan_ingress_direction` 标记方向，避免同一连接两条状态。
- 每条状态带 `generation` 与 `slot`，但**已建立流只读缓存判决（meta），不再回查规则表**；因此 reload 清理旧 slot 不会影响长连接。
- janitor 每 10s 扫一次：TCP 用 `last_seen` + 状态机（ESTABLISHED/FIN），UDP 用固定 idle（默认 120s，DNS 10s）。删除时级联删除 `rock_redirect_track` 与 handoff。
- 溢出：`rock_stats` 计数 + 一次性告警 + API 暴露 `datapath.conn_state.utilization`；不允许 LRU 静默淘汰活跃流。
- 重启后旧流：默认「无状态放行」并计数（与 dae 的 stateless passthrough 一致，`dae:control/kern/tproxy.c:2992-3003`），避免重启即断网；严格模式可选「无状态则重建」。

#### 3.5.5 性能路径（后续）

P7 再评估：TCP splice / `sk_skb` offload、netkit（≥6.7）、`bpf_redirect_peer`（需 CVE-2025-37959 修复，dae 只在确认内核含修复时才用，`dae:control/kern/tproxy.c:2134-2141`）。v1 不引入，避免把可移植性赌在内核补丁上。

### 3.6 规则编译与热更新

#### 3.6.1 IR 与编译产物

```
Config(Routing) → NormalizedProgram
  Rule{ id, outbound, mark, must, subrules[] }
    Subrule{ negated, matches[] }
      Match{ kind, not, payload }
```

编译步骤（`internal/compiler`）：

1. **规范化**：域名小写、去尾点、IDNA；CIDR 合并；端口区间合并；`geoip/geosite` 展开为显式集合；别名解析。
2. **lower**：每个 `Match` → `rock_match_set`；同一 `Subrule` 的多个 match 用 `outbound=OR` 串联，最后一个写真实 outbound。
3. **集合分配**：每个 IP/MAC 集合分配一个 LPM 子 map 索引 `i`，规则里写 `i`；域名集合分配位图位 `i`。
4. **预算检查**：匹配集 ≤ `max_match_sets`（默认 1024）、单 LPM 前缀数 ≤ 2,000,000（dae 的 `MAX_LPM_SIZE`，`:75`）、位图宽度 × 域名条目 ≤ 预算；超限直接编译失败并指出第几条规则。
5. **产物**：`CompiledPolicy{ version, hash, rules[], lpmSets[][], domainBitmaps, slot }`，可序列化，便于 `rock validate --explain` 与 API 展示。

与 dae 的差异：不做 LPM 环形分配（dae 为了复用 map 做了 `(allocStartIdx+idx)%maxEntries` 的重写，`dae:control/routing_matcher_builder.go:775-793`）；rock 直接把 `slot*MAX_FACTS+fact` 作为索引，简单且无回绕 bug 面。

#### 3.6.1b 出站运行时换代（v0.1.x）

出站与组从「启动时一次性构建」改为**不可变 Runtime + 原子指针发布**（`internal/proxy/runtime.go`）：

- 一个 Runtime = 一份 `*compiler.Artifact` + `byID/byName` + 组（含探针健康、选中成员）。`Router` 只持 `atomic.Pointer[Runtime]`，`Resolve`/`Dialer`/`Group`/`AllDialers` 每次读当前代，不做锁。
- reload 顺序：`Prepare` 构建新代（失败则旧代继续服务）→ 写内核非活动 slot → `Publish` 单指针交换 → 重启健康检查 → 刷新 DNS 上游（`via` 立刻指向新代的 dialer）。
- 健康状态随代际：组名与成员列表（顺序、名字）不变时，按成员下标继承 `alive/known/last/history/ema/fails` 与 `select` 策略的选中成员；成员变了就重置。
- 旧代优雅退出：每次建立连接在所属代上 `acquire`，连接关闭 `release`；引用归零或宽限期（默认 30s）到期才 `Close` 旧代。v1 的 direct/socks5/ss2022 dialer 的 `Close` 都是空操作，因此「旧连接自然结束」是真实语义，rock 不会主动掐断已建立的 TCP/UDP 流。
- 已建立流仍读 `conn_state` 的缓存判决，跨代继续用旧 outbound id；只有新流会走新代。
- 已知窗口：内核 slot 已切换、Runtime 尚未发布之间（微秒级），若内核返回的 outbound id 在新代不存在，`Resolve` 直接报错（fail closed），不会把流量交给错误的 dialer。
- 未做（明确不假装完成）：不做旧代 TCP 流的主动迁移/重连，不做 `reload.old_flow_policy` 三档语义；UDP relay 的映射表不跨代共享。

#### 3.6.2 域名位图

- 位图宽度 = 匹配集上限（默认 1024 bit = 128B）；每条域名规则占一位。
- DNS 应答落缓存时，用域名匹配器算出位图，按应答中每个 A/AAAA 地址写 `rock_domain_bitmap[{slot, addr}]`。
- 一个 IP 对应多个域名时按位或；条目随 DNS 缓存过期删除（引用计数或 TTL 扫描）。
- 位图满/条目满：该域名退化为用户态路由，事件上报，不失败整个查询（与 dae 的降级策略一致，`dae:control/control_plane.go:1313-1326`）。

#### 3.6.3 epoch 发布协议

```
prepare(gen):
  slot = 1 - active_slot
  写 rock_rules[slot*N ...]、rock_rules_meta[slot]、rock_lpm[slot*N+i]
  投影 DNS 缓存到 rock_domain_bitmap[{slot, ...}]
  校验：回读条数与 CRC
commit(gen):
  rock_active_slot[0] = slot        // 单次 4 字节写，内核立即生效
  记录 previous_slot（用于回滚）
retire(gen-1):
  等宽限期（默认 30s）→ 清 previous_slot 的 rules/lpm/bitmap
rollback(gen):
  rock_active_slot[0] = previous_slot
```

规则：

- 发布前必须 `bpf_map_lookup` 回读校验，防止部分写入。
- 发布是**单写者**：`ctrl` 用互斥锁串行化所有 prepare/commit/rollback。
- 旧 slot 清理失败不影响线上，重试 + 告警（dae 用 5 次退避，`:18-31`）。
- 已建立流不依赖旧 slot：`conn_state` 里缓存了 outbound/mark/must，收发包直接用缓存判决，所以旧 slot 可以安全清理（dae 的 `conn_state.meta` 与 `routing_epoch_slot` 就是为此设计的，`dae:control/kern/tproxy.c:504-545`）。
- 旧流上的新 SYN（端口复用/重连）：按 `reload.old_flow_policy` 决定——`keep` 沿用缓存、`reroute` 用当前 slot 重建、`direct` 放行（默认 `reroute`）。
- 宽限期（默认 30s）只用于让 DNS 位图、handoff、redirect 状态自然过期，不作为长连接的依赖。

#### 3.6.4 预算与失败模式

| 预算 | 默认 | 超限行为 |
|---|---|---|
| 匹配集 | 1024 | 编译失败，`rock validate` 非零退出 |
| 单集合前缀 | 2,000,000 | 编译失败 |
| 域名条目 | 平台档 | 运行时降级 + 事件 |
| `conn_state` | 平台档 | 新流降级为 direct + 计数 |
| 编译时长 | 2s（软） | 告警；>10s 视为失败并保留旧代 |

### 3.7 DNS 分流

#### 3.7.1 三种部署形态

| 形态 | 谁监听 53 | rock 的角色 | 适用 |
|---|---|---|---|
| `transparent`（默认，网关） | dnsmasq/systemd-resolved | 拦截 53、学习域名、按 DNS 路由转发；本机解析器的上游查询用 `must_direct` 放行防环 | OpenWrt 主路由、Debian 网关 |
| `upstream`（推荐 OpenWrt） | dnsmasq 继续监听 53 | rock 监听 `127.0.0.1:5353`，dnsmasq 配 `server=127.0.0.1#5353`；rock 负责分流与 fakeip | 需要保留 dnsmasq 的 DHCP/本地域名 |
| `authoritative` | rock | rock 直接监听 53，接管全部查询 | 极简部署、容器 |

`transparent` 是 dae 的模型（`dae:docs/zh/configuration/external-dns.md:16-47`）；`upstream` 是 rock 为 OpenWrt 增加的形态，因为 dnsmasq 的 DHCP 主机名解析不能丢。

#### 3.7.2 拦截与学习

- 数据面把 dport=53 的 TCP/UDP 包标为 `DNS_QUERY`；非 `must` 规则返回 `OUTBOUND_CONTROL_PLANE`，重定向到用户态。
- 用户态识别 DNS 报文（UDP 单包；TCP 两字节长度前缀），交给 `dns.listener` 的虚拟连接处理，回包按原五元组写回。
- 学习：每个应答的 `(qname, A/AAAA)` 写入缓存与位图；同时记 `dns.log`（环形缓冲，API/SSE 可读）。
- 分片：只处理首片，其余放行并计数（与 dae 相同）；`rock doctor` 会提示「上游若发大包请启用 EDNS/TCP」。

#### 3.7.3 realip 流程（默认）

```
query(qname, qtype, client)
  ├─ 命中 request 规则 → upstream（asis/reject/命名上游）
  ├─ 缓存命中且未过期 → 直接回包（TTL 递减）
  ├─ 过期且 optimistic → 回 stale（TTL ≤ stale_reply_ttl）+ 后台刷新
  ├─ singleflight 合并同 qname/qtype
  ├─ 上游查询（UDP/TCP/DoT/DoH/DoQ），超时/失败按规则回退
  ├─ response 规则：accept / 换上游重查 / reject
  ├─ 写缓存（TTL 取 min(answer TTL, fixed_domain_ttl)）
  └─ 回填 domain_bitmap（按 A/AAAA 地址）
```

#### 3.7.4 fakeip（可选，默认关闭）

**动机**：客户端拿到的 IP 是 rock 分配的假地址，rock 在连接建立时用「假 IP → 域名」反查，从而在**没有 DNS 参与**（客户端用 DoH）时也能按域名分流。代价是 dae 文档指出的两点：不能按目的 IP 分流、假 IP 会污染客户端缓存（`dae:docs/zh/how-it-works.md:24`）。

**设计**：

```
dns {
  fakeip {
    enable: false
    cidr4: 198.18.0.0/15      # RFC 2544 保留段
    cidr6: fc00::/18
    ttl: 3600
    scope: proxy              # proxy | all
    persist: /var/lib/rock/fakeip.db
  }
}
```

- 分配：`qname → fakeip` 双向表，LRU + TTL；持久化到 SQLite，重启后复用（避免客户端缓存指向失效地址）。
- 触发条件：`scope=proxy` 时，DNS 阶段用「可用的选择器」（sip/mac/qname/qtype）预跑一遍路由规则；只有判决为代理才发 fakeip，直连仍发真实 IP。`scope=all` 才全部 fakeip。
- 连接建立：数据面看到目的地址落在 fakeip 段，直接重定向到用户态（不做 direct 判定）；用户态反查域名，按域名重新路由，再 dial。
- 直连 + fakeip：必须由用户态解析真实 IP 并 relay（失去内核直连快路径）；`scope=proxy` 就是为了避免这种退化。
- 回程：relay 的 socket 用真实目的地址，回包在用户态改写源地址为 fakeip；TCP 校验和由用户态重算。
- 明确不支持：ICMP 到 fakeip、非 TCP/UDP、分片、以及「客户端把 fakeip 传给别的设备」。
- 验收：fakeip 开启后，DoH 客户端仍能命中 `domain(suffix: ...)`；关闭后行为与 realip 完全一致。

#### 3.7.5 按规则组解析

需求：不同出站组用不同 DNS（国内组用阿里、海外组用 Google；或某个组强制走 DoH over proxy）。

```
dns {
  bootstrap: 'udp://223.5.5.5'      # 直连解析上游域名，必须 IP 字面量
  upstream {
    alidns: 'udp://223.5.5.5:53'
    googledns: 'tls://dns.google:853'
    proxy_doh {
      url: 'https://dns.google/dns-query'
      via: proxy                     # 出站或组名
    }
  }
  routing {
    request {
      qname(geosite:cn) -> alidns
      qname(suffix: example.com) -> googledns
      fallback: alidns
    }
    response {
      upstream(googledns) -> accept
      ip(geoip:private) && !qname(geosite:cn) -> googledns
      fallback: accept
    }
  }
}
```

`via` 是 rock 的扩展：DNS 查询经该出站/组的 dialer 发出（DoT/DoH over SOCKS5 / SS2022），用于污染环境。实现约束（`internal/config/dns_validate.go`、`internal/dns/upstream.go`）：

- 只有流式上游可代理：`tcp://`、`tls://`、`https://`。`udp://` 需要 SOCKS5 UDP ASSOCIATE，v1 不做，直接在校验期拒绝。
- `via` 必须指向已定义的 `outbound` 或 `group`；`direct`/`block`/`asis` 不是出站，报错。
- 上游主机是域名时必须配 `dns.bootstrap`，且 bootstrap 必须是 IP 字面量的 `udp://` 或 `tcp://`。bootstrap 查询永远直连（带 `so_mark` 绕开数据面），因此「解析代理上游的域名」不会反过来依赖 rock 自己的 DNS。
- 校验期检测自指：上游或 bootstrap 的地址等于 `dns.listen`（含 `0.0.0.0`/`::` 通配对环回上游的情况）就拒绝，避免 rock 查询自己。
- 走代理时上游域名由 bootstrap 解析成 IP 再交给出站，`tls` 的 SNI 仍是原域名。

简写形式也接受：`proxy_doh: 'https://dns.google/dns-query' via proxy`。

#### 3.7.6 缓存与 TTL

| 项 | 默认 | 说明 |
|---|---|---|
| `max_cache_size` | 65536（router 档 8192） | LRU 上限 |
| `optimistic_cache` | true | 过期后先回 stale，后台刷新（RFC 8767） |
| `optimistic_cache_ttl` | 60s | stale 最长可用时间 |
| `optimistic_stale_reply_ttl` | 30s | 回给客户端的 TTL 上限 |
| `fixed_domain_ttl` | 空 | 按域名覆盖 TTL；0 表示每次回源 |
| 负缓存 | 10s（可配） | NXDOMAIN/SERVFAIL，避免打爆上游 |
| 单飞 | 开 | 同 qname/qtype 合并 |
| 截断 | TC=1 → TCP 重试 | 与 dae 一致（`dae:docs/zh/configuration/dns.md:68`） |

TTL 必须**回写报文**：返回给客户端的每条 RR 的 TTL 减去已缓存秒数（dae 有专门的 `dns_wire_ttl.go` 处理，`dae:control/dns_wire_ttl.go`）。

#### 3.7.7 与 dnsmasq / systemd-resolved 共存

**OpenWrt + dnsmasq（推荐 `upstream` 形态）**

1. `/etc/config/dhcp`：`config dnsmasq` 增加 `option server '127.0.0.1#5353'`，或 `list server '127.0.0.1#5353'`；保留 dnsmasq 的 `domain`/`address` 本地记录。
2. rock 监听 `127.0.0.1:5353`，`dns.routing` 决定上游。
3. dnsmasq 自己的上游查询（到公网 DNS）仍会被 tc 拦截；rock 必须对 `pname(dnsmasq) && dport(53)` 生成 `must_direct` 自动规则，否则会形成 dnsmasq → rock → dnsmasq 的环（dae 对 AdGuardHome 的处理见 `dae:docs/zh/configuration/external-dns.md:20-23`）。
4. 客户端 DHCP 仍下发路由器地址，变更最小。

**Debian + systemd-resolved**

- 探测：`systemctl is-active systemd-resolved` + `readlink /etc/resolv.conf` 是否为 `../run/systemd/resolve/stub-resolv.conf`。
- 方案 A（推荐）：保留 resolved，配置 `DNS=127.0.0.1:5353`、`Domains=~.`、`DNSStubListener=no`，rock 监听 5353；resolved 继续提供 `resolvectl` 体验。
- 方案 B：停用 resolved stub，rock 监听 53，`/etc/resolv.conf` 指向 127.0.0.1。
- 方案 C（不推荐）：rock 不监听，只做透明拦截；适合已有 AdGuardHome/mosdns 的用户，但 fakeip 不可用。

**通用防环规则**（rock 启动时自动注入，放在规则最前，用户不可覆盖）：

```
pname(<本机解析器进程>) && l4proto(udp) && dport(53) -> must_direct
sip(<rock 自身>) && dport(53) -> must_direct
```

#### 3.7.8 错误与可观测性

- `SERVFAIL` 只在「所有上游都失败」时返回；单上游失败按 response 规则回退。
- 每个上游维护成功率/延迟/最后错误，API `GET /api/v1/dns/upstreams` 暴露。
- `GET /api/v1/dns/log` 返回环形缓冲（默认 4096 条），SSE 推送。
- 关键指标：QPS、缓存命中率、stale 命中率、上游 p50/p99、fakeip 分配数、位图满次数。

### 3.8 出站扩展点

**接口**（`internal/outbound`）：

```go
type Dialer interface {
    DialContext(ctx context.Context, network, addr string) (net.Conn, error)
    // 可选能力，用类型断言探测
}
type PacketDialer interface { DialPacket(ctx context.Context) (net.PacketConn, error) }
type Metadata struct { Name, Scheme, Address string; Tags []string }
type Factory func(ctx context.Context, cfg NodeConfig, base Dialer) (Dialer, Metadata, error)
```

- 注册表：`Register(scheme string, f Factory)`，`direct`/`block` 内置，`socks5`/`http`/`ss` 编译进主二进制；其他协议通过 `external` 工厂（启动子进程并提供 SOCKS5 端口，rock 当普通 SOCKS5 上游）扩展。
- 组策略：`select`（运行时切换，不写回配置）、`fixed`、`min`（最近延迟）、`min_moving_avg`（指数滑动平均）、`random`。健康检查：TCP connect + HTTP HEAD + UDP DNS 探测，结果写入 `rock_outbound_state` 与组状态（与 dae 的 8 个网络维度对齐：TCP4/6、UDP4/6、DNS UDP 与数据 UDP 分开，`dae:component/outbound/dialer/dialer.go:30-66`）。
- 连接复用：HTTP/2、QUIC 连接按节点缓存；reload 时按 generation 命名空间隔离，避免旧代 transport 泄漏（dae 用 `TransportCacheNamespace` 做同样的事，`dae:component/outbound/dialer/dialer.go:214-218`）。
- 扩展点的验收：新增一个协议只需新增一个 `Factory` + 一组单测，不改数据面、不改配置解析。

### 3.9 配置格式与热加载

#### 3.9.1 语法

保留 dae 的函数式规则语法（降低迁移成本），但增加显式版本与强类型 section：

```
version: 1

global {
  tproxy_port: 12345
  lan_interface: br-lan
  wan_interface: eth0
  dial_mode: domain          # ip | domain | domain+
  sniffing_timeout: 30ms
  log_level: info
  auto_config_kernel_parameter: true
}

dns {
  mode: realip               # realip | fakeip
  listen: 127.0.0.1:5353
  upstream {
    alidns: 'udp://223.5.5.5:53'
    googledns: 'tls://dns.google:853'
  }
  routing {
    request {
      qname(geosite:cn) -> alidns
      fallback: alidns
    }
    response {
      upstream(googledns) -> accept
      fallback: accept
    }
  }
  cache {
    optimistic: true
    max_size: 8192
  }
}

outbound {
  direct { }
  block { }
  hk: 'socks5://user:pass@10.0.0.2:1080'
}

group {
  proxy {
    members: [hk]
    policy: min_moving_avg
  }
  manual {
    members: [hk]
    policy: select
  }
}

routing {
  pname(dnsmasq) && l4proto(udp) && dport(53) -> must_direct
  dip(geoip:private) -> direct
  domain(geosite:cn) -> direct
  domain(suffix: example.com) && dport(443) -> proxy
  fallback: proxy
}

api {
  listen: 127.0.0.1:9527
  secret: '...'
  config_write: false
  ui: true
}
```

语法规则（与 dae 一致的部分）：

- `#` 行注释；单引号字符串；`key: value`；section 可重复 `include`。
- 规则行：`<条件> [&& <条件>] -> <outbound>[(mark: 0x..)]`；`!` 取反；函数内逗号分隔多值 = OR。
- 端口区间 `8000-9000`；CIDR；`geoip:`/`geosite:`/`ext:` 前缀。

rock 的增补：

- `version` 必填，`rock validate` 拒绝未知版本并给出迁移建议。
- `outbound` 取代 `node`，`group.members` 必须引用已定义出站（编译期校验，不等到连接时）。
- `include` 只允许入口目录内文件，禁止符号链接逃逸，循环检测。

#### 3.9.2 校验与规范化

`rock validate -c <file>` 必须复用运行时的同一条链路（dae 的 `cmd/validate.go:79-146` 就是这么做的，值得学）：

1. 解析 → AST（行列号）。
2. schema 校验（未知字段、类型、必填、枚举）。
3. 引用校验（组→出站、DNS 上游→组、规则→出站）。
4. 规则 lower + 编译 + 预算检查。
5. 输出：`ok` / 错误列表（文件:行:列 + 修复建议）/ `--explain` 打印编译产物摘要。

规范化后计算 `revision = sha256(canonical_json)`，用于：

- API `ETag`/`If-Match`；
- reload 幂等（revision 未变则跳过）；
- 审计日志（谁在何时改了哪份配置）。

#### 3.9.3 reload 状态机

```
Idle ──request──> Parsing ──ok──> Building ──ok──> Preparing ──ok──> Committing ──> Draining ──> Idle
  │                  │              │                │                  │
  └──fail────────────┴──fail────────┴────fail────────┴────fail──────────┴──> RolledBack
```

- **Parsing/Building**：新配置解析、编译、校验；任何错误 → 保留旧代，返回 422（API）或非零（CLI）。
- **Preparing**：写 inactive slot；回读校验；打开新监听 socket（DNS/API 端口若变化）。
- **Committing**：`rock_active_slot` 单写；DNS 缓存投影；发布事件。
- **Draining**：旧代继续服务已建立流，宽限期后关闭；期间新连接走新代。
- **RolledBack**：`rock_active_slot` 写回 previous；清理新 slot；记录原因。

reload 触发源：`SIGHUP`、`rock reload`、`POST /api/v1/operations/reload`、配置文件 mtime 变化（可关）。所有触发走同一个串行队列；并发触发返回 `409 state_conflict`（api-standardize 的错误码）。

#### 3.9.4 restart-required 清单

以下字段变更不热加载，必须重启（与 dae 的 `api` 字段处理一致，`dae:docs/zh/configuration/api.md:240-244`）：

- `api.listen`、`api.secret`、`api.ui`（监听器重建有竞态，直接拒绝）。
- `global.tproxy_port`（策略路由与监听端口绑定）。
- `global.lan_interface`/`wan_interface` 的**删除**（新增可热挂，删除需要摘钩子）。
- `dns.listen` 若从 53 改到非 53（涉及外部解析器配置）。

reload 检测到这些字段变化时：拒绝本次 reload 并保留旧代，日志与 API 明确提示「restart required」，不静默忽略。

### 3.10 Web 控制台与 API

#### 3.10.1 契约选择

- 实现 `api-standardize` 的 v1 子集：discovery、auth、runtime、datapath、config sources（只读 + 受控写）、connections、flows、rules、dns、events/logs、operations。
- 不实现 `nodes`/`providers`/`geodata`/`probes` 的写能力，`capabilities` 里如实返回 `false`（契约允许 `capability_not_supported`，`api-standardize:source/openapi.yaml:700-703`）。
- 这样 daed/doona 这类前端可以直接接 rock；rock 自己的 UI 用同一套 API，不再造第二套。

#### 3.10.2 鉴权与账户

- 首次启动：`GET /api` 返回 `auth.mode=password, setup_required=true`；`POST /api/v1/auth/setup` 仅接受 loopback/RFC1918/link-local 对端（契约同款限制，`:431`）。
- 密码：argon2id（内存 64MB、迭代 3、并行 4），存 SQLite；登录失败 5 次锁定 5 分钟（按用户名 + 源 IP）。
- 会话：HttpOnly + Secure（TLS 时）+ SameSite=Strict cookie；CSRF double-submit token；会话 12h 滑动过期。
- API token：`POST /api/v1/tokens` 创建，明文只显示一次，库存 sha256；scope 分 `read`/`write`/`admin`。
- 非 loopback 监听必须设 `secret` 或启用账号；否则拒绝启动（dae 的同款规则，`dae:docs/zh/configuration/api.md:146-168`）。
- TLS：rock 不做终止，文档要求反代终止；非 loopback 明文启动打 warning。

#### 3.10.3 资源与错误码

错误 envelope（对齐契约）：

```json
{"error":{"code":"validation_failed","message":"routing.dae:12: unknown outbound \"pxoy\"","details":{"file":"routing.dae","line":12}}}
```

| HTTP | code | 场景 |
|---|---|---|
| 400 | `invalid_argument` | 参数格式错 |
| 401 | `authentication_required` | 无/过期凭证 |
| 403 | `permission_denied` | 有凭证但无权限、config_write 关闭 |
| 404 | `resource_not_found` | 未知资源 |
| 409 | `state_conflict` | reload 进行中、重名、版本冲突 |
| 422 | `validation_failed` | 配置/规则校验失败 |
| 429 | `rate_limited` | 登录、trace、DNS 查询限流 |
| 500 | `internal` | 未分类错误 |

资源清单（v1）：

```
GET    /api                          discovery
POST   /api/v1/auth/setup|login|logout
GET    /api/v1/version
GET    /api/v1/capabilities
GET    /api/v1/runtime
GET    /api/v1/runtime/memory
GET    /api/v1/runtime/outbounds
GET    /api/v1/datapath
GET    /api/v1/config
GET    /api/v1/config/sources/{id}
PUT    /api/v1/config/sources/{id}     # If-Match，config_write=true
POST   /api/v1/config/validate
POST   /api/v1/operations/reload|suspend|resume
GET    /api/v1/operations/{id}
GET    /api/v1/rules
POST   /api/v1/routing/trace           # 只模拟，不发起连接
GET    /api/v1/connections
DELETE /api/v1/connections/{id}
GET    /api/v1/flows
GET    /api/v1/dns/cache
DELETE /api/v1/dns/cache
POST   /api/v1/dns/query
GET    /api/v1/dns/log
GET    /api/v1/events                  # SSE
GET    /api/v1/logs                    # SSE
GET    /api/v1/tokens
POST   /api/v1/tokens
DELETE /api/v1/tokens/{id}
```

OpenAPI 文档随二进制发布：`GET /api/openapi.yaml`，并在仓库 `docs/openapi.yaml` 有源码；CI 校验实现与文档的路径/错误码一致（可选：用契约测试）。

#### 3.10.4 前端约束与页面

团队规范：Vue3 + 原生 JS + 手写 CSS，只用 `--ds-*` 变量，不用第三方 UI 库，无渐变/玻璃/3D。

- 构建：Vite → `web/dist` → `go:embed`；`-tags noui` 生成无 UI 精简版（OpenWrt 小 flash 用）。
- 路由：hash 模式，避免反代 rewrite。
- 页面：
  1. 概览：运行状态、连接数、实时上下行（自绘 SVG 折线）、规则命中 Top、DNS QPS。
  2. 规则：列表 + 语法高亮（自写 tokenizer）+ 编译结果（匹配集数、LPM 数、位图宽度）+ 保存前 validate。
  3. DNS：上游健康、缓存命中、fakeip 使用量、日志流、单条查询测试。
  4. 连接：分页表、按出站/域名/来源过滤、强制关闭。
  5. 日志与事件：SSE 流、级别过滤、暂停滚动。
  6. 设置：账户、API token、reload/suspend、配置源编辑（受 `config_write` 控制）。
  7. 诊断：`rock doctor` 结果（内核、BTF、cap、map 预算、fw4 状态）。
- 可访问性：键盘可达、焦点可见、对比度 ≥ 4.5:1；不使用图标字体，内联 SVG。
- 测试：Vitest 单测组件与格式化函数；Playwright（或同等）做 3 条关键路径（登录、改规则并 validate、reload 后状态刷新）。

---

## 4. 平台

### 4.1 Debian 13（trixie）

- 内核：6.12 LTS 系列，clang 19 可用（`Debian 13 发布公告`、`DebianTrixie wiki`，见来源表）。满足 ≥5.17 与 TCX(≥6.6)，默认走 TCX 路径。
- 依赖：`libc6`、`ca-certificates`（DoH/DoT 需要）、`iproute2`（策略路由与诊断）；构建期需要 `clang`、`llvm`、`bpftool`、`libbpf-dev`（仅打包机）。
- BTF：官方内核带 `/sys/kernel/btf/vmlinux`；安装脚本启动前检查，缺失则 `rock doctor` 明确报错（不要尝试运行）。
- 服务：`rock.service`（Type=notify 或 simple + sd_notify）：

```ini
[Service]
ExecStart=/usr/bin/rock run -c /etc/rock/rock.conf
Restart=on-failure
RestartSec=3
LimitMEMLOCK=infinity
AmbientCapabilities=CAP_BPF CAP_NET_ADMIN CAP_SYS_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN CAP_SYS_ADMIN CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/rock /var/lib/rock /run/rock
RuntimeDirectory=rock
StateDirectory=rock
```

- sysctl：打包 `90-rock.conf`：`net.ipv4.ip_forward=1`、`net.ipv6.conf.all.forwarding=1`、LAN 口 `send_redirects=0`、`conf/all/send_redirects=0`、WAN 口 `accept_ra=2`（若原值为 1）。这些与 dae 的要求一致（`dae:docs/zh/user-guide/kernel-parameters.md:19-58`）。
- nftables/iptables 共存：rock 不在主机 netfilter 里加规则，tproxy 只在 `rockns` 内可见；因此不需要 `-m mark` 放行规则（dae 明确解释旧教程的规则是无效的，`dae:docs/zh/troubleshooting.md:47-65`）。但主机防火墙必须放行 established/related，否则回注 WAN 的应答会被丢。
- systemd-resolved：运行时探测（见 3.7.7），不假设默认值。
- 包形态：`.deb`（amd64/arm64），含二进制、unit、sysctl、示例配置、`/usr/share/rock/ui`（若 UI 未 embed）；`postinst` 创建用户 `rock`（或直接 root 运行，二选一，默认 root + capabilities）、`rock doctor` 失败不阻塞安装但打印修复指引。
- 升级：`rock migrate` 在 postinst 调用，配置 schema 版本升级带 `.bak`；失败回滚。

### 4.2 OpenWrt（24.10 / 25.12）

- 版本事实：24.10 是 kernel 6.6.x（6.6.119→6.6.141 的服务版本），处于安全维护、原计划 2026-09 EoL，官方建议迁移 25.12；25.12 是 kernel 6.12.x，且包管理器从 opkg 切到 apk（`OpenWrt 24.10.6/24.10.7 发布帖`、`OpenWrt 25.12.0 发布帖`，见 A.2）。两代都要出包：24.10 用 `.ipk`，25.12 用 `.apk`。
- 内核/BTF：OpenWrt 官方内核默认**不带** BTF，论坛与 immortalwrt wiki 都要求重编内核开 `CONFIG_DEBUG_INFO_BTF=y`（`OpenWrt 论坛：Enable eBPF CO-RE`、`immortalwrt wiki`）。dae 文档也点名 OpenWrt 会裁配置（`dae:docs/zh/README.md:23`）。这是 rock 在 OpenWrt 上的**第一风险**。
  - 对策 1（首选）：发布说明要求 24.10+/25.12 + 开启 BTF 的官方/社区内核；`rock doctor` 检测 `/sys/kernel/btf/vmlinux`，缺失则拒绝启动并给出重编指引。
  - 对策 2：提供「按目标内核预编译」的打包流水线，把 `vmlinux.h` 与对象随包分发，无 BTF 也能加载（代价是每内核一份，flash 占用上升）。这条作为 P6 的备选，不作为默认。
  - 对策 3：明确不支持 23.05（5.15 无 `bpf_loop`）。
- 依赖包（需在 24.10/25.12 上用 opkg/apk 实测确认包名）：
  - `kmod-sched-core`（clsact/ingress 基础）、`kmod-sched-bpf`（`cls_bpf`）、`tc`（或 `tc-bpf` 变体，provides tc + libbpf，`openwrt-24.10 iproute2 Makefile`）。
  - `kmod-veth`（若 veth 未内建）、`kmod-br-netfilter` 仅在需要桥过滤时。
  - `ca-bundle`（DoH/DoT）。
  - 不依赖 `kmod-nf-*`：数据面走 tc，不走 nft。
- fw4 共存：
  - `flow_offloading` / `flow_offloading_hw` 必须关闭。软件 flow offload 会让后续包绕过完整协议栈与部分 hook，rock 无法保证分流一致性；硬件 offload 更会直接绕过 tc。rock 启动时检测 `/etc/config/firewall` 并在 `doctor` 中报错/告警。
  - nft 规则不需要为 tproxy 放行（同 Debian 理由）；但 fw4 的 `input`/`forward` 默认策略要放行 rock 自身出站与回注应答（通常 established/related 已放行）。
  - 桥：LAN 通常是 `br-lan`；rock 挂桥 master，成员口变化由 netlink 监听处理。
- procd：`/etc/init.d/rock`：

```sh
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=19
STOP=89

start_service() {
  procd_open_instance
  procd_set_param command /usr/bin/rock run -c /etc/rock/rock.conf
  procd_set_param respawn 3600 5 5
  procd_set_param file /etc/rock/rock.conf
  procd_set_param limits core="0 0"
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}

reload_service() { procd_send_signal rock HUP; }
```

  - `procd_set_param file` 让配置变更触发 reload；`reload_service` 发 HUP，走 3.9.3 的状态机。
  - 不建议 `respawn` 无限快速拉起：配置坏时会在 `doctor`/validate 阶段失败，procd 只负责进程存活。
- flash/RAM 预算：
  - 二进制目标：`aarch64`/`mipsel` 去符号后 ≤ 12 MB（`noui`），带 UI ≤ 18 MB；eBPF 对象 ≤ 400 KB。
  - 16 MB flash 设备：只装 `rock-lite`（`noui`、map 用 `lite` 档、协议只留 direct/socks5/http）；不推荐在 8 MB flash 上安装。
  - RAM：`router` 档 map 预算 ~10–15 MB；128 MB 设备用 `lite` 档（3–5 MB）。`rock doctor` 读取 `MemAvailable` 并拒绝超预算配置。
  - Go 运行时：设置 `GOMEMLIMIT`（按 cgroup/系统内存的 60%），启动时 `prctl(PR_SET_THP_DISABLE)`（THP 会让 RSS 虚高，dae 也有同款开关，`dae:docs/zh/user-guide/run-as-daemon.md:61-75`）。
- 包形态：`rock_<ver>_<arch>.ipk`（24.10）与 `rock-<ver>-r<n>.<arch>.apk`（25.12），含 init 脚本、`/etc/config/rock`（UCI 薄封装，生成 rock.conf 或直接作为配置源）、`/etc/rock/rock.conf` 示例、`/usr/share/rock/` geo 数据（可选，按需下载）。
- LuCI：v1 不做 LuCI 应用；Web 控制台独立端口（默认 9527）。若后续要做，只做「状态 + 启停 + 跳转」，规则编辑仍在 rock UI。

### 4.3 差异矩阵

| 维度 | Debian 13 | OpenWrt 24.10 | OpenWrt 25.12 |
|---|---|---|---|
| 内核 | 6.12 | 6.6 | 6.12 |
| BTF | 默认有 | 默认无 | 默认无 |
| 包管理 | dpkg/apt | opkg | apk |
| 服务 | systemd | procd | procd |
| 防火墙 | nftables/iptables 用户自选 | fw4 (nftables) | fw4 |
| DNS | resolved 可选 | dnsmasq | dnsmasq |
| 默认 map 档 | server | router | router |
| UI | embed | `noui` 可选 | `noui` 可选 |
| TCX | 有 | 有 | 有 |

---

## 5. 测试策略

### 5.1 分层

| 层 | 范围 | 运行环境 | 门槛 |
|---|---|---|---|
| L1 单元 | parser/schema/compiler/bitmap/LPM/cache/API handler | 任意 | `go test ./internal/...`，覆盖率 ≥ 70%（核心包 ≥ 80%） |
| L2 用户态集成 | 规则求值镜像 vs 期望 trace；DNS 端到端（假上游） | 任意 | 100% golden 通过 |
| L3 eBPF 集成 | netns/veth + tc 挂载 + 真包 | 特权 CI | 用例全过，无 verifier 失败 |
| L4 系统 | Debian VM / OpenWrt 容器或真机 | 每晚 | 安装、启停、reload、DNS、卸载 |
| L5 性能 | pps/延迟/内存 | 固定机型 | 达到 5.4 的目标 |

### 5.2 netns/veth 上的 eBPF 集成测试

夹具（`internal/testutil/netns`）：

```
ns_client ── vethA │ vethB ── ns_router(rock) ── vethC │ vethD ── ns_server
```

用例矩阵：

1. LAN → WAN 直连：`direct` 规则，断言 server 收到原源 IP（无 SNAT），客户端 mark 正确。
2. LAN → WAN 代理：断言包被重定向到 tproxy、用户态 relay 建立连接、回程 MAC 恢复。
3. `block`：断言 `TC_ACT_SHOT`，客户端超时，事件计数 +1。
4. `must_direct` + DNS：断言 53 包不被劫持。
5. `direct` + DNS：断言 53 包被劫持到 DNS 模块。
6. `domain(suffix:)`：先注入 DNS 应答，断言位图命中、代理生效。
7. 规则热更新：连接建立后 reload，断言旧连接不断、新连接用新规则。
8. 回滚：注入一条坏规则，断言 active slot 不变、旧规则仍生效。
9. UDP：DNS 与普通 UDP 各一条，断言状态老化与回程。
10. IPv6：同 1/2/6 各一条。
11. 分片：非首片放行，计数 +1。
12. NAT 回环：目的地址为本机服务，断言放行。

断言手段：

- `bpftool map dump`（或 Go 直接读 map）：`rock_conn_state`、`rock_domain_bitmap`、`rock_stats`。
- 抓包：在 `vethD` 用 `AF_PACKET` 断言目的/源地址、mark（`SO_MARK` 不可见时用路由表验证）。
- 用户态：`/api/v1/connections` 与 `/api/v1/datapath` 的快照。

### 5.3 无特权 CI 的降级路径

| 能力 | 有 | 无 |
|---|---|---|
| `CAP_BPF`/`CAP_NET_ADMIN` | 跑 L3 全部 | 跳过 L3，跑 `-tags stub` 的假 map 后端 |
| BTF | 真实加载 | 跳过加载；用 `bpftool btf dump` 的 golden 校验结构体偏移 |
| netns | 真实 veth | 用 `netns` 模拟器（用户态包处理镜像）跑规则/DNS |
| clang | 编译 eBPF | 使用仓库内预生成 `.o` + 校验哈希；PR 修改 C 时要求 `make ebpf` 由特权 job 验证 |

- 所有跳过必须在测试输出里**逐项打印原因**，并汇总到 CI 的 `skipped.json`；禁止静默 skip。
- `stub` 后端只替换「map + 挂载」，规则编译、决策、DNS 逻辑必须走真实代码，保证无特权 CI 仍有意义。

### 5.4 性能基准口径

固定机型（x86_64 4 核，关闭 turbo，`isolcpus` 可选），每组跑 3 次取中位数：

| 指标 | 方法 | 目标（待实测校准） |
|---|---|---|
| 直连 pps | `pktgen`/`tcpreplay` 64B，单流/1k 流/10k 流 | ≥ 裸机基线的 80% |
| 代理 pps | iperf3 TCP 单流 + 多流 | ≥ 300 Mbps/核（用户态 relay） |
| 附加延迟 | `ping`/TCP RTT p50/p99，对比无 rock | p99 增加 ≤ 50 µs（直连）、≤ 200 µs（代理） |
| reload 丢包 | 持续 ping + TCP 长连接，reload 10 次 | 已建立 TCP 0 丢包；新连接中断 ≤ 50 ms |
| 内存 | `VmRSS` + `bpftool map show` 的 memlock | Debian ≤ 64 MB；OpenWrt ≤ 32 MB |
| 规则编译 | 5k 条规则 cold build | ≤ 300 ms；reload 总时长 ≤ 1.5 s |
| CPU | 1 Gbps 直连/代理的 `%sys` | 直连 ≤ 15%，代理 ≤ 60% |

报告要求：每次基准输出机器可读 JSON + Markdown 表，记录内核版本、CPU、map 档位、规则条数；不把「实验室最优值」写进 README。

### 5.5 测试数据

- 规则语料：合法/非法各 200 条（覆盖未知参数名、类型错、引用不存在、超大集合）。dae 的「未知参数名必须报错」是很好的负例来源（`dae:docs/zh/configuration/routing.md:220-228`）。
- DNS 语料：A/AAAA/CNAME/HTTPS、截断、EDNS、NXDOMAIN、SERVFAIL、超时、污染应答（私网 IP）。
- 包语料：IPv4/IPv6、TCP SYN/非 SYN、UDP、QUIC Initial、分片、VLAN、PPPoE（可选）。

---

## 6. 分阶段计划

### 6.1 阶段表

| 阶段 | 交付 | 关键工作 | 可测验收标准 |
|---|---|---|---|
| **P0 调研与骨架**（本阶段） | 本文档、`cmd/` 骨架、配置解析与 `rock validate`（不接数据面） | schema、AST、错误行列、canonical hash、CLI | `rock validate` 对 20 条合法/20 条非法配置给出正确结果；单测覆盖 parser/schema；`rock doctor` 能报告内核/BTF/cap |
| **P1 直连数据面** | tc 挂载、conntrack、direct/block、规则编译 v1（无域名） | eBPF 加载、TCX/cls_bpf、map ABI、janitor、`ip`/`dip`/`sport`/`dport`/`l4proto` 规则 | netns 用例 1/3/9/10/11/12 全过；直连无 SNAT；`block` 生效；无 verifier 失败；`rock doctor` 通过 |
| **P2 代理数据面** | tproxy 重定向、用户态 TCP/UDP relay、SOCKS5/HTTP 出站 | rockns/veth、策略路由、`bpf_sk_assign`、relay、组策略 `fixed/select` | netns 用例 2 全过；`curl` 经 SOCKS5 出站成功；UDP DNS 经 relay 成功；连接可被 API 列出；断流 0 |
| **P3 DNS 分流** | DNS 拦截、缓存、request/response 路由、realip、上游 udp/tcp/dot/doh | 53 拦截、TTL 回写、乐观缓存、singleflight、防环规则、解析器共存 | netns 用例 4/5/6 全过；`dig` 命中正确上游；缓存命中率 ≥ 60%（重复查询）；dnsmasq/resolved 两种形态手工验收 |
| **P4 规则完整与热更新** | 域名位图、LPM、epoch 双缓冲、reload/rollback、`rock trace` | 编译预算、回读校验、旧流策略、API operations | netns 用例 7/8 全过；reload 10 次长连接 0 丢包；坏规则 reload 后线上不变；`trace` 输出与内核判决一致（抽 50 条） |
| **P5 控制面与 UI** | 账户、会话、API token、REST 全量、SSE、Web 控制台 | api-standardize 子集、错误码、OpenAPI、Vue3 页面、`go:embed` | 契约测试通过；未登录访问全部 401；写接口 403/409/422 正确；UI 关键路径 E2E 3 条；`noui` 构建可运行 |
| **P6 平台打包** | `.deb`、`.ipk`、`.apk`、systemd/procd、sysctl、doctor 平台检查 | 交叉编译、依赖、安装/卸载、fw4 检测、map 档位 | Debian 13 全新 VM：装→启→转发→reload→卸 全过；OpenWrt 24.10/25.12（含 BTF 内核）同流程；无 BTF 时给出明确错误而非崩溃 |
| **P7 性能与加固**（可选） | 基准报告、netkit/TCP offload 评估、fuzz | 性能调优、故障注入、长时间稳定性 | 达到 5.4 目标或给出差距分析；72h 稳定运行无泄漏；fuzz 无 panic |

### 6.2 依赖关系

```
P0 ──> P1 ──> P2 ──> P3 ──> P4 ──> P5 ──> P6 ──> P7
        └──────────────┴──────────────┘
          （P3 可与 P2 并行；P5 的 API 骨架可在 P2 后并行）
```

### 6.3 里程碑判定

- **M1（P1 结束）**：能在 netns 里当一台「会直连转发和阻断」的透明网关。
- **M2（P3 结束）**：域名分流可用，DNS 不环，dnsmasq 共存可演示。
- **M3（P5 结束）**：单二进制 + Web 控制台可交付内测。
- **M4（P6 结束）**：Debian 与 OpenWrt 安装包可发布。

---

## 7. 风险登记册

| # | 风险 | 影响 | 概率 | 缓解 |
|---|---|---|---|---|
| R1 | OpenWrt 官方内核无 BTF | 无法加载 eBPF，功能不可用 | 高 | 发布说明 + `doctor` 硬检查；提供开 BTF 的内核指引；P6 评估预编译对象 |
| R2 | verifier 拒绝复杂程序（指令数/栈/循环） | 无法启动 | 中 | 小函数 + `noinline` + per-CPU scratch + `bpf_loop`；CI 每次加载校验 |
| R3 | 规则规模超预算 | 编译失败或内存爆 | 中 | 编译期预算 + `validate --explain` + 平台档位 |
| R4 | fakeip 语义冲突（不能按 IP 分流、缓存污染） | 用户误用后分流错 | 中 | 默认关闭；`scope=proxy`；文档写死限制；API 显式标注 |
| R5 | DNS 环（本机解析器 ↔ rock） | 断网 | 中 | 自动 `must_direct` 防环规则 + 启动自检（发一条查询看是否回到自己） |
| R6 | reload 竞态导致丢流或旧规则残留 | 体验/正确性 | 中 | 单写者、回读校验、epoch 发布、宽限期、回滚 |
| R7 | OpenWrt fw4 flow offload 绕过 hook | 分流不一致 | 中 | 启动检测并拒绝/告警；文档要求关闭 |
| R8 | 16MB flash 装不下 | 无法安装 | 中 | `noui` + `lite` 档 + 明确设备清单；不承诺 8MB |
| R9 | Go 内存/THP 在路由器上膨胀 | OOM | 中 | `GOMEMLIMIT`、`PR_SET_THP_DISABLE`、map 档位、RSS 基准 |
| R10 | AGPL 污染 | 许可风险 | 低 | 清洁室；不复制代码；协议库依赖需先决策 |
| R11 | 25.12 切到 apk，打包脚本分叉 | 发布成本 | 高 | 两套 packaging 共用同一构建产物；CI 双跑 |
| R12 | 无特权 CI 覆盖不足，回归漏到真机 | 质量 | 中 | stub 后端 + golden + 每晚特权 job；跳过项显式上报 |

---

## 附录 A：来源索引

### A.1 仓库与文档

| 编号 | 来源 | 用途 |
|---|---|---|
| S1 | `dae:docs/zh/how-it-works.md:3,17,21-28,30-44,50-59,61-69` | tc 分流、进程名、DNS 依赖、嗅探、重定向、直连 |
| S2 | `dae:docs/zh/configuration/routing.md:10-15,198-218,220-228` | direct/must_direct、sniff-punt、参数名严格化 |
| S3 | `dae:docs/zh/configuration/dns.md:3-5,68-70,116-171,177-187` | DNS 拦截、截断、asis、路由与缓存 |
| S4 | `dae:docs/zh/configuration/external-dns.md:16-47` | 外部解析器共存与防环 |
| S5 | `dae:docs/zh/configuration/api.md:11-36,114-139,146-168,240-244` | 原生 API 配置、直连统计、鉴权、reload |
| S6 | `dae:docs/zh/development/api.md:9-60` | 端点清单 |
| S7 | `dae:docs/zh/README.md:11-50` | 内核版本与配置项要求 |
| S8 | `dae:docs/zh/troubleshooting.md:11-26,36,47-65,103-107` | netns 残留、防火墙、5.17 硬要求 |
| S9 | `dae:docs/zh/user-guide/kernel-parameters.md:19-58` | sysctl 要求 |
| S10 | `dae:docs/zh/user-guide/run-as-daemon.md:61-75` | THP/GOMEMLIMIT |
| S11 | `dae:control/kern/tproxy.c:66-78,97,111-124,148-154,196-207,248-295,306-320,337-361,379-395,403-417,419-463,504-554,1695-1767,1769-1949,1952-2099,2101-2118,2134-2141,2910-2920,2966-3031,3103-3146,3971,4131,4305-4313` | 数据面实现 |
| S12 | `dae:control/kern/ebpf_sync_defs.h:1-41` | outbound/match type 枚举 |
| S13 | `dae:control/routing_matcher_builder.go:775-900` | 规则编译与 LPM |
| S14 | `dae:control/routing_epoch.go:18-31,239,356-420` | epoch 发布/回滚/清理 |
| S15 | `dae:control/control_plane.go:1284-1353` | 位图投影与降级 |
| S16 | `dae:control/control_plane_dns.go:117-188` | DNS 缓存迁移 |
| S17 | `dae:control/netns_utils.go:28-33,113-128,370` | netns/设备/netkit |
| S18 | `dae:config/config.go:19-170` | 配置结构 |
| S19 | `dae:config/desc.go:52-111` | 字段语义与组策略 |
| S20 | `dae:cmd/validate.go:79-146` | 校验复用运行时链路 |
| S21 | `dae:component/outbound/dialer/dialer.go:30-66,214-218` | 健康维度、transport 命名空间 |
| S22 | `wing:dae/run.go:76-150` | 冷重启 reload |
| S23 | `wing:cmd/run.go:101-127,214-247` | 内嵌 dae、GraphQL、JWT |
| S24 | `daed:apps/web/package.json:1-50` | 前端技术栈 |
| S25 | `api-standardize:source/openapi.yaml:53-6094,7418-7443` | 端点、错误码、鉴权 |
| S26 | OpenWrt 24.10.6/24.10.7 发布帖、25.12.0/25.12.5 发布帖 | 内核版本、时间线、apk 迁移 |
| S27 | OpenWrt 论坛 "Enable eBPF CO-RE - CONFIG_DEBUG_INFO_BTF=y"、immortalwrt wiki | OpenWrt 默认无 BTF |
| S28 | Debian 13 发布公告、DebianTrixie wiki | 内核 6.12、clang 19 |
| S29 | OpenWrt iproute2 Makefile（`tc-bpf` 变体） | tc 包依赖 |
| S30 | `dae:Makefile:1-120` | 构建期 `MAX_MATCH_SET_LEN`、clang、bpf2go |

### A.2 外部来源链接

- dae 文档站：<https://daeuniverse.org>（正文与 `dae:docs/` 同源）。
- dae 仓库：<https://github.com/daeuniverse/dae>。
- 契约仓库：<https://github.com/daeuniverse/api-standardize>。
- dae-wing 仓库：<https://github.com/daeuniverse/dae-wing>。
- OpenWrt 24.10.6 发布帖：<https://forum.openwrt.org/t/openwrt-24-10-6-service-release/247900/3>。
- OpenWrt 24.10.7 发布帖：<https://forum.openwrt.org/t/openwrt-24-10-7-service-release/250687/1>。
- OpenWrt 24.10 EoL 说明：<https://sourceforge.net/projects/openwrt.mirror/files/v24.10.8/>。
- OpenWrt 25.12.0 稳定版（opkg→apk）：<https://forum.openwrt.org/t/openwrt-25-12-0-stable-release/247228/>。
- OpenWrt 25.12.5（内核 6.12.x）：<https://forum.openwrt.org/t/openwrt-25-12-5-service-release/251479>。
- OpenWrt 无 BTF 讨论：<https://forum.openwrt.org/t/enable-ebpf-co-re-config-debug-info-btf-y/195036>。
- immortalwrt 开启 BTF 步骤：<https://github-wiki-see.page/m/lonelysoul/immortalwrt/wiki/%E5%9C%A8immortalwrt%E4%B8%AD%E9%85%8D%E7%BD%AEluci%E2%80%90app%E2%80%90daed%E7%9A%84%E6%AD%A5%E9%AA%A4>。
- OpenWrt iproute2 `tc-bpf` 变体：<https://raw.githubusercontent.com/openwrt/openwrt/openwrt-24.10/package/network/utils/iproute2/Makefile>。
- Debian 13 发布公告（内核 6.12）：<https://www.debian.org/News/2025/20250809.en.html>。
- DebianTrixie wiki（clang 19）：<https://wiki.debian.org/DebianTrixie>。

---

## 附录 B：与 dae 的差异清单（评审用）

| 项 | dae | rock | 理由 |
|---|---|---|---|
| fakeip | 无 | 可选 | 用户需求；默认关，避免语义坑 |
| 配置语法 | 自定义 section | 兼容风格 + version + 强类型 outbound/group | 降低迁移成本，同时可校验 |
| 出站协议 | `daeuniverse/outbound` 全家桶 | 内置少量 + 外部进程 | 许可与工期 |
| 控制面 API | 原生 REST（契约） | 同契约子集 + rock 扩展 | 可复用前端生态 |
| 控制面 UI | daed（React+Radix） | 自建 Vue3 + 原生 CSS | 团队规范 |
| reload | 热切换代 | 热切换代（不做冷重启） | 不断流是硬需求 |
| LPM 组织 | 环形分配 + map-of-maps | `(slot,index)` 直接索引 | 去掉回绕复杂度 |
| netns 名/端口/mark | 固定 | 可配 | 多实例与冲突避让 |
| TCP offload | 有（2026 版本） | P7 评估 | 先保可移植性 |
| 进程名 | cgroup v2 | 同 | 语义需要 |

---

## 附录 C：术语

- **match_set**：一条子条件的内核表示（32 字节），多个用 `OR` 串成子规则，子规则用 `&&` 串成规则。
- **epoch / slot**：规则版本号与双缓冲槽位；发布 = 改 `active_slot`。
- **domain bitmap**：按目的 IP 存储的「哪些域名规则命中」位图，内核用它判断 `domain(...)`。
- **realip**：DNS 返回真实 IP，分流依赖 DNS 学习。
- **fakeip**：DNS 返回保留段假 IP，连接时反查域名。
- **must_direct**：连 DNS 都不劫持的直连，用于防环。
- **TPROXY_MARK**：`skb->cb[0]` 里的标记，证明包来自 rock 的劫持路径，防止伪造注入。
