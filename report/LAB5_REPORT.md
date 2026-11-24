# Lab5：IP 协议实现与测试记录

实验日期：2026-11-24。

依据 [Lab5 指导书](https://comp-network.p.cs-lab.top/lab5/0intro.html)，补全 `src/utils.c` 的 `checksum16()` 以及 `src/ip.c` 的 `ip_in()`、`ip_fragment_out()`、`ip_out()`。

## 实现设计

### 1. 16 位反码求和校验和（`checksum16`）

将待校验数据按 16 位半字依次累加到 32 位无符号整数 `sum` 中；若剩余 1 个奇数字节，按单字节零扩展累加到 `sum`。随后循环将高 16 位进位折叠加回低 16 位，直至高 16 位为 0，最后按位取反返回 16 位校验和。因反码回卷加法对高低字节交换具有对称性，直接在主机序 16 位字上计算即可写回网络序首部字段。

### 2. IP 数据报输入处理（`ip_in`）

接收以太网层传入的 IP 数据报时依次执行以下校验与解封装步骤：

1. 检查缓冲区长度至少包含最小 IPv4 首部（20 字节）。
2. 检查版本号是否为 IPv4（`IP_VERSION_4`），首部长度 `hdr_len * 4` 不少于 20 字节，总长度 `total_len` 不少于首部长度且不超过当前接收到的数据包长度 `buf->len`。
3. 备份 `hdr_checksum16` 并将其置 0，调用 `checksum16()` 对整个 IP 首部（`hdr_len` 字节）计算校验和，与原值不一致则丢弃，一致则恢复原校验和字段。
4. 比对 `dst_ip` 与本机 `net_if_ip`，非发往本机的数据报直接丢弃。
5. 若 `buf->len > total_len`，调用 `buf_remove_padding()` 去除链路层尾部填充字节。
6. 备份原始 IP 首部（含可能存在的选项字节），调用 `buf_remove_header()` 移除 IP 首部后，调用 `net_in()` 按上层协议号（`protocol`）和源 IP 向上层分发。
7. 若 `net_in()` 返回非 0（未识别的上层协议），调用 `buf_add_header()` 恢复完整原始 IP 首部，再调用 `icmp_unreachable(buf, src_ip, ICMP_CODE_PROTOCOL_UNREACH)` 触发协议不可达处理。

### 3. IP 分片封装与数据报输出（`ip_fragment_out` / `ip_out`）

- `ip_fragment_out()`：通过 `buf_add_header()` 预留 20 字节 IPv4 首部空间，填入版本号 4、首部长度 5（20 字节）、`tos = 0`、网络序总长度 `total_len16`、网络序标识符 `id16`、标志与片偏移 `flags_fragment16`（偏移量除以 8，若 `mf` 非 0 则置位 `IP_MORE_FRAGMENT`）、默认存活时间 `IP_DEFALUT_TTL`（64）、上层协议号 `protocol`、本机源 IP 与目标 IP；先将校验和置 0 计算首部校验和再回填，最后交由 `arp_out()` 发送。
- `ip_out()`：维护从 0 开始自增的静态报文标识 `ip_id`。最大单包负载为 `1500 - 20 = 1480` 字节（恰好为 8 的整数倍）。当上层负载长度不超过 1480 字节时，直接以 `offset = 0, mf = 0` 调用 `ip_fragment_out()`；当超过 1480 字节时，按 1480 字节为单位使用 `buf_init()` 初始化分片缓冲区并拷贝对应数据段，前序分片置 `mf = 1`，最后一个剩余分片置 `mf = 0`，共享同一 `id` 依次调用 `ip_fragment_out()` 发送。

## 测试方法与结果

构建与自测命令如下：

```sh
cmake -S . -B build -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build build --target eth_in eth_out arp_test ip_test ip_frag_test -j 4
ctest --test-dir build -R '^(eth_in|eth_out|arp_test|ip_test|ip_frag_test)$' --output-on-failure
cmp testing/data/ip_test/out.pcap testing/data/ip_test/demo_out.pcap
cmp testing/data/ip_test/log testing/data/ip_test/demo_log
cmp testing/data/ip_frag_test/log testing/data/ip_frag_test/demo_log
```

5 项测试（`eth_in`、`eth_out`、`arp_test`、`ip_test`、`ip_frag_test`）全部 100% 通过。`cmp` 返回 0，确认：

- `ip_test` 生成的 `out.pcap`（共 9 帧，包含 ARP 解析与 UDP/ICMP/TCP 封装发送）与参考 `demo_out.pcap` 逐字节完全一致；15 轮收发控制流日志与 `demo_log` 完全一致（含未知/未启用协议触发 `icmp_unreachable` 时完整保留原始 IP 首部）。
- `ip_frag_test` 将 5040 字节负载切分为 4 个 IP 分片：前 3 片各 1480 字节负载（总长 1500 字节，`MF = 1`，片偏移单位依次为 `0`、`185`、`370`），末片 600 字节负载（总长 620 字节，`MF = 0`，片偏移单位 `555`），生成的日志与 `demo_log` 逐字节完全一致。
