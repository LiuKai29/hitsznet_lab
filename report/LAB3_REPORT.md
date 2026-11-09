# Lab3：ARP 协议实现与测试记录

实验日期：2026-11-09。

依据 [Lab3 指导书](https://comp-network.p.cs-lab.top/lab3/0intro.html)，补全 `src/arp.c` 的 `arp_req()`、`arp_resp()`、`arp_in()`、`arp_out()`。

## 实现设计

请求和响应使用框架提供的 ARP 首部模板，硬件类型为 Ethernet、协议类型为 IPv4，地址长度分别为 6 和 4 字节，操作码转换为网络字节序。请求使用以太网广播地址，ARP 目标 MAC 保持全零；响应填入请求方的 IP/MAC 并单播发送。初始化时已有的 `arp_req(net_if_ip)` 因此能够发送 ARP announcement。

接收时先检查长度，再验证硬件类型、协议类型、地址长度及操作码；无效报文直接丢弃。有效请求和响应均以发送方 IP 为键、发送方 MAC 为值更新 `arp_table`。若存在等待该发送方地址解析的数据包，发送后删除缓存；否则，仅对目标 IP 为本机的 ARP 请求发送响应，遵循指导书的处理分支。

发送 IPv4 数据包时，命中 ARP 表则直接交给以太网层；未命中时，每个 IP 最多缓存一个包，并发送 ARP 请求。已有缓存时不重复请求，超时由框架 map 处理。仅在缓存成功后请求解析。缓存先于请求发送，以免全局 `txbuf` 被请求报文覆盖；接收首部及响应参数也在发送前复制，避免缓冲区复用改变地址。ARP 接口解析传入的下一跳 IP；异网路由选择应由后续 IP 层完成。

## 测试方法和结果

环境：macOS ARM64、AppleClang 21、CMake、系统 libpcap。本机 CMake 已移除对 3.5 以下版本的兼容，因此配置时指定策略兼容参数，未修改项目构建文件。

```sh
cmake -S . -B /tmp/hitsz-net-lab3-build -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build /tmp/hitsz-net-lab3-build --target arp_test eth_in eth_out -j 4
ctest --test-dir /tmp/hitsz-net-lab3-build -R '^(arp_test|eth_in|eth_out)$' --output-on-failure
cmp testing/data/arp_test/out.pcap testing/data/arp_test/demo_out.pcap
```

三项测试全部通过（3/3）。`cmp` 返回 0，表明生成的 ARP 测试 pcap 与参考文件整个文件逐字节一致，补充了课程测试仅核对包数量和长度的不足。未修改课程测试程序、测试数据或固定测试参数。编译存在框架原有 TCP 未使用函数/变量及 utils 非 void 函数缺少返回值警告。

## 报文分析与范围

使用 Python 标准库解析离线 pcap：输出共 9 帧，包含 6 帧 IPv4（以太类型 `0x0800`）和 3 帧 ARP（`0x0806`）。ARP 帧包含 2 个请求和 1 个响应。首部、地址、操作码以及数据负载均包含在上述逐字节比较范围内。

本次完成 Lab3 实现和离线组件测试，未进行真实网卡通信或 Wireshark 人工抓包。缓存仍遵循实验框架每个 IP 一个包的限制，未实现选做的多包队列。根据[统一提交说明](https://comp-network.p.cs-lab.top/submission/index.html)，课程平台最终报告和 `commit.patch` 待后续实验汇总；本次提交内容为 Lab3 代码与本测试记录。
