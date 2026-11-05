# Lab2：以太网协议实现与测试记录

实验日期：2026-11-05。

## 实验目的与范围

根据[Lab2 指导书](https://comp-network.p.cs-lab.top/lab2/0intro.html)，完成 `src/ethernet.c` 中的 `ethernet_in()` 和 `ethernet_out()`，掌握以太网帧的封装、解封装和上层协议分发。本记录仅覆盖 Lab2。

## 设计思路

以太网首部 `ether_hdr_t` 使用单字节对齐，共 14 字节：目的 MAC 为 6 字节、源 MAC 为 6 字节、协议类型为 2 字节。`buf_t` 用 `data` 和 `len` 表示有效数据，添加和移除首部通过调整指针与长度完成，不需要搬移整个负载。

发送时，先将不足 46 字节的负载补零，再添加 14 字节首部。目的 MAC 来自调用参数，源 MAC 使用 `net_if_mac`，协议类型通过 `swap16()` 转为网络字节序，最后调用 `driver_send()`。检查缓冲区操作的返回值，避免操作失败后发送不完整帧。前导码及 FCS 由网卡负责，不在此处手工添加。

接收时，丢弃不足 14 字节的帧，并检查目的 MAC，仅接受发给本机或广播地址的帧。保存主机字节序的协议号及源 MAC 后移除首部，再调用 `net_in()`。该函数查找注册的协议处理程序，将负载交给 ARP 或 IP 等上层协议；未知协议没有处理程序时不会继续分发。以太网层无法判断上层真实数据长度，因此不直接去掉尾部填充。

实现参考了 [LiuKai29/CS144](https://github.com/LiuKai29/CS144) 的 `util/ethernet_header.cc` 与 `src/network_interface.cc`：参考首部字段顺序、发送时填写源/目的地址和协议类型，以及接收时过滤目的地址的逻辑。参考仓库采用 C++，本实验按现有 C 接口实现，通过 `net_in()` 完成协议分发。

## 环境与测试

实际命令运行环境为 Linux ARM64，使用 CMake、GCC 和 libpcap。首次链接报错 `cannot find -lpcap`，安装 `libpcap-dev` 后解决。

在项目根目录运行：

```sh
cmake -S . -B build
cmake --build build --target eth_in eth_out -j 4
ctest --test-dir build -R '^eth_(in|out)$' --output-on-failure
```

实际测试结果：

```text
1/2 Test #1: eth_in ........................... Passed
2/2 Test #2: eth_out .......................... Passed
100% tests passed, 0 tests failed out of 2
```

`eth_in` 将解封装后的上层调用记录与 `demo_log` 比较；`eth_out` 检查日志及输出 pcap。未修改课程测试代码、测试数据或固定测试参数。编译仍有后续实验的 TCP、校验和占位实现及原有时间格式化函数警告，不影响本次两项测试。

## 输出报文分析

分析本次测试生成的 `testing/data/eth_out/out.pcap`，共 17 帧，其中 8 帧长 60 字节，即 14 字节首部加 46 字节最小负载（不含 FCS）。其余帧长度为 84、87、98、100、106、141 字节。

首帧的以太网首部为：

```text
52 54 00 12 35 02 | 11 22 33 44 55 66 | 08 00
目的 MAC           源 MAC              IPv4 类型
```

源地址与测试配置一致，类型字段 `08 00` 体现网络字节序。输出包含 11 帧 IPv4、3 帧 ARP，以及 3 帧其他协议类型，说明发送函数按参数封装协议类型。输出 pcap 与 `demo_out.pcap` 的整个文件逐字节一致。

上述分析基于自动化测试产生的离线 pcap；未进行真实网卡抓包或 Wireshark 人工分析。运行日志保存在 `testing/data/eth_in/log`、`testing/data/eth_out/log`，CTest 结果保存在 `build/Testing/Temporary/LastTest.log`。

## 完成情况

Lab2 的代码和两项组件测试已完成。根据指导书的统一提交安排，最终实验报告和 `commit.patch` 在后续协议栈实验完成后汇总；本次保留工作区修改，未创建 Git 提交或最终提交补丁。
