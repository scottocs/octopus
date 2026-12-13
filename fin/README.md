# FIN

[节点](node.go) 每轮启动 n 个载荷 RBC，收到 q 个后提议位图。MVBA 选定位图后，按生产者顺序交付选中载荷。每轮最多省略 f 个批次，因此同时报告交付率。

- [消息](msg_type.go)和[状态](data_struct.go)按轮次管理。[发送](msg_send.go)与[接收](msg_handle.go)分别处理分片、WRBC 和 RABA。
- RBC 使用 n−2f 个数据分片、Merkle 证明、READY 放大和完整码字校验。WRBC 广播位图后交换摘要，选中载荷全部就绪才接受位图。
- REP 确认后用公共币选举。[Pisa RABA](../broadcast_primitive/pisa/) 可先提议 0，在 WRBC 完成后改提 1。决定 0 时重选，决定 1 时取回位图。
- [共享运行时](../common/replica/runtime.go) 提供认证传输、公共币和统计。决定后继续协助，收到 q=n−f 个匹配的 FINISH 才停止该轮。有限负载下旧轮次状态保留至进程结束。

运行 `go test ./fin ./broadcast_primitive/pisa` 验证。
