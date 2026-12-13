# TockOwl-NG

`protocol: tockowl` 通过 [NG 适配器](../dumbong/tockowl.go) 在每个排序 epoch 启动一个[共识引擎](engine.go)，决定一个证书向量。[NG 交付层](../dumbong/safety.go) 负责交易块恢复、前驱验证和按序提交。

- [每轮状态](data_struct.go)和[消息定义](msg_type.go)包含优先级、提案及证书。[发送](msg_send.go)与[接收](msg_handle.go)处理三阶段 CBC、Best 交换和乱序消息。
- 三个 QC 分别验签。缺失的 Best(V) 按摘要恢复，每 500 ms 换节点重试。NG 另行拉取缺失交易块，超时不能产生决定。
- 实现范围为基础 TockOwl。算法 2 第 22 行的祖先提交由 NG 区间交付承接，与连续提案链的等价性尚未证明。未实现 TockOwl+。

运行 `go test ./tockowl ./dumbong` 验证。[Docker 实验](../benchmark/experiments/README.md)可在各副本的 `node*_protocol.json` 核对 `qc1`、`qc2`、`qc3`、`coin_recovered`、`best_sent` 和 `decisions`。
