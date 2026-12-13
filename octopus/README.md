# Octopus

[生产者](node.go)通过 CBC 广播批次。[共识调度](msg_handle.go)先处理根范围，再按需启动行及子段的 ABA。[交付](order.go)只推进已解决的连续前缀。

仅 Octopus 使用 `ABAInputZeroDelay`，默认 15 ms，创建节点时读取一次。RQC 齐全立即输入 1，否则异步等待后复查，仍缺失才输入 0。非正值跳过等待。每个范围只输入一次，载荷独立恢复。

总时延从广播开始到按序交付，包含等待。各副本的 `node*_protocol.json` 记录 `aba_input_zero_delay_ms`。用[参数扫描脚本](../benchmark/local/run_octopus_aba_delay_sweep.py)的 `--delays-ms` 指定候选值。
