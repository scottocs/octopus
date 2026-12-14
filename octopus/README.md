# Octopus

[生产者](node.go)通过 CBC 广播批次。[共识调度](msg_handle.go)先处理根范围，再按需启动行及子段的 ABA。[交付](order.go)只推进已解决的连续前缀。

每个根 ABA 覆盖连续 `aba_row_threshold` 列。本批 RQC 齐全立即输入 1。若有缺失，紧随本批的第 1 列收齐 `n-f` 张 RQC 即触发复查流程，更远列不能替代。为使静默故障下的生产窗口能容纳这 1 列，`producer_space` 至少应为 `aba_row_threshold + 1`。

仅 Octopus 使用 `ABAInputZeroDelay`，默认 15 ms，创建节点时读取一次。对根、行和子段，若准备输入 0，则异步等待后复查，仍缺证书才输入 0。非正值跳过等待。每个范围只输入一次，载荷独立恢复。

总时延从广播开始到按序交付，包含等待。各副本的 `node*_protocol.json` 记录 `aba_input_zero_delay_ms`。用[参数扫描脚本](../benchmark/local/run_octopus_aba_delay_sweep.py)的 `--delays-ms` 指定候选值。

[论文实验](../test-performance.md)可在 Octopus 模板中显式指定 `octopus_lookahead` 和 `octopus_zero_delay_ms`。省略时分别使用 1 列和包级等待值。改变前瞻仅用于消融，要求 1 ≤ 前瞻 ≤ 批宽，且窗口至少容纳一批和全部前瞻列。
