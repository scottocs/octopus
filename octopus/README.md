# Octopus

[生产者](node.go)通过 CBC 广播批次。[共识调度](msg_handle.go)先处理根范围，再按需启动行及子段的 ABA。[交付](order.go)只推进已解决的连续前缀。

生产窗口默认 L=4 列。按序交付的连续前缀每完成一整列，窗口向前移动一列。收到 RQC、交付部分列或提前解决后续列都不释放名额。只有提议者广播 RQC，其他节点在本地登记。缺块时按证书摘要异步[取块](pull.go)，决定 1 后仍缺证书时按位置取证书。为响应迟到的请求，实验期间保留已交付区块和证书。

仅持有证书时，交易数组为 nil，不能交付。通过摘要校验的空数组表示零交易块，决定 1 后正常交付，不计入交易吞吐率。

每个根 ABA 覆盖连续 `aba_row_threshold` 列，默认 ℓ=2。各批次独立触发。本批 RQC 齐全立即输入 1。若有缺失，紧随本批的第 1 列收齐 `n-f` 张 RQC 即触发复查流程，更远列不能替代。前瞻按已验证证书的生产者去重。仅有 dummy 不计数，证书在 dummy 决定前后到达均计数，且不改变决定。实验配置中，`producer_space` 至少应为 `aba_row_threshold + 1`。

仅 Octopus 使用 `ABAInputZeroDelay`，默认 200 ms，创建节点时读取一次。根 ABA 在前瞻条件满足后，若本批 RQC 仍不齐，最多等待 200 ms。行 ABA 只检查本批该生产者对应范围内的 RQC。部分到齐时最多等待 200 ms，一张都没有时立即输入 0。单块 ABA 不额外等待。各层证书齐全就立即输入 1，超时复查仍缺证书才输入 0。每个范围只输入一次，载荷独立恢复。

总时延从广播开始到按序交付，包含等待。各副本的 `node*_protocol.json` 记录 `aba_input_zero_delay_ms`。用[参数扫描脚本](../benchmark/local/run_octopus_aba_delay_sweep.py)的 `--delays-ms` 指定候选值。

[论文实验](../benchmark/experiments/README.md)可在 Octopus 模板中显式指定 `octopus_lookahead` 和 `octopus_zero_delay_ms`。省略时分别使用 1 列和包级等待值。`octopus_root_zero_delay_ms` 可单独覆盖根 ABA 的等待上限，设为 0 即跳过根等待。两项等待参数均按显式配置的非负毫秒数生效。改变前瞻仅用于消融，要求 1 ≤ 前瞻 ≤ 批宽，且窗口至少容纳一批和全部前瞻列。
