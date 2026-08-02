# 阿里云 WAN8 候选论文实验矩阵

`wan8-scale-v2.json` 是后续 scale 实验候选计划，不是当前活动执行入口；其 64 个
campaign 未经再次批准不得运行。当前活动阶段使用一次性 `aliyun-campaign`：固定
n=16/fmax，只跑 batch 100、200、500、1,000、2,000，每个配置一次。节点 YAML
仍必须由 runner 和 `config_gen` 生成，不要手工修改。

## 固定实验口径

- 协议：`octopus`、`dumbong`（Dumbo-NG）。
- 当前逻辑节点数：16。
- 当前 Batch size：100、200、500、1,000、2,000。
- 每个正式配置 200 轮，交易大小 250 B，使用真实阈值密码学。
- Octopus 固定 `aba_row_threshold=10`、`producer_space=30`。
- 每个逻辑节点按 `node_id % 8` 映射到固定 WAN8 地域；同一地域可有多层节点。
- 当前每个配置只跑一次，并在同一批 fmax 实例上复用连接和上传结果。

最大静默故障数使用 `f=floor((n-1)/3)`，quorum 与 TBLS threshold 统一为
`q=n-f`：

| n | fmax | q=n-f | 实际 ECS 数 |
|---:|---:|---:|---:|
| 8 | 2 | 6 | 6 |
| 16 | 5 | 11 | 11 |
| 32 | 10 | 22 | 22 |
| 64 | 21 | 43 | 43 |
| 96 | 31 | 65 | 65 |

故障节点完全静默且不创建 ECS。故障 ID 按地域均衡固定选择；完整逻辑委员会、
ED25519/TBLS 成员与 quorum 仍按 n 生成，只有出站连接表会剔除静默节点。
不要在配置、协议 fast path 或结果校验中另行使用 `2f+1` 或 `ceil(2n/3)`；论文的
`n=3f+1` 假设下它们与 `n-f` 相同，但 n=96 的实验扩展必须使用 q=65。

Octopus 的 ABA 计算不按账本高度串行：后续 epoch 所属 root batch 可在更早 epoch
尚未解决时启动并完成，结果先保存在内部 resolved map；只有 `AdvanceView` 按连续
DataSN 前缀对外提交。producer capacity 在本节点自己的 RQC 安装时立即释放，不依赖
前序 ABA/DQC 或 `ledger.H`。固定 `aba_row_threshold=10` 时，每个 root batch 仍覆盖
10 个 epoch；root 失败后的 proposer row 和二分子段并行运行，不阻塞其他 root batch。

## 200 轮统计语义

两个协议使用不同但精确的测量窗口：

- Octopus 只测量 height `[0,199]`。额外 height `[200,209]` 仅用于决定最后一个
  ABA 批次，不进入统计。完成条件是 `consumerView == 200*n`，即窗口内所有 RQC/DQC
  决策都已形成；吞吐只计入实际含交易的 RQC payload，DQC 空块不虚增 batch 数。
- Dumbo-NG 只测量 slot `[1,200]`；slot 201 及必要的后续 look-ahead 只用于排空
  有限窗口尾部的 MVBA 状态，全部不进入统计。proposal E 的证书严格对应 payload
  E-1。缺块必须通过签名 PULL 请求获取真实 block，禁止用“模拟成功拉取”占位块
  计入统计。完成时每个正确节点应有 `200*(n-f)` 个完整 payload。

公共统计与解析门禁要求：CSV、metrics 和正确节点集合完全一致；每个节点的
`total_blocks == valid_blocks == CSV 行数`；正确节点提交的 DataSN 集合一致；禁止
重复 DataSN、panic、watchdog 超时、非正吞吐或延迟。Octopus 的 payload 数允许低于
`200*(n-f)`，但不得超过它；其 200 轮完整性由协议的 decision-window 完成条件保证。

## 2C4G 节点的状态回收

状态回收不改变上述统计窗口、日志字段或 quorum：

- Octopus 的 CBC 在每个 DataSN 交付时立即删除 VAL/ECHO/FINAL 与签名缓存；ABA 在
  每个 `[start,end]` 决定时立即删除所有 round、coin 和消息状态。两者只保留小型
  tombstone，迟到消息不能复活已完成实例。
- Octopus 已交付 payload 只保留最近
  `max(producer_space, 2*aba_row_threshold)` 个 column；当前固定参数对应 30 个
  column。`BlockStatus` 和 timing 数据不随 payload 删除。
- Dumbo-NG 一形成本节点 proposal 的 threshold signature 就删除 vote/share map，
  signature 被下一 proposal 携带后删除。MVBA 一取得决定 Wi 的提交所有权就关闭
  PB1/PB2/LE listener，并删除该 epoch 的 MVBA 与组件状态，不等待 WAN PULL 完成。
- Dumbo-NG ledger 只保存不含 `Transactions`/`PrevThresholdSig` 的 compact block；
  `receivedBlocks` 作为 PULL cache，按约 256 MiB 的已提交 payload 预算自适应保留
  4--64 个 slot：`256MiB / (active_nodes*batch_size*(tx_size+24))`，超界取上下限。

这是一套有限 benchmark 的有界恢复缓存。未提交 payload 仍需保留到对应证书被排序；
若要支持理论上无限期异步、且节点可能落后超过恢复窗口，必须把旧 payload 放到持久化
对象存储或磁盘，而不能仅依靠 2C4G 实例内存。

## 延后执行的 scale 矩阵

- Smoke：`smoke-n8-f0`，2 个 case。
- Pilot：n=8/fmax、n=96/f0、n=96/fmax，共 12 个 case。
- Main：5 个规模 × 2 个协议 × 5 个 batch × 3 次重复，共 150 个 case。
- Fault：相同网格使用固定 fmax，共 150 个 case。

候选矩阵总计 64 个 campaign、314 个 case/run、2,586 活动分钟。按实际创建的正确节点
实例计算，watchdog 时长下的理论上限为 1,965.13 实例小时。若每台实例在整个时段
持续跑满 100 Mbps，极端出口上限为 88,431 GB；这只是安全上界，不是费用预测。
这些 campaign 当前全部延后，不属于本轮 n=16 batch 探索。

## 执行门禁与省钱顺序

从 `benchmark/` 运行：

```powershell
.\.venv\Scripts\fab.exe aliyun-plan `
  --nodes=16 --protocols=octopus,dumbong `
  --batch-sizes=100,200,500,1000,2000 `
  --faults=max --duration=360 --runs=1
```

该命令不创建 ECS。只有在明确批准这个单 campaign 后才运行：

```powershell
.\.venv\Scripts\fab.exe aliyun-campaign `
  --campaign=n16-f5-batch-<date> `
  --nodes=16 --protocols=octopus,dumbong `
  --batch-sizes=100,200,500,1000,2000 `
  --faults=max --duration=360 --runs=1 `
  --confirm=true
```

每个 campaign 创建实例前完成本地编译与配置；SSH、bundle/config 上传、启动、状态
轮询、下载均并行；协议完成会提前退出，case duration 只是 watchdog。无论成功或
失败都在 `finally` 立即释放 ECS，120 分钟服务端 auto-release 只作为控制机失联兜底。

正式费用预测应使用 smoke/pilot 资源 CSV 的实际 `tx_gib` 和实例存活时间，按地域
分别乘以当日 ECS 与公网出流量单价。不要用 88,431 GB 极端上界直接估算账单。
