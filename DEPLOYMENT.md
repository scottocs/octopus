# 阿里云 WAN8 benchmark 部署与省钱指南

当前活动 runner 位于 `benchmark/aliyun/`，入口是 `benchmark/fabfile.py` 中的
`fab aliyun-*` 任务。历史 AWS runner、说明和结果冻结在 `archive/aws-benchmark/`，
活动代码不得导入它们。

## 固定环境

- 实例：`ecs.c9i.large`，2 vCPU、4 GiB，节点进程固定 `GOMAXPROCS=2`。
- 计费：`PostPaid` + `PayByTraffic`，公网出口上限 100 Mbps，20 GiB 系统盘。
- 保护：每批实例设置 120 分钟服务端自动释放；runner 正常或异常都会在 `finally`
  立即释放，auto-release 仅用于控制机断网/崩溃兜底。
- 地域顺序固定为弗吉尼亚、硅谷、法兰克福、迪拜、东京、香港、新加坡、雅加达。
- 节点规模 8/16/32/64/96 时，`node_id % 8` 决定地域；每区分别为
  1/2/4/8/12 个逻辑节点。

当前活动阶段是单 campaign 的 n=16/fmax batch 探索：只运行 Octopus 和 Dumbo-NG，
batch 为 100、200、500、1,000、2,000，每个配置一次，固定 200 轮、250 B 交易和
真实阈值密码学；Octopus 固定 `aba_row_threshold=10`、`producer_space=30`。完整
scale 矩阵仅保留为后续候选计划，未经再次批准不得执行。

## 凭据与权限

真实设置使用程序 RAM 用户凭据文件，凭据内容不得进入命令输出、manifest、日志或
Git。PowerUser 文件只用于必要的人工账户管理，不用于 benchmark。阿里云 AccessKey
与 ECS SSH 私钥是两套独立凭据。

程序用户至少需要以下 ECS 查询和 campaign 生命周期权限：

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ecs:DescribeImages",
        "ecs:DescribeZones",
        "ecs:DescribeAvailableResource",
        "ecs:DescribeSecurityGroups",
        "ecs:DescribeKeyPairs",
        "ecs:DescribeInstances",
        "ecs:RunInstances",
        "ecs:DeleteInstances",
        "ecs:StartInstances",
        "ecs:StopInstances",
        "ecs:AuthorizeSecurityGroup",
        "ecs:RevokeSecurityGroup"
      ],
      "Resource": "*"
    }
  ]
}
```

若还要让该用户执行一次性 bootstrap，再单独增加 VPC/vSwitch/安全组/key pair 的
创建与查询权限；已有基础设施时不要长期保留这些权限。真实设置文件和凭据文件均由
`.gitignore` 排除。

## 八区基础设施与安全组

八区 VPC、vSwitch、实验专用安全组和同名 SSH key pair 为可复用基础设施，不随每批
ECS 删除。安全组常驻规则只开放控制机公网 IPv4 `/32` 的 SSH。实例创建后 runner
按 campaign 临时增加：

- 所有 active ECS 公网 `/32` 到 P2P TCP 端口；
- 每个 active 地域一个代表节点公网 `/32` 的 ICMP probe 权限。

n=96/f=0 时，每个安全组约 96 条 P2P + 8 条 probe + SSH，低于常见 200 条上限。
释放前尽力撤销临时规则。安全组不能与生产实例共用，也不要向 `0.0.0.0/0` 开放
P2P 端口。

## 静默故障与稀疏实例

最大故障数统一为 `f=floor((n-1)/3)`，所有活跃协议判断、CBC/ABA/MVBA 证书和
TBLS 密钥生成统一使用 `q=n-f`。n=8/16/32/64/96 对应的 `(f,q)` 分别为
`(2,6)`、`(5,11)`、`(10,22)`、`(21,43)`、`(31,65)`。这避免 n 不是严格
`3f+1` 时混用 `2f+1`、`ceil(2n/3)` 和 `n-f`；论文的 `n=3f+1` 模型下这些写法
数值相同，实验实现对任意候选 n 使用更保守的 `n-f`。

故障 ID 在八区间均衡固定，且完全不创建 ECS。因此最大故障实验只创建
6/11/22/43/65 台实例。

配置仍包含完整 n 节点委员会、密钥和 quorum；故障地址使用不可路由占位 IP，运行时
从 outbound peer map 剔除，避免对不存在实例反复 30 秒 TCP dial。配置只并行上传到
active 节点。

Octopus 的协议推进与账本可见性分离：不同 epoch 所属 ABA 批次可以乱序启动、执行和
形成内部决策，前一 epoch 的故障行或未形成 DQC 不会阻止后续批次加入 ABA。本节点的
CBC RQC 一经安装就释放一个 producer queue slot，不再等待 `AdvanceView`。
`AdvanceView` 只把已经解决的最长连续 DataSN 前缀按高度交付给账本，因此并行推进
不会破坏 total order。`aba_row_threshold=10` 仍表示一次 root ABA 覆盖 10 个 epoch；
若 root 为 0，批内各 proposer row 及其二分子段并行细化。

正式稀疏 campaign 不应使用通用 `aliyun-stop`/`aliyun-start` 跨会话复用，因为通用
start 任务无法仅凭 ECS 标签重建稀疏逻辑 node ID。矩阵 runner 完成后直接 release，
通常也比保留系统盘和停机资源更省钱。

## 无计费预检

从 `benchmark/` 运行：

```powershell
.\.venv\Scripts\fab.exe aliyun-doctor
.\.venv\Scripts\fab.exe aliyun-plan `
  --nodes=16 --protocols=octopus,dumbong `
  --batch-sizes=100,200,500,1000,2000 `
  --faults=max --duration=360 --runs=1
```

- doctor：仅校验本地设置。
- aliyun-plan：只读查询八区镜像/库存并估算这一批固定实验，不创建资源。

本阶段只创建一个 fmax campaign，逻辑 n=16、静默故障 5 个、实际 ECS 11 台。
10 个 case 各 360 秒时，活动上界为 11 实例小时；协议提前完成会进一步降低费用。

## 单批执行流程

只有用户明确批准某一个计费 wave 后，才能执行：

```powershell
.\.venv\Scripts\fab.exe aliyun-campaign `
  --campaign=n16-f5-batch-<date> `
  --nodes=16 --protocols=octopus,dumbong `
  --batch-sizes=100,200,500,1000,2000 `
  --faults=max --duration=360 --runs=1 `
  --confirm=true
```

runner 顺序为：

1. ECS 创建前完成本地编译、矩阵校验和配置生成；
2. 按 active node allocation 并行创建八区实例并设置 auto-release；
3. 并行等待 SSH、校验时钟、上传带 SHA-256 的缓存 bundle 和节点配置；
4. 每个 active 地域选一个代表节点，并行采样地域间有向 RTT/丢包；
5. 统一 UTC T0 启动协议与每秒资源监控；
6. 协议完成即提前退出，case duration 仅作 watchdog；
7. 并行停止、打包、下载日志/stats/resources；
8. 在 `finally` 立即释放全部精确标签实例；
9. 释放后在本地执行严格日志解析和资源汇总。

配置与 bundle 上传是跨实例并行的；单个实例内部只上传自己的 YAML。拓扑 probe 按
地域代表节点进行，避免 n=96 时 O(n²) ping 造成长时间空转。

## 统计完整性门禁

Octopus 精确完成 height `[0,199]` 的全部逻辑裁决，height `[200,209]` 仅作最后批次
look-ahead；吞吐只计真实 RQC payload，DQC 空块不计 batch。Dumbo-NG 测量 slot
`[1,200]`，slot 201 只提供最后证书；缺块必须经签名 PULL 获取真实 payload，禁止
模拟占位块。

run 只有同时满足以下条件才会标记 complete：

- 所有 active 节点均有 log、metrics、timing CSV、resource CSV；
- 无 panic、无节点 watchdog 超时；
- CSV/metrics 节点集合与稀疏 active node ID 完全一致；
- 每节点 total/valid/CSV 行数一致且无重复 DataSN；
- 所有正确节点提交相同 DataSN 集合；
- Dumbo-NG 每节点精确 `200*(n-f)` 个 payload；Octopus payload 不超过该上限；
- 吞吐、延迟均为正。

## 资源与结果

结果位于：

```text
benchmark/download/aliyun/<campaign>/<protocol>/<config>/run-NNN/
```

每节点资源 CSV 每秒记录系统 CPU、进程 CPU 核数及相对实例容量、RSS、系统内存、
网络累计字节与 Mbps、磁盘 I/O、TCP 重传和连接数。manifest 还保存 Git/dirty 状态、
实例/地域/镜像、拓扑、binary/bundle/config/artifact SHA-256 及 completion trigger。

### 协议内存回收口径

- Octopus：CBC DataSN 交付后立即释放 VAL/ECHO/FINAL 与签名缓存；ABA range 决定后
  立即释放 round/coin/message 状态。已交付账本 payload 保留
  `max(producer_space, 2*aba_row_threshold)` 个 column，当前为 30；历史
  `BlockStatus` 与 timing 仍保留，迟到消息由 tombstone 拒绝。
- Dumbo-NG：proposal 获得 threshold signature 后释放 vote/share，证书被下一
  proposal 使用后释放；MVBA 决定或 watchdog 放弃时关闭 per-epoch listener 并删除
  MVBA/PB/LE 组件。ledger 仅留 compact block，PULL cache 按约 256 MiB payload
  预算保留 4--64 个已提交 slot。

这些窗口用于 200 轮 benchmark，并不替代持久化恢复。若节点可能在完全异步网络中
落后超过窗口，应把旧 payload 持久化到磁盘/对象存储；否则窗口外 PULL 会按预期返回
不可用，而不会重新制造伪 payload。

## 费用控制

- 必须先跑 smoke，再按结果批准 pilot；不得直接跑 main/fault。
- 用 smoke/pilot 的实际 ECS 存活分钟和 `tx_gib`，按地域分别乘当日 ECS/公网出流量
  单价，再预测后续 campaign。
- 100 Mbps 是上限；`PayByTraffic` 下不要把带宽上限当实际持续流量。
- 每个正式 campaign 只含固定 n/f/协议和 5 个 batch，确保小于 120 分钟释放窗口。
- 正式论文轮次不使用抢占实例，避免中断和宿主异构噪声。
- 不使用 NAT 网关、共享带宽包、专线等会产生持续费用或改变真实公网路径的资源。

只读查看精确 campaign：

```powershell
.\.venv\Scripts\fab.exe aliyun-info --campaign=<campaign-id>
```

人工兜底释放必须使用精确标签并明确确认：

```powershell
.\.venv\Scripts\fab.exe aliyun-destroy --campaign=<campaign-id> --confirm=true
```
