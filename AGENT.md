er

# AGENT.md

## Active cloud benchmark override

- The active cloud runner is Alibaba Cloud WAN8 under `benchmark/aliyun/` and
  the `fab aliyun-*` tasks in `benchmark/fabfile.py`.
- The legacy AWS runner, deployment guide, and historical remote results are
  frozen under `archive/aws-benchmark/`; active code must not import them.
- Do not run any task that creates, starts, stops, or releases cloud resources
  unless the user explicitly authorizes that exact billable operation.
- Keep the WAN8 node order and the existing protocol metrics/log formats stable.

本项目是 Octopus 论文实验代码库，用一个 Go 二进制在配置文件中切换 `octopus`、`sdumbo`、`dumbong`、`aleabft` 四个协议，并用 `benchmark/` 自动化本地或 AWS 实验。

## 每次开始前

- 先读本文件，再改代码。
- 先用 `rg --files`、`rg` 理清影响面；不要只看当前打开的文件。
- 这是实验代码库，优先保证论文实验结果可复现：不要随意改统计口径、输出格式、默认参数、目录结构或 benchmark 命名。
- 不要擅自运行会创建、停止、销毁或持续计费的 AWS 命令。`fab create`、`fab remote`、`fab destroy` 只在用户明确要求时执行。

## 技术栈和入口

- Go module: `github.com/scottocs/octopus`，`go.mod` 目前声明 `go 1.25`。
- 主入口是 `main.go`：
  - `--config` 指向单节点 YAML。
  - `--stats-dir` 指向统计输出目录。
  - `protocol` 来自配置，支持 `octopus`、`sdumbo`、`dumbong`、`aleabft`。
- 配置加载在 `config/config.go`：
  - `use_threshold_crypto` 未设置时默认 `true`。
  - `tx_size` 未设置时默认 `200`。
  - Octopus 参数 `aba_row_threshold` 默认 `1`，`producer_space` 默认 `aba_row_threshold + 50`。
  - 多处代码假设节点名是 `node0`、`node1` 这种 `node` 加数字格式。
- 配置生成入口是 `config_gen/main.go`，根据模板生成每个节点的 YAML，并生成 ED25519 和阈值签名密钥。
- 实验自动化入口在 `benchmark/fabfile.py`：
  - `fab local` 本地跑。
  - `fab create/info/install/remote/logs/kill/stop/start/destroy` 管 AWS。
  - 完整 AWS 流程见 `DEPLOYMENT.md`，在 Windows PowerShell 里读取该文件时显式用 UTF-8。

## 目录职责

- `octopus/`: Octopus 协议实现，核心是 CBC + ABA、生产者窗口、RQC/DQC 状态。
- `sdumbo/`: sDumbo 实现，PB 广播后用公共 SMVBA 选择并提交 Wi。
- `dumbong/`: Dumbo-NG 实现，广播进程和协议进程解耦，SMVBA 输入是 `current-cert`。
- `aleabft/`: Alea-BFT 实验骨架，包含 proposer 队列、VCBC、ABA 调度和 FILL-GAP 相关消息。
- `broadcast_primitive/`: 协议原语。
  - `cbc`: consistent broadcast，Octopus/Alea 使用。
  - `pb`: provable broadcast，sDumbo/Dumbo-NG 的广播和 SMVBA PB1/PB2 使用。
  - `aba`: asynchronous binary agreement，带 TBLS common coin 和 fast path。
  - `le`: SMVBA leader election。
  - `utils`: common coin、Merkle、erasure coding、JSON 编码工具。
- `common/base`: 通用 `Block`、`CommonLedger`、`Statistics`、`BaseNode`。
- `common/smvba`: sDumbo 和 Dumbo-NG 共享的 SMVBA 状态机。
- `common/network`: 通用消息发送辅助；实际节点也直接用 `BaseNode` 的 transport。
- `conn`: TCP transport，msgpack 封装消息、签名和 `RpcType`。
- `sign`: ED25519、BLS、TBLS 阈值签名工具。
- `benchmark/`: Python/Fabric/AWS 脚本、日志解析、结果聚合和绘图。
- `paper/` 被 `.gitignore` 忽略，不要默认改论文源码，除非用户明确要求。

## 关键实现约定

- `dataSN = epochOrHeight * NodeNum + proposerID` 是统计、广播和协议实例映射的核心编号，不要随意改。
- `f = floor((n-1)/3)`，`BaseNode.QuorumNum = q = n-f`。CBC/ABA/PB/LE、SMVBA 与阈值密钥生成必须使用同一个 q；改 quorum 要全链路检查，不能重新混入 `2f+1` 或 `ceil(2n/3)`。
- 所有网络消息都要：
  - 定义 transport tag。
  - 加到对应协议的 `reflectedTypesMap`。
  - 加到协议或原语的 `msgType` 映射。
  - 在 `HandleMsgLoop` 中做 ED25519 验签和分发。
- ED25519 签名签的是 JSON 编码后的消息结构，transport 发送时再用 msgpack 编码消息和签名。改结构体字段会影响签名内容。
- `use_threshold_crypto=false` 是模拟模式，很多地方会用 dummy signature；真实性能实验默认应保持 `true`。
- 改任何会影响性能统计的地方时，同时检查：
  - `SetBroadcastStartTime`
  - `SetBroadcastEndTime`
  - `SetAgreementStartTime`
  - `SetFinalCommitTime`
  - `ExportTimingDataToCSV`
  - `ExportMetricsToLog`
  - `benchmark/benchmark/logs.py`
- 日志和 metrics 输出格式被 Python 正则解析，不要轻易改标题和字段名。
- 注意并发锁：协议状态通常由 `BaseNode.Lock`、协议自己的 `cbcLock`/`abaLock`/`mvbaLock`/`broadcastLock` 保护。不要在无锁路径读写 map。
- `CalculateAndLogStatistics` 只有在有 committed blocks 时才会发送完成信号；改完成条件时要避免主流程永远等 `StatisticsFinish()`。

## 协议注意事项

### Octopus

- `octopus.Node.RunLoop()` 用生产者窗口控制广播；`producer_space` 和 `aba_row_threshold` 会显著影响吞吐和延迟。
- `pendingBlocks[height][proposerID]` 存 RQC/DQC 状态；`BlockStatus` 使用 `common/base` 的枚举。
- CBC output 后调用 `collectABATriggerRequestsLocked` 批量触发 ABA。
- ABA 决定 false 时可能进入 binary search 或标记 DQC。
- 改 Octopus 消息时同步更新 `octopus/msg_type.go`、`msg_handle.go`、`msg_send.go`。

### sDumbo

- 每个 epoch 广播本节点 block，收到足够 FINAL 后启动 SMVBA。
- 协议特定逻辑在 `sdumbo/smvba.go`：
  - `PrepareWiData` 收集 lock vector。
  - `CommitBlocksFromWi` 根据 Wi 里的 proposer 提交 block。
- `CALLHELP`/`HELP` 目前是占位恢复逻辑。

### Dumbo-NG

- `BroadcastProcess` 和 `AgreementProcess` 独立运行。
- 代码里 `Block.Epoch`/消息 `Epoch` 多数表示 slot；SMVBA 的 `epoch` 是 agreement epoch，二者不要混淆。
- SMVBA 输入是 `current-cert`，提交时更新 `orderedIndices`，避免跳过缺失 slot。
- 阈值签名聚合失败时优先用 safe API 或处理 error，不要让实验进程 panic。

### Alea-BFT

- 当前是实验骨架，不要把它当作已经完整生产化的 Alea-BFT。
- `queueSize` 是全局变量，影响 backpressure。
- `RunLoop` 按 round-robin proposer 调度 ABA，当前包含多个 timeout；改 timeout 会直接影响实验结果。

## Benchmark 和部署

常用本地命令：

```powershell
go test ./...
go build -o octopus-node .
```

从 `benchmark/` 目录运行 Python 工具：

```powershell
pip install -r requirements.txt
fab local
fab remote --nodes=4 --protocols=octopus --batch-sizes=1000 --aba-row-thresholds=10 --producer-spaces=30
fab logs --protocol=octopus
```

AWS 标准流程在 `benchmark/` 下：

```powershell
fab create --nodes=1
fab info
fab install
fab remote
fab logs --protocol=octopus
fab destroy
```

`benchmark/aws/remote.py` 会本地交叉编译 Linux amd64：

```powershell
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"; go build -o octopus-node .
```

输出通常在：

- `benchmark/download/{protocol}/{config_name}/config/`
- `benchmark/download/{protocol}/{config_name}/logs/`
- `benchmark/download/{protocol}/{config_name}/stats/`
- `benchmark/download/{protocol}/{config_name}/results/`

这些目录和 `octopus-node` 已在 `.gitignore` 中忽略，不要把生成物加入版本控制。

## 测试策略

- 改公共原语或网络层：跑 `go test ./broadcast_primitive/... ./conn/... ./sign/...`，必要时再跑 `go test ./...`。
- 改某个协议：至少跑对应包测试，例如 `go test ./octopus`、`go test ./sdumbo`、`go test ./dumbong`、`go test ./aleabft`。
- 改 benchmark 脚本：优先用小规模参数冒烟，避免直接跑大规模 AWS。
- 本地协议测试会占用 TCP 端口并启动 goroutine；失败后注意清理残留进程或 tmux session。

## 已知风险和风格约定

- 仓库中少量注释和 Python 进度条字符有 mojibake，不要复制扩大乱码；必要时用 UTF-8 重新读取文档。
- `config_gen` 和配置加载对 `node` 命名格式敏感；大规模节点时检查 `node10` 这类名字的排序和映射。
- Python 脚本假设从 `benchmark/` 目录运行，很多路径是相对路径。
- Go 改动后必须 `gofmt`。
- 保持改动集中，不做无关重构。实验代码中看似重复的协议逻辑可能是在对齐论文算法和对照组，不要贸然抽象。
