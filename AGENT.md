# Octopus 实验仓库

开始前阅读本文件，用 `rg --files` 和 `rg` 检查影响面。保留工作区已有修改。未经用户明确要求，不改论文、统计口径、日志格式、参数默认值或实验命名。

## 构建和测试

- Go 1.25。运行 `go build -o octopus-node .`，节点接收 `--config` 和 `--stats-dir`。`config_gen` 按模板生成 YAML、Ed25519 和门限密钥。按数字解析节点编号。
- Go 改动后运行 `gofmt` 和对应包测试。共享层至少测试 `./broadcast_primitive/... ./conn/... ./sign/...`，必要时运行 `go test ./...`。本地测试会占用 TCP 端口。
- 见[实验入口](benchmark/experiments/README.md)。先小规模验证，不提交生成的配置、结果或二进制。云端仅用 `benchmark/aliyun/` 和 `fab aliyun-*`。所有计费操作及资源创建、启停、释放须逐项获得用户明确授权，保持 [WAN8 地域顺序](DEPLOYMENT.md)。

## 协议约定

- [Octopus](octopus/README.md) 分别恢复 RQC 和载荷。修改消息时同步检查 `msg_type.go`、`msg_handle.go`、`msg_send.go`。
- Dumbo-NG 的广播 slot 与排序 epoch 独立。`dumbong/agreement.go` 验证共识证明，`safety.go` 验证完整前驱链，恢复决定范围后再按序提交。超时和未来消息不能跳过决定。[TockOwl](tockowl/README.md) 共用 NG 传播和交付层。
- [FIN](fin/README.md) 使用 RBC、WRBC 和 Pisa RABA。Alea-BFT 的队列容量和调度超时会影响背压。

统一使用 `dataSN = epochOrHeight * NodeNum + proposerID`、`f=floor((n-1)/3)`、`q=n-f`。同步检查协议、公共币和密钥门限。新消息需注册传输标签、反射类型和映射。保留签名域及发送者绑定，验签后分发，处理门限聚合失败。

共享状态由锁或单一事件循环管理，已释放的实例不得重建。统计改动需核对广播、共识、交付时间、CSV、metrics 和 `benchmark/benchmark/logs.py`。
