# 阿里云 WAN8 部署

在 `benchmark/` 执行 [Fab 任务](benchmark/fabfile.py)。创建、启动、停止、释放资源和任何计费操作都须逐项获得用户明确授权。

## 环境

- 按 [settings.aliyun.example.json](benchmark/settings.aliyun.example.json) 配置。真实设置、RAM 凭据和 SSH 私钥仅留在本地，不写入 Git、日志或 manifest。
- 按 `node_id % 8` 映射到弗吉尼亚、硅谷、法兰克福、迪拜、东京、香港、新加坡、雅加达。静默节点保留编号和密钥，不分配 ECS。
- 每区使用专用 VPC、vSwitch、安全组和密钥对。SSH 只允许控制机访问。P2P 和 ICMP 规则按节点临时添加，释放前撤销。
- 默认 `ecs.c9i.large`，2 vCPU、4 GiB、20 GiB 系统盘，`GOMAXPROCS=2`。按量付费，公网按出流量计费。先小规模验证并估算成本。

RAM 需具备 ECS 查询镜像、可用区、库存、安全组、密钥对和实例的权限，以及实例创建、启停、删除和安全组规则增删权限。初始化还需管理 VPC、vSwitch、安全组和密钥对。

## 预检和运行

`doctor` 检查本地设置，`plan` 查询库存并估算用量。以下示例使用 16 个逻辑节点，其中 5 个静默。

```sh
fab aliyun-doctor
fab aliyun-plan --nodes=16 --protocols=octopus,dumbong \
  --batch-sizes=100,200,500,1000,2000 --faults=max --duration=360 --runs=1
```

获授权后，替换 `CAMPAIGN_ID` 并执行相应操作。

```sh
fab aliyun-campaign --campaign=CAMPAIGN_ID --nodes=16 \
  --protocols=octopus,dumbong --batch-sizes=100,200,500,1000,2000 \
  --faults=max --duration=360 --runs=1 --confirm=true
```

[运行程序](benchmark/aliyun/runner.py) 退出时释放实例。服务端自动释放时限为 120 分钟。用 `fab aliyun-info --campaign=CAMPAIGN_ID` 核查。人工释放前须核对标签并单独获授权，再执行 `fab aliyun-destroy --campaign=CAMPAIGN_ID --confirm=true`。稀疏部署不支持通过通用启停恢复节点映射。

在 `download/aliyun/<campaign>/<protocol>/<config>/run-NNN/` 检查日志、时间和资源 CSV、metrics、manifest。排除超时、崩溃、重复提交和记录缺失，按[实验口径](benchmark/experiments/README.md)核对结果。
