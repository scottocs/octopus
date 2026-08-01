# 阿里云 WAN8 benchmark 部署与省钱指南

本文描述当前活动的阿里云 runner。历史 AWS runner、部署说明和远程结果已冻结在
`archive/aws-benchmark/`，活动代码不会再导入 AWS 模块。

## 实验拓扑与固定口径

论文 WAN 实验固定为 8 个节点，每区 1 台 `ecs.c9i.large`（2 vCPU、4 GiB），
节点顺序如下，不能在不同地域混用实例族：

1. `us-east-1`：美国弗吉尼亚
2. `us-west-1`：美国硅谷
3. `eu-central-1`：德国法兰克福
4. `me-east-1`：阿联酋迪拜
5. `ap-northeast-1`：日本东京
6. `cn-hongkong`：香港
7. `ap-southeast-1`：新加坡
8. `ap-southeast-5`：印度尼西亚雅加达

公网出口上限固定为 100 Mbps。样例默认 `PostPaid`、`PayByTraffic`、20 GiB
系统盘和 120 分钟服务端自动释放。100 Mbps 是带宽上限，不是实际持续流量；
按流量计费时仍应以各地域当日价格和实际出网字节为准。

## 凭据与最小权限

runner 默认使用阿里云 SDK 标准凭据链；也可以在 `settings.aliyun.json` 的
`credentials_file` 中指定实验专用 AccessKey 文件。该文件只允许包含
`AccessKeyId` 和 `AccessKeySecret`，内容不会进入 manifest 或日志。不要使用
PowerUser/Administrator 凭据跑实验。建议新建实验专用 RAM 用户或角色，仅授予：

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
        "ecs:CreateSecurityGroup",
        "ecs:DescribeKeyPairs",
        "ecs:ImportKeyPair",
        "ecs:DescribeInstances",
        "ecs:RunInstances",
        "ecs:DeleteInstances",
        "ecs:StartInstances",
        "ecs:StopInstances",
        "ecs:AuthorizeSecurityGroup",
        "ecs:RevokeSecurityGroup"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "vpc:DescribeVpcs",
        "vpc:CreateVpc",
        "vpc:DescribeVSwitches",
        "vpc:CreateVSwitch"
      ],
      "Resource": "*"
    }
  ]
}
```

先用 RAM 权限模拟或一次只读 `aliyun-plan` 验证策略；若账户的资源组、标签或
组织策略另有限制，再按错误信息收窄地补充权限，不要直接回退到超级用户。

Windows PowerShell 可在当前终端临时注入凭据，`Read-Host` 避免把明文写入命令历史：

```powershell
$env:ALIBABA_CLOUD_ACCESS_KEY_ID = Read-Host "RAM AccessKey ID"
$env:ALIBABA_CLOUD_ACCESS_KEY_SECRET = Read-Host "RAM AccessKey Secret"
```

实验完成后关闭终端，或删除这两个进程环境变量。不要把 AccessKey 值写入
`settings.aliyun.json`、Git、日志或归档；配置文件中只保存受限凭据文件的路径。
阿里云 API 凭据和 ECS SSH 私钥是两套独立凭据。

## 每地域一次性基础设施

在 8 个地域分别准备 VPC、vSwitch、安全组和同名 SSH key pair。把同一公钥导入
每个地域，并保证 `ssh.key_name` 在八区一致。每个安全组预先只开放：

- TCP 22：来源为控制机当前公网 IPv4 的 `/32`；
- 出站：允许节点访问其他公网节点和软件源；
- 不要预先向 `0.0.0.0/0` 开放 TCP 9000。

runner 创建实例后，会并行将另外 7 个节点的公网 `/32` 加入各区安全组，开放
TCP 9000 和 ICMP；释放前会尽力撤销这些临时规则。安全组最好为本实验专用，
不要与生产实例共用。

复制样例，填写凭据文件、SSH 私钥和控制机公网 `/32`，再运行幂等 bootstrap：

```powershell
cd C:\Users\kanla\Desktop\Project\octopus\benchmark
Copy-Item settings.aliyun.example.json settings.aliyun.json
.\.venv\Scripts\fab.exe aliyun-bootstrap --confirm=true
```

bootstrap 会并行创建或复用每区带项目标签的 VPC、vSwitch、专用安全组和 SSH
key pair，并自动回填 `zone_id`、`vpc_id`、`v_switch_id`、`security_group_id`。
这些基础资源本身不创建 ECS、公网 IP 或云盘；重复运行不会重复创建同名带标签资源。
`controller_cidr` 必须是单个 IPv4 `/32`；`key_path` 指向本地 SSH 私钥，旁边需有
同名 `.pub` 公钥。真实配置已由 `.gitignore` 排除。

## 安装和只读检查

```powershell
cd C:\Users\kanla\Desktop\Project\octopus\benchmark
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\fab.exe aliyun-doctor
.\.venv\Scripts\fab.exe aliyun-plan --nodes=8 --protocols=octopus,sdumbo,dumbong,aleabft --runs=1
```

`aliyun-doctor` 只校验本地配置。`aliyun-plan` 只调用查询 API，并行检查八区指定
可用区的镜像和 `ecs.c9i.large` 库存，同时输出实验活动时长、实例小时和 100 Mbps
持续跑满时的理论出网流量上界。它不创建资源，也不代表最终账单价格。

如果任一区缺货，先在八区寻找另一款共同可用的 2 vCPU、4 GiB 规格，再统一修改
`instance.type` 并重新运行 plan；不要按地域混用实例族，否则论文中的 CPU 基线不一致。

## 一键实验

先做短时单协议冒烟，再扩大参数：

```powershell
.\.venv\Scripts\fab.exe aliyun-campaign `
  --campaign=wan8-smoke-20260801 `
  --nodes=8 `
  --protocols=octopus `
  --batch-sizes=1000 `
  --duration=60 `
  --runs=1 `
  --confirm=true
```

`--confirm=true` 是所有计费变更任务的强制保护。完整流程为：

1. 创建实例前在本地交叉编译 Linux amd64 节点和配置生成器；
2. 并行创建八区按量实例，并设置服务端自动释放时间；
3. 并行等待 SSH、校验并上传带 SHA-256 的运行 bundle；
4. 并行上传八个节点配置，检查 NTP 偏差并采样 8×8 WAN RTT/丢包；
5. 用统一 UTC `T0` 启动，运行节点和资源采集器；
6. 并行停止、打包和下载八台实例的结果；
7. 在 `finally` 中立即释放实例；
8. 释放后才在本地解析日志、汇总资源数据并画图。

实验活动时长加 30 分钟预留若超过 `auto_release_minutes`，campaign 会在创建实例前
拒绝运行，避免服务端 watchdog 在实验中途回收实例。正常成功或失败都会立即调用
释放；120 分钟自动释放只是控制机断网或进程崩溃时的第二道保险。

## 结果与资源监控

新结果位于：

```text
benchmark/download/aliyun/<campaign>/<protocol>/<config>/run-NNN/
```

每次 run 包含原配置、节点日志、原协议 stats、`manifest.json` 及每节点每秒资源
CSV。资源字段包括系统/进程 CPU、相对 2-vCPU 容量的 CPU 百分比、RSS、系统内存、
累计收发字节和 Mbps、进程磁盘 I/O、TCP 重传及已建立连接数。解析后生成
`resources/summary.csv` 和 CPU、收发带宽、内存时序图。campaign 级文件还记录：

- Git commit 和工作树是否 dirty；
- 实例 ID、地域、可用区和公网 IP；
- 镜像、自动释放时间、二进制与 bundle SHA-256；
- 运行前后完整 WAN 拓扑采样；
- 每个下载 artifact 的 SHA-256。

只有八个节点的日志、metrics 和资源 CSV 全部存在，run 才会标记为下载成功。

## 费用控制建议

- 正式实验优先用 `aliyun-campaign`，不要手工 create 后让实例等待。本地编译、参数
  校验在创建前完成；SSH、上传、探测、下载均并行。
- 先跑 60 秒、单协议、单 batch 的冒烟，确认八区连通、时钟和输出完整后再跑矩阵。
- `PayByTraffic` 适合间歇性 benchmark。100 Mbps 每节点若持续跑满，一小时理论上限
  约 45 GB，八节点约 360 GB；真实费用通常主要取决于各地域公网出流量单价。
- 根据 `resources/summary.csv` 的实际 `tx_gib` 估算下一轮，不要用带宽上限代替实际量。
- 短暂停机可用 `aliyun-stop --confirm=true` 的节省停机模式，但系统盘仍可能计费，
  公网 IP 也可能变化。`aliyun-start` 会重新等待实例并重建节点 `/32` 规则。若不确定
  是否很快复用，直接 destroy 后重建通常更省钱、更干净。
- 不建议论文正式轮次使用抢占式实例；中断和异构宿主噪声会影响可复现性。样例固定
  `spot_strategy=NoSpot`。
- 不要使用 NAT 网关、共享带宽包或跨区专线，除非它们本来就是论文变量；这些资源
  可能产生独立持续费用并改变“真实公网 WAN”路径。

## 故障处理和兜底释放

查看某 campaign 的精确标签实例：

```powershell
.\.venv\Scripts\fab.exe aliyun-info --campaign=wan8-smoke-20260801
```

立即释放该 campaign 的所有匹配实例，包括已停止或暂时没有公网 IP 的实例：

```powershell
.\.venv\Scripts\fab.exe aliyun-destroy `
  --campaign=wan8-smoke-20260801 `
  --confirm=true
```

销毁只按 `Project`、`Campaign`、`Role` 三个精确标签定位，不会按模糊名称批量删除。
若控制机完全失联，ECS 的 `auto_release_time` 最终会兜底；仍应在控制台按相同标签
确认八区都没有残留实例、云盘或临时公网资源。
