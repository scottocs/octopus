# Octopus AWS 部署完整流程

本文档给出将 `octopus` / `sdumbo` / `dumbong` / `aleabft` 四个协议部署到 AWS 并运行 benchmark 的完整步骤。

## 1. 目标与整体流程

部署链路如下：

1. 本地准备 Python + Go 环境。
2. 配置 AWS 凭证与 EC2 SSH key。
3. 配置 benchmark 参数（仓库、端口、实例规格、协议参数）。
4. 用 Fabric 创建 AWS 实例。
5. 在远端机器安装基础依赖（无需 Go），本地交叉编译二进制并上传。
6. 本地生成每个节点的 YAML 配置并上传到对应实例。
7. 远端启动节点并运行协议。
8. 下载日志和统计文件，生成结果摘要。
9. 用完销毁实例，避免继续计费。

## 2. 前置条件

### 2.1 本地环境

- 操作系统：Windows / Linux / macOS 均可
- Python 3.10+
- Go 1.25+（本地必需，用于交叉编译 Linux amd64 二进制）
- AWS CLI 已安装
- 可访问 AWS（无需远端访问 GitHub，采用本地编译）

**Windows 用户注意**：

- Python 脚本会自动处理交叉编译的环境变量设置，无需手动配置
- 确保 `go` 命令在 PATH 中可用（打开 PowerShell 执行 `go version` 验证）
- 私钥路径在 `settings.json` 中使用正斜杠或双反斜杠（如 `C:/Users/yourname/.ssh/AWS` 或 `C:\\Users\\yourname\\.ssh\\AWS`）

### 2.2 AWS 准备

- 一个可用 AWS 账号
- IAM 用户具备 EC2 权限（创建/启动/停止/终止实例、安全组）
- 在将使用的每个 region 中创建同名 EC2 Key Pair（例如 `gnosis`）
- 本地保存私钥文件（例如 `~/.ssh/AWS`）

## 3. 仓库与依赖安装

在项目根目录执行：

```bash
cd benchmark
pip install -r requirements.txt
```

`requirements.txt` 需要包含：

- `boto3`
- `fabric`
- `matplotlib`
- `pyyaml`

## 4. AWS 凭证配置

在本地执行：

```bash
aws configure
```

填写：

- AWS Access Key ID
- AWS Secret Access Key
- Default region（可随意，脚本会按 settings.json 的 region 列表操作）
- Output format（建议 json）

## 5. 配置 benchmark/settings.json

编辑文件：`benchmark/settings.json`

关键字段说明：

- `key.name`: AWS EC2 Key Pair 名称（每个 region 都要有同名 key）
- `key.path`: 本地私钥绝对路径
- `port.p2p`: 节点 P2P 端口（默认 9000）
- `repo.name`: 仓库目录名（默认 `octopus`）
- `repo.url`: 仓库地址（注：采用本地编译，私有仓库也可正常使用，远端无需访问）
- `repo.branch`: 要部署的分支
- `instances.type`: EC2 机型（如 `m5d.xlarge`）
- `instances.regions`: 部署 region 列表

示例（Linux/macOS）：

```json
{
  "key": {
    "name": "gnosis",
    "path": "/home/yourname/.ssh/AWS"
  },
  "port": {
    "p2p": 9000
  },
  "repo": {
    "name": "octopus",
    "url": "https://github.com/scottocs/octopus",
    "branch": "main"
  },
  "instances": {
    "type": "m5d.xlarge",
    "regions": [
      "us-east-2",
      "eu-north-1",
      "ap-northeast-1",
      "ap-southeast-2"
    ]
  }
}
```

示例（Windows）：

```json
{
  "key": {
    "name": "gnosis",
    "path": "C:/Users/kanla/.ssh/AWS"
  },
  "port": {
    "p2p": 9000
  },
  "repo": {
    "name": "octopus",
    "url": "https://github.com/scottocs/octopus",
    "branch": "main"
  },
  "instances": {
    "type": "m5d.xlarge",
    "regions": [
      "us-east-2",
      "eu-north-1",
      "ap-northeast-1",
      "ap-southeast-2"
    ]
  }
}
```

## 6. 配置 benchmark 参数（fabfile.py）

编辑文件：`benchmark/fabfile.py`

### 6.1 remote() 中的 bench_params

可配置项：

- `nodes`: 节点规模（列表）
- `tx_size`: 交易大小（字节）
- `faults`: 故障节点数
- `duration`: 单次运行等待时长（秒）
- `runs`: 重复次数
- `protocol`: `octopus` / `sdumbo` / `dumbong` / `aleabft`
- `batch_size`: 批量大小
- `round`: 轮数
- `log_level`: 日志级别
- `aba_row_threshold`: Octopus 参数
- `producer_space`: Octopus 参数

建议先用小规模参数做冒烟测试：

```python
bench_params = {
    'nodes': [4],
    'tx_size': 200,
    'faults': 0,
    'duration': 120,
    'runs': 1,
    'protocol': 'octopus',
    'batch_size': 500,
    'round': 50,
    'log_level': 1,
    'aba_row_threshold': 1,
    'producer_space': 51,
}
```

### 6.2 create() 参数

`fab create --nodes=4` 的含义是：每个 region 创建 4 台实例。

## 7. 执行部署命令（标准顺序）

以下命令都在 `benchmark` 目录执行：

```bash
cd benchmark
.\.venv\Scripts\Activate.ps1
```

### 7.1 创建实例

```bash
fab create --nodes=1
```

说明：如果 settings.json 里有 4 个 region，则总实例数为 `4 * 1 = 4`。

### 7.2 查看实例信息

```bash
fab info
```

确认所有实例已分配公网 IP。

### 7.3 安装远端基础依赖

```bash
fab install
```

该步骤会在每台机器上：

- 执行 `apt-get update && apt-get upgrade -y`
- 执行 `apt-get autoremove -y`
- **不安装 Go** （采用本地交叉编译）
- **不 clone 仓库** （二进制由本地上传）

### 7.4 运行远端 benchmark

```bash
fab remote
```

该步骤会自动完成：

1. **本地交叉编译**：Python 脚本自动设置环境变量 `GOOS=linux GOARCH=amd64 CGO_ENABLED=0`，执行 `go build -o octopus-node .`（在 Windows 上也会自动处理）。
2. **并行上传二进制**：将编译好的 `octopus-node` 并行上传到所有远端节点。
3. 本地执行 `config_gen` 生成 `node{i}_0.yaml`。
4. 上传每个节点对应配置到对应实例。
5. 远端通过 tmux 启动节点进程。
6. 等待运行结束并回收进程。
7. 下载节点日志与 stats 文件。
8. 解析 stats 并写入结果文件。

### 7.5 查看日志摘要

```bash
fab logs
```

### 7.6 停止正在运行的 benchmark 进程（必要时）

```bash
fab kill
```

### 7.7 停机 / 开机 / 销毁

```bash
fab stop
fab start --max=10
fab destroy
```

强烈建议测试结束后执行 `fab destroy`，避免实例持续计费。

## 8. 输出文件说明

运行后本地会出现：

- `benchmark/logs/`
  - `node-0.log`, `node-1.log`, ...
- `benchmark/stats/`
  - `node0_data.csv`, `node1_data.csv`, ...
  - `node0_metrics.log`, `node1_metrics.log`, ...
- `benchmark/results/`
  - `bench-{nodes}-{rate}-{tx_size}-{faults}.txt`

## 9. 多协议切换方式

只需修改 `fabfile.py` 的 `bench_params['protocol']`：

- `octopus`
- `sdumbo`
- `dumbong`
- `aleabft`

然后重新执行：

```bash
fab remote
```

## 10. 常见问题与排查

### 10.1 SSH 连接失败

检查：

- `settings.json` 中 `key.name` 是否与 AWS Key Pair 一致
- `key.path` 是否为私钥真实路径
- 私钥权限是否正确

### 10.2 本地编译失败

检查：

- 本地 Go 版本是否 >= 1.25（`go version`）
- 本地项目是否有编译错误（`go build ./...`）
- 本地项目依赖是否完整（`go mod tidy && go mod download`）

**手动测试交叉编译（Windows PowerShell）**：

```powershell
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"; go build -o octopus-node .
```

**手动测试交叉编译（Windows CMD）**：

```cmd
set GOOS=linux && set GOARCH=amd64 && set CGO_ENABLED=0 && go build -o octopus-node .
```

### 10.3 找不到 stats 文件

检查：

- 节点是否正常启动（看 `logs/node-*.log`）
- `--stats-dir` 是否为 `./stats`
- 节点是否跑完至少一轮并完成统计导出

### 10.4 节点数较大时配置错位

当前 `config_gen` 使用字符串排序，`node10` 可能排在 `node2` 前。建议先使用小规模（<10 节点）验证流程；大规模前建议将节点命名改为零填充格式（如 `node00`, `node01`）。

## 11. 推荐执行模板（最小可用）

```bash
cd benchmark
pip install -r requirements.txt
aws configure

# 修改 settings.json 与 fabfile.py 后
fab create --nodes=1
fab info
fab install
fab remote
fab logs
fab destroy
```

以上流程跑通后，再逐步增加 `nodes`、`faults`、`round`、`runs`。
