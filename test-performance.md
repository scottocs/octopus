# 五协议 AWS 实验与数据采集

比较 Octopus、Dumbo-NG、TockOwl、FIN 和 Alea-BFT。正式实验每笔交易 250 B，每个生产者 50 轮，每配置独立运行 3 次，交错轮换协议顺序。

Octopus 固定 $\ell=2$、$L=5$，前瞻 1 列。Alea-BFT 队列容量固定为 1。

预跑、首档和所有追加档均按委员会总节点数 $n$ 设置 Octopus 的 ABA 等待上限 $D=200\sqrt{n/4}\,\mathrm{ms}$。`--zero-delay-ms 200` 指定 4 节点时的基准值，`--scale-zero-delay` 按 $\sqrt{n/4}$ 缩放后四舍五入到整数毫秒。批大小和静默节点数不影响 $D$。

| 节点数 $n$ | 4 | 8 | 16 | 32 | 64 |
|---|---:|---:|---:|---:|---:|
| 等待上限 $D$（ms） | 200 | 283 | 400 | 566 | 800 |

根 ABA 满足前瞻条件但本批 RQC 不齐时，或行 ABA 仅收到本行部分 RQC 时，最多等待 $D$。收齐 RQC 立即输入 1，超时复查仍不齐则输入 0。本批该行没有 RQC 时立即输入 0。单块 ABA 不额外等待。

| 实验 | 节点数 n | 每块交易数 B | 静默节点数 s |
|---|---|---|---|
| 五协议批大小扫描 | 4、8、16、32 | 从 2000 起分阶段增加 | 0 |
| 五协议扩展性 | 4、8、16、32、64 | 2000 | 0、最大值 |

静默时只测 $f_{\max}=\lfloor(n-1)/3\rfloor$，对应上述五种规模分别为 1、2、5、10、21。静默节点从启动时就不运行，门限仍按完整委员会计算。

## 1. 准备环境

控制机安装 Go 1.25、Python 3.10+ 和 OpenSSH。在 Go 仓库根目录执行，后续命令均在同一终端的 `benchmark/` 下运行。每次新实验使用仓库外的新目录。

```sh
cd benchmark
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r performance/requirements.txt
export STUDY="$HOME/octopus-wan-study"
export ARCH=amd64
mkdir "$STUDY" && cp performance/hosts.example.csv "$STUDY/hosts.csv"
```

- 使用已部署的同规格 Linux EC2，每个活跃节点独占一台，建议至少 2 vCPU。Graviton 主机设 `ARCH=arm64`。安装 Python 3、chrony、sha256sum，确保时钟偏差不超过 5 ms。
- 填写 `hosts.csv` 并扩充至 64 行，节点编号为 0–63。前 8 行使用不同地区，之后每 8 行按相同顺序循环。每个规模使用前 n 行。验证控制机可通过 SSH 别名免交互登录，各节点 IPv4 地址之间的 TCP 9000 端口互通。
- 记录实例规格、地区间 RTT、带宽和采样时段。运行器只管理实验进程，**不会停止 EC2 计费**。开始前核对预算和超时。

## 2. 在 AWS 上预跑

```sh
python -m performance plan --studies scale --max-silent-only --nodes 4 \
  --fixed-batch 2000 --ell 2 --window 5 --zero-delay-ms 200 --scale-zero-delay \
  --rounds 6 --reps 1 --out "$STUDY/check.json"
python -m performance run --plan "$STUDY/check.json" --hosts "$STUDY/hosts.csv" \
  --arch "$ARCH" --timeout 600 --out "$STUDY/pilot"
python -m performance report --out "$STUDY/pilot"
```

确认 10/10 次运行、35 份活跃副本记录通过校验。预跑数据单独保存。

## 3. 采集首档 B=2000

首档的批大小扫描和扩展性实验共用无静默数据。去重后共 **50 个配置、150 次运行**，无静默和最大静默各 75 次。仅首次生成计划，续跑时直接执行原 `run` 命令。

```sh
python -m performance plan --studies batch scale \
  --max-silent-only --rounds 50 --reps 3 --ell 2 --window 5 \
  --zero-delay-ms 200 --scale-zero-delay \
  --batches 2000 --fixed-batch 2000 --out "$STUDY/plan.json"
python -m performance run --plan "$STUDY/plan.json" --hosts "$STUDY/hosts.csv" \
  --arch "$ARCH" --timeout 3600 --out "$STUDY/aws"
python -m performance report --out "$STUDY/aws"
```

## 4. 分阶段追加批大小

| 当前 B | 下一档步长 | 示例 |
|---|---:|---|
| 2000 ≤ B < 20000 | +2000 | 2000、4000、…、20000 |
| 20000 ≤ B < 40000 | +4000 | 24000、28000、32000、36000、40000 |
| B ≥ 40000 | +10000 | 50000、60000、70000、… |

按 n 和协议比较相邻两档的三次运行均值。首次出现**吞吐率持平或下降，且平均区块时延升高**时，后一档为确认点。同一 n 下五个协议同步扫描，最后一个协议确认后再测两档。例如在 20000 确认，继续测 24000、28000。每档每个仍在扫描的规模增加 15 次运行。

首档及每个追加档的 `report` 全部通过后执行以下离线命令。它汇总数据，打印各协议的确认点（`-` 表示尚未确认），仅为仍需测量的规模生成下一档计划。追加档自动沿用首档 `aws/plan.json` 中的等待上限计算规则。

```sh
python batch_sweep.py "$STUDY"
```

按输出设置 B，首次为 4000。运行并校验后重新执行上面的汇总命令，直到显示 `All committee sizes complete.`。

```sh
B=4000
python -m performance run --plan "$STUDY/batch-$B.json" --hosts "$STUDY/hosts.csv" \
  --arch "$ARCH" --timeout 3600 --out "$STUDY/batch-$B"
python -m performance report --out "$STUDY/batch-$B"
```

## 5. 续跑与归档

- 每次只运行一份计划。失败或中断时检查该目录的 `status.csv` 和日志，排除原因后在原 `run` 命令末尾加 `--retry-failed`，再运行 `report`。保持代码、计划、主机清单和参数不变。已成功的运行会跳过。
- `$STUDY/batch-summary.csv` 汇总无静默扫描数据，`tradeoff.png` 和 `tradeoff.pdf` 保存累计吞吐率–时延曲线。用 `python -m performance plot --out "$STUDY/aws"` 生成首档的扩展性、时延分解、纳入率、ABA 和资源开销图。
- 归档 `aws/` 和各 `batch-*/` 下的计划、运行元数据、原始日志及 CSV。`runs.csv` 为逐次记录，`summary.csv` 包含吞吐率、平均时延、P95、纳入率、ABA/MVBA 计时和资源指标，`replicas.csv`、`producers.csv` 用于复核。保留失败次数和未完成档位，公开前移除主机标识、地址和密钥。
