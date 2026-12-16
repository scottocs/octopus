# Octopus 五协议 WAN 性能测试

从 Go 仓库根目录进入 `benchmark/` 执行下文命令。目标环境为已准备的 AWS Linux 主机，每活跃节点独占一台。实验工具不申请、不启停或释放实例。正式主机与本地功能测试分别保存，禁止混用。

## 冻结实验设计

固定 250 B/笔，五协议为 Octopus、Dumbo-NG、TockOwl-NG（基础版 TockOwl 与 NG 交付层组合）、FIN、Alea-BFT。B 为每个生产者每块交易数，ℓ 为 Octopus 的根 ABA 批宽，L 为生产窗口。每个活跃生产者提供 R 个测量位置，默认 R=120，也可取 240。辅助列不计入结果。

| 数据集 | 协议 | n | B | 静默数 s | 用途 |
|---|---|---|---|---|---|
| batch | 五协议 | 4,8,16,32 | 200,600,1000,1400,1800,2200 | 0 | 同时绘制吞吐率、时延随 B 变化及两者权衡 |
| scale | 五协议 | 4,8,16,32,64 | 1000 | 0,1,f | 正常、单故障和最大故障扩展性 |
| faults | 五协议 | 16 | 1000 | 0,1,2,3,4,5 | 观察进入悲观路径的性能变化 |
| faults | 五协议 | 32 | 1000 | 0,1,2,4,6,8,10 | 同上 |
| sensitivity | Octopus | 4,8,16,32 | 1000 | 0,f | ℓ∈{1,2,3} 与 L∈{4,8,12} 全交叉，共 72 点 |
| ablation | Octopus | 16,32 | 1000 | 0,f | 固定 ℓ=2、L=4，前瞻列数 1/2 与输入 0 前等待 0/15 ms 全交叉 |

主对比中 Octopus 使用 ℓ=2、L=4、前瞻 1 列、等待 15 ms，Alea 队列容量为 1。它们是预先选定的对照参数。若先跑独立预实验调参，应给各协议同等预算，在正式采样前锁定参数，禁止按故障数、批量或每次结果事后挑选。要求 L ≥ ℓ + 前瞻列数。窗口仅按完整、连续交付的列数前移。根收到整批证书即可立即输入 1，否则等指定的后续各列分别达到 n−f 张 RQC 后触发。消融实验中的两列前瞻只用于对照。

| n | f=⌊(n−1)/3⌋ | q=n−f |
|---:|---:|---:|
| 4 | 1 | 3 |
| 8 | 2 | 6 |
| 16 | 5 | 11 |
| 32 | 10 | 22 |
| 64 | 21 | 43 |

s 是实际静默数。静默节点保留编号、公钥和门限份额对应的委员会成员资格，不启动进程，从出站地址表剔除。门限始终按 n 生成。仅在 n=3f+1 时 q 才等于 2f+1。结果仅支持已知静默节点模型，运行中突然失联、恶意发送等另做实验。

## 采样与图表

- 每配置至少独立运行 3 次，核心结论可预先指定 5 次。每轮轮换协议顺序与静默位置，同一轮同一规模和故障数的协议使用同一故障集合。独立重复是统计单位，禁止把同次运行的副本当成多次独立重复。
- 五协议对比用相同实例规格、地区映射、密码实现、编译参数、CPU 配额和时钟策略。各地区按编号循环部署，4 节点只占前四个地区，需在论文注明。保留地区间 RTT 基准和采样时段。不额外施加 100 Mbit/s 出口限速。主机要专用，记录实例规格、网络条件、时间同步误差。
- 正文从 batch 和 scale 画吞吐及平均时延两行图。从 scale 中选 n=8,16,32，B=1000，s=0,f 画时延分解。faults 画故障退化曲线。scale 中的 Octopus 画根成功率和每列 ABA 次数。附录放参数热力图、消融、活跃生产者纳入率、P95、CPU、内存和每交易字节数。
- 保留每次结果、样本数和标准差。超时、缺副本、顺序冲突、统计不全单列为失败，不能以 0 或部分吞吐代替。说明既定超时上限与失败次数。

## 执行步骤

### 1. 离线生成计划

控制机使用 Go 1.25、Python 3.10 以上、OpenSSH。项目只需要本目录的 Python 依赖。将实验目录设在 Go 仓库之外，每次正式研究使用新目录。下面的命令从 Go 仓库根目录开始，后续命令在同一终端、同一个 `benchmark/` 目录执行。

```sh
cd benchmark
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r performance/requirements.txt
python -m pytest -q tests/test_agreement.py tests/test_performance.py tests/test_logs.py tests/test_config.py tests/test_tockowl_summary.py
export STUDY="$HOME/octopus-wan-study"
mkdir -p "$STUDY"
python -m performance plan --out "$STUDY/plan.json"
```

默认矩阵去重后共 **281 个配置，843 次运行**。其中五协议主对比有 205 个配置，参数敏感性新增 64 个，消融新增 12 个。同一测量可属于多个图表，分组取 `studies` 标签，不能重复计入样本量。n=4 时单静默与最大静默共用一次测量。生成计划不会连接服务器。

可分阶段生成子计划。独立计划之间不自动去重，正式报告优先使用一份完整计划。生成后不可手改计划内容。每个新计划都需指定未占用的路径。

```sh
python -m performance plan --studies scale --nodes 4 --rounds 6 --reps 1 \
  --out "$STUDY/check.json"
python -m performance plan --studies scale faults --nodes 16 32 \
  --rounds 240 --reps 5 --out "$STUDY/key.json"
```

可用 `--protocols octopus dumbong tockowl fin aleabft` 选择协议，用 `--ell`、`--window`、`--queue` 指定主对比参数。敏感性和消融实验使用表中各自的固定网格。R 需能被所有实际测量的 ℓ 整除。

### 2. 本地功能检查

```sh
python -m performance run --plan "$STUDY/check.json" --local \
  --out "$STUDY/local" --timeout 90
python -m performance report --out "$STUDY/local"
python -m performance plot --out "$STUDY/local"
```

本地用回环 TCP、临时端口及真实签名执行 10 个用例。确认 10/10 成功、35 份活跃副本记录通过复核。此模式无 WAN 仿真或主机资源比较，图表会标明本地验证。

### 3. 准备 AWS 主机

使用已部署的独占 Linux EC2。所有主机配相同实例类型和架构，建议至少 2 vCPU，内存和临时盘先用大规模预实验确认。每台有 Python 3、chrony、sha256sum、可执行的临时目录和可读的 Linux /proc。程序统一设置 GOMAXPROCS=2，Go 二进制由控制机交叉编译，禁用 CGO。

复制 `performance/hosts.example.csv` 到仓库外的 `$STUDY/hosts.csv` 后替换所有示例字段。使用 SSH 配置中的主机别名，事先确认主机公钥与非交互登录，清单内不放私钥、口令或云凭据。

| 列名 | 含义 |
|---|---|
| node_id | 从 0 连续递增，按行号排序。全计划需要 0 到 63 |
| ssh | 本机 OpenSSH 别名，必须与相应 EC2 对应 |
| address | 同一委员会的其他节点可以直接访问的 IPv4 地址 |
| region | 区域名称，前 8 个区域互异，其后按编号模 8 重复 |
| instance_id, instance_type | 实例标识和机型，据实填报 |

检查控制机到各节点的 SSH、节点之间实验端口 TCP 9000 已按实验网络要求连通。清单使用前 n 行，主机地址、别名和实例 ID 均须唯一。保留控制机与各主机同步状态、独立测得的地区间 RTT 表和带宽配置说明。程序不修改网络策略，不自行测量跨区 RTT。切勿以 Docker 模拟 RTT 代替真实部署记录。

正式计费运行前先复核机器数、流量、预算和超时。给每一规模留够时间，尤其是 64 节点的串行共识。运行器只管理本轮节点进程及临时工作目录，结束不会停止 EC2 计费。

### 4. 预验收、执行与恢复

下面的命令会使用清单中的既有服务器。先在独立的 `pilot` 目录做 4 节点验收，不计入正式结果。

```sh
python -m performance run --plan "$STUDY/check.json" --hosts "$STUDY/hosts.csv" \
  --arch amd64 --out "$STUDY/pilot" --timeout 600
python -m performance report --out "$STUDY/pilot"
```

核对实测 RTT、各主机时钟、资源曲线、实际运行时长和交付结果后，才开始正式采集。ARM 主机统一改为 `--arch arm64`。按下列命令分批执行前 10 次，再续跑剩余计划。对于持续故障应先定位，避免反复消耗资源。

```sh
python -m performance run --plan "$STUDY/plan.json" --hosts "$STUDY/hosts.csv" \
  --out "$STUDY/aws" --arch amd64 --timeout 3600 --limit 10
python -m performance run --plan "$STUDY/plan.json" --hosts "$STUDY/hosts.csv" \
  --out "$STUDY/aws" --arch amd64 --timeout 3600
python -m performance report --out "$STUDY/aws"
python -m performance plot --out "$STUDY/aws"
```

- 每次并行下发活跃副本各自的临时配置，复核二进制、委员会门限和配置。节点开始前后检查 chrony 的同步标记和系统偏差，偏差绝对值上限 5 ms。按统一时间启动，节点进程发起时间距计划时间不超过 500 ms。跨机时延仍有时钟误差，保留 `hosts.json` 以便复核。
- `--timeout` 为每个副本的秒数上限，包含启动时两次各 10 秒的等待。完成后统一保留 10 秒服务滞后节点。每个运行串行执行，避免同机抢占。运行器默认遇到失败停止，`--keep-going` 继续其他配置，`--retry-failed` 为失败或中断项创建新尝试。成功项始终跳过，旧尝试保留。
- 续跑要求同一计划、程序、主机清单和参数。代码或环境变更后另开目录。一次只允许一个控制进程操作同一清单和输出目录。中断后检查主机是否仍有本轮进程，等清理结束再续跑。禁止把未验证的结果填入缺失项。
- `report` 根据原始记录重新校验并覆盖派生 CSV。即使未完成也会生成进度表并返回非零退出码。仅在所有计划项成功后执行 `plot`。失败原因和重试次数必须一并披露，不能只展示成功试验。

## 指标及验收

| 指标 | 计算方式 |
|---|---|
| 有效 TPS | 每副本真实按序交付块数 × B，除以首个纳入区块广播到最后交付的秒数。完整有限负载口径，包含起止阶段，不含未纳入交易和空块 |
| 平均时延 | 每个真实区块从生产者广播至本副本按序交付的秒数，先在副本内取平均，再平均所有活跃副本 |
| P95 | 每次运行汇集所有活跃副本的逐块时延，按排序位置 0.95 × (样本数−1) 线性插值，再跨独立重复取平均 |
| 时延分解 | 广播、等待、参与共识至按序交付。每块阶段边界截到广播至提交区间，共识边界不早于广播结束，避免重叠重复计时 |
| 比值 | 配置平均 TPS ÷ 配置平均时延（秒），仅作辅助指标 |
| 纳入率 | 真实交付区块数 ÷ ((n−s) × R)。分母是活跃节点的计划位置，区分于实际发出的提案数。逐生产者同时报告各自纳入量 ÷ R 和最低值 |
| 乐观成功率 | 根决定 1 的数量 ÷ 根决定总数，使用决定值，不能用各副本输入 1 的比例代替 |
| 每列 ABA | (根决定数 + 行 ABA 数 + 递归细分 ABA 数) ÷ R。另核对根总数为 R/ℓ，行数为 n × 根决定 0 次数 |
| DQC 率 | 空位置数 ÷ (n × R)，包含静默生产者的位置，不等于 1 减活跃纳入率 |
| 恢复 | 分别统计决定 1 后缺载荷的次数、PULL 尝试次数、通过 PULL 安装的载荷数和 RQC 数。后两项独立计数，同一位置可分别计入，迟到的 CBC 不计为 PULL |
| 资源 | 每秒采样，CPU 为进程占主机可用核的平均百分比，RSS 取跨副本峰值。所有专用主机非回环接口发送字节增量求和，除以一份已交付交易数。包括启动和收尾，属于主机观测值，不能视作理论协议消息数 |

统计同一配置的独立重复均值和样本标准差。单次运行没有标准差。不同协议的可用性事件不同，Octopus 使用本地首次验证的 RQC，Alea 使用 VCBC 交付或恢复，FIN 使用 RBC 交付，两个 NG 协议使用后继证据或恢复记录。共识开始分别取 Octopus 首次参与相关 ABA、Alea 成功轮发起 ABA、FIN 提议位图及 NG 对应排序实例启动。阶段值受并发与恢复影响，端到端时延是主要比较指标。

逐副本检查完整日志、无 watchdog、无重复数据编号、无静默节点载荷、计时样本与交付集合一致、阶段之和及 TPS 与日志一致。五协议重算并比较有序日志哈希。Octopus 还要求完整的 nR 个决定位置，两个 NG 实现要求全部活跃载荷，FIN 每轮至少 q 个，Alea 另核对 AC-DELIVER 顺序。若任一 Alea 副本使用模拟的 FILL-GAP 占位值，则整次运行无效。所有验证仅针对本次执行。

## Octopus ABA 与 Dumbo-NG MVBA 的实例时延

两个协议单独导出每个副本从**首次本地提议到首次本地决定**的耗时。Octopus 在首次发送 INIT 前开始计时，在 ABA 输出决定、交给消费者之前停止。Dumbo-NG 在首次接受本地输入、准备发送 PB1 时开始计时，跨视图保留起点，在本地决定、广播 HALT 和恢复数据之前停止。只纳入交付了测量载荷的 MVBA epoch，每个 epoch 计一次。

原有 `agreement_s` 按已交付块计，起点取广播完成和共识开始中较晚的一刻，终点为本地按序交付。它可包含多个 ABA、恢复及等待前序高度的时间。同一个 MVBA 决定涉及的区块越多，在这个指标中的权重就越大。比较单个协议实例时使用 `aba_root_ms` 和 `mvba_ms`。

### 本地 Docker WAN 补测

2026 年 12 月 17 日，以提交 `69b68ee3e72a` 的独立计时副本补测。n=12，s=0，B=2000，R=30，250 B/笔，ℓ=2，L=4，前瞻 1 列，输入 0 前等待 15 ms。四地区网络模拟，真实门限签名，每容器 1 CPU、1 GiB 内存，12 个容器共享 10 个 Docker CPU。以下结果单列，不并入 AWS 矩阵。

| 计时对象（ms） | 运行 1 | 运行 2 | 运行 3 | 均值 ± 样本标准差 | 有效配对 / 副本观测 |
|---|---:|---:|---:|---:|---:|
| Octopus 根 ABA | 156.7 | 169.2 | 172.3 | 166.1 ± 8.2 | 540 / 540 |
| Octopus 行 ABA | 161.3 | 148.5 | 174.2 | 161.3 ± 12.9 | 1,728 / 1,728 |
| Octopus 递归细分 ABA | 214.4 | — | — | 214.4（单次） | 144 / 144 |
| Octopus 全部 ABA 实例 | 166.4 | 154.6 | 173.5 | 164.8 ± 9.6 | 2,412 / 2,412 |
| Octopus 根提议至整批最后一个必要决定 | 350.3 | 199.7 | 197.4 | 249.1 ± 87.6 | 540 / 540 |
| Dumbo-NG MVBA | 734.4 | 673.3 | 678.9 | 695.5 ± 33.8 | 479 / 480 |

本组 MVBA 实例的平均时延约为根 ABA 的 **4.19 倍**。根 ABA 覆盖 24 个槽。若根输出 0，还要等待并行的行 ABA 和必要的递归细分。整批耗时取各槽最终决定时间的最大值减去根提议时间，包含空槽，不能将并行实例的耗时相加。MVBA 每次选定的载荷数可变，倍数仅适用于此处的实现和负载。

三次运行各有 15 个根 ABA，分别有 8、12、13 个输出 1，合计 **33/45（73.3%）**。算上 144 个行 ABA 和 12 个递归细分 ABA，共 **201 个逻辑 ABA 实例**，平均每列 2.23 个。Dumbo-NG 共 40 个纳入测量的 MVBA epoch。一个副本在本地提议前就已决定，对应时延留空。预检缺少提议时间的记录已排除，运行 1 与主机 Go 测试重叠后用相同二进制重测了两个协议。所有纳入的运行均通过交付集合及有序日志校验。

### 统计及复核

- 原始文件为每个活跃副本的 `stats/node<i>_agreement.csv`。`start,end` 是 ABA 的闭区间端点，行内步长为 n。MVBA 两列均为 epoch，`view` 为决定视图，`payloads` 为本次实际纳入的块数。ABA 的 `bit` 是决定值。`enter_ns` 记录首次参与该 ABA 或创建 MVBA 状态的时间。`propose_ns`、`decide_ns` 是同一进程单调时钟的偏移量，不能跨节点相减。
- 单次运行在所有有效副本与实例配对上求均值。没有先行本地提议时，`propose_ns` 和 `propose_to_decide_ms` 均留空，仍计入决定数。跨运行等权求均值及样本标准差，未执行的类别不补零。
- 在 `runs.csv` 查看 `aba_instances`、`mvba_instances`（每次运行的逻辑实例数）、`fast_path_rate` 和 `aba_per_column`。每个 Octopus 副本日志中的 `ABA Instance count` 应等于协议 JSON 的 `events` 内 `root_true + root_false + row_aba + refinement_aba`。根输出 1 的比例为 `root_true / (root_true + root_false)`，不对副本数求和。
- 时延字段为 `aba_root_ms`、`aba_row_ms`、`aba_refinement_ms`、`aba_all_ms`、`aba_batch_ms` 和 `mvba_ms`。同一前缀的 `_pairs` 和 `_observations` 分别给出有效配对及全部副本观测数。`summary.csv` 另列 `_ms_sd` 和 `_ms_runs`。旧归档仍可复算原有指标，缺少逐实例记录时无法追溯该项时延。

从 `benchmark/` 执行以下命令可在独立目录采集相同规模的 Docker 对比。上文的回环检查和 AWS 采集也会自动输出实例计时。

```sh
python local/run_tockowl_comparison.py --topology experiments/four-region-rtt.csv \
  --output "$STUDY/docker-aba-mvba" --protocols octopus dumbong \
  --nodes 12 --batch-sizes 2000 --rounds 30 --runs 3 --faults 0 \
  --allow-oversubscription
```

## 输出清单

| 文件 | 用途 |
|---|---|
| plan.json、campaign.json | 去重后的运行表、静默编号、协议参数、程序和清单哈希、架构及超时 |
| 每个运行目录下的 attempt-NNN/ | 单次尝试的 case.json、status.json、日志、逐块时间 CSV、Octopus 或 Dumbo-NG 的逐实例时间 CSV、协议 JSON，AWS 另有主机信息和资源采样 |
| status.csv | 等待、失败、中断、无效和成功记录 |
| runs.csv、summary.csv | 独立试验结果、分组均值和标准差、已完成与失败次数 |
| replicas.csv、producers.csv | 副本级数据与生产者级纳入率，通过 id 关联运行 |
| figures/ | PDF 与 PNG。折线图的误差线为样本标准差，热力图颜色在各子图内归一化，跨图比较读取数值 |

发布前归档源码版本、运行计划、主机规格、RTT、时间段、失败记录和复算结果。公开数据前去除主机地址与实例标识。不要上传节点私钥或临时 YAML。论文中对前瞻、输入 0 等待和实验拓扑的描述应与本次实际配置一致。
