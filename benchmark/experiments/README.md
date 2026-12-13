# 实验入口

本地 Docker 依赖见 [requirements-local.txt](../requirements-local.txt)。以下脚本从仓库根目录运行，用 `--topology` 指定 RTT 表、`--output` 指定仓库外的输出目录。默认无出口限速。

| 实验 | 脚本 |
|---|---|
| 全部五个协议 | [run_tockowl_comparison.py](../local/run_tockowl_comparison.py) 加 `--protocols octopus dumbong tockowl fin aleabft --runs 3`，轮换顺序使平均出场位置相同 |
| Octopus、Dumbo-NG、TockOwl-NG | [run_tockowl_comparison.py](../local/run_tockowl_comparison.py) 加 `--protocols octopus dumbong tockowl` |
| Octopus、Dumbo-NG、FIN | [run_protocol_comparison.py](../local/run_protocol_comparison.py) |
| Octopus 输入 0 的等待时间 | [run_octopus_aba_delay_sweep.py](../local/run_octopus_aba_delay_sweep.py) |

[WAN8 规模矩阵](wan8-scale-v2.json) 比较 Octopus 和 Dumbo-NG，每次 200 轮，每笔 250 B。静默节点保留委员会编号，不分配实例。云端操作须按[部署指南](../../DEPLOYMENT.md)逐项取得授权。

核对各副本提交集合。只统计已交付的真实载荷，同时报告交付率。NG 必须交付所有活跃生产者的测量批次，辅助块不计吞吐。

Alea-BFT 使用 `AC-DELIVER` 日志核对交付编号和顺序，不导出载荷哈希。其他四个协议还核对有序载荷哈希。
