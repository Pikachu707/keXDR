# keXDR 双机部署

| 机器 | 作用 |
|---|---|
| GPU 机器（如 RunPod A100 80 GB） | 用 vLLM 跑模型，只监听本机的 `127.0.0.1:8000` |
| Linux 服务器（虚拟机或物理机） | eBPF 采集器、编排器、实时 AI 研判、仪表盘（Docker） |

服务器通过一条 SSH 隧道访问 GPU 机器上的模型。隧道用服务器自己生成的专用密钥，GPU 机器只允许这把密钥转发到 `127.0.0.1:8000`，不能登录 shell，也不能转发到别的端口。你的私钥只留在你自己的电脑上。

所有命令都在你的电脑（macOS 或 Linux）上、本目录里执行。

## 部署

1. `cp deploy.conf.example deploy.conf`，填上两台机器的地址、端口、SSH 密钥和模型。`deploy.conf` 已写进 `.gitignore`，你的地址不会被提交到仓库。
2. 运行：

```bash
./deploy_all.sh
```

脚本会依次做五件事：
1. 检查能否 SSH 到两台机器。
2. 在 GPU 机器上安装 vLLM，在后台启动模型。磁盘剩余 ≥ 80 GB 时用 Qwen2.5-32B-Instruct，否则用它的 AWQ 版本。
3. 把上一级目录的 keXDR 打包传到服务器，安装 Docker，生成隧道密钥。
4. 把隧道公钥加到 GPU 机器上（只允许端口转发）。
5. 在服务器上建立隧道（systemd 服务，断线自动重连），写好 `.env`，启动 keXDR。

## 日常使用

```bash
./deploy_all.sh status      # 模型、隧道、各服务的状态
./deploy_all.sh dashboard   # 打开仪表盘隧道，并自动在浏览器中打开 http://127.0.0.1:8080/
./deploy_all.sh alerts      # 实时告警流
./deploy_all.sh update      # 只更新服务器上的 keXDR 代码（保留配置、数据和模型）
./deploy_all.sh stop        # 停止服务器上的 keXDR 和 GPU 机器上的 vLLM
```

本地 8080 端口被占用时：`DASH_LOCAL_PORT=9090 ./deploy_all.sh dashboard`。

仪表盘右上角可以切换 **Cases** 和 **Whole graph**：
- Cases 是已送审的 community。
- Whole graph 是当前图里的所有 community，包括还没关闭的。

点开任意一个，图都可以在 Timeline（按时间）和 Links（按连接关系）之间切换。

## 说明

- **模型下载**：第一次启动时，GPU 机器要下载模型权重（32B 约 65 GB）。下载期间研判会自动等待；规则告警不依赖模型，会立即出现。
- **AI 结论出现的时间**：一个 community 要 30 分钟没有新的边才会关闭并送审；一直活跃的 community 要满 6 小时才送审。所以 AI 结论会比规则告警晚出现。测试时可以在服务器的 `/opt/kexdr/.env` 里调短这几个时间（见主 README 的 *When a community reaches the model*）。
- **上下文超长**：如果模型报上下文超长，研判会自动缩小送给模型的内容并重试，不需要手动处理。
- **GPU 机器重启**：RunPod pod 重启后，vLLM 进程和 `authorized_keys` 里加的条目会丢失，重新运行 `./deploy_all.sh` 即可。服务器上的数据和 `.env` 都会保留。
- **服务器要求**：服务器必须是虚拟机或物理机（有完整内核），容器里跑不了 eBPF，脚本会先检查。
- **仪表盘访问**：仪表盘只监听服务器本机，请用 `./deploy_all.sh dashboard` 通过 SSH 隧道访问。
