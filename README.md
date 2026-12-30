# homelab

零第三方依赖的 Rust 单二进制家用多设备一体化运维面板，可在 Linux ARM 盒子（比特米盒 / 玩客云 / 我家云）与 Windows 主机上运行。

Web UI（默认端口 `18090`）页签按以下顺序排列：

- **导航**（默认首页）：常用应用快捷入口，内置威力同步 `8886`、frps管理 `7500`、Bt下载 `9091`、网页终端 `7681`，玩客云上额外显示小雅 `5678`；随当前访问主机自动生成地址，带图标与端口连通状态，支持自行添加/编辑/删除自定义链接（`<data>.nav.json` 持久化）。
- **系统状态**：硬件与系统信息、实时 CPU（总/每核）与内存/Swap 占用、磁盘分区与 `lsblk`、网卡、systemd 服务、Docker 容器、可按 CPU/内存排序并过滤的进程列表，3 秒自动刷新。
- **设备监控**：自动识别物理网卡所在网段，ARP/ICMP/TCP + NetBIOS/mDNS 发现在线设备，OUI 厂商与随机/虚拟 MAC 识别、设备类型分类、名称自定义、上下线历史。
- **事件提醒**：陌生设备上线、已知设备离线、IP 变动事件；按 `kind|mac` 去重，支持通用 JSON、钉钉/飞书 Markdown、企业微信 Markdown/文本、Server酱 等 Webhook 推送。
- **FRP 配置**：Linux 上管理 frps/frpc，Windows 上管理本机 FRP 客户端；配置校验、备份回滚、隧道状态与服务控制。
- **WireGuard**：Linux 上管理服务端 `wg0`（接口、Peer、密钥生成、客户端配置导出、热应用）；Windows 上管理本机 WireGuard 客户端隧道。
- **文件浏览**：h5ai 风格目录浏览，支持文本新建/编辑/保存、上传、下载、重命名、复制/移动到、文件信息、打包与删除，含路径越界保护。

## 运行参数

`--port`（默认 18090）、`--subnet`（默认自动识别本机物理网卡网段，可手动覆盖）、`--interval`（默认 30 秒）、`--data`（state.json 路径）、`--title`（页面标题）。

## 构建

GitHub Actions 使用 `rustc` 直接编译，无需 Cargo 依赖，三个平台产物汇总到同一个 Release：

- `homelab_aarch64` (`aarch64-unknown-linux-musl`)
- `homelab_armv7` (`armv7-unknown-linux-musleabihf`)
- `homelab_windows_x64.exe` (`x86_64-pc-windows-msvc`)

Release 从 `v2.0` 起命名（如 `v2.0-<sha>`）。

> 本仓库原名 `hinas-lan-watch`，旧仓库与 Release 链接会自动重定向到 `jobily/homelab`。
