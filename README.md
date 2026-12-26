# hinas-lan-watch

Zero-dependency Rust LAN monitor for home boxes (aarch64 & armv7 musl static builds).

Web UI on port 18090 with tabs (in order):
- **系统状态** (default first tab): hardware/OS config (model, CPU model/cores/frequency, arch, kernel, uptime, temperatures), live CPU (total & per-core) and memory/Swap usage bars, storage partitions & `lsblk`, network interfaces, running/failed systemd services, running Docker containers, and top processes sortable by CPU or memory with filtering. Auto-refresh every 3s.
- **设备监控**: online/offline tracking, history sessions, custom device names.
- **FRP 配置**: frps settings (verify + backup + rollback), live tunnels via frps Dashboard API, frpc proxy rules, service control.
- **WireGuard**: WireGuard server (`wg0`) management — interface status/start/stop/autostart, `[Interface]` settings, peer management with one-click client keypair/PSK generation and client `.conf` export, hot apply via `wg setconf`, live handshake/endpoint/traffic display.

## Run options
`--port` (default 18090), `--subnet` (default 192.168.1), `--interval` (default 30), `--data` (state.json path), `--title` (page title).

## Build
GitHub Actions builds static musl binaries (`aarch64-unknown-linux-musl` and `armv7-unknown-linux-musleabihf`) using `rustc` directly (no Cargo dependencies).
