# hinas-lan-watch

Zero-dependency Rust LAN monitor for home boxes (aarch64 & armv7 musl static builds).

Web UI on port 18090 with tabs:
- **设备监控**: online/offline tracking, history sessions, custom device names.
- **FRP 配置**: frps settings (verify + backup + rollback), live tunnels via frps Dashboard API, frpc proxy rules, service control.
- **WireGuard**: WireGuard server (`wg0`) management — interface status/start/stop/autostart, [Interface] settings (validated by `wg-quick strip`), peer add/edit/delete with one-click client keypair + PSK generation, hot peer apply via `wg setconf` (no tunnel disconnect when only peers change; automatic service restart and rollback on failure otherwise), live handshake/endpoint/traffic display, one-click client `.conf` export/copy/download.

## Run options
`--port` (default 18090), `--subnet` (default 192.168.1), `--interval` (default 30), `--data` (state.json path), `--title` (page title, default `内网设备监控 · 比特米盒`).

## Build
GitHub Actions builds static musl binaries (`aarch64-unknown-linux-musl` and `armv7-unknown-linux-musleabihf`) using `rustc` directly (no Cargo dependencies).
