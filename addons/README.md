# 自定义扩展包：Sing-Box 安全分流代理 & Meta Muse AI

本目录提供两个面向 **Tesla PlaidBox（v2.9+）** 的独立扩展应用包（`.tpkg.tar.gz`），可直接放入制作工具的 `payload/tesla-autoinstall/pkgs/` 目录随 U 盘离线一键安装：

1. **`singbox.proxy`（L4 权限）**：内置官方纯静态 `sing-box`（musl `linux/amd64`）与 `singbox-ctl` 辅助引擎，支持**车屏二维码 + 手机扫码传配置**（方式 A）及车屏手动粘贴导入。
2. **`meta.muse`（L2 权限）**：Meta 官方个人 AI Agent **Muse**（`https://muse.ai`，支持自由对话与专属云端电脑 **Muse Secure VM**）的车机独立入口，保留持久化登录态，并自动联动 `singbox.proxy` 本地端口代理。

---

## 原车零干扰安全保障设计（如何确保绝不影响车机本身）

为了让代理**物理上无法干扰**特斯拉车内局域网、Autopilot 通信、手机 App 远控、导航定位、OTA 与哨兵系统，本扩展强制执行以下 5 重硬约束：

1. **绝不创建全局 TUN，绝不修改 `/etc/resolv.conf`**：不接管车机默认路由表，也不篡改系统 DNS。
2. **默认最安全模式（`local_only`，默认启用）**：
   - `sing-box` 仅监听 `127.0.0.1:7890`（HTTP/SOCKS5），**零 `iptables`、零路由表改动**。
   - `meta.muse` 启动时会自动检测 `/run/appstore/services/singbox.proxy/proxy.env` 并仅对 Muse 这一个窗口挂载代理；当 `singbox.proxy` 暂停时，Muse 自动恢复直连。
3. **可选 `chromium_whitelist` 模式（默认关闭，需手动切换）**：
   - 仅当检测到**非 root（UID ≥ 100）的 Chromium 沙箱 UID** 时，才在独立链 `SINGBOX_SAFE_OUT` 中仅对这些 UID 的 **TCP 80 / 443** 端口做 `REDIRECT`（若检测不到非 root Chromium UID，拒绝写入任何 `iptables` 规则并安全保持 `local_only`）。
   - 链首强制 `RETURN` 放行 `UID 0`（root 全部系统进程）以及全部私有/回环/链路本地/CGNAT/组播网段（`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4` 等）。
4. **默认策略强制 `final = direct` + 硬编码特斯拉保护**：
   - 导入任何订阅链接或 sing-box JSON 时，引擎**仅提取代理 `outbounds` 节点信息，完全丢弃外部路由与入站配置**。
   - 私有 IP 以及 `tesla.com`、`tesla.cn`、`teslamotors.com`、`tesla.services`、`ts.la`、`tesla.app`、`cn` 等域名后缀硬编码为最高优先级强制直连，即使用户误写入白名单也会被自动剔除。
   - 只有明确命中白名单的域名（默认预置 `muse.ai`、`meta.com`、`meta.ai`、`facebook.com`、`fbcdn.net`、`fbsbx.com`、`instagram.com` 等）才走代理。
5. **死手保险丝与重启自愈**：
   - 伴生服务每 3 秒检测 `sing-box` 进程存活，一旦异常退出立即清空所有 `iptables` 规则与 `proxy.env`，绝不黑洞断网。
   - 顶栏快捷开关一键启停；车机重启后自动回到原厂干净状态。

---

## 一键构建并集成到 U 盘制作工具

需要本机已安装 **Python 3** 和 **Go 1.22+**（用于交叉编译纯静态无依赖的 `singbox-ctl`）：

```bash
# 1. 仅编译并生成 .tpkg.tar.gz 到 addons/dist/
python3 addons/build_addons.py

# 2. 编译并直接集成到从 Releases 解压的制作工具目录（自动刷新 payload_manifest.json）
python3 addons/build_addons.py --install-to /path/to/Tesla-USB-Maker-Windows
# 或 macOS 目录：
python3 addons/build_addons.py --install-to /path/to/Tesla-USB-Maker-macOS
```

完成后，直接双击原来的 `启动制作工具(Windows).bat` 或 `启动制作工具(macOS).command` 制作安装盘即可。插车安装时，`run.sh` 会自动扫描 `pkgs/*.tpkg.tar.gz` 将 `SingBox` 和 `Muse` 一并装入 PlaidBox 商店。

---

## 车机端使用步骤

1. **导入节点（方式 A：手机扫码）**：
   - 让手机与车机连在同一个 Wi-Fi 或手机热点下。
   - 打开底栏 **SingBox** → 点击 **「开启扫码导入」** → 手机扫描屏幕二维码。
   - 在手机网页粘贴你的订阅链接（`https://...`）、节点分享链接（支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`socks5://`）或 sing-box JSON，确认白名单后点 **「发送到车机并校验」**。
   - （扫码服务在 10 分钟无操作后会自动关闭，也可随时手动关闭。）
2. **启动安全分流**：
   - 在 SingBox 界面点 **「启动代理」**（或从屏幕顶栏快捷开关一键打开），点击 **「测试 Muse 连通性」** 验证返回 `HTTP 200/302`。
3. **打开 Meta Muse**：
   - 点击底栏 **Muse** 图标，登录你的 Meta / Facebook 账号，即可开始对话并操作你的云端电脑（Muse Secure VM）。
   - 如果发现单应用代理环境变量被特定固件沙箱清洗导致 Muse 无法打开，再回 SingBox 切换为 **「2. Chromium 白名单分流」** 即可。

---

## 已知边界与注意事项

- **车内麦克风语音对话**：Meta Muse 官方无原生 Linux 客户端，车机通过 Chromium 网页版运行；文字对话与云端电脑任务可直接操作，网页端直接调用车内麦克风受车机 Chromium 沙箱权限限制，需实车验证是否放行（如受限可搭配手机端同账号语音同步）。
- **Meta 账号风控**：首次在车机登录 Meta 账号可能需要手机端二次验证，建议使用较稳定的节点。
- **合规提醒**：请遵守当地法律法规与车辆使用规范，勿在驾驶分心场景下操作复杂网页。
