# aTrust Docker Proxy

将深信服 **aTrust** VPN 客户端隔离在 Docker 容器中运行，仅向宿主机暴露本地代理端口（`SOCKS5` / `HTTP`），配合 **Clash Verge Rev / Mihomo** 或浏览器代理插件实现按需分流。

彻底告别宿主机上的全局路由/流量劫持、与代理软件（Clash/Mihomo TUN）打架，以及难以关闭的 `root` 常驻守护进程与终端管控（EAIO）。

> 本仓库仅提供配置模板、分流脚本与排坑指南，不包含任何闭源安装包。底层容器镜像来自开源项目 [docker-easyconnect/docker-easyconnect](https://github.com/docker-easyconnect/docker-easyconnect)（`hagb/docker-atrust:latest`，原生支持 `linux/amd64` 与 `linux/arm64`）。

---

## 为什么需要这个方案

直接把深信服 aTrust 装在宿主机上，常见问题包括：

- **全局流量劫持**：不少高校/机构服务端会下发覆盖几乎全网的路由表或透明重定向规则，开 VPN 后外网变慢甚至断流。
- **与 Clash / Mihomo TUN 正面冲突**：双虚拟网卡 + 双 DNS 接管极易导致内网 TLS 异常断开或域名解析混乱。
- **难以彻底退出**：Linux 版 `aTrustDaemon.service` 配置了强制拉起策略且捆绑了终端管控组件（`eaio_service`），关闭托盘图标后后台 `root` 进程仍常驻。

本方案将 aTrust 关进独立的容器网络命名空间，宿主机保持干净：

```text
浏览器 / 终端
     │
     ▼
Clash Verge (Mihomo) 或浏览器代理插件（宿主机唯一分流入口）
 ├── 登录门户 / 统一认证 / 本地回调 (54631) ──► DIRECT（避免重登死循环）
 ├── 校内网段与校内域名 ─────────────────────► 127.0.0.1:1080
 │                                                 │
 │                                                 ▼
 │                                    [Docker 容器: danted → utun(aTrust)] ──► 校园网
 └── 其他流量 ───────────────────────────────► 直连 / 你原本的代理节点
```

---

## 快速开始

### 1. 准备配置并启动容器

```bash
git clone https://github.com/ChrisTeng97/atrust-docker-proxy.git
cd atrust-docker-proxy
cp .env.example .env
```

编辑 `.env`，至少修改 `VNC_PASSWORD`（不要留默认值），然后启动容器：

```bash
docker compose up -d
```

容器启动后会在本机 `127.0.0.1` 暴露 4 个端口（均不对外网/局域网开放）：

| 宿主机端口 | 用途 |
| :--- | :--- |
| `127.0.0.1:5901` | VNC 图形登录界面 |
| `127.0.0.1:1080` | SOCKS5 代理（推荐给 Clash / 终端使用） |
| `127.0.0.1:8888` | HTTP 代理 |
| `127.0.0.1:54631` | aTrust Web 认证回调（映射到容器内 `socat` 的 `20000`） |

### 2. 通过 VNC 完成一次登录

打开 VNC 客户端连接 `127.0.0.1:5901`，输入 `.env` 中设置的 `VNC_PASSWORD`：

- **Linux**：使用 `Remmina`（协议选 VNC，地址 `127.0.0.1:5901`）或 `xtigervncviewer 127.0.0.1:5901`。
- **macOS**：直接用系统自带的屏幕共享，无需额外安装软件：
  ```bash
  open vnc://127.0.0.1:5901
  ```
- **Windows**：使用 RealVNC Viewer / TigerVNC Viewer 连接 `127.0.0.1:5901`。

在容器内的 aTrust 界面中输入学校 VPN 地址并登录：

- **账密直登**：直接在 VNC 界面完成即可。
- **统一身份认证（CAS / Web 跳转）**：镜像启用了 `URLWIN=1`，点击登录后会弹出带 `Copy` 按钮的小框显示登录链接。把链接复制到**宿主机浏览器**中完成统一认证，认证完成后网页会自动回调 `127.0.0.1:54631`（或 `localhost.sangfor.com.cn:54631`）将登录态传回容器。
  - 若浏览器提示“允许访问本地网络”，点**允许**。
  - 若遇到 `invalid_param in query`，见下方[排坑指南](#排坑指南)。

### 3. 验证容器代理连通性

登录成功后，用 `curl` 替换为你学校的内网测试地址验证：

```bash
curl -sk -x socks5h://127.0.0.1:1080 -I https://<校内测试地址>
```

看到 `HTTP/1.1 200` 或 `HTTP/2 200` 即表示隧道已完全打通。

---

## 分流配置

### 方式 A：Clash Verge Rev（推荐，与原有代理无缝共存）

1. 打开 [`clash/clash-verge-script.js`](clash/clash-verge-script.js)，按你所在学校/单位修改顶部 `USER_CONFIG` 中的：
   - `directDomains`：VPN 门户域名与统一身份认证域名（**必须直连**，否则重登时会死循环）；
   - `vpnCidrs`：校内网段（如 `10.15.0.0/16`，注意不要覆盖公司内网段）；
   - `vpnDomainSuffixes`：校内域名后缀。
2. 在 Clash Verge Rev 中进入 **订阅 → 全局扩展脚本**，粘贴脚本内容（若你原本已有全局脚本，把其中的学校规则段合并进现有 `main()`），点击重载生效。
3. 在 **代理** 页面会多出一个 **`校园VPN`** 分组：
   - 平时需要校内网时选 `CampusVPN-Docker`；
   - 停掉容器或回到校园网内时，一键切回 `DIRECT`。

### 方式 B：Mihomo Party / FlClash / ClashX / Surge

参考 [`clash/mihomo-rules.yaml`](clash/mihomo-rules.yaml)，将 `proxies`、`proxy-groups`、`dns.fake-ip-filter` 与 `rules` 合并到你的配置文件对应段落。

### 方式 C：不使用 Clash（浏览器插件 / 终端）

- **浏览器（Chrome / Edge / Firefox）**：安装 **ZeroOmega**（或 SwitchyOmega），新建情景模式：
  - 协议：`SOCKS5`，服务器：`127.0.0.1`，端口：`1080`；
  - 在自动切换规则中，将校内网段/域名指向该情景模式，将 VPN 登录门户与 `localhost.sangfor.com.cn` 设为直连。
- **终端 / SSH / Git**：
  ```bash
  export ALL_PROXY=socks5h://127.0.0.1:1080
  # SSH 跳板示例
  ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:1080 %h %p" user@10.x.x.x
  ```

---

## 日常启停

```bash
# 不需要校内网时彻底关闭（零后台占用，避免断线重连刷日志）
docker compose stop

# 需要时一键拉起（登录态持久化在 ./data 目录中）
docker compose start
```

---

## 进阶：按需自动启停 + 掉线自动弹出认证（`atrust-guard`）

如果你希望**平时完全不用手动管容器和登录态**——访问校内网页时自动检测隧道是否有效、容器没开就自动拉起、会话过期就自动弹一次浏览器认证页（带防抖，不会弹出满屏标签页），闲置 30 分钟后自动停容器防止后台刷重连日志——可以启用本仓库自带的纯 Python 标准库守卫脚本 [`scripts/atrust-guard.py`](scripts/atrust-guard.py)（支持 Linux 与 macOS，零第三方依赖）：

```text
Clash Verge (校内规则) ──► atrust-guard (127.0.0.1:1081)
                             ├─ 在线（30s 缓存）──► 原生 TCP 透传到容器 127.0.0.1:1080
                             └─ 容器停 / 会话过期 ─► 自动 docker start + 防抖弹浏览器认证页
                                                     并短时轮询等待，登录完成后原页面自动恢复
```

### 启用步骤（Linux `systemd --user`）

1. 复制服务模板并按实际路径与学校参数修改（至少填写 `ATRUST_PROBE_HOST` 与 `ATRUST_AUTH_URL`）：
   ```bash
   mkdir -p ~/.config/systemd/user
   cp systemd/atrust-guard.service.example ~/.config/systemd/user/atrust-guard.service
   # 编辑 ~/.config/systemd/user/atrust-guard.service
   ```
2. 启用并启动服务：
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now atrust-guard.service
   ```
3. 将 Clash Verge 的 `clash-verge-script.js`（或浏览器代理）中的 `socksPort` 从 `1080` 改为 **`1081`** 并重载配置。

*(macOS 用户可直接用相同环境变量在前台或 `launchd` 运行 `python3 scripts/atrust-guard.py`，脚本会自动调用系统的 `open` 与通知中心。)*

---

## 跨平台注意事项

- **Linux（Ubuntu / Debian / Arch 等）**：原生 Docker 性能最佳，开箱即用。
- **macOS（Intel & Apple Silicon M1–M4）**：
  - `hagb/docker-atrust:latest` 原生同时提供 `amd64` 与 `arm64` 镜像，M 系列 Mac 无需 Rosetta 模拟。
  - 推荐使用 **[OrbStack](https://orbstack.dev/)** 替代 Docker Desktop，内存占用与耗电低得多。
  - 若 `arm64` 环境下服务端报客户端版本校验异常，在 `.env` 中设置 `DISABLE_PKG_VERSION_XML=1` 后执行 `docker compose up -d` 重建。
- **Windows**：安装 Docker Desktop（启用 WSL2 后端），直接运行 `docker compose up -d` 即可。

---

## 排坑指南

### 1. CAS 登录链接打开后报 `{"code":10000001,"message":"invalid_param in query"}`
容器内缺少 D-Bus 和中文 locale，aTrust 调用 `linuxHelper -ge LANG` 获取语言失败，导致拼出的 CAS 登录链接中 `lang=` 为空（例如 `casLogin?lang=&sfDomain=...`）。

本仓库已通过挂载 [`scripts/xdg-open`](scripts/xdg-open) 在弹窗和复制前**自动补全为 `lang=zh-CN`**（可通过 `.env` 中的 `ATRUST_FALLBACK_LANG` 调整），正常情况下无需手动修改链接。如果你没有挂载该脚本，手动把 `lang=` 补全为 `lang=zh-CN` 即可。

### 2. 宿主机浏览器登录完无法回调容器内的 aTrust
- 请确认使用本仓库的端口映射 `127.0.0.1:54631:20000`（而非 `54631:54631`）：容器内 `aTrustAgent` 只监听容器自己的 `127.0.0.1:54631`，镜像内置的 `socat` 将其转发到了容器的 `20000` 端口。
- 请确认宿主机原版 aTrust 已经卸载或停用，没有占用宿主机的 `54631` 端口。
- 请确认代理软件已把 `localhost.sangfor.com.cn` 加入 `DIRECT` 与 `fake-ip-filter`。

### 3. 容器内显示 `Network unavailable` 或域名解析异常
当宿主机开启了 Mihomo Fake-IP DNS 时，容器若默认继承宿主机 `/etc/resolv.conf`，会拿到宿主机的 Fake-IP 导致连接异常。本仓库的 `docker-compose.yml` 已显式指定独立 DNS（`223.5.5.5` / `119.29.29.29`）。

---

## 附：Linux 宿主机彻底卸载原版 aTrust 参考

> 建议先验证 Docker 容器代理连通后，再卸载宿主机客户端（若原版占用 `54631` 端口影响容器 Web 回调，需先卸载宿主机版）。

```bash
# 1. 先通过官方包卸载钩子清理 systemd 服务、EAIO 终端管控与 iptables 规则
sudo apt-get purge -y cn.com.sangfor.atrust

# 2. 清理卸载钩子刻意保留的日志、配置和临时锁文件
sudo rm -rf /root/.aTrust ~/.aTrust ~/.config/aTrustTray /tmp/com.sangfor.atrust

# 3. 清理被写入 /etc/hosts 的深信服条目
sudo sed -i '/aTrustAgent/d; /localhost\.sangfor\.com\.cn/d' /etc/hosts

# 4. 复核无残留进程与虚拟网卡
ps -ef | grep -iE 'atrust|sangfor|eaio' | grep -v grep || echo "procs: clean"
ip addr | grep -iE 'utun|fd53:414e' || echo "ifaces: clean"
```

---

## 安全与合规声明

- **请勿暴露端口到局域网/公网**：始终保持 `127.0.0.1:` 绑定，并修改 `.env` 中的默认 VNC 密码。
- **请勿提交 `./data` 与 `.env`**：其中包含你的会话凭据与个人配置。
- 本项目仅提供网络隔离与分流配置方法，请遵守所在高校或组织的网络安全管理规范。若服务端未来启用强硬件指纹/UEM 准入校验，容器方案可能不再适用。

## 致谢

- [docker-easyconnect/docker-easyconnect](https://github.com/docker-easyconnect/docker-easyconnect)（Hagb）：提供了稳定的容器化 `hagb/docker-atrust` 镜像。
