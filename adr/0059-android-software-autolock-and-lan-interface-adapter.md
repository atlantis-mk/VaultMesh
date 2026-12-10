# ADR-0059：Android 软件自动锁定策略与局域网跨平台接口适配器

- 状态：Accepted
- 日期：2026-12-10
- 关联 Work：`CHG-2026-086-android-autolock-and-lan-network-adapter`
- 关闭 OPEN：无
- 修订关系：修订 `ADR-0021` 的“后台化（`ON_PAUSE`）”软件锁定触发时机，并修订 `ADR-0038` 的“系统弹窗导致 `onPause` 即关闭发现”触发条件

## 背景

1. `ADR-0021` 与 `BUG-2026-063-android-pause-lock` 曾规定 `MainActivity.onPause()` 立即锁定 Vault，而 `ADR-0038` 规定 `onPause()` 立即停止局域网发现。在 Android 系统上，运行时权限弹窗、通知栏下拉、输入法或生物识别浮层触发 `onPause()` 而不触发 `onStop()`，导致用户在应用仍处于可见前台时即被误锁且正在进行的设备发现被强制关闭。
2. 仅依赖 `Activity.lifecycleScope` 倒计时会在 `DeviceAssistService`（`stopWithTask="false"`）或 `VaultAutofillService` 保活进程时被绕过，而依赖系统未冻结假设的内存计时器也会在系统休眠或进程冻结后失效。
3. 桌面端与移动端存在多网卡场景：Android 上蜂窝口（如 `/32` `rmnet*`）与本地代理 VPN TUN（如 `172.19.0.1/30` `tun*`）及 macOS 上 `utun*`、`awdl*`、虚拟机网桥会污染 mDNS 地址表、`same_link()` 判定或导致无序截断（如 `assist.rs` 先 `.take(MAX_ENDPOINT_ADDRESSES)` 再过滤 `same_link()`）；同时开启放行局域网的代理 VPN 时单向入站回包可能受隧道策略拦截。

## 决策

### 1. 对标主流密码管理器的纯软件自动锁定（OEM 无关）

1. 本策略仅管理 VaultMesh 应用自身的软件解锁会话，绝不申请 `WakeLock`、不设置 `FLAG_KEEP_SCREEN_ON`，也不干扰操作系统的正常锁屏策略。
2. `MainActivity.onPause()` 不再锁定软件 Vault 会话，也不再中断当前仍停留在前台“设备”页内的局域网发现窗口，但必须立即关闭/清除高敏瞬态界面与草稿（受保护值查看弹窗、恢复码明文展示、凭据生成器结果、受保护复制/轮换密码/TOTP 弹窗、PIN 设置输入与未完成的 `pinEnrollmentPending`）；处于激活态的 `BiometricPrompt` 保留至 `onStop()` 或实际锁定时取消；`AutofillAuthActivity` 继续保持 `onPause()` 立即取消与锁定。
3. `VaultApplication` 持有进程唯一的 `VaultLockController`，负责应用级软件锁定生命周期：
   - **锁屏强制锁定**：`Application` 级动态 `ACTION_SCREEN_OFF` 接收器与 `onStart()` 中的 `KeyguardManager.isDeviceLocked` 同步检查强制锁定软件会话，不可关闭。
   - **离开应用后后台超时锁定**：用户在设置页可配置「离开应用后自动锁定」（`离开后立即 (0)` / `1 分钟` / `2 分钟（默认）` / `5 分钟` / `10 分钟`，保存在非备份本机 `SharedPreferences`）。`timeoutMs == 0` 时必须在 `onStop()`（非配置变更）内同步完成锁定（早于系统 SAF 文档选择器 `ActivityResultCallback` 返回）；`timeoutMs > 0` 时在 `onStop()` 记录 `SystemClock.elapsedRealtime()` 单调时间戳并在应用级协程运行尽力清理计时，同时在 `MainActivity.onStart()` **`super.onStart()` 之前**同步校验单调时钟差与设备锁状态，超时则在 Compose 渲染首帧前同步锁死。
   - **分屏/小窗独立失焦超时**：仅在 `isInMultiWindowMode == true` 且无应用内弹窗激活时记录失焦时间戳并按超时阈值（至少保护输入弹窗不秒锁）触发锁定。
   - **任务移除与进程边界兜底**：`MainActivity.onDestroy()`（非配置变更）、`DeviceAssistService.onTaskRemoved()`、`LanSyncService.onTaskRemoved()` 及无其他存活 `MainActivity` 时的冷启动 `MainActivity.onCreate(null)` 均同步锁定 Vault 会话；后台/锁屏锁定时必须通过同步回调同步清理 `VaultViewModel` 状态、`lanMulticastLock` 与 Rust 会话。

### 2. Android 局域网配对发现与本地网络诊断

1. 保留 `ADR-0038`“禁止后台静默保持配对监听与六码”的安全前提与 `onStop()`/切离设备页停止发现规则（避免后台进程被系统冻结导致 `Event::Complete` 10 秒落盘提交死锁）；仅解除 `onPause()` 系统浮层对发现的误杀。在宽限期内切回前台时保持已解锁与“设备”页上下文，支持用户一键重新开启发现。
2. `LanSyncService.lanNetwork()`（排除 `TRANSPORT_VPN` 的 Wi-Fi/以太网判断）作为 Android 端唯一的局域网可用性真源，复用于 `MainActivity` 与 `DeviceAssistService`。
3. 基于公开 Android SDK（`ConnectivityManager`、`NetworkCapabilities.TRANSPORT_VPN`、`LinkProperties.routes` 及 API 33+ `RouteInfo.RTN_THROW`）检测活跃 VPN 是否接管默认/局域网路由并在设备页提供非阻塞诊断提示；严禁使用 `@SystemApi` 或进程级 `bindProcessToNetwork`。跨网 L3 打洞/Mesh VPN（如 Tailscale/WireGuard）不在本决策范围内。

### 3. 局域网接口策略的 Factory + Adapter 隔离

1. 在 `crates/vault-lan-pairing` 中建立 `LanInterfacePolicy` 适配器契约、`InterfaceSnapshot` 值对象与 `PlatformInterfacePolicyFactory` 工厂，使 `AndroidInterfacePolicy`、`MacOsInterfacePolicy` 与 `DefaultDesktopInterfacePolicy` 无条件编译且互不干扰，只在工厂处按目标操作系统选择默认适配器。
2. 全部适配器共享属性基线：必须 `oper_up && !is_p2p`，地址非未指定/非组播，排除 `/32`（IPv4）与 `/128`（IPv6）单主机点对点路由以及 `TUN` 自撞（`local.ip == remote`），保留支持组播的 L2 虚拟局域网与单元测试回退的 `loopback`；地址选择必须**先 `same_link()` 过滤再排序截断**（私有局域网 IPv4 优先于虚拟机网桥与 IPv6），`assist.rs` 严禁先 `.take()` 后过滤。
3. 局域网同步通过 `Context::active_instances` 去重与确定性实例 ID 碰撞仲裁安全启用高实例端延迟反向拨号回退，以兼容“仅单向出站放行局域网”的多网卡/代理网络拓扑。

## 原因

- `Application` 级单调时钟与 `onStart()` 前置同步门禁完全不依赖特定手机厂商白名单或内存活跃假定，符合 AOSP 通用安全模型。
- 维持 `onStop()` 关闭配对监听同时消除 `onPause()` 误锁，既解决了权限/系统浮层中断发现与重锁痛点，又守住了无二次确认 PAKE 的安全底线。
- Factory + Adapter 模式让桌面端、Android 端与多网卡测试在 Rust 共享 crate 中严格解耦、可被合成拓扑单元测试全覆盖，避免针对单一设备 hack 破坏跨端行为。

## 后果

- `BUG-2026-063-android-pause-lock` 被本 ADR 与 `CHG-2026-086-android-autolock-and-lan-network-adapter` 取代（原 Work 记录保留不改写）。
- 需同步更新 `REQ-ANDROID-001`、`REQ-ANDROID-021`、`specs/android-client.md`、`specs/lan-peer-pairing.md` 与 `scripts/android-client-contract.test.mjs`。
- 本机无额外权限变更（不新增 `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`），`DeviceAssistService` 待处理请求通知与 `DeviceAssistUi` 电池设置引导仅使用既有 `POST_NOTIFICATIONS` 与系统设置跳转。

## 被拒方案

- **在 `onStop()` 后台保活配对监听并支持后台完成配对**：被拒，因为会破坏 `ADR-0038`“用户前台注视六码”的信任前提，且后台冻结会导致 `lanStatus()` 轮询停滞进而触发 10 秒持久化超时失败。
- **使用 `bindProcessToNetwork(wifi)` 绕过 VPN**：被拒，因为会劫持整进程更新检查请求并在无公网 Wi-Fi 下造成断网，且对不可旁路全隧道 VPN 无效。
- **在共享模块直接加入 L3 打洞直连**：被拒，超出当前同局域网产品范围并需要独立端点模型与 ADR。

## 验证

`CT-ANDROID-JNI-001`、`CT-ANDROID-LAN-PAIRING-001`、`CT-LAN-PAIRING-001`、`CT-LAN-SYNC-001`、`CT-DEVICE-ASSIST-001`、`cargo test -p vaultmesh-lan-pairing`、Android JVM 单元测试与 arm64 真机验证。
