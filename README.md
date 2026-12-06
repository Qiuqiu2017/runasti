# RunAsTI · 以 TrustedInstaller 运行

> Windows 小工具：在右键菜单里加一项「以 TrustedInstaller 运行」，让任意程序拿到
> **真正的 TrustedInstaller 令牌**——任务管理器里用户名显示 `TrustedInstaller`，
> 28 项特权全部启用。

![icon](icon.svg)

## ⚠️ 先读这个

这是一个**按设计就是后门**的工具：装好后这台机器上**任何账户**右键就能拿到 SYSTEM 级令牌，
锁屏界面按 5 次 Shift 也能。**只在你自己的、或你有明确授权的机器上用。**
公司电脑、域环境、多人共用机器不要装。

## 特性

| 能力 | 说明 |
|---|---|
| 右键即用 | 所有用户、所有程序 / 文档 / 文件夹 / 磁盘 / 桌面空白处 |
| 真 TI 身份 | 合成令牌，`user = S-1-5-80-956008885-…`，任务管理器显示 `TrustedInstaller` |
| 28 项特权全开 | SeTcb / SeDebug / SeBackup / SeRestore / SeTakeOwnership / SeLoadDriver … |
| 登录即弹 | 登录该账户时自动打开一个 TI 控制台 |
| 锁屏 Shift×5 | 可选（`-NoStickyKeys` 关闭），登录界面直接拿 TI 控制台 |
| 完全卸载 | 账户、权限、计划任务、右键菜单、钩子、快捷方式、配置文件、注册表项一并清理，并做残留扫描 |
| 纯原生 | PowerShell + 任务计划程序 + 系统自带 csc.exe，无任何第三方二进制 |

## 要求

- Windows 10 / 11（x64）
- 管理员权限
- 安装时会用到系统自带的 .NET Framework 编译器 `csc.exe` 现场编译助手程序

## 安装

下载 [Release](https://github.com/Qiuqiu2017/runasti/releases/latest) 包，解压后：

```powershell
powershell -ExecutionPolicy Bypass -File .\TrustedInstallerTool.ps1 -Install
```

可选参数：

```powershell
# 不要锁屏 Shift×5 钩子
... -Install -NoStickyKeys

# 自定义账户名 / 密码（默认 TrustedInstaller / secrettrustedinstaller）
... -Install -AccountName TrustedInstaller -Password "YourStrongPassword"
```

查看状态：

```powershell
... -Status
```

## 使用

- **右键**任意 exe / 文档 / 文件夹 / 磁盘 / 桌面空白处 →「以 TrustedInstaller 运行」。
  不需要 UAC，进程直接以 TI 令牌启动。
- **登录** `TrustedInstaller` 账户会自动弹出一个 TI 控制台。
- **锁屏 / 登录界面**按 5 次 Shift（若未关闭该功能）。

验证：

```cmd
whoami /user     →  nt service\trustedinstaller  S-1-5-80-956008885-...
whoami /priv     →  28 项，全部"已启用"
```

## 卸载

```powershell
powershell -ExecutionPolicy Bypass -File .\TrustedInstallerTool.ps1 -Uninstall
```

卸载器会删除：两个计划任务、4 个右键菜单项、`sethc.exe` 的 IFEO 钩子、账户的全部 LSA 权限、
本地账户、`C:\Users\<账户>` 配置文件与 `ProfileList` 注册表项、桌面快捷方式、`ProgramData` 工作目录，
最后扫一遍残留并输出报告（`uninstall-result.json` 里 `residue` 为空才算干净）。

## 原理

1. **账户 + 权限**：建本地账户，用 `LsaAddAccountRights` 写入真实 TI 令牌里的 28 项特权，
   再补一个 `SeCreateTokenPrivilege`（Windows 默认不给任何账户）。
2. **合成令牌**：`NtCreateToken` 造一个 `user = TI 服务 SID` 的主令牌，
   组里保留 `SYSTEM`（否则会丢掉 SYSTEM 能访问的东西），28 项特权直接 ENABLED，
   Owner 与 DefaultDacl 都对齐真实 TI 令牌。
3. **常驻代理**：计划任务在开机时以该账户身份启动一个命名管道服务（`--serve`），
   收到请求后按调用者会话 `SetTokenInformation(TokenSessionId)` + `CreateProcessAsUser` 启动程序。
4. **右键菜单**：`HKCR\*\shell\...` 调用 `TIHelper.exe --send "%1"`，
   普通权限客户端 → 命名管道 → 代理 → TI 进程。
5. **锁屏钩子**（可选）：`sethc.exe` 的 IFEO `Debugger` 指向助手，登录界面按 Shift×5 触发。

## 已知限制

- 锁屏 Shift×5 拉起的控制台显示为 `SYSTEM`（sethc 由 winlogon 以 SYSTEM 拉起，那个令牌没有
  `SeCreateTokenPrivilege`）；右键与登录弹窗都是 `TrustedInstaller`。
- 右键菜单启动的是「合成令牌」，它和真实 TI 令牌的 SID 集合一致，但严格说不是同一个对象。
- 代理任务保存了该账户密码，**改密码后需要重跑一次安装**，否则开机后代理起不来。
- 「双击就直接 TI」「以管理员身份运行变成 TI」做不到：双击的令牌属于当前用户，UAC 提权给的是
  Administrator 令牌，二者都没有原生转换通道。
- 文件被别的进程独占打开时无法删除/改名——那是共享冲突，不是权限问题。

## 文件

| 文件 | 作用 |
|---|---|
| `TrustedInstallerTool.ps1` | 入口：`-Install` / `-Uninstall` / `-Status`，自动提权 |
| `Install-TrustedInstaller.ps1` | 安装逻辑 |
| `Uninstall-TrustedInstaller.ps1` | 卸载 + 残留扫描 |
| `TIHelper.cs` | 令牌合成 / 复制 / 会话注入 / 代理 / 客户端（系统 csc 编译） |
| `build.ps1` | 本地打包 release zip |

## License

MIT © 2026 Qiuqiu2017
