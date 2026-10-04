# 密码箱 Windows 4.3.3

主程序为单个 64 位 Windows EXE。网页界面和原生 WebView2 SDK 库均嵌入程序，不需要随程序放置 DLL、网页文件或 Python。

运行环境：Windows 10/11（64 位）、.NET Framework 4.8、Microsoft Edge WebView2 运行时。这里交付的是应用和 WebView2 SDK 加载库，不包含体积较大的浏览器运行时。本机已有 WebView2 154.0.4258.53。没有 Authenticode 签名；没有使用 Android 签名材料或虚构 Windows 签名。

## 数据与迁移

正常数据保存在 %LOCALAPPDATA%\密码箱-v4\profile，固定本地页面地址为 https://vault.local/index.html。这个地址由原生程序直接提供嵌入资源，不是互联网网站，没有本地网络监听服务。旧版 %LOCALAPPDATA%\密码箱 和 %LOCALAPPDATA%\PasswordVault 目录不会被修改。

旧版 Windows 每次随机改变网页源的端口，导致旧数据无法保证自动找到。升级前应从旧版导出主密码加密备份，再在新版导入。不要删除旧版程序及数据目录，直到确认新版备份和记录完整。

## 安全边界

- 仅包内白名单资源可加载，其他网页、资源、弹窗、iframe、浏览器下载和权限申请均被拒绝。
- 原生响应头 CSP 独立于网页 meta，阻断 fetch/XHR/WebSocket 等外发请求；浏览器进程同时关闭后台联网功能，并通过不可用的本机代理限制外连。Windows 没有 Android 的“应用无联网权限”隔离，本实现不声称系统层面已切断联网。
- Native Bridge 只注入可信主页面。另有原生发送源校验；外部链接只能由明确的 HTTP/HTTPS 链接操作交给系统浏览器。
- 导出经系统保存对话框选址；临时文件刷新后原子提交，成功回调发生在真实保存完成之后。JSON/CSV 请求文件名不允许路径、设备名或控制字符。
- 敏感剪贴板使用原生计时器；只在剪贴板序号与随机拥有者令牌仍一致时清空，校验和清空由系统剪贴板锁保护；拥塞时重试。使用 Windows 的排除历史记录与云同步格式。
- 普通离开、最小化尊重“切到后台立即锁定”设置；本应用拥有的系统文件选择器按 Win32 窗口拥有者链判断，不因选择文件而误当作离开。系统会话锁定仍强制锁定，关闭时清理。主密码模式下，保存对话框打开前等待敏感 DOM 清除；免密码模式没有可强制锁定的主密码。窗口防截屏调用结果按真实能力返回，[Windows API 不保证阻挡所有形式的截屏](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity)。
- Windows 生物识别未实现，桥接口返回不可用。
- 启动日志只写启动阶段、异常类型及错误代码，不写密码、账号、导出内容或桥参数。

## 构建

在此目录运行 .\build.ps1 -OutputPath C:\your-folder\密码箱-v4.3.3.exe。脚本使用 Windows 内置 .NET Framework C# 编译器；同级 ../web 是最终共享网页。vendor 内的 Microsoft WebView2 库复用用户提供的原 EXE 中原有组件，签名均验证为有效，版本 1.0.3856.49。构建过程无下载、无全局安装。

## 验证范围

运行 .\test.ps1 可重复执行以下检查（桥接测试需已有 Node.js）：PolicyTests.cs 覆盖 49 个地址、文件名与窗口拥有者边界；FocusTests.cs 使用真实 Win32 API 和隐藏合成窗口验证拥有者链，不更改实际前台窗口；bridge-tests.cjs 验证 native acknowledgment、frame origin 与生命周期回调；ExportTests.cs 通过实际文件写入验证刷新、原子替换、目标锁定时旧备份保留；ClipboardFailureTests.cs 仅替换测试构建中的外部剪贴板写入，验证第二次复制失败时前一次清除计时器仍有效，不读取或更改用户剪贴板内容。

集成启动参数为 --smoke-test --data-dir 隔离目录 --smoke-output 结果文件，只写合成 fixture，不访问旧版或正常用户的数据目录。可以增加 --require-persisted 验证重启后存储持久化。该模式在页面解析前从测试响应中移除 CSP meta，确认页面从未载入 meta 策略，并通过实际 CSP 违规事件验证原生响应头阻断外部 image/fetch；同时检查未打包资源、非法导出和非法剪贴板请求被拒绝。交付 EXE 中嵌入的原始网页不因此修改。

本次 Codex 的外层沙箱导致 Chromium 内部子沙箱无法启动（GPU ACCESS_DENIED、renderer LaunchFailed）。仅诊断测试进程使用临时环境参数后，真实 WebView2 页面、WebCrypto、持久存储、CSP 和 native 错误回调通过。默认交付 EXE **保留 Chromium 内部沙箱**，交付构建脚本没有降级参数。不能把诊断结果当作默认配置已经在普通桌面上验证。

ClipboardTests.cs 只在剪贴板原本为空时运行真实剪贴板合成内容测试；如有既有内容直接跳过，不读取、不覆盖。本次真实剪贴板测试按此规则跳过。实际导入、保存对话框选址和普通桌面启动尚需要用户实际桌面验收；隐藏窗口测试不能替代真实文件选择器验收。
