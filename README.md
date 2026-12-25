# 密码箱

在 Android、Windows 和浏览器中保存账号、密码及关联邮箱。三个版本使用相同的本地加密逻辑，支持通过加密备份迁移资料。

当前版本：**v4.3.3**。

**[打开在线网页版](https://baiheyuan2233.github.io/password-vault/)**，无需下载或登录 GitHub。密码资料保存在当前浏览器中；迁移设备或清理浏览器资料前，请导出应用内的加密备份。

## 下载

| 版本 | 下载 |
| --- | --- |
| Android 安装包 | [APK](https://github.com/baiheyuan2233/password-vault/releases/download/v4.3.3/password-vault-v4.3.3.apk) |
| Windows 应用 | [EXE](https://github.com/baiheyuan2233/password-vault/releases/download/v4.3.3/password-vault-v4.3.3.exe) |
| 网页版文件 | [网页版 ZIP](https://github.com/baiheyuan2233/password-vault/releases/download/v4.3.3/password-vault-web-v4.3.3.zip) |
| 项目源码 | [源码 ZIP](https://github.com/baiheyuan2233/password-vault/releases/download/v4.3.3/password-vault-source-v4.3.3.zip) |

历史版本与文件校验值见 [Releases](https://github.com/baiheyuan2233/password-vault/releases)。

## 功能

- 保存账号、密码、网址、关联邮箱和备注，按分类整理与搜索。
- 生成随机密码，自定义长度、字符类型、符号及排除字符。
- 完整显示较长密码，展开选择常用邮箱后缀。
- 密码健康检查、安全设置、主题、回收站、历史快照和版本存档。
- 导出加密备份，恢复时预览并选择合并或替换。
- Android 系统返回逐层退回；主页面显示居中的“再按一次退出”，3 秒内再次返回退出，点击其他区域立即取消。

## 使用

Android 支持 Android 10 及以上。更新时直接覆盖安装 APK；v4.3.3 与原应用保持包名及签名一致。请保留一份应用内导出的加密备份。

Windows 支持 Windows 10/11 的 64 位系统，需要 .NET Framework 4.8 和 Microsoft Edge WebView2 运行时。下载后运行 EXE。

网页版解压后用现代 Chromium 浏览器打开 `index.html`，也可以从 HTTPS 静态网站访问。资料保存在当前浏览器的当前来源中；切换浏览器、移动网页文件或清理站点资料前，请导出加密备份。

备份恢复需要输入**导出该备份时的主密码**，它可以与当前密码箱主密码不同。应用没有云同步功能。

## 项目结构

| 目录 | 内容 |
| --- | --- |
| `web/` | 共用网页界面与加密逻辑 |
| `android/` | Android 容器、构建说明及原生检查 |
| `windows/` | Windows 容器、依赖及原生检查 |
| `tests/` | 核心回归与浏览器验收脚本 |
| `docs/` | 与 `web/` 一致的静态网页发布文件 |

构建方式见 [Android 说明](android/README.md) 和 [Windows 说明](windows/README.md)。仓库与发布源码均不包含 Android 签名私钥或签名密码；后续覆盖升级需要由项目持有人在本机提供原签名。

`web/` 修改后，发布前应同步 `docs/` 的对应文件，保持网页版一致。

## 验证范围

v4.3.3 已通过 36 项核心回归、4 项离线缓存检查、11 项原生安装包检查及 26 项返回流程浏览器检查。APK、EXE 与网页版的共用页面经过逐文件一致性检查；发布附件提供 SHA-256 校验值。

浏览器返回检查执行从最终 APK 提取的页面指令，不能替代手机系统返回事件的实机检查。特定手机的系统返回与 Windows 常规桌面交互仍需实际设备验证。

核心检查无需额外安装第三方包：

```sh
node tests/core-regressions.cjs
node tests/generator-rules.cjs
node tests/service-worker.cjs
```

浏览器验收脚本需要 Playwright page 和测试服务。可在 `web/` 中运行 `python -m http.server 8765`；测试使用人工构造的记录，不应使用真实密码资料。
