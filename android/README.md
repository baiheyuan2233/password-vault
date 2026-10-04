# 密码箱 Android v4.3.3 源码与验证

应用包名为 `com.tong.passwordvault`，版本号为 `4.3.3`，内部版本为 `13`。支持 Android 10 及以上，编译和目标 SDK 均为 34。发布 APK 使用原 v4.2.3 的签名证书，可按 Android 的升级规则覆盖安装。

本项目只声明 `USE_BIOMETRIC` 权限；合并清单明确移除网络及旧指纹权限。原有本地 WebView 域名、包名和数据位置保持一致，构建脚本不修改已安装应用的数据。指纹或面容解锁要求设备支持系统认可的强生物识别；其他设备可使用主密码。

## 重建

需要 JDK 17、Gradle 8.7、Android SDK Platform 34 和 Build Tools 34.0.0。项目使用 Android Gradle Plugin 8.5.2 和 AndroidX Biometric 1.1.0；首次构建需要取得这些依赖。

保持 `android/` 与 `web/` 为同级目录。设置 `JAVA_HOME` 和 `ANDROID_HOME`，或在本机新建 `local.properties` 指定 `sdk.dir`。私有签名信息通过以下环境变量提供：

- `VAULT_KEYSTORE_PATH`：原签名文件的绝对路径。
- `VAULT_STORE_PASSWORD`：私有签名文件密码。
- `VAULT_KEY_PASSWORD`：私钥密码。
- `VAULT_KEY_ALIAS`：私钥别名。

源码包不含签名文件、密码、私钥别名、依赖缓存或本机 SDK 路径。请从你自己保存的原签名资料设置上述值。

在 `android/` 目录运行：

```powershell
.\build.ps1
```

构建脚本使用已存在的 Gradle Wrapper；若未提供 Wrapper，则使用 PATH 中的 Gradle 8.7。输出为 `app/build/outputs/apk/release/app-release.apk`。正式配置开启 R8 和资源压缩。内存不足时可以减少 Gradle 内存及并行工作进程；v4.3.3 使用正常资源构建流程生成。

## 验证

以下脚本只使用 Python 标准库、自写二进制解析器以及已安装的 Android SDK，不读取私有签名资料。在 `android/` 目录运行：

```powershell
python -X utf8 tests/verify_release.py app/build/outputs/apk/release/app-release.apk --report app/build/release-verification.json
```

脚本验证 APK 签名与原版证书、ZIP 对齐、包名、版本、权限、备份和调试开关、分享组件访问范围、七项实际 DEX 检查，以及打包网页与 `../web` 的逐字节一致性。可用 `--sdk`、`--java`、`--web-dir` 指定本机工具或网页目录。默认原证书 SHA-256 为 `5c8478ef2165a1834003bbbe95448fe27ae6d64534a54592f6fd3f05f42d29f4`；该摘要为公开证书信息。

纯策略代码也可独立验证：

```powershell
New-Item -ItemType Directory -Force app/build/policy-tests | Out-Null
javac -encoding UTF-8 -d app/build/policy-tests app/src/main/java/com/tong/passwordvault/VaultPolicy.java tests/VaultPolicyTest.java
java -cp app/build/policy-tests com.tong.passwordvault.VaultPolicyTest
```

这会执行 21 项域名、路径、文件名、类型与剪贴板期限检查。也可单独运行 `python -X utf8 tests/native_regressions.py 路径/应用.apk`，或直接传入解出的 `classes.dex`。

## 本次原生修复

- JavaScript 桥在主线程更新可信页面状态，后台桥调用不再读取主线程专属的 WebView 方法。
- 导出调用系统保存界面并在真正写入后回调结果；分享使用短期私有缓存和只读授权。
- 密码复制使用原生敏感剪贴板标记、限定期限与归属检查，避免清除用户后来复制的其他内容。
- 生物识别凭据要求强识别及认证绑定密钥；AES 密钥信息通过正确的 SecretKeyFactory 读取。
- 锁定时可取消仍在进行的生物识别操作，作废旧回调并清除待处理秘密；已登记的凭据保持可用于下次解锁。

本次交付验证覆盖构建和实际 APK 内容，尚未连接 Android 手机或模拟器运行。系统文件选择器、分享界面、具体指纹/面容硬件及系统剪贴板交互仍需设备验证。
