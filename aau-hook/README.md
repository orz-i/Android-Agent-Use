# aau-hook

一个没有界面的 Xposed 模块：注入 **system_server**，在
`ActivityTaskManagerService.startActivity*` 这一层按规则**拦下或放行跨应用跳转**。

不绑定任何具体 App —— 规则写在 JSON 文件里，换场景改文件即可，不用重新编译模块。

## 为什么要有这一层

ColorOS 把微信放进了 `mcs_not_intercept_pkg` 免拦截名单，App 里点「打开小程序」时系统那句
「是否允许跳转」的确认框根本不出现，微信直接被拉到前台。对 Agent 来说这是两件事：

- **主屏被打断**：任务跑在虚拟屏，跳转却把人拉到微信；
- **退得太快会判无效**：广告 SDK 认的是「在落地页停留够时长」，进一下就退会被判 0 秒。

`aau-hook` 解决第一件：拦下启动，目标进程一次都不会起，调用方拿到 `START_SUCCESS`，以为
跳转成功了。第二件（停留时长）仍由宿主决定——遮罩、等待、或者干脆不补。

## 规则

```json
{
  "version": 1,
  "debug": false,
  "rules": [
    {
      "id": "qidian-to-wechat",
      "enabled": true,
      "action": "block",
      "from": ["com.qidian.QDReader"],
      "to": ["com.tencent.mm"],
      "schemes": ["weixin"],
      "result": 0,
      "note": "起点激励广告的 CTA"
    }
  ]
}
```

| 字段 | 说明 |
| :--- | :--- |
| `id` | 日志里用它认规则，缺省 `rule-<下标>` |
| `enabled` | 缺省 `true`；`false` 等于这条不存在 |
| `action` | `block`（拦）/ `allow`（放行）/ `log`（只记日志）。**写错的值按 `log` 处理**：误拦会让 App 崩，写错字只该变成一条没有效果的日志 |
| `from` | 调用方包名。**留空 = 谁跳都算** |
| `to` | 目标包名：取 `Intent` 的 component 包名，或 `setPackage` |
| `schemes` | 目标 scheme，比如小程序的 `weixin://` |
| `result` | 拦下时返回给调用方的结果码，缺省 `0` = `START_SUCCESS` |
| `note` | 随便写，只给人看 |

几条约定：

- **`to` 和 `schemes` 至少填一个**。两个都空的规则一律不匹配 —— 「拦下所有跳转」这种写法太
  容易误伤，宁可让它空转。
- **按数组顺序匹配，第一条命中即生效**。所以要给某条 `block` 开洞，`allow` 必须写在它前面。
- `debug: true` 会把每一次 `startActivity` 都打一行 `see`（含 target、scheme、调用方参数、
  `Intent` 摘要），用来摸调用方长什么样。摸清楚就关掉，日志量很大。

## 规则文件放哪

按顺序找，先命中的胜出：

1. `/data/system/aau/hook/rules.json` —— system_server 自己的地盘，读写都不受 SELinux 限制。
   **写入需要 root**，也是本机实测唯一能用的一条；
2. `/data/local/tmp/aau/hook/rules.json` —— shell（UID 2000）能写，但**多数 ROM 上 system_server
   读不了**：这个路径的 SELinux 标签是 `shell_data_file`，system_server 域没有 read 权限，
   实测 `EACCES`。只有放宽过策略的设备能用；
3. `/data/adb/aau/hook/rules.json` —— root 侧放固定配置的用法。

都没有就用模块内置的那条（起点 → 微信）。文件改完**最多 1 秒生效**，不需要重启 system_server。

```sh
adb push rules.json /data/local/tmp/rules.json
adb shell "su -c 'mkdir -p /data/system/aau/hook \
  && cp /data/local/tmp/rules.json /data/system/aau/hook/rules.json \
  && chown system:system /data/system/aau/hook/rules.json \
  && chmod 755 /data/system/aau/hook \
  && chmod 644 /data/system/aau/hook/rules.json'"
adb shell rm /data/local/tmp/rules.json
```

文件写坏（比如刚 truncate 还没写完）时不会清空规则：保留上一份，等 mtime 变了再读。

## 装与启用（Vector / Xposed）

模块为 Vector 2.2（JingMatrix 的 Xposed 兼容实现）对齐过方法签名，老 Xposed 的
`hookMethod` 返回 `Member`、Vector 返回 `Unhook`，描述符不同会在注入后 `NoSuchMethodError`，
所以 `aau-hook-api` 里的桩是照 Vector 写的。换框架前先核对签名。

```sh
./gradlew :aau-hook:assembleDebug
adb install -r aau-hook/build/outputs/apk/debug/aau-hook-debug.apk

# 启用模块，作用域必须是 system（system_server），不是 android
adb shell "su -c '/data/adb/modules/zygisk_vector/cli modules enable com.agent.use.hook'"
adb shell "su -c '/data/adb/modules/zygisk_vector/cli scope add com.agent.use.hook system/0'"

# 注入发生在 zygote 起来的时候
adb shell "su -c 'setprop ctl.restart zygote'"
```

日志：

```sh
adb shell "su -c '/data/adb/modules/zygisk_vector/cli log cat'" | grep AAUHook
```

正常起来是两行：

```
AAUHook: hooked 7 startActivity methods on com.android.server.wm.ActivityTaskManagerService
AAUHook: rules 1 条 <- builtin
```

## 边界

- **只拦 `startActivity` 的 int 重载**。`PendingIntent.send()` 走的是另一条路，拦不到；真遇到
  这种广告，要在发送侧（AMS 的 `PendingIntentRecord.sendInner`）再加一个 hook 点。
- **调用方靠参数里的包名判断**。`args` 里那一串 String 是 `callingPackage` / `opPackageName`，
  各版本位置不同，所以按值匹配而不是按位置取。若某个调用方把包名藏在别处，`debug` 打开后
  日志里的 `from=?` 就是信号。
- **不改系统文件、不动白名单**。拔 `mcs_not_intercept_pkg` 那条路试过：拔了也不弹框，还得
  重启 `com.heytap.mcs` 才恢复，代价比收益大。
