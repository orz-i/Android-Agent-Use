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

## 谁在什么时候打开它

拦截不该是常驻状态。插件包里的 flow 直接声明自己要挡什么：

```json
{
  "id": "reward-video",
  "guards": [
    {"id": "block-wechat", "from": ["com.qidian.QDReader"],
     "to": ["com.tencent.mm"], "schemes": ["weixin"]}
  ],
  "steps": ["..."]
}
```

`aau-ui` 的 `FlowRunner` 在跑这条脚本之前把 `guards` 交给宿主（`FlowHost.guards`），宿主写进
下面的会话文件；脚本结束——跑完、出错、被取消——都会删掉，系统回到平时的行为。没写 `guards`
的脚本完全不碰系统。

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

分两层，**会话层在前**：脚本运行期间写的规则盖在常驻规则上面，脚本跑完把文件删掉，行为就
回到常驻。

| 层 | 路径 | 谁写 |
| :--- | :--- | :--- |
| 会话 | `/data/system/aau/hook/session.json` | 宿主在脚本开跑前写、结束时删（对应 `aau-ui` 的 `FlowGuard`） |
| 常驻 | `/data/system/aau/hook/rules.json` | 人手写的固定配置，多数场景用不到 |

常驻层还留了两个备选位置：`/data/local/tmp/aau/hook/rules.json`（shell 能写，但**多数 ROM 上
system_server 读不了**：该路径的 SELinux 标签是 `shell_data_file`，实测 `EACCES`）和
`/data/adb/aau/hook/rules.json`（root 侧放固定配置）。

**内置规则是空的**：一个文件都没有就不拦任何东西。拦截是「某一次操作期间才成立」的策略，
内置成常驻规则的话，用户自己点起点里的广告也会被拦，而且过几天没人记得这条是谁留下的。

文件改完**最多 1 秒生效**，不需要重启 system_server；写坏（比如刚 truncate 还没写完）时
保留上一份，等 mtime 变了再读。

```sh
# 手动放一份会话规则（脚本跑起来时宿主做的就是这个）
adb push session.json /data/local/tmp/session.json
adb shell "su -c 'mkdir -p /data/system/aau/hook \
  && cp /data/local/tmp/session.json /data/system/aau/hook/session.json \
  && chown system:system /data/system/aau/hook/session.json \
  && chmod 755 /data/system/aau/hook \
  && chmod 644 /data/system/aau/hook/session.json'"

# 撤销
adb shell "su -c 'rm -f /data/system/aau/hook/session.json'"
```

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

正常起来是两行；脚本跑起来的时候会多一行带 `session.json` 的：

```
AAUHook: hooked 7 startActivity methods on com.android.server.wm.ActivityTaskManagerService
AAUHook: rules 0 条 <- builtin
AAUHook: rules 1 条 <- /data/system/aau/hook/session.json + builtin
```

## 边界

- **只拦 `startActivity` 的 int 重载**。`PendingIntent.send()` 走的是另一条路，拦不到；真遇到
  这种广告，要在发送侧（AMS 的 `PendingIntentRecord.sendInner`）再加一个 hook 点。
- **调用方靠参数里的包名判断**。`args` 里那一串 String 是 `callingPackage` / `opPackageName`，
  各版本位置不同，所以按值匹配而不是按位置取。若某个调用方把包名藏在别处，`debug` 打开后
  日志里的 `from=?` 就是信号。
- **不改系统文件、不动白名单**。拔 `mcs_not_intercept_pkg` 那条路试过：拔了也不弹框，还得
  重启 `com.heytap.mcs` 才恢复，代价比收益大。
