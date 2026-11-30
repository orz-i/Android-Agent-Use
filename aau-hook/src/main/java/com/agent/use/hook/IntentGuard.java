package com.agent.use.hook;

import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * 通用跳转守卫：在 system_server 里拦 {@code ActivityTaskManagerService.startActivity*}。
 *
 * 所有 App 的启动都从这里过一道，所以这里只做「按规则匹配」这一段，规则本身从
 * {@link RuleStore} 热读，业务侧的「哪个 App 跳哪个 App 要挡」全在 JSON 里，换场景不用改代码。
 *
 * 拦下时返回 {@code result}（默认 0 = START_SUCCESS）：调用方以为跳转成功了，不会重试也不会
 * 报错，而目标进程一个都不会被拉起。这一点是跟「进一下就退」最大的区别——后者会在目标 App
 * 里留下一次真实的启动记录，广告 SDK 靠停留时长判定，退太快就判 0 秒。
 */
final class IntentGuard {

    static final String TAG = "AAUHook: ";

    private static final String ATMS = "com.android.server.wm.ActivityTaskManagerService";
    /** intent.toString() 可能带 extras，日志里截一段就够认人。 */
    private static final int MAX_INTENT_CHARS = 300;

    private static String seenSource;
    private static String seenError;
    private static long seenGeneration = -1L;

    private IntentGuard() {
    }

    static void install(ClassLoader classLoader) throws ClassNotFoundException {
        Class<?> atms = XposedHelpers.findClass(ATMS, classLoader);
        XC_MethodHook callback = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    onStartActivity(param);
                } catch (Throwable t) {
                    // 漏出去的异常会打断 system_server 的启动调用，只能吞掉并留痕。
                    XposedBridge.log(t);
                }
            }
        };
        int hooked = 0;
        for (Method method : atms.getDeclaredMethods()) {
            if (!method.getName().startsWith("startActivity")) continue;
            // 只认返回 int 的那批：startActivity 的返回码就是这里改写的对象，void 的重载拦了也没用。
            if (method.getReturnType() != int.class) continue;
            XposedBridge.hookMethod(method, callback);
            hooked++;
        }
        XposedBridge.log(TAG + "hooked " + hooked + " startActivity methods on " + atms.getName());
    }

    private static void onStartActivity(XC_MethodHook.MethodHookParam param) {
        Intent intent = firstIntent(param.args);
        if (intent == null) return;
        String target = targetPackage(intent);
        String scheme = scheme(intent);
        List<String> callers = stringArgs(param.args);

        RuleStore.Snapshot snapshot = RuleStore.snapshot();
        noteSnapshot(snapshot);
        HookRules rules = snapshot.rules;
        if (rules.debug) {
            XposedBridge.log(TAG + "see " + describe(intent, target, scheme, callers));
        }

        HookRules.Rule rule = rules.firstMatch(target, scheme, callers);
        if (rule == null) return;
        if (rule.action == HookRules.Action.ALLOW) {
            if (rules.debug) XposedBridge.log(TAG + "allow " + rule.id);
            return;
        }
        if (rule.action == HookRules.Action.BLOCK) {
            XposedBridge.log(TAG + "block " + rule.id + " " + describe(intent, target, scheme, callers));
            param.setResult(rule.result);
            return;
        }
        XposedBridge.log(TAG + "match " + rule.id + " " + describe(intent, target, scheme, callers));
    }

    /**
     * 规则换了才打一行。判断依据带上 generation：改文件时路径没变，只看 source 会以为什么都没发生，
     * 热更新到底有没有生效就只能靠猜。
     */
    private static void noteSnapshot(RuleStore.Snapshot snapshot) {
        if (snapshot.generation == seenGeneration
                && snapshot.source.equals(seenSource)
                && Objects.equals(snapshot.error, seenError)) return;
        seenGeneration = snapshot.generation;
        seenSource = snapshot.source;
        seenError = snapshot.error;
        if (snapshot.error != null) {
            XposedBridge.log(TAG + "rules " + snapshot.source + " 读不了，沿用上一份：" + snapshot.error);
        } else {
            XposedBridge.log(TAG + "rules " + snapshot.rules.size() + " 条 <- " + snapshot.source);
        }
    }

    private static Intent firstIntent(Object[] args) {
        for (Object arg : args) {
            if (arg instanceof Intent) return (Intent) arg;
        }
        return null;
    }

    /** 显式组件优先，其次 setPackage；只剩 scheme 的 intent 交给规则里的 schemes 匹配。 */
    private static String targetPackage(Intent intent) {
        ComponentName component = intent.getComponent();
        if (component != null) return component.getPackageName();
        if (intent.getPackage() != null) return intent.getPackage();
        return null;
    }

    private static String scheme(Intent intent) {
        Uri data = intent.getData();
        return data == null ? null : data.getScheme();
    }

    /**
     * 参数里的字符串就是 callingPackage / opPackageName 这一类。各版本位置不一样，而且
     * Android 12 起还多了个 callingFeatureId，直接收集全部值比按位置取稳。
     */
    private static List<String> stringArgs(Object[] args) {
        List<String> out = new ArrayList<>();
        for (Object arg : args) {
            if (arg instanceof String && !((String) arg).isEmpty()) out.add((String) arg);
        }
        return out;
    }

    private static String describe(Intent intent, String target, String scheme, List<String> callers) {
        StringBuilder sb = new StringBuilder();
        sb.append("target=").append(target == null ? "-" : target);
        if (scheme != null) sb.append(" scheme=").append(scheme);
        sb.append(" from=").append(callers.isEmpty() ? "?" : callers.toString());
        String raw = intent.toString();
        if (raw.length() > MAX_INTENT_CHARS) raw = raw.substring(0, MAX_INTENT_CHARS) + "…";
        sb.append(" intent=").append(raw);
        return sb.toString();
    }
}
