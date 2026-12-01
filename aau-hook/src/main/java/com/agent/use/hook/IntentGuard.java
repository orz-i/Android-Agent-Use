package com.agent.use.hook;

import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * 通用跳转守卫：在 system_server 里拦所有「启动 Activity」的入口。
 *
 * 三个入口都得挂，缺一个就有路径漏出去：
 * <ul>
 *   <li>{@code ActivityManagerService.startActivity*} —— App 进程通过 Binder 进来的那条；</li>
 *   <li>{@code ActivityTaskManagerService.startActivity*} —— 系统内部（{@code am start}、部分
 *       SDK 直调）走的那条；</li>
 *   <li>{@code ActivityStarter.execute()} —— 两条最终都汇到这里，兜底。</li>
 * </ul>
 *
 * 真机上只挂过 ATMS：{@code am start} 能被拦（走的正是那条），起点点广告时日志一条都没有、
 * 微信小程序照样起——那说明广告 SDK 走的是 AMS。这也是「测通了」和「线上没用」之间最典型的
 * 一段距离。
 *
 * 拦下时返回 {@code result}（默认 0 = START_SUCCESS）：调用方以为跳转成功了，不会重试也不会
 * 报错，而目标进程一个都不会被拉起。这一点是跟「进一下就退」最大的区别——后者会在目标 App
 * 里留下一次真实的启动记录，广告 SDK 靠停留时长判定，退太快就判 0 秒。
 */
final class IntentGuard {

    static final String TAG = "AAUHook: ";

    private static final String ATMS = "com.android.server.wm.ActivityTaskManagerService";
    private static final String AMS = "com.android.server.am.ActivityManagerService";
    private static final String STARTER = "com.android.server.wm.ActivityStarter";

    /** 不管 debug 开没开都记一行的目标：只有这几个才是我关心「谁在跳它」的。 */
    private static final List<String> WATCH = Arrays.asList("com.tencent.mm");

    /** intent.toString() 可能带 extras，日志里截一段就够认人。 */
    private static final int MAX_INTENT_CHARS = 300;

    private static String seenSource;
    private static String seenError;
    private static long seenGeneration = -1L;

    private IntentGuard() {
    }

    static void install(ClassLoader classLoader) {
        final XC_MethodHook callback = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    Intent intent = firstIntent(param.args);
                    if (intent == null) return;
                    HookRules.Rule rule = judge(intent, stringArgs(param.args));
                    if (rule != null) param.setResult(rule.result);
                } catch (Throwable t) {
                    // 漏出去的异常会打断 system_server 的启动调用，只能吞掉并留痕。
                    XposedBridge.log(t);
                }
            }
        };
        hookStartActivity(classLoader, ATMS, callback);
        hookStartActivity(classLoader, AMS, callback);
        hookStarter(classLoader);
    }

    private static void hookStartActivity(ClassLoader classLoader, String name, XC_MethodHook callback) {
        Class<?> clazz;
        try {
            clazz = XposedHelpers.findClass(name, classLoader);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "miss " + name + ": " + t);
            return;
        }
        int hooked = 0;
        for (Method method : clazz.getDeclaredMethods()) {
            if (!method.getName().startsWith("startActivity")) continue;
            // 只认返回 int 的那批：startActivity 的返回码就是这里改写的对象，void 的重载拦了也没用。
            if (method.getReturnType() != int.class) continue;
            XposedBridge.hookMethod(method, callback);
            hooked++;
        }
        XposedBridge.log(TAG + "hooked " + hooked + " startActivity methods on " + name);
    }

    /**
     * 最底层那一层。{@code execute()} 没有 Intent 参数，得从 {@code mRequest.intent} 里取；
     * 字段名各版本都叫这个，取不到就记账走人，不影响另外两个入口。
     */
    private static void hookStarter(ClassLoader classLoader) {
        Class<?> clazz;
        try {
            clazz = XposedHelpers.findClass(STARTER, classLoader);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "miss " + STARTER + ": " + t);
            return;
        }
        Method execute;
        try {
            execute = clazz.getDeclaredMethod("execute");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "miss " + STARTER + ".execute: " + t);
            return;
        }
        XposedBridge.hookMethod(execute, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    Object request = XposedHelpers.getObjectField(param.thisObject, "mRequest");
                    if (request == null) return;
                    Object raw = XposedHelpers.getObjectField(request, "intent");
                    if (!(raw instanceof Intent)) return;
                    HookRules.Rule rule = judge((Intent) raw, fieldStrings(request));
                    if (rule != null) param.setResult(rule.result);
                } catch (Throwable t) {
                    XposedBridge.log(t);
                }
            }
        });
        XposedBridge.log(TAG + "hooked " + STARTER + ".execute");
    }

    /**
     * 判一次：返回非空就是要拦（调用方拿 {@code rule.result} 当返回值），空就是放行。
     *
     * 日志分两种。{@link #WATCH} 里的目标每次都要记——「拦不住」时唯一能回答「谁在跳、走的哪条
     * 路」的就是这一行，不能等开 debug 才有。其余目标只在 debug 打开时全量记。
     */
    private static HookRules.Rule judge(Intent intent, List<String> callers) {
        String target = targetPackage(intent);
        String scheme = scheme(intent);

        RuleStore.Snapshot snapshot = RuleStore.snapshot();
        noteSnapshot(snapshot);
        HookRules rules = snapshot.rules;

        boolean watching = target != null && WATCH.contains(target);
        if (rules.debug || watching) {
            XposedBridge.log(TAG + "see " + describe(intent, target, scheme, callers));
        }

        HookRules.Rule rule = rules.firstMatch(target, scheme, callers);
        if (rule == null) return null;
        if (rule.action == HookRules.Action.ALLOW) {
            if (rules.debug) XposedBridge.log(TAG + "allow " + rule.id);
            return null;
        }
        if (rule.action == HookRules.Action.BLOCK) {
            XposedBridge.log(TAG + "block " + rule.id + " " + describe(intent, target, scheme, callers));
            return rule;
        }
        XposedBridge.log(TAG + "match " + rule.id + " " + describe(intent, target, scheme, callers));
        return null;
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

    /**
     * {@code ActivityStarter.execute()} 那条拿不到参数，只能从 request 里挑：真实调用方在
     * {@code callingPackage}，同一个对象的 {@code intent} 已经单独取过了。
     */
    private static List<String> fieldStrings(Object request) {
        List<String> out = new ArrayList<>();
        for (String field : new String[]{"callingPackage", "callerPackage", "resultPackageName"}) {
            try {
                Object value = XposedHelpers.getObjectField(request, field);
                if (value instanceof String && !((String) value).isEmpty()) out.add((String) value);
            } catch (Throwable ignored) {
                // 字段不存在就算了，不是每个版本都有。
            }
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
