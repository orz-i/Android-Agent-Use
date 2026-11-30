package com.agent.use.hook;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 模块入口。框架把它放进 system_server（作用域 system）后调用一次。
 *
 * 模块是纯 Java 的：注入的是 system_server，它的 classloader 里有平台类和模块自己的 dex，
 * 没有 Kotlin 运行时。为了把「能不能加载」这件事的不确定性降到零，这里不引 Kotlin、不引
 * 第三方库，规则解析也只用了平台自带的 org.json。
 */
public final class HookEntry implements IXposedHookLoadPackage {

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;
        try {
            IntentGuard.install(lp.classLoader);
        } catch (Throwable t) {
            XposedBridge.log(IntentGuard.TAG + "install failed");
            XposedBridge.log(t);
        }
    }
}
