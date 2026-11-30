package de.robv.android.xposed;

import java.lang.reflect.Member;

/** 编译期桩：运行时由 Xposed / Vector 提供实现。 */
public final class XposedBridge {

    public static void log(String text) {
    }

    public static void log(Throwable t) {
    }

    /**
     * 签名照抄 Vector 2.2：`hookMethod(Member, XC_MethodHook): XC_MethodHook.Unhook`。
     * 返回类型进方法描述符，写成 Member 会在注入后直接 NoSuchMethodError。
     */
    public static XC_MethodHook.Unhook hookMethod(Member hookMethod, XC_MethodHook callback) {
        return null;
    }
}
