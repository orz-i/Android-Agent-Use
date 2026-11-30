package de.robv.android.xposed;

import java.lang.reflect.Member;

/** 编译期桩：运行时由 Xposed / Vector 提供实现。 */
public abstract class XC_MethodHook {

    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
    }

    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
    }

    public static class MethodHookParam {
        public Object[] args;
        public Member method;
        public Object thisObject;

        public Object getResult() {
            return null;
        }

        public void setResult(Object result) {
        }

        public Throwable getThrowable() {
            return null;
        }
    }

    /**
     * hook 的句柄。Vector 里 hookMethod 返回它（老 Xposed 返回 Member），描述符对不上就是
     * NoSuchMethodError，所以这个嵌套类的名字和位置也要保持一致。
     */
    public static class Unhook {
    }
}
