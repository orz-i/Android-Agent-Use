package de.robv.android.xposed.callbacks;

/** 编译期桩：运行时由 Xposed / Vector 提供实现。 */
public class XC_LoadPackage {

    public static class LoadPackageParam {
        public String packageName;
        public String processName;
        public ClassLoader classLoader;
        public boolean isFirstApplication;
    }
}
