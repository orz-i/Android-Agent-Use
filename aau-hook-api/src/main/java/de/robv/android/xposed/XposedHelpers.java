package de.robv.android.xposed;

/** 编译期桩：运行时由 Xposed / Vector 提供实现。 */
public final class XposedHelpers {

    public static Class<?> findClass(String className, ClassLoader classLoader)
            throws ClassNotFoundException {
        return Class.forName(className, false, classLoader);
    }

    public static Object getObjectField(Object obj, String fieldName) {
        return null;
    }
}
