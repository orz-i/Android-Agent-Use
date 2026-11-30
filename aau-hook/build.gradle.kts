plugins {
    alias(libs.plugins.android.application)
}

// Xposed 模块：产物是一个没有界面的 APK，由框架把 dex 注入 system_server。
//
// 纯 Java、不引 Kotlin 和任何第三方库。注入目标是 system_server 的 classloader，那里只有
// 平台类和模块自己的 dex；Kotlin 运行时要不要跟着打包、打包了会不会跟系统的类打架，都是
// 不必要的风险。规则解析用平台自带的 org.json，够用。
group = "com.agent.use"
version = "0.1.0"

android {
    namespace = "com.agent.use.hook"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.agent.use.hook"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = false
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    // 只编译期可见：XposedBridge 等类由框架在运行时注入，打进 APK 反而会出现两份同名类。
    compileOnly(project(":aau-hook-api"))

    testImplementation(libs.junit)
    // 单测跑在 JVM 上，没有平台的 org.json；用官方实现顶替，行为与 Android 版一致。
    testImplementation("org.json:json:20240303")
}
