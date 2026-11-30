plugins {
    `java-library`
}

// 只给 :aau-hook 编译用的桩，不是可以发布的 API 模块。
//
// Xposed 的类由框架在运行时注入到宿主进程（这里是 system_server），模块 APK 里绝不能带
// 这一份——带了就有两个同名类，框架的那份未必先加载。所以 :aau-hook 用 compileOnly 依赖
// 这里，产物里只有模块自己的类。
//
// 方法签名必须和框架真实实现逐字节对齐：Java 的 invoke-static 把返回类型也编进描述符，
// 桩写成老 Xposed 的 Member、真身返回 Unhook，调用点就会 NoSuchMethodError。当前对齐的是
// Vector 2.2（JingMatrix 的 Xposed 兼容实现），见各文件注释。
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
