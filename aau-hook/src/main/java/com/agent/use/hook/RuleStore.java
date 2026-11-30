package com.agent.use.hook;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * 规则从哪来、怎么合并、什么时候重读。
 *
 * 分两层：
 * <ul>
 *   <li><b>会话层</b> {@code /data/system/aau/hook/session.json} —— 脚本运行期间才存在的那份，
 *       用完就删。插件包里的 flow 声明了跳转拦截，宿主在开跑前写、结束时撤；</li>
 *   <li><b>常驻层</b> {@code /data/system/aau/hook/rules.json} 优先，其次
 *       {@code /data/local/tmp/aau/hook/rules.json}（shell 能写，但多数 ROM 上 system_server
 *       读不了：该路径的 SELinux 标签是 shell_data_file）与 {@code /data/adb/aau/hook/rules.json}；
 *       都没有就用模块内置的那条。</li>
 * </ul>
 *
 * 匹配时会话层在前，能盖住常驻层。两层各自按 1 秒窗口比 mtime + 文件长度：改完最多一秒生效，
 * 热更新不需要重启 system_server。（软重启 zygote 会连带把 Mika 的通道打掉，能省一次是一次。）
 */
final class RuleStore {

    static final String BUILTIN = "builtin";
    static final String SESSION = "/data/system/aau/hook/session.json";

    static final String[] CANDIDATES = {
            "/data/system/aau/hook/rules.json",
            "/data/local/tmp/aau/hook/rules.json",
            "/data/adb/aau/hook/rules.json",
    };

    private static final long RECHECK_MS = 1_000L;
    /** 规则文件只有几百字节，读超这个数说明路径被人指到了别的东西上。 */
    private static final int MAX_BYTES = 256 * 1024;

    private static long checkedAt;

    private static HookRules baseRules;
    private static String baseSource = BUILTIN;
    private static String baseError;
    private static long baseGen;
    private static int baseIndex = -1;
    private static long baseMtime;
    private static long baseLength;

    private static HookRules sessionRules;
    private static String sessionSource = "";
    private static String sessionError;
    private static long sessionGen;
    private static long sessionMtime;
    private static long sessionLength;

    private RuleStore() {
    }

    /** 当前生效的规则。文件没变时只是比较几个 long，不碰磁盘。 */
    static synchronized Snapshot snapshot() {
        long now = System.currentTimeMillis();
        if (checkedAt == 0L || now - checkedAt >= RECHECK_MS) {
            checkedAt = now;
            refreshSession();
            refreshBase();
        }
        HookRules base = baseRules != null ? baseRules : HookRules.defaults();
        HookRules merged = HookRules.concat(sessionRules, base);
        String source = sessionRules != null ? SESSION + " + " + baseSource : baseSource;
        String error = sessionError != null ? sessionError : baseError;
        return new Snapshot(merged, source, error, sessionGen + baseGen);
    }

    private static void refreshSession() {
        File file = new File(SESSION);
        if (!file.isFile()) {
            // 文件被撤掉：会话规则作废，回到只有常驻层
            if (sessionRules != null || sessionError != null) {
                sessionRules = null;
                sessionError = null;
                sessionSource = "";
                sessionGen++;
            }
            return;
        }
        long mtime = file.lastModified();
        long length = file.length();
        if (file.getPath().equals(sessionSource) && mtime == sessionMtime && length == sessionLength) return;
        sessionSource = file.getPath();
        sessionMtime = mtime;
        sessionLength = length;
        try {
            sessionRules = HookRules.parse(read(file));
            sessionError = null;
        } catch (Throwable t) {
            // 可能刚 truncate 还没写完：保留上一份，别让正在生效的拦截中途消失。
            sessionError = t.toString();
        }
        sessionGen++;
    }

    private static void refreshBase() {
        for (int i = 0; i < CANDIDATES.length; i++) {
            File file = new File(CANDIDATES[i]);
            if (!file.isFile()) continue;
            long mtime = file.lastModified();
            long length = file.length();
            if (i == baseIndex && mtime == baseMtime && length == baseLength) return;
            baseIndex = i;
            baseMtime = mtime;
            baseLength = length;
            try {
                baseRules = HookRules.parse(read(file));
                baseSource = file.getPath();
                baseError = null;
            } catch (Throwable t) {
                baseSource = file.getPath();
                baseError = t.toString();
            }
            baseGen++;
            return;
        }
        // 候选都不在了：退回内置规则。只在真的切回来时清一次，避免每秒重置一遍。
        if (baseRules != null || baseError != null || !BUILTIN.equals(baseSource)) {
            baseRules = null;
            baseSource = BUILTIN;
            baseError = null;
            baseGen++;
        }
        baseIndex = -1;
        baseMtime = 0L;
        baseLength = 0L;
    }

    private static String read(File file) throws IOException {
        try (InputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8 * 1024];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > MAX_BYTES) {
                    throw new IOException("rules file too large: " + total + "B");
                }
                out.write(buffer, 0, read);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** 一次读取的结果：合并后的规则、它从哪来、以及解析失败时的原因（失败时那一层是上一份）。 */
    static final class Snapshot {

        final HookRules rules;
        final String source;
        final String error;
        final long generation;

        Snapshot(HookRules rules, String source, String error, long generation) {
            this.rules = rules;
            this.source = source;
            this.error = error;
            this.generation = generation;
        }
    }
}
