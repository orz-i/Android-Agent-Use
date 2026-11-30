package com.agent.use.hook;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * 规则文件的位置、读取与热更新。
 *
 * 按顺序找，先命中的胜出：
 * <ol>
 *   <li>{@code /data/system/aau/hook/rules.json} —— system_server 自己的地盘，读写都不受
 *       SELinux 限制。写入需要 root（目录归 system）；</li>
 *   <li>{@code /data/local/tmp/aau/hook/rules.json} —— shell 能写，但**多数 ROM 上 system_server
 *       读不了**：该路径的 SELinux 标签是 shell_data_file，system_server 域没有 read。真机上
 *       实测是 EACCES，留着只是给放宽过策略的设备用；</li>
 *   <li>{@code /data/adb/aau/hook/rules.json} —— root 侧放固定配置的用法。</li>
 * </ol>
 * 都没有就用模块内置的那条。
 *
 * 每次 startActivity 都读盘太贵，这里按 1 秒的窗口比 mtime + 文件长度：改完最多一秒生效，
 * 热更新不需要重启 system_server。（软重启 zygote 会连带把 Mika 的通道打掉，能省一次是一次。）
 */
final class RuleStore {

    static final String BUILTIN = "builtin";

    static final String[] CANDIDATES = {
            "/data/system/aau/hook/rules.json",
            "/data/local/tmp/aau/hook/rules.json",
            "/data/adb/aau/hook/rules.json",
    };

    private static final long RECHECK_MS = 1_000L;
    /** 规则文件只有几百字节，读超这个数说明路径被人指到了别的东西上。 */
    private static final int MAX_BYTES = 256 * 1024;

    private static HookRules rules;
    private static String source = BUILTIN;
    private static String error;
    private static long checkedAt;
    private static int stampIndex = -1;
    private static long stampMtime;
    private static long stampLength;
    /** 每次真的换了一份规则就 +1：内容变了但路径没变时，外面靠它决定要不要打日志。 */
    private static long generation;

    private RuleStore() {
    }

    /** 当前生效的规则。文件没变时只是比较几个 long，不碰磁盘。 */
    static synchronized Snapshot snapshot() {
        long now = System.currentTimeMillis();
        if (checkedAt == 0L || now - checkedAt >= RECHECK_MS) {
            checkedAt = now;
            refresh();
        }
        HookRules current = rules != null ? rules : HookRules.defaults();
        return new Snapshot(current, source, error, generation);
    }

    private static void refresh() {
        for (int i = 0; i < CANDIDATES.length; i++) {
            File file = new File(CANDIDATES[i]);
            if (!file.isFile()) continue;
            long mtime = file.lastModified();
            long length = file.length();
            if (i == stampIndex && mtime == stampMtime && length == stampLength) return;
            stampIndex = i;
            stampMtime = mtime;
            stampLength = length;
            try {
                HookRules parsed = HookRules.parse(read(file));
                rules = parsed;
                source = file.getPath();
                error = null;
                generation++;
            } catch (Throwable t) {
                // 写文件的人可能刚 truncate 还没写完：保留上一份，等 mtime 变了再读。
                source = file.getPath();
                error = t.toString();
            }
            return;
        }
        // 两个位置都没有：退回内置规则。只在真的切回来时清一次，避免每秒重置一遍。
        if (rules != null || !BUILTIN.equals(source)) {
            rules = null;
            source = BUILTIN;
            error = null;
        }
        stampIndex = -1;
        stampMtime = 0L;
        stampLength = 0L;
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

    /** 一次读取的结果：规则本身、它从哪来、以及解析失败时的原因（失败时规则是上一份）。 */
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
