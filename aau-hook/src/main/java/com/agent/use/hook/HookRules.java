package com.agent.use.hook;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 一份跳转规则表：谁跳谁、要不要拦、拦下来返回什么。
 *
 * 只认数据结构，不认 Android：target 与 scheme 都是调用方算好传进来的字符串，所以这一层能
 * 直接在 JVM 单测里跑，不用起模拟器。
 *
 * 匹配按数组顺序走，第一条命中的规则生效。所以「给某条 block 开洞」的 allow 规则要写在
 * block 前面——这条约定比在规则里加优先级字段简单，也不会出现两个字段互相打架。
 */
public final class HookRules {

    /** 规则命中后的动作。 */
    public enum Action {
        /** 拦下：调用方拿到 {@link Rule#result}，目标进程不会被拉起。 */
        BLOCK,
        /** 放行：命中即结束匹配，用来给前面的 block 规则开洞。 */
        ALLOW,
        /** 只记日志：调规则时用，行为与没命中一样。 */
        LOG,
    }

    /** 一条规则。字段全 final，规则表热更新时整份替换，不做原地修改。 */
    public static final class Rule {

        public final String id;
        public final boolean enabled;
        public final Action action;
        /** 调用方包名；空表示「谁跳都算」。 */
        public final List<String> from;
        /** 目标包名，取 component 的包或 intent.setPackage；与 schemes 至少填一个。 */
        public final List<String> to;
        /** 目标 scheme，比如小程序走的 weixin。 */
        public final List<String> schemes;
        /** 拦下时返回给调用方的结果码，0 = START_SUCCESS。 */
        public final int result;
        public final String note;

        Rule(
                String id,
                boolean enabled,
                Action action,
                List<String> from,
                List<String> to,
                List<String> schemes,
                int result,
                String note) {
            this.id = id;
            this.enabled = enabled;
            this.action = action;
            this.from = from;
            this.to = to;
            this.schemes = schemes;
            this.result = result;
            this.note = note;
        }

        boolean matches(String targetPackage, String scheme, List<String> callers) {
            if (!enabled) return false;
            if (!matchesTarget(targetPackage, scheme)) return false;
            return matchesCaller(callers);
        }

        private boolean matchesTarget(String targetPackage, String scheme) {
            // 目标和 scheme 都不填的规则一律不匹配：本意是「拦下所有跳转」的写法太容易误伤，
            // 宁可让它空转，也不要某天因为漏了一个字段把整台机器的启动都掐掉。
            if (to.isEmpty() && schemes.isEmpty()) return false;
            if (targetPackage != null && to.contains(targetPackage)) return true;
            return scheme != null && schemes.contains(scheme);
        }

        private boolean matchesCaller(List<String> callers) {
            // from 空是「谁跳都算」，不是「谁都不算」——这是两条规则里最容易写反的地方。
            if (from.isEmpty()) return true;
            for (String caller : callers) {
                if (from.contains(caller)) return true;
            }
            return false;
        }
    }

    /** debug 打开后，每一次 startActivity 都会打一行 see，用来摸调用方参数长什么样。 */
    public final boolean debug;

    private final List<Rule> rules;

    private HookRules(boolean debug, List<Rule> rules) {
        this.debug = debug;
        this.rules = Collections.unmodifiableList(new ArrayList<>(rules));
    }

    public List<Rule> rules() {
        return rules;
    }

    public int size() {
        return rules.size();
    }

    public Rule firstMatch(String targetPackage, String scheme, List<String> callers) {
        for (Rule rule : rules) {
            if (rule.matches(targetPackage, scheme, callers)) return rule;
        }
        return null;
    }

    /**
     * 叠加两份规则：primary 在前，secondary 在后。
     *
     * 会话层（脚本运行期间那份）放前面就能盖住常驻层——匹配是「第一条命中即生效」，先看会话
     * 再看常驻；会话文件一删，行为自然回到常驻，不需要回写任何东西。
     */
    public static HookRules concat(HookRules primary, HookRules secondary) {
        if (primary == null) return secondary;
        if (secondary == null) return primary;
        List<Rule> all = new ArrayList<>(primary.rules.size() + secondary.rules.size());
        all.addAll(primary.rules);
        all.addAll(secondary.rules);
        return new HookRules(primary.debug || secondary.debug, all);
    }

    /**
     * 解析规则文件。解析失败的整份丢掉（调用方保留上一份），所以这里让异常直接往上抛，
     * 不做「跳过坏规则继续读」——半份规则比没有规则更难查。
     */
    public static HookRules parse(String json) throws JSONException {
        JSONObject root = new JSONObject(json);
        List<Rule> rules = new ArrayList<>();
        JSONArray array = root.optJSONArray("rules");
        if (array != null) {
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.optJSONObject(i);
                if (item == null) continue;
                rules.add(parseRule(item, i));
            }
        }
        return new HookRules(root.optBoolean("debug", false), rules);
    }

    private static Rule parseRule(JSONObject item, int index) {
        return new Rule(
                item.optString("id", "rule-" + index),
                item.optBoolean("enabled", true),
                action(item.optString("action", "block")),
                strings(item, "from"),
                strings(item, "to"),
                strings(item, "schemes"),
                item.optInt("result", 0),
                item.optString("note", ""));
    }

    private static Action action(String raw) {
        if ("allow".equalsIgnoreCase(raw)) return Action.ALLOW;
        if ("log".equalsIgnoreCase(raw)) return Action.LOG;
        // 认不出来的不拦：误拦会让 App 直接崩，写错字只该变成一条看不出来效果的日志。
        if (!"block".equalsIgnoreCase(raw)) return Action.LOG;
        return Action.BLOCK;
    }

    /** 接受数组，也接受单个字符串——只配一条时不值得多写一对括号。 */
    private static List<String> strings(JSONObject item, String key) {
        List<String> out = new ArrayList<>();
        Object value = item.opt(key);
        if (value instanceof JSONArray) {
            JSONArray array = (JSONArray) value;
            for (int i = 0; i < array.length(); i++) {
                String text = array.optString(i, "");
                if (!text.isEmpty()) out.add(text);
            }
        } else if (value instanceof String) {
            String text = (String) value;
            if (!text.isEmpty()) out.add(text);
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * 没有规则文件时的内置规则：空表。
     *
     * 这里刻意不放任何业务规则。「起点跳微信要拦」这种是某条脚本运行期间才成立的策略，由插件
     * 包的 flow 声明、宿主写进会话层；内置成常驻规则的话，用户自己点起点里的广告也会被拦，
     * 而且过几天没人记得这条是谁留下的。
     *
     * 写成 JSON 而不是直接 new，是为了让「文件里的规则」和「内置规则」走同一条解析路径，
     * 少一处会悄悄跑偏的代码。
     */
    private static final String BUILTIN = "{\"debug\":false,\"rules\":[]}";

    private static volatile HookRules builtin;

    /** 内置规则。解析不出来（不该发生）就返回空表，等于全放行。 */
    public static HookRules defaults() {
        HookRules local = builtin;
        if (local != null) return local;
        try {
            local = parse(BUILTIN);
        } catch (JSONException e) {
            local = new HookRules(false, Collections.<Rule>emptyList());
        }
        builtin = local;
        return local;
    }
}
