package com.agent.use.hook;

import org.json.JSONException;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

/** 规则解析与匹配的边界：这里错一条，线上就是「该拦的没拦」或者「把整台机器拦死」。 */
public class HookRulesTest {

    private static final List<String> QIDIAN = Collections.singletonList("com.qidian.QDReader");
    private static final List<String> OTHER = Collections.singletonList("com.example.app");

    /** 会话层里会出现的那种规则：起点跳微信小程序，拦下并让调用方以为成功。 */
    private static final String QIDIAN_GUARD = "{"
            + "\"rules\":[{"
            + "\"id\":\"qidian-to-wechat\","
            + "\"from\":\"com.qidian.QDReader\","
            + "\"to\":\"com.tencent.mm\","
            + "\"schemes\":\"weixin\","
            + "\"action\":\"block\","
            + "\"result\":0}]}";

    @Test
    public void builtinIsEmptySoNothingIsBlockedByDefault() {
        // 内置规则刻意留空：拦截是脚本运行期间才成立的策略，常驻的话用户自己点广告也会被拦
        assertEquals(0, HookRules.defaults().size());
        assertNull(HookRules.defaults().firstMatch("com.tencent.mm", "weixin", QIDIAN));
    }

    @Test
    public void sessionRuleBlocksQidianToWechat() throws JSONException {
        HookRules.Rule rule = HookRules.parse(QIDIAN_GUARD).firstMatch("com.tencent.mm", null, QIDIAN);
        assertNotNull(rule);
        assertEquals("qidian-to-wechat", rule.id);
        assertEquals(HookRules.Action.BLOCK, rule.action);
        assertEquals(0, rule.result);
    }

    @Test
    public void sessionRuleLetsOtherCallersThrough() throws JSONException {
        assertNull(HookRules.parse(QIDIAN_GUARD).firstMatch("com.tencent.mm", null, OTHER));
    }

    @Test
    public void sessionRuleLetsOtherTargetsThrough() throws JSONException {
        assertNull(HookRules.parse(QIDIAN_GUARD).firstMatch("com.tencent.mobileqq", null, QIDIAN));
    }

    @Test
    public void sessionRuleMatchesWeixinSchemeWithoutPackage() throws JSONException {
        assertNotNull(HookRules.parse(QIDIAN_GUARD).firstMatch(null, "weixin", QIDIAN));
    }

    @Test
    public void ruleWithoutTargetNeverMatches() throws JSONException {
        HookRules rules = HookRules.parse("{\"rules\":[{\"id\":\"x\",\"from\":\"a.b\"}]}");
        assertNull(rules.firstMatch("a.b", null, Collections.singletonList("a.b")));
        assertNull(rules.firstMatch(null, "https", Collections.singletonList("a.b")));
    }

    @Test
    public void emptyFromMatchesAnyCaller() throws JSONException {
        HookRules rules = HookRules.parse(
                "{\"rules\":[{\"id\":\"any\",\"to\":\"com.tencent.mm\",\"action\":\"block\"}]}");
        assertNotNull(rules.firstMatch("com.tencent.mm", null, OTHER));
        assertNotNull(rules.firstMatch("com.tencent.mm", null, Collections.<String>emptyList()));
    }

    @Test
    public void allowRuleWrittenFirstWins() throws JSONException {
        HookRules rules = HookRules.parse("{"
                + "\"rules\":["
                + "{\"id\":\"hole\",\"from\":\"com.qidian.QDReader\",\"to\":\"com.tencent.mm\",\"action\":\"allow\"},"
                + "{\"id\":\"block\",\"to\":\"com.tencent.mm\",\"action\":\"block\"}"
                + "]}");
        assertEquals("hole", rules.firstMatch("com.tencent.mm", null, QIDIAN).id);
        assertEquals("block", rules.firstMatch("com.tencent.mm", null, OTHER).id);
    }

    @Test
    public void unknownActionDoesNotBlock() throws JSONException {
        HookRules.Rule rule = HookRules.parse(
                "{\"rules\":[{\"id\":\"typo\",\"to\":\"com.tencent.mm\",\"action\":\"deny\"}]}")
                .firstMatch("com.tencent.mm", null, QIDIAN);
        assertNotNull(rule);
        assertEquals(HookRules.Action.LOG, rule.action);
    }

    @Test
    public void disabledRuleIsIgnored() throws JSONException {
        HookRules rules = HookRules.parse(
                "{\"rules\":[{\"id\":\"off\",\"to\":\"com.tencent.mm\",\"enabled\":false}]}");
        assertNull(rules.firstMatch("com.tencent.mm", null, QIDIAN));
    }

    @Test
    public void customResultCodeIsKept() throws JSONException {
        HookRules.Rule rule = HookRules.parse(
                "{\"rules\":[{\"id\":\"r\",\"to\":\"com.tencent.mm\",\"result\":3}]}")
                .firstMatch("com.tencent.mm", null, QIDIAN);
        assertEquals(3, rule.result);
    }

    @Test
    public void blankRulesMeansNoBlocking() throws JSONException {
        HookRules rules = HookRules.parse("{\"rules\":[]}");
        assertEquals(0, rules.size());
        assertNull(rules.firstMatch("com.tencent.mm", null, QIDIAN));
    }

    @Test
    public void singleStringIsAcceptedAsList() throws JSONException {
        HookRules.Rule rule = HookRules.parse(
                "{\"rules\":[{\"id\":\"r\",\"from\":\"a.b\",\"to\":\"c.d\"}]}")
                .firstMatch("c.d", null, Collections.singletonList("a.b"));
        assertEquals(Collections.singletonList("a.b"), rule.from);
        assertEquals(Collections.singletonList("c.d"), rule.to);
    }

    @Test
    public void debugFlagIsParsed() throws JSONException {
        assertTrue(HookRules.parse("{\"debug\":true,\"rules\":[]}").debug);
    }

    @Test
    public void concatPutsTheSessionLayerFirst() throws JSONException {
        HookRules base = HookRules.parse(
                "{\"rules\":[{\"id\":\"base\",\"to\":\"com.tencent.mm\",\"action\":\"block\"}]}");
        HookRules session = HookRules.parse(
                "{\"rules\":[{\"id\":\"session\",\"to\":\"com.tencent.mm\",\"action\":\"allow\"}]}");

        HookRules merged = HookRules.concat(session, base);

        assertEquals(2, merged.size());
        assertEquals("session", merged.firstMatch("com.tencent.mm", null, QIDIAN).id);
        // 反过来就是常驻层先命中：顺序不是装饰，会话必须真的能盖住常驻
        assertEquals("base", HookRules.concat(base, session).firstMatch("com.tencent.mm", null, QIDIAN).id);
    }

    @Test
    public void concatKeepsTheOtherLayerWhenOneIsMissing() {
        HookRules rules = HookRules.defaults();
        assertSame(rules, HookRules.concat(null, rules));
        assertSame(rules, HookRules.concat(rules, null));
    }

    @Test(expected = JSONException.class)
    public void brokenJsonSurfacesAsException() throws JSONException {
        HookRules.parse("{\"rules\":[");
    }
}
