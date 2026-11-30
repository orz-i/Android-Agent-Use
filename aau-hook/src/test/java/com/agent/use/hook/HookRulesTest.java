package com.agent.use.hook;

import org.json.JSONException;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** 规则解析与匹配的边界：这里错一条，线上就是「该拦的没拦」或者「把整台机器拦死」。 */
public class HookRulesTest {

    private static final List<String> QIDIAN = Collections.singletonList("com.qidian.QDReader");
    private static final List<String> OTHER = Collections.singletonList("com.example.app");

    @Test
    public void builtinBlocksQidianToWechat() {
        HookRules.Rule rule = HookRules.defaults().firstMatch("com.tencent.mm", null, QIDIAN);
        assertNotNull(rule);
        assertEquals("qidian-to-wechat", rule.id);
        assertEquals(HookRules.Action.BLOCK, rule.action);
        assertEquals(0, rule.result);
    }

    @Test
    public void builtinLetsOtherCallersThrough() {
        assertNull(HookRules.defaults().firstMatch("com.tencent.mm", null, OTHER));
    }

    @Test
    public void builtinLetsOtherTargetsThrough() {
        assertNull(HookRules.defaults().firstMatch("com.tencent.mobileqq", null, QIDIAN));
    }

    @Test
    public void builtinMatchesWeixinSchemeWithoutPackage() {
        assertNotNull(HookRules.defaults().firstMatch(null, "weixin", QIDIAN));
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

    @Test(expected = JSONException.class)
    public void brokenJsonSurfacesAsException() throws JSONException {
        HookRules.parse("{\"rules\":[");
    }
}
