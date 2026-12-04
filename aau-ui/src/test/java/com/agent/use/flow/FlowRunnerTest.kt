package com.agent.use.flow

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 脚本解释器：用一条和起点福利中心同形的脚本跑完整两轮。
 *
 * 假宿主按「屏上现在有什么」回答，`tap` 改屏幕状态——和真机上的因果一样：
 * 点「去完成」才出广告，广告里才有 CTA 和 ✕。所以这组测试挡的是**顺序**错误
 * （锚点没先查、✕ 没按名字、退出没回前台），不是像素。
 */
class FlowRunnerTest {

    private class FakeHost : FlowHost {
        var screen = "welfare"
        var claims = 0
        /** 头几次查询假装目标还没出现，用来验重试。 */
        var misses = 0
        val taps = mutableListOf<String>()

        override suspend fun find(selector: FlowSelector): List<FlowHit> {
            if (misses > 0 && selector.texts.any { "去微信立即玩小游戏".contains(it) }) {
                misses--
                return emptyList()
            }
            val words = when (screen) {
                "welfare" -> listOf("激励任务", "去完成", "惊喜礼包", "领取", "已领取")
                "ad" -> listOf("去微信立即玩小游戏", "点击退出关闭视频")
                "claim" -> listOf("恭喜获得奖励", "知道了")
                "dialog" -> listOf("打开", "取消")
                "blank" -> emptyList()
                else -> emptyList()
            }
            val key = selector.texts.firstOrNull { t -> words.any { it.contains(t, ignoreCase = true) } }
                ?: return emptyList()
            return words.filter { it.contains(key, ignoreCase = true) }.mapIndexed { i, w ->
                FlowHit(
                    name = w,
                    ref = "@$w",
                    snapshotId = "s1",
                    bounds = listOf(0, 100 * i, 100, 100 * i + 50),
                    center = 500 to 100 * i,
                )
            }
        }

        override suspend fun tap(hit: FlowHit): Boolean {
            taps += hit.name
            when {
                hit.name == "去完成" -> screen = "ad"
                hit.name.contains("立即玩") -> screen = "dialog"
                hit.name == "取消" -> screen = "ad"
                hit.name.contains("退出关闭") || hit.name.contains("关闭视频") -> screen = "claim"
                hit.name == "知道了" -> { screen = "welfare"; claims++ }
            }
            return true
        }

        override suspend fun tapAt(x: Int, y: Int): Boolean {
            taps += "$x,$y"
            return true
        }

        override suspend fun back(): Boolean {
            if (screen == "wechat") screen = "ad"
            return true
        }

        override suspend fun foreground(): String? = "com.qidian.QDReader"
    }

    private val json = """
    {
      "apiVersion": 1,
      "packages": ["com.qidian.QDReader"],
      "flows": [{
        "id": "reward-video",
        "params": {
          "taskText": {"type": "string", "default": "惊喜礼包"},
          "rounds": {"type": "int", "default": "2"}
        },
        "steps": [
          {"op": "wait", "query": {"text": "激励任务"}, "timeoutMs": 900},
          {"op": "repeat", "times": "${'$'}{rounds}", "as": "round", "steps": [
            {"op": "tap", "query": {"text": "去完成", "near": "激励任务", "pick": "nearest"}},
            {"op": "wait", "query": {"text": "激励任务"}, "gone": true, "timeoutMs": 900, "stop": "ad_not_shown"},
            {"op": "sleep", "ms": 5},
            {"op": "tap", "query": {"text": "去微信立即玩", "source": "text", "pick": "maxY"}, "optional": true},
            {"op": "if", "query": {"text": "打开"}, "then": [
              {"op": "tap", "query": {"text": "取消"}, "optional": true}
            ]},
            {"op": "returnTo", "package": "com.qidian.QDReader", "max": 3},
            {"op": "tap", "query": {"textAny": ["退出关闭", "关闭视频"]}, "optional": true},
            {"op": "tap", "query": {"text": "知道了"}, "optional": true}
          ]},
          {"op": "stop", "reason": "round_limit"}
        ]
      }]
    }
    """.trimIndent()

    @Test
    fun runsTwoRoundsAndClosesByAccessibilityName() = runTest {
        val parsed = AppFlowSpec.parsePack(json, "builtin.qidian")
        assertTrue(parsed.errors.toString(), parsed.errors.isEmpty())
        val flow = parsed.flows.single()
        val host = FakeHost()

        val result = FlowRunner(host, pollMs = 5).run(flow)

        assertTrue(result.ok)
        assertEquals("round_limit", result.stopped)
        assertEquals(2, host.claims)
        assertEquals(listOf("去完成", "去微信立即玩小游戏", "取消", "点击退出关闭视频", "知道了"), host.taps.take(5))
        // 第二轮又走了一遍
        assertEquals(2, host.taps.count { it == "去完成" })
        assertEquals(2, host.taps.count { it == "点击退出关闭视频" })
        assertTrue(result.trace.any { it.op == "returnto" })
    }

    @Test
    fun stopsWithTheReasonTheFlowDeclaresWhenNoAdShows() = runTest {
        val parsed = AppFlowSpec.parsePack(json, "builtin.qidian")
        // 点了「去完成」页面却不动：广告一直没盖上来
        val host = object : FlowHost by FakeHost() {
            override suspend fun tap(hit: FlowHit): Boolean = true
        }
        val result = FlowRunner(host, pollMs = 5).run(parsed.flows.single())
        assertEquals("ad_not_shown", result.stopped)
        assertTrue(result.ok)
    }

    @Test
    fun excludesGreyClaimButtons() = runTest {
        // 「领取」也包含在「已领取」里：不过滤就会点灰按钮，点完页面不动，还当成领到了
        val claim = """{"apiVersion":1,"packages":["a.b"],"flows":[{"id":"claim","steps":[
            {"op":"tap","query":{"text":"领取","exclude":["已领"]}}]}]}"""
        val parsed = AppFlowSpec.parsePack(claim, "builtin.qidian")
        val host = FakeHost()
        val result = FlowRunner(host, pollMs = 5).run(parsed.flows.single())
        assertTrue(result.ok)
        assertEquals(listOf("领取"), host.taps)
    }

    @Test
    fun retriesATapWhenTheTargetFlickers() = runTest {
        // 结算页上的 CTA 只停一两秒：第一次读屏没有，隔一会儿再看就有了
        val pack = """{"apiVersion":1,"packages":["a.b"],"flows":[{"id":"x","steps":[
            {"op":"tap","query":{"text":"去微信立即玩","source":"text"},"retries":3,"retryMs":1}]}]}"""
        val parsed = AppFlowSpec.parsePack(pack, "builtin.qidian")
        val host = FakeHost().apply {
            screen = "ad"
            misses = 1
        }

        val result = FlowRunner(host, pollMs = 5).run(parsed.flows.single())

        assertTrue(result.toString(), result.ok)
        assertEquals(listOf("去微信立即玩小游戏"), host.taps)
    }

    @Test
    fun rejectsUnknownOpInsteadOfSkippingIt() {
        val bad = """{"apiVersion":1,"packages":["a.b"],"flows":[{"id":"x","steps":[{"op":"teleport"}]}]}"""
        val parsed = AppFlowSpec.parsePack(bad, "builtin.bad")
        assertTrue(parsed.flows.isEmpty())
        assertTrue(parsed.errors.single().contains("unknown_op:teleport"))
    }

    @Test
    fun missingVariableFailsInsteadOfTappingBlank() = runTest {
        val missing = """{"apiVersion":1,"packages":["a.b"],"flows":[{"id":"x","steps":[
            {"op":"tap","query":{"text":"${'$'}{nope}"}}]}]}"""
        val parsed = AppFlowSpec.parsePack(missing, "builtin.bad")
        val result = FlowRunner(FakeHost(), pollMs = 5).run(parsed.flows.single())
        assertTrue(!result.ok)
        assertTrue(result.stopped.startsWith("error:missing_var"))
    }

    @Test
    fun parsesGuardsDeclaredByTheFlow() {
        val parsed = AppFlowSpec.parsePack(guardedPack, "builtin.qidian")
        assertTrue(parsed.errors.toString(), parsed.errors.isEmpty())
        val guard = parsed.flows.single().guards.single()
        assertEquals("block-wechat", guard.id)
        assertEquals(listOf("com.qidian.QDReader"), guard.from)
        assertEquals(listOf("com.tencent.mm"), guard.to)
        assertEquals(listOf("weixin"), guard.schemes)
        assertEquals(0, guard.result)
    }

    @Test
    fun rejectsGuardWithoutTargetInsteadOfLettingItSilentlyDoNothing() {
        val pack = """{"apiVersion":1,"packages":["a.b"],"flows":[{"id":"x",
            "guards":[{"id":"bad","from":["a.b"]}],"steps":[{"op":"log","text":"hi"}]}]}"""
        val parsed = AppFlowSpec.parsePack(pack, "builtin.bad")
        assertTrue(parsed.flows.isEmpty())
        assertTrue(parsed.errors.single().contains("guard_without_target:bad"))
    }

    @Test
    fun turnsGuardsOnForTheFlowAndOffAfterwards() = runTest {
        val parsed = AppFlowSpec.parsePack(guardedPack, "builtin.qidian")
        val calls = mutableListOf<List<String>>()
        val host = object : FlowHost by FakeHost() {
            override suspend fun guards(rules: List<FlowGuard>): Boolean {
                calls += rules.map { it.id }
                return true
            }
        }

        val result = FlowRunner(host, pollMs = 5).run(parsed.flows.single())

        assertTrue(result.ok)
        assertEquals(listOf(listOf("block-wechat"), emptyList<String>()), calls)
        assertEquals(2, result.trace.count { it.op == "guard" })
    }

    @Test
    fun stillRunsTheFlowWhenTheHostCannotGuard() = runTest {
        // 宿主没有系统层能力（没 root、没装 hook）：拦截开不成，但脚本不该因此停
        val parsed = AppFlowSpec.parsePack(guardedPack, "builtin.qidian")
        val result = FlowRunner(FakeHost(), pollMs = 5).run(parsed.flows.single())
        assertTrue(result.ok)
        val guard = result.trace.filter { it.op == "guard" }
        assertEquals(1, guard.size)
        assertTrue(!guard.single().ok)
    }

    /**
     * `dialog` 是「认到框就在框上耗时间」：认到了就不该再盖遮罩。
     *
     * 这两条是同一件事的两半——框已经让广告失焦了，再盖一层只会把现成的 hold 盖掉，
     * 而且白等一个 15 秒。脚本靠 `as` 写下来的结论分叉，所以变量也必须对得上。
     */
    @Test
    fun dialogOpStopsOnTheDialogAndSkipsHold() = runTest {
        val calls = mutableListOf<String>()
        val host = object : FlowHost by FakeHost() {
            override suspend fun dialog(seconds: Int, dismiss: List<String>): Boolean {
                calls += "dialog:$seconds"
                return true
            }

            override suspend fun hold(seconds: Int): Int {
                calls += "hold:$seconds"
                return seconds
            }
        }

        val result = FlowRunner(host, pollMs = 5).run(
            pack(
                """[
                  {"op":"dialog","seconds":15,"as":"jumped"},
                  {"op":"if","var":"jumped","equals":"no","then":[{"op":"hold","seconds":15}]}
                ]""",
            ),
        )

        assertTrue(result.stopped, result.ok)
        assertEquals(listOf("dialog:15"), calls)
        assertEquals("yes", result.vars["jumped"])
    }

    /** 没认到框（微信在免拦截名单里，点一下就跳走）才盖遮罩，这是另一条路。 */
    @Test
    fun fallsBackToHoldWhenThereIsNoDialog() = runTest {
        val calls = mutableListOf<String>()
        val host = object : FlowHost by FakeHost() {
            override suspend fun dialog(seconds: Int, dismiss: List<String>): Boolean {
                calls += "dialog"
                return false
            }

            override suspend fun hold(seconds: Int): Int {
                calls += "hold:$seconds"
                return seconds
            }
        }

        val result = FlowRunner(host, pollMs = 5).run(
            pack(
                """[
                  {"op":"dialog","seconds":15,"as":"jumped"},
                  {"op":"if","var":"jumped","equals":"no","then":[{"op":"hold","seconds":15}]}
                ]""",
            ),
        )

        assertTrue(result.stopped, result.ok)
        assertEquals(listOf("dialog", "hold:15"), calls)
        assertEquals("no", result.vars["jumped"])
    }

    /** 盖不上遮罩不该让整条脚本停下来：少一层保护，后面还有关广告和领奖。 */
    @Test
    fun holdFailureIsRecordedButNotFatal() = runTest {
        val host = object : FlowHost by FakeHost() {
            override suspend fun hold(seconds: Int): Int = 0
        }

        val result = FlowRunner(host, pollMs = 5).run(
            pack("""[{"op":"hold","seconds":15,"as":"held"},{"op":"log","text":"还在跑"}]"""),
        )

        assertTrue(result.stopped, result.ok)
        assertEquals("0", result.vars["held"])
        assertTrue(result.trace.single { it.op == "hold" }.let { !it.ok })
        assertEquals(2, result.steps)
    }

    /** `reward` 的条数由宿主读抓包得来；读不到是 -1，不能记成 0。 */
    @Test
    fun rewardOpCarriesTheServerCount() = runTest {
        val host = object : FlowHost by FakeHost() {
            override suspend fun reward(): Int = 2
        }

        val result = FlowRunner(host, pollMs = 5).run(
            pack("""[{"op":"reward","as":"rewards"}]"""),
        )

        assertTrue(result.ok)
        assertEquals("2", result.vars["rewards"])
        assertEquals("2", result.trace.single().on)
    }

    @Test
    fun rewardOpMarksUnknownWhenCaptureIsOff() = runTest {
        // 默认实现的宿主没有抓包能力：-1，trace 写 unknown，不冒充「发了 0 条」
        val result = FlowRunner(FakeHost(), pollMs = 5).run(
            pack("""[{"op":"reward","as":"rewards"}]"""),
        )

        assertTrue(result.ok)
        assertEquals("-1", result.vars["rewards"])
        assertEquals("unknown", result.trace.single().on)
    }

    private fun pack(steps: String): AppFlow {
        val text = """{"apiVersion":1,"packages":["com.qidian.QDReader"],"flows":[{"id":"t","steps":$steps}]}"""
        val parsed = AppFlowSpec.parsePack(text, "test")
        assertTrue(parsed.errors.toString(), parsed.errors.isEmpty())
        return parsed.flows.single()
    }

    private val guardedPack = """{"apiVersion":1,"packages":["com.qidian.QDReader"],"flows":[{"id":"x",
        "guards":[{"id":"block-wechat","from":["com.qidian.QDReader"],"to":["com.tencent.mm"],"schemes":["weixin"]}],
        "steps":[{"op":"log","text":"hi"}]}]}"""
}
