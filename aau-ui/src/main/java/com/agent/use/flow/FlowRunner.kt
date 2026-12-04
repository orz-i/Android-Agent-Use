package com.agent.use.flow

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource
import kotlin.coroutines.cancellation.CancellationException

/**
 * 跑一条 [AppFlow]。
 *
 * 解释器只认十二个 op，全部是「屏幕上发生的事」，没有变量运算、没有表达式、没有脚本注入：
 * 插件包里的脚本能力越少越好审，缺什么再加一个 op，比放一个通用求值器安全得多。
 *
 * 其中 `dialog` / `hold` / `reward` 是三个**高层动作**：它们不点任何具体元素，而是把
 * 「认框耗时长」「把广告压到后台」「核对奖励到账」交给宿主去做。这三件事的共同点是
 * 细节多、易写错（ref 会过期、遮罩要投对屏、奖励条数要读抓包），放进 JSON 只会错在细节上。
 *
 * 每个 op 都通过 [FlowHost] 落到宿主：宿主负责读屏、落指、取前台，解释器只负责顺序、
 * 重试、选择器和控制流。所以同一份脚本换一套读屏实现（无障碍 / OCR / 视觉）照样能跑。
 */
class FlowRunner(
    private val host: FlowHost,
    /** 轮询间隔。读屏本身有成本，太快只会把同一帧读很多遍。 */
    private val pollMs: Long = 450,
) {

    suspend fun run(flow: AppFlow, params: Map<String, String> = emptyMap()): FlowResult {
        val state = State(flow, params)
        var guarded = false
        try {
            guarded = state.installGuards(flow.guards)
            state.exec(flow.steps, round = 0)
        } catch (t: Throwable) {
            state.failed("error:${t.message ?: t::class.simpleName}")
        } finally {
            // 出错、取消都要撤：拦截是系统状态，留在那儿就是脚本跑完之后还在替人做决定。
            if (guarded) state.releaseGuards()
        }
        return FlowResult(
            ok = !state.failed,
            stopped = state.stopped,
            steps = state.steps,
            trace = state.trace.toList(),
            vars = state.vars.toMap(),
        )
    }

    private inner class State(flow: AppFlow, params: Map<String, String>) {
        val vars = LinkedHashMap<String, String>()
        val trace = ArrayList<FlowTrace>()
        var steps = 0
        var stopped = "done"
        var failed = false

        init {
            flow.params.forEach { p -> p.default?.let { vars[p.name] = it } }
            params.forEach { (k, v) -> vars[k] = v }
        }

        fun failed(reason: String) {
            failed = true
            stopped = reason
        }

        fun stop(reason: String) {
            stopped = reason
        }

        /**
         * 开拦截。宿主没有这套能力（返回 false）时不拦，脚本照常跑：拦不住是少一层保护，
         * 不是脚本跑不了——广告该点还得点，最坏就是又跳一次微信。
         */
        suspend fun installGuards(guards: List<FlowGuard>): Boolean {
            if (guards.isEmpty()) return false
            val ok = try {
                host.guards(guards)
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                false
            }
            trace += FlowTrace(round = 0, op = "guard", on = guards.joinToString(",") { it.id }, ok = ok)
            return ok
        }

        /**
         * 撤拦截。用 NonCancellable 包住：任务在跑脚本的中途被取消时，清理调用会立刻跟着取消，
         * 那才是真的漏——拦截留在系统里，之后每次点广告都还在拦。
         */
        suspend fun releaseGuards() {
            val ok = withContext(NonCancellable) {
                try {
                    host.guards(emptyList())
                } catch (t: Throwable) {
                    false
                }
            }
            trace += FlowTrace(round = 0, op = "guard", on = "off", ok = ok)
        }

        /** 返回 false 表示整条脚本到此为止。 */
        suspend fun exec(list: List<FlowStep>, round: Int): Boolean {
            for (step in list) {
                if (!execOne(step, round)) return false
            }
            return true
        }

        private suspend fun execOne(step: FlowStep, round: Int): Boolean {
            steps++
            return when (step.op) {
                "tap" -> tap(step, round)
                "wait" -> wait(step, round)
                "sleep" -> {
                    val ms = number(step.raw["ms"]) ?: 0L
                    delay(ms.coerceIn(0, 120_000))
                    note(round, step.op, "${ms}ms")
                    true
                }
                "back" -> {
                    val times = (number(step.raw["times"]) ?: 1).toInt().coerceIn(1, 5)
                    var done = 0
                    while (done < times) {
                        if (!host.back()) {
                            note(round, step.op, "failed", ok = false)
                            failed("back_failed")
                            return false
                        }
                        done++
                        delay(600)
                    }
                    note(round, step.op, "$done")
                    true
                }
                "returnto" -> returnTo(step, round)
                "dialog" -> dialog(step, round)
                "hold" -> hold(step, round)
                "reward" -> reward(step, round)
                "if" -> branch(step, round)
                "repeat" -> repeat(step, round)
                "stop" -> {
                    val reason = text(step.raw["reason"]) ?: "stopped"
                    note(round, step.op, reason)
                    stop(reason)
                    false
                }
                "log" -> {
                    val line = text(step.raw["text"]).orEmpty()
                    host.log(line)
                    note(round, step.op, line)
                    true
                }
                else -> {
                    failed("unknown_op:${step.op}")
                    false
                }
            }
        }

        private suspend fun tap(step: FlowStep, round: Int): Boolean {
            val at = points(step.raw["at"])
            if (at != null) {
                val ok = host.tapAt(at.first, at.second)
                note(round, step.op, "${at.first},${at.second}", ok)
                if (!ok && !optional(step)) failed("tap_failed")
                return ok || optional(step)
            }
            val selector = AppFlowSpec.selector(step.raw["query"] as? JsonObject)
            if (selector == null) {
                failed("tap_without_query")
                return false
            }
            val label = fillSelector(selector).label
            // 广告的 CTA 在结算页上只停留一两秒：查一次没有不等于不存在，给几次机会。
            // 每次重试都重新读屏，所以不会拿旧坐标落指。
            val tries = (number(step.raw["retries"]) ?: 1L).toInt().coerceIn(1, 5)
            val gap = (number(step.raw["retryMs"]) ?: 1_200L).coerceIn(0, 10_000)
            var tapped = false
            for (i in 0 until tries) {
                val hit = pick(selector)
                if (hit == null) {
                    note(round, step.op, "miss:$label", ok = false)
                } else {
                    val ok = host.tap(hit)
                    // 记落指坐标：命中名字只说明查到过，点在哪儿才是「点了没反应」的分水岭。
                    val at = "${hit.center.first},${hit.center.second}"
                    note(round, step.op, "${hit.name.take(20).ifEmpty { label }}@$at", ok)
                    if (ok) return true
                    tapped = true
                }
                if (i < tries - 1) delay(gap)
            }
            if (optional(step)) return true
            failed(if (tapped) "tap_failed:$label" else "not_found:$label")
            return false
        }

        private suspend fun wait(step: FlowStep, round: Int): Boolean {
            val selector = AppFlowSpec.selector(step.raw["query"] as? JsonObject)
            if (selector == null) {
                failed("wait_without_query")
                return false
            }
            val label = fillSelector(selector).label
            val gone = step.raw.bool("gone") ?: false
            val timeout = (number(step.raw["timeoutMs"]) ?: 8_000L).coerceIn(0, 120_000)
            // 超时按**真实时间**算，不按轮询次数。每次 pick 都要读一次屏，重的一页两三秒，
            // 拿 21s/450ms=46 次去数，实际能跑九十多秒——真机上「等 21 秒」变成等一分半，
            // 一支广告就这么白烧掉一半时间。
            val deadline = TimeSource.Monotonic.markNow() + timeout.milliseconds
            while (deadline.hasNotPassedNow()) {
                val found = pick(selector) != null
                if (found != gone) {
                    note(round, step.op, label)
                    return true
                }
                delay(pollMs)
            }
            note(round, step.op, "timeout:$label", ok = false)
            val stopReason = text(step.raw["stop"])
            if (!stopReason.isNullOrBlank()) {
                stop(stopReason)
                return false
            }
            if (optional(step)) return true
            failed("timeout:$label")
            return false
        }

        private suspend fun branch(step: FlowStep, round: Int): Boolean {
            val condition = condition(step.raw) ?: run {
                failed("if_without_condition")
                return false
            }
            return if (condition) exec(step.then, round) else exec(step.otherwise, round)
        }

        private suspend fun condition(raw: JsonObject): Boolean? {
            (AppFlowSpec.selector(raw["query"] as? JsonObject))?.let { return pick(it) != null }
            (AppFlowSpec.selector(raw["not"] as? JsonObject))?.let { return pick(it) == null }
            text(raw["foreground"])?.let { want ->
                val actual = host.foreground() ?: return false
                return if (want.startsWith("!")) !actual.equals(want.drop(1), ignoreCase = true)
                else actual.equals(want, ignoreCase = true)
            }
            // 上一步的结论：`dialog` 写 yes/no，`hold` 写秒数，`reward` 写条数。
            // 没有 `equals` 时按 yes 比——`dialog` 是最常见的用法（"认到框没有"）。
            text(raw["var"])?.let { key ->
                val want = text(raw["equals"]) ?: "yes"
                return (vars[key] ?: "") == want
            }
            return null
        }

        private suspend fun repeat(step: FlowStep, round: Int): Boolean {
            val times = (number(step.raw["times"]) ?: 1).toInt().coerceIn(0, 50)
            if (times == 0) return true
            val name = text(step.raw["as"]) ?: "round"
            for (i in 1..times) {
                vars[name] = i.toString()
                if (!exec(step.body, i)) return false
            }
            return true
        }

        /**
         * 认跳转确认框并在框上耗时间。
         *
         * 「没认到框」不是失败：那说明这批素材是直达的，下一步该 [hold]。所以这个 op 永远
         * 返回 true，把结论写进 trace 和 `as` 指定的变量，由脚本自己决定往哪边走。
         */
        private suspend fun dialog(step: FlowStep, round: Int): Boolean {
            val seconds = (number(step.raw["seconds"]) ?: 15L).toInt().coerceIn(0, 120)
            val dismiss = (step.raw["dismiss"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
                .orEmpty()
            val found = try {
                host.dialog(seconds, dismiss)
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                false
            }
            text(step.raw["as"])?.let { vars[it] = if (found) "yes" else "no" }
            note(round, step.op, if (found) "confirm" else "none", found)
            return true
        }

        /**
         * 盖遮罩。返**实际盖上的秒数**，写进 `as` 指定的变量；盖不上（0）只记一笔，
         * 不中断脚本——少一层保护不等于这一趟白跑，后面还有关广告和领奖。
         */
        private suspend fun hold(step: FlowStep, round: Int): Boolean {
            val seconds = (number(step.raw["seconds"]) ?: 15L).toInt().coerceIn(3, 60)
            val got = try {
                host.hold(seconds)
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                0
            }
            text(step.raw["as"])?.let { vars[it] = got.toString() }
            note(round, step.op, "$got", got > 0)
            return true
        }

        /** 核对这一阶服务端到底发没发奖。抓包没开时宿主给 -1，记成 `unknown`，不当成 0。 */
        private suspend fun reward(step: FlowStep, round: Int): Boolean {
            val n = try {
                host.reward()
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                -1
            }
            text(step.raw["as"])?.let { vars[it] = n.toString() }
            note(round, step.op, if (n < 0) "unknown" else "$n")
            return true
        }

        private suspend fun returnTo(step: FlowStep, round: Int): Boolean {
            val pkg = text(step.raw["package"])
            if (pkg.isNullOrBlank()) {
                failed("returnTo_without_package")
                return false
            }
            val max = (number(step.raw["max"]) ?: 3).toInt().coerceIn(1, 8)
            val settle = (number(step.raw["settleMs"]) ?: 700L).coerceIn(0, 5_000)
            var backs = 0
            while (backs < max && host.foreground() != pkg) {
                if (!host.back()) {
                    failed("back_failed")
                    return false
                }
                backs++
                delay(settle)
            }
            note(round, step.op, "$backs")
            if (host.foreground() != pkg) {
                failed("stuck_outside")
                return false
            }
            return true
        }

        /**
         * 挑一个命中。
         *
         * `nearest` 的锚点必须**先查**：`phone_query` 每查一次刷新一次快照，先查目标再查锚点，
         * 目标那批 ref 就过期了。这里先读锚点（只要坐标）、再读目标（ref 是新的）——
         * 顺序反了，现场只会看到 `ref_expired`，而且看不出是哪一步害的。
         */
        private fun fillSelector(raw: FlowSelector): FlowSelector = raw.copy(
            text = raw.text?.let { fill(it) },
            textAny = raw.textAny.map { fill(it) },
            role = raw.role?.let { fill(it) },
            id = raw.id?.let { fill(it) },
            near = raw.near?.let { fill(it) },
            exclude = raw.exclude.map { fill(it) },
        )

        private suspend fun pick(raw: FlowSelector): FlowHit? {
            val selector = fillSelector(raw)
            var anchor: FlowHit? = null
            if (selector.pick == FlowSelector.Pick.NEAREST && !selector.near.isNullOrBlank()) {
                anchor = host.find(selector.copy(text = selector.near, textAny = emptyList(), near = null, pick = FlowSelector.Pick.FIRST))
                    .firstOrNull()
            }
            val hits = host.find(selector.copy(near = null)).filter { h ->
                selector.exclude.none { h.name.contains(it, ignoreCase = true) }
            }
            if (hits.isEmpty()) return null
            return when (selector.pick) {
                FlowSelector.Pick.FIRST -> hits.first()
                FlowSelector.Pick.LAST -> hits.last()
                FlowSelector.Pick.MAX_Y -> hits.maxByOrNull { it.center.second }
                FlowSelector.Pick.MIN_Y -> hits.minByOrNull { it.center.second }
                FlowSelector.Pick.NEAREST -> {
                    val ax = anchor?.center?.first ?: 0
                    val ay = anchor?.center?.second ?: 0
                    if (anchor == null) hits.first()
                    else hits.sortedBy { h ->
                        // 没有真实坐标的命中（H5 的词节点）算不出距离，排到最后；
                        // 全都算不出时稳定排序会把页面上最上面那个留下，通常就是要找的。
                        val placed = h.center.first > 0 || h.center.second > 0
                        if (!placed) Long.MAX_VALUE
                        else {
                            val dx = (h.center.first - ax).toLong()
                            val dy = (h.center.second - ay).toLong()
                            dx * dx + dy * dy
                        }
                    }.first()
                }
            }
        }

        private fun note(round: Int, op: String, on: String, ok: Boolean = true) {
            trace += FlowTrace(round, op, on, ok)
            // 真机上只有这一条实时管道：脚本卡住时，logcat 里最后一行就是停住的那一步。
            // 回执要等整条脚本跑完才给，看不到中间过程——排「点了没反应」这类问题全靠它。
            println("MIKAFLOW r$round $op [$on] ok=$ok")
        }

        private fun optional(step: FlowStep): Boolean = step.raw.bool("optional") ?: false

        private fun text(value: kotlinx.serialization.json.JsonElement?): String? {
            val raw = (value as? JsonPrimitive)?.contentOrNull ?: return null
            return fill(raw)
        }

        /** 把 `${name}` 换成参数；缺参数直接报错，别拿空串去点屏幕。 */
        private fun fill(raw: String): String {
            if (!raw.contains("\${")) return raw
            return PLACEHOLDER.replace(raw) { m ->
                val key = m.groupValues[1]
                vars[key] ?: throw IllegalArgumentException("missing_var:$key")
            }
        }

        private fun number(value: kotlinx.serialization.json.JsonElement?): Long? {
            val prim = value as? JsonPrimitive ?: return null
            prim.intOrNull?.let { return it.toLong() }
            return prim.contentOrNull?.let { fill(it).trim().toLongOrNull() }
        }

        private fun points(value: kotlinx.serialization.json.JsonElement?): Pair<Int, Int>? {
            val array = value as? JsonArray ?: return null
            val nums = array.mapNotNull { (it as? JsonPrimitive)?.intOrNull }
            if (nums.size < 2) return null
            return nums[0].coerceIn(0, 999) to nums[1].coerceIn(0, 999)
        }

        private fun JsonObject.bool(key: String): Boolean? =
            (this[key] as? JsonPrimitive)?.booleanOrNull
    }

    private companion object {
        // `}` 在 Android 的 ICU 正则里必须转义，否则类加载就抛 PatternSyntaxException。
        val PLACEHOLDER = Regex("\\$\\{([A-Za-z0-9_.-]+)\\}")
    }
}
