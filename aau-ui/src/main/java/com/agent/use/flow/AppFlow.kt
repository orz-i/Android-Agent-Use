package com.agent.use.flow

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * 插件包里的**应用脚本**。
 *
 * 抓包插件解决「看得见请求」，这一层解决「点得动界面」：同一个 `plugin.json` 里多一个
 * `flows` 数组，就能把一个 App 的操作流程写成数据，不用为每个 App 重编宿主。
 *
 * 脚本只描述「找什么、点什么、等多久」，不描述「怎么读屏、怎么落指」——后者由宿主实现
 * [FlowHost]。所以同一份脚本在无障碍树、OCR 文字、甚至未来的视觉定位上都能跑。
 */
data class AppFlow(
    val id: String,
    val title: String?,
    val description: String?,
    /** 这条脚本适用于哪些包名；为空表示跟随插件包的 `packages`。 */
    val packages: List<String>,
    val params: List<FlowParam>,
    val steps: List<FlowStep>,
    /** 来自哪个插件包（`builtin.qidian` / `external.foo`），排错时要知道是谁写的。 */
    val packId: String,
    /** 脚本运行期间要生效的跳转拦截；空表示这条脚本不需要。见 [FlowGuard]。 */
    val guards: List<FlowGuard> = emptyList(),
) {
    fun matchesPackage(pkg: String?): Boolean =
        pkg != null && packages.any { it == "*" || it.equals(pkg, ignoreCase = true) }
}

/**
 * 脚本运行期间要生效的**跳转拦截**。
 *
 * 脚本描述「点哪里」，这一层描述「点完之后不许去哪儿」：激励广告的 CTA 会 startActivity 到
 * 微信小程序，ColorOS 把微信放进 `mcs_not_intercept_pkg`，系统那句确认框根本不出现，只能由
 * 系统层（aau-hook）拦下。
 *
 * 拦截是一种系统状态，不该在脚本之外还活着：宿主在脚本开始前把规则交出去，结束（含出错、
 * 取消）时撤销。这也是把它放在 flow 上、而不是做成一个 op 的原因——op 要脚本自己记得关，
 * 漏一处就是长期生效。
 */
data class FlowGuard(
    val id: String,
    /** 调用方包名；空表示谁跳都算。 */
    val from: List<String>,
    /** 目标包名（component 包名或 setPackage）；与 [schemes] 至少填一个。 */
    val to: List<String>,
    /** 目标 scheme，比如小程序走的 `weixin`。 */
    val schemes: List<String>,
    /** 拦下时返回给调用方的结果码，0 = START_SUCCESS（调用方以为跳转成功了）。 */
    val result: Int = 0,
)

/** 脚本参数：只用来做默认值和说明，真正的值由调用方传。 */
data class FlowParam(
    val name: String,
    val type: String,
    val default: String?,
    val description: String?,
)

/**
 * 一步。`op` 决定用哪些字段，其余原样留在 [raw] 里。
 *
 * 控制流步骤（`if` / `repeat`）把子步骤放在 [then] / [otherwise] / [body]。
 */
data class FlowStep(
    val op: String,
    val raw: JsonObject,
    val then: List<FlowStep> = emptyList(),
    val otherwise: List<FlowStep> = emptyList(),
    val body: List<FlowStep> = emptyList(),
)

/**
 * 选择器：在无障碍树（`a11y`）或屏上文字（`text`）里找元素。
 *
 * - `text` / `textAny`：包含匹配，忽略大小写；
 * - `role` / `id`：无障碍类名、资源 ID 的子串；
 * - `source`：`a11y`（默认，能拿到 ref）或 `text`（OCR 行，只有坐标）；
 * - `pick`：多个命中时取哪个。`maxY` 用来点「卡片底部那个按钮」，
 *   `nearest` 配合 `near` 取离锚点最近的一个（同一块卡片里的「去完成」）。
 */
data class FlowSelector(
    val text: String? = null,
    val textAny: List<String> = emptyList(),
    val role: String? = null,
    val id: String? = null,
    val source: Source = Source.A11Y,
    val pick: Pick = Pick.FIRST,
    val near: String? = null,
    /** 名字里含这些词的命中一律不算（`领取` 要排除 `已领取`）。 */
    val exclude: List<String> = emptyList(),
) {
    enum class Source { A11Y, TEXT }

    enum class Pick { FIRST, LAST, MAX_Y, MIN_Y, NEAREST }

    val texts: List<String> get() = (listOfNotNull(text?.takeIf { it.isNotBlank() }) + textAny).distinct()

    val isEmpty: Boolean get() = texts.isEmpty() && role.isNullOrBlank() && id.isNullOrBlank()

    /** 给 trace 用的一行说明。 */
    val label: String
        get() = texts.joinToString("|").ifEmpty { role ?: id.orEmpty() }
}

/** 一次命中的元素。 */
data class FlowHit(
    val name: String,
    /** 无障碍元素的可点编号；OCR 行没有。 */
    val ref: String? = null,
    /** 产生这个 ref 的那次读屏；点之前原样带回去，过期会被宿主拒绝。 */
    val snapshotId: String? = null,
    /** 像素坐标（无障碍）或空（OCR）。只用于排序。 */
    val bounds: List<Int> = emptyList(),
    /** 落指用的千分比坐标。 */
    val center: Pair<Int, Int>,
    /**
     * 这条命中是 OCR 文本行给的（true）还是无障碍节点给的（false）。
     *
     * 无障碍节点的 bounds 靠不住：H5 里常是四个 0，偶到的是错位值——实测起点福利中心的
     * 「去完成」算出 655,68，换算过去是标题栏的空白处。这种命中只能靠 ref 点，
     * 不能退回坐标；OCR 行本来就是按千分比给的，可以兜底。
     */
    val fromText: Boolean = false,
)

/**
 * 脚本能对宿主做的事，刻意只有这么多。
 *
 * 不给「随便调一个工具」的口子：脚本来自插件包，能力越大越难审。要新能力就加一个 op，
 * 让所有脚本一起受益，也让审查只需要看一处。
 *
 * [dialog] / [hold] / [reward] 三个不是「再包一层点击」，而是把**一件难做对的事**交给宿主：
 * 认框要重认 ref、遮罩要投到任务那块屏、奖励条数要读抓包。这些细节放进 JSON 只会写错，
 * 所以脚本只说「在这儿耗 15 秒」，怎么做由宿主定。
 */
interface FlowHost {
    /** 按选择器找元素；一次调用只返回同一份读屏快照里的结果。 */
    suspend fun find(selector: FlowSelector): List<FlowHit>

    /** 按元素点（有 ref 走 ref，没有走坐标）。 */
    suspend fun tap(hit: FlowHit): Boolean

    /** 按千分比坐标点。 */
    suspend fun tapAt(x: Int, y: Int): Boolean

    /** 按一次返回键。 */
    suspend fun back(): Boolean

    /** 当前前台包名；读不到为 null。 */
    suspend fun foreground(): String?

    /** 记一行日志（进 trace，给人和模型看）。 */
    suspend fun log(text: String) {}

    /**
     * 在脚本运行期间启用 [rules] 描述的跳转拦截；传空列表撤销。
     *
     * 拦截在系统层生效（aau-hook 的规则文件），不在这个进程里：宿主把规则交给能改系统的一方，
     * 拿个回执即可。没有这套能力的宿主返回 false——脚本照常跑，拦不住最多是跳出去，
     * 不该让整条脚本停。
     */
    suspend fun guards(rules: List<FlowGuard>): Boolean = false

    /**
     * 认一次**跳转确认框**（「某应用想要打开某应用」），在框上停 [seconds] 秒，再按取消。
     *
     * 为什么值得单独一个能力：框弹出来那一瞬广告就失焦了，SDK 的「在落地页停留」从这里开始
     * 计时。停在框上十几秒再取消，奖励照发，人一步都没离开当前 App。这是最干净的一条路——
     * 一次跨 App 调用都没发生。
     *
     * 「有没有框」是判据的核心，所以判定必须严：**同一个屏上「打开」和「取消」都在**才算，
     * 只有一个取消不算（正经 App 里到处都是取消）。停了十几秒再点，之前那次读屏的 ref 早过期，
     * 宿主必须重新认一次再落指——这一步写进脚本只会写错。
     *
     * [dismiss] 是取消侧的词表，空表示用宿主默认。返回 false 表示屏上没有框，不是失败——
     * 说明这批素材直达，接下来该走 [hold]。
     */
    suspend fun dialog(seconds: Int, dismiss: List<String> = emptyList()): Boolean = false

    /**
     * 在任务所在的那块屏上盖一层遮罩 [seconds] 秒，等到它自己倒计时结束再返回。
     *
     * 用于「系统不弹框」的那批素材：目标 App 在厂商的免拦截名单里，点 CTA 一声不响就跳走，
     * 屏上什么都没发生，广告也就不会开始计时。自己画一层把它压到后台，SDK 那边看到的是
     * 「用户离开了广告页」。
     *
     * 返回实际盖上的秒数，0 表示没盖成（没 root、投不上屏）。盖不上只是少一层保护，不该中断脚本。
     */
    suspend fun hold(seconds: Int): Int = 0

    /**
     * 抓包开着时核对**最近一次** `finishWatch` 服务端发了几条奖励。
     *
     * 广告关掉不等于算数：这张表回答的是「这一阶真发下来没有」。宿主自己累计，
     * 脚本每轮调一次即可。抓包没开、或这段时间没有 `finishWatch` 时返回 -1（不知道，不是 0）。
     */
    suspend fun reward(): Int = -1
}

/** 一次脚本运行的完整回执。 */
data class FlowResult(
    val ok: Boolean,
    val stopped: String,
    val steps: Int,
    val trace: List<FlowTrace>,
    val vars: Map<String, String>,
)

/** trace 的一条：`round` 是第几轮、`op` 做了什么、`on` 落在什么上，排错时一眼能对上顺序。 */
data class FlowTrace(
    val round: Int,
    val op: String,
    val on: String,
    val ok: Boolean = true,
)

/** 解析结果：能用的脚本 + 每条失败的原因。坏一条不影响同包里的其它脚本。 */
data class FlowParseResult(
    val flows: List<AppFlow>,
    val errors: List<String> = emptyList(),
)

/**
 * `plugin.json` 里 `flows` 的解析器。
 *
 * 宽容但不装作没看见：不认识的 `op` 直接判这条脚本坏掉，而不是悄悄跳过——脚本是行为，
 * 静默跳过等于「跑了一半」，比明确报错更难查。未知的**字段**则忽略，方便以后加参数。
 */
object AppFlowSpec {

    /** 脚本格式版本。加字段不涨，改语义才涨。 */
    const val API_VERSION = 1

    private val OPS = setOf(
        "tap", "wait", "sleep", "back", "if", "repeat", "stop", "log", "returnto",
        "dialog", "hold", "reward",
    )

    fun parsePack(text: String, packId: String): FlowParseResult {
        val root = try {
            Json.parseToJsonElement(text).jsonObject
        } catch (t: Throwable) {
            return FlowParseResult(emptyList(), listOf("$packId: invalid_json"))
        }
        val api = root.int("apiVersion") ?: 1
        if (api != API_VERSION) return FlowParseResult(emptyList(), listOf("$packId: unsupported_api_$api"))
        val packPackages = root.stringList("packages")
        val flows = root["flows"] as? JsonArray ?: return FlowParseResult(emptyList())
        val parsed = ArrayList<AppFlow>(flows.size)
        val errors = ArrayList<String>()
        for (element in flows) {
            val obj = element as? JsonObject ?: continue
            val id = obj.string("id")?.takeIf { it.isNotBlank() }
            if (id == null) {
                errors += "$packId: flow_without_id"
                continue
            }
            try {
                parsed += parseFlow(obj, id, packId, packPackages)
            } catch (t: Throwable) {
                errors += "$packId/$id: ${t.message ?: "invalid"}"
            }
        }
        return FlowParseResult(parsed, errors)
    }

    private fun parseFlow(obj: JsonObject, id: String, packId: String, packPackages: List<String>): AppFlow {
        val steps = parseSteps(obj["steps"], "$packId/$id")
        if (steps.isEmpty()) throw IllegalArgumentException("no_steps")
        return AppFlow(
            id = id,
            title = obj.string("title"),
            description = obj.string("description"),
            packages = obj.stringList("packages").ifEmpty { packPackages },
            params = parseParams(obj["params"]),
            steps = steps,
            packId = packId,
            guards = parseGuards(obj["guards"]),
        )
    }

    /**
     * `guards` 数组。坏的 guard 让整条脚本解析失败，和未知 op 一个道理：拦不住却不报错，
     * 现场只会看到「广告点完微信又跳出来了」，没人会想到是规则少写了一个字段。
     */
    private fun parseGuards(raw: kotlinx.serialization.json.JsonElement?): List<FlowGuard> {
        val array = raw as? JsonArray ?: return emptyList()
        return array.mapIndexed { index, element ->
            val obj = element as? JsonObject
                ?: throw IllegalArgumentException("guard_not_object:$index")
            val guardId = obj.string("id")?.takeIf { it.isNotBlank() } ?: "guard-$index"
            val to = obj.stringList("to")
            val schemes = obj.stringList("schemes")
            if (to.isEmpty() && schemes.isEmpty()) {
                throw IllegalArgumentException("guard_without_target:$guardId")
            }
            FlowGuard(
                id = guardId,
                from = obj.stringList("from"),
                to = to,
                schemes = schemes,
                result = obj.int("result") ?: 0,
            )
        }
    }

    private fun parseParams(raw: kotlinx.serialization.json.JsonElement?): List<FlowParam> {
        val map = raw as? JsonObject ?: return emptyList()
        return map.mapNotNull { (name, value) ->
            val o = value as? JsonObject ?: return@mapNotNull FlowParam(name, "string", null, null)
            FlowParam(
                name = name,
                type = o.string("type") ?: "string",
                default = o["default"]?.jsonPrimitive?.contentOrNull,
                description = o.string("description"),
            )
        }
    }

    private fun parseSteps(raw: kotlinx.serialization.json.JsonElement?, path: String): List<FlowStep> {
        val array = raw as? JsonArray ?: return emptyList()
        return array.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            val op = obj.string("op")?.trim()?.lowercase()
                ?: throw IllegalArgumentException("step_without_op")
            if (op !in OPS) throw IllegalArgumentException("unknown_op:$op")
            val stepPath = "$path/$op"
            when (op) {
                "if" -> FlowStep(
                    op = op,
                    raw = obj,
                    then = parseSteps(obj["then"], "$stepPath.then"),
                    otherwise = parseSteps(obj["else"], "$stepPath.else"),
                )
                "repeat" -> FlowStep(
                    op = op,
                    raw = obj,
                    body = parseSteps(obj["steps"], "$stepPath.steps"),
                )
                else -> FlowStep(op = op, raw = obj)
            }
        }
    }

    /** 把 `{"query": {...}}` 解析成选择器；没有 query 时返回 null（`tap` 可以用 `at`）。 */
    fun selector(raw: JsonObject?): FlowSelector? {
        val obj = raw ?: return null
        val texts = buildList {
            obj.string("text")?.let(::add)
            addAll(obj.stringList("textAny"))
        }
        val selector = FlowSelector(
            text = texts.firstOrNull(),
            textAny = texts.drop(1),
            role = obj.string("role"),
            id = obj.string("id"),
            source = when (obj.string("source")?.lowercase()) {
                "text" -> FlowSelector.Source.TEXT
                else -> FlowSelector.Source.A11Y
            },
            pick = when (obj.string("pick")?.lowercase()) {
                "last" -> FlowSelector.Pick.LAST
                "maxy" -> FlowSelector.Pick.MAX_Y
                "miny" -> FlowSelector.Pick.MIN_Y
                "nearest" -> FlowSelector.Pick.NEAREST
                else -> FlowSelector.Pick.FIRST
            },
            near = obj.string("near"),
            exclude = obj.stringList("exclude"),
        )
        return selector.takeUnless { it.isEmpty }
    }

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull?.trim()

    private fun JsonObject.int(key: String): Int? = (this[key] as? JsonPrimitive)?.intOrNull

    private fun JsonObject.stringList(key: String): List<String> = when (val v = this[key]) {
        is JsonArray -> v.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
        is JsonPrimitive -> v.contentOrNull?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        else -> emptyList()
    }
}
