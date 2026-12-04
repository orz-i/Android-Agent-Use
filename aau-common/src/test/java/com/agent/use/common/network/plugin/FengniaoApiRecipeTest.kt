package com.agent.use.common.network.plugin

import com.agent.use.api.AppApi
import com.agent.use.api.AppApiSpec
import com.agent.use.common.network.plugin.external.ExternalCapturePluginLoader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * 风鸟插件包里的**接口脚本**（`plugin.json` 的 `apis`）。
 *
 * 这组用例读的是发出去的那一份 `plugin.json`，不是这里另抄的一份配置——因为接口脚本最容易出的
 * 错不是"代码写错"，而是"JSON 里写了个不存在的参数名"。风鸟对错参数名**不报错、只返回空列表**，
 * 所以这类错在真机上会表现成"这家公司查不到"，最后被误判成"接口要签名/要登录"。
 *
 * 断言的都是实测值：
 *
 * - 搜索是 `POST /api/v1/companies/search` + **表单**，参数叫 `searchKey`/`pageNo`/`range`
 *   （`keyword`/`pageNum` 会被静默忽略）；
 * - 详情是**订单制**：先 `create-async` 拿 `orderNo`，再按 `orderNo` 取 `basic-info`，
 *   所以 `detail` 必须是两步链，且第二步的 `orderNo` 从上一步绑定过来；
 * - `authorization` 是**裸 JWT**，一个 `Bearer ` 前缀就是 401，`prefix` 必须为空。
 */
class FengniaoApiRecipeTest {

    private lateinit var apis: List<AppApi>

    @Before
    fun setUp() {
        BuiltinPluginFixture.ensureLoaded()
        val text = pluginJson()
        // 先用 loader 解析一次，顺带保证 apis 这个新键不会让整包被拒（apiVersion 仍是 1）。
        assertEquals(1, ExternalCapturePluginLoader.parseSpec(text).apiVersion)

        val parsed = AppApiSpec.parsePack(text, "builtin.fengniao")
        assertTrue("配方解析出错: ${parsed.errors}", parsed.errors.isEmpty())
        apis = parsed.apis
    }

    private fun pluginJson(): String =
        java.io.File(java.io.File(BuiltinPluginFixture.assetsRoot, "fengniao"), "plugin.json").readText()

    private fun api(id: String): AppApi = apis.firstOrNull { it.id == id }
        ?: error("plugin.json 里没有 $id，现有: " + apis.map { it.id })

    // ------------------------------------------------------------------ 清单

    /**
     * 六个配方一个都不能少：少一个，模型就会去点界面或者自己拼 URL。
     * `token-check` 单独存在是有用的——它能在花掉一次查询额度之前先判断登录态。
     * `dimensions` 也一样：维度名有 143 个，靠背是背不完的，先数一遍再挑着取。
     */
    @Test
    fun thePackExposesTheWholeChainAsRecipes() {
        assertEquals(
            listOf("search", "order", "detail", "dimensions", "dimension", "token-check"),
            apis.map { it.id },
        )
        // 每条都要有能被模型读懂的一句话，否则它只能靠 id 猜。
        for (a in apis) {
            assertTrue("${a.id} 缺 title", a.title.isNotBlank())
            assertTrue("${a.id} 缺 description", a.description.isNotBlank())
        }
        // 包级 baseUrl 要落到每一条上，不能只有根上有。
        for (a in apis) assertEquals("${a.id} 没继承包级 baseUrl", "https://api.m.riskbird.com", a.baseUrl)
        // 包名从根上继承：工具靠它判断"这个配方适不适合当前 App"。
        assertEquals(listOf("com.xinshucredit.riskbird"), api("search").packages)
    }

    // ------------------------------------------------------------------ 搜索

    /**
     * 搜索的参数名是实测的坑：`searchKey` 不是 `keyword`，`pageNo` 不是 `pageNum`，
     * 而且必须走 `application/x-www-form-urlencoded`（JSON 体服务端不认）。
     */
    @Test
    fun searchUsesTheMeasuredFormParams() {
        val search = api("search")
        assertEquals(1, search.steps.size)
        val step = search.steps.single()

        assertEquals("POST", step.method)
        assertEquals("/api/v1/companies/search", step.path)
        assertEquals("form", step.encoding)

        val key = requireNotNull(step.params["searchKey"]) { "必须声明 searchKey" }
        assertTrue("searchKey 是唯一必填项", key.required)
        assertNull("searchKey 不该有默认值，缺了就该报错", key.defaultValue)

        assertEquals("1", step.params["pageNo"]?.defaultValue)
        assertEquals("10", step.params["range"]?.defaultValue)
        assertEquals("1", step.params["queryType"]?.defaultValue)
        // 这两个是空串常量，不是可选入参：模型传了也没意义，写死在包里还能省 token。
        assertEquals("", step.const["idUser"])
        assertEquals("", step.const["selectConditionData"])

        // 风鸟是 OkHttp 客户端，UA 与设备头固定；少了 app-device 服务端会当成 H5 请求。
        assertEquals("android", step.headers["app-device"])
        assertEquals("riskbird", step.headers["app-fromplatform"])
    }

    // ------------------------------------------------------------------ 详情

    /**
     * 详情不能"一次请求拿到"：服务端要求先建单拿 `orderNo`。这个两步结构写进包里的好处是，
     * 模型不需要记住中间值，也不需要知道 `orderNo` 这个字段存在。
     */
    @Test
    fun detailIsATwoStepChainThatCarriesTheOrderNumber() {
        val detail = api("detail")
        assertEquals(2, detail.steps.size)

        val order = detail.steps[0]
        assertEquals("GET", order.method)
        assertEquals("/api/v1/query-orders/create-async", order.path)
        assertTrue("businessId 必填（搜索返回的 entid）", order.params["businessId"]!!.required)
        assertTrue("name 必填（搜索返回的全名）", order.params["name"]!!.required)
        assertEquals("ent", order.const["keyType"])
        assertEquals("1", order.const["queryType"])
        assertEquals("data.orderNo", order.bind["orderNo"])

        val basic = detail.steps[1]
        assertEquals("GET", basic.method)
        assertEquals("/api/v1/companies/basic-info/latest", basic.path)
        assertEquals("jbxxInfo", basic.params["type"]?.defaultValue)
        // 关键一行：第二步的 orderNo 由上一步绑定值填充，调用方只传 businessId + name。
        assertEquals("\${orderNo}", basic.params["orderNo"]?.defaultValue)
        assertTrue("orderNo 在链里是必需项", basic.params["orderNo"]!!.required)
    }

    // ------------------------------------------------------------------ 维度

    /** 维度名在 path 里，不能又当成 query 发一遍——发重了服务端按第一个解析。 */
    @Test
    fun dimensionKeepsItsNameInThePath() {
        val dim = api("dimension").steps.single()
        assertEquals("POST", dim.method)
        assertEquals("/api/v1/companies/dimension/list/\${dim}", dim.path)
        assertEquals("json", dim.encoding)
        assertEquals("path", dim.params["dim"]?.inWhere)
        assertTrue(dim.params["dim"]!!.required)
        // 服务端要求 orderNo 在 JSON 体里；pageSize 给默认值省一次来回。
        assertTrue(dim.params["orderNo"]!!.required)
        assertEquals("10", dim.params["pageSize"]?.defaultValue)
    }

    // ------------------------------------------------------------------ 登录态

    /**
     * `authorization` 带前缀就是 401。所以每条配方的 `prefix` 都必须是空——这条最容易在
     * "照抄别的 App 的包"时被顺手写成 `Bearer `。
     */
    @Test
    fun tokenIsSentBareOnEveryRecipe() {
        for (a in apis) {
            for (step in a.steps) {
                val auth = requireNotNull(step.auth) { "${a.id}/${step.id} 没配 auth，调用会 401" }
                assertEquals("authorization", auth.header)
                assertEquals("fengniao", auth.tokenRef)
                assertEquals(
                    "${a.id}/${step.id} 的 token 前缀必须是空串（风鸟不收 Bearer）",
                    "",
                    auth.prefix,
                )
                assertEquals("裸 token 原样进头", "abc.def.ghi", auth.value("abc.def.ghi"))
            }
        }
    }

    /** 校验登录态是 POST + 表单 + 空 `token` 常量，GET 会 500（实测）。 */
    @Test
    fun tokenCheckIsAPostWithAnEmptyTokenField() {
        val check = api("token-check").steps.single()
        assertEquals("POST", check.method)
        assertEquals("/api/v1/auth/tokens/check", check.path)
        assertEquals("form", check.encoding)
        assertEquals("", check.const["token"])
    }

    /**
     * 没登录时风鸟回的是 **HTTP 200 + `code:20000` + `data.state:"limit:tourist"`**（实测），
     * 不是 401。所以每条配方都要带这条业务失败规则——少了它，执行器会把「游客额度用完」
     * 当成成功，模型拿着空 data 硬说查到了。
     */
    @Test
    fun everyStepRecognisesTheGuestQuotaRefusal() {
        for (a in apis) {
            for (step in a.steps) {
                val rule = step.errors.firstOrNull { it.code == "need_login" }
                    ?: error("${a.id}/${step.id} 没有 need_login 规则，没登录时会被当成成功")
                assertEquals("data.state", rule.path)
                assertEquals("limit:", rule.prefix)
                assertEquals("命中时要带上给人看的原因", true, rule.message.isNotEmpty())
            }
        }
    }

    /**
     * 维度名是从 `basic-info/count` 的键名推出来的（去掉 `Count` 后缀），不是猜的。
     *
     * 这张表实测有 143 个键，背是背不完的，所以 `dimensions` 配方让模型取数前先数一遍。
     * 同时钉住描述里出现的几个实测名——早先那版写的是 `trademark` / `patent` / `cpwsList`，
     * 全是错的，真名是 `propertyTm` / `propertyPatent` / `judgement`。
     */
    @Test
    fun dimensionsCountsWhatCanBeFetched() {
        val count = api("dimensions").steps.single()
        assertEquals("GET", count.method)
        assertEquals("/api/v1/companies/basic-info/count", count.path)
        assertEquals(listOf("orderNo"), count.params.keys.toList())

        val desc = api("dimension").description
        for (name in listOf("propertyTm", "propertyPatent", "sfaj", "judgement", "job")) {
            assertTrue("dimension 描述里没提实测通过的 $name，模型只能靠猜: $desc", desc.contains(name))
        }
        // 大小写敏感，`propertyPatent` 里的 "Patent" 不会误伤这几条。
        for (gone in listOf("trademark", "patent", "cpwsList", "judicialCase", "conRatio")) {
            assertTrue("$gone 实测返回 data:null，不该再出现在描述里: $desc", !desc.contains(gone))
        }
    }

    // ------------------------------------------------------------------ 声明

    /**
     * 设置页那栏"技术声明"要能看出这个包除了抓包还带了接口脚本：
     * 一个只会解码响应却偷偷发请求的包，用户有权在装之前就看见。
     */
    @Test
    fun declarationCountsTheRecipes() {
        val pkg = ExternalCapturePluginLoader.parseSpec(pluginJson())
        assertEquals(apis.size, pkg.apis)

        val info = ExternalCapturePluginLoader
            .inspect(BuiltinPluginFixture.assetsRoot, idPrefix = BUILTIN_PLUGIN_ID_PREFIX)
            .first { it.id == "builtin.fengniao" }
        assertTrue("通道里要出现 api:${apis.size}，实际 ${info.channels}", "api:${apis.size}" in info.channels)
        // 解码规则不受影响：配方是加法，不该挤掉 gzip/brotli。
        assertTrue(info.channels.toString(), info.channels.any { it.startsWith("codec:") })
    }
}
