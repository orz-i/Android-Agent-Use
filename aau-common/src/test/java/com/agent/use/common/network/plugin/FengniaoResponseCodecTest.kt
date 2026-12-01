package com.agent.use.common.network.plugin

import com.agent.use.common.network.HttpHeader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream

/**
 * 风鸟的响应体解码：验证的是**发出去的那份 plugin.json**，不是这里另写的一份配置。
 *
 * 风鸟的业务全在 WebView 里，eBPF 拿到的是 WebView 的 TLS 明文；明文之上唯一的包装就是
 * `content-encoding`，没有业务加密。所以"能不能读懂风鸟的接口"最后落在
 * "这份 `responseCodecs` 到底解不解得开真响应"上——这条以前是照着响应头推断的，这里改成实测。
 *
 * 请求侧的**真实字节**（2120 字节、来自 ssl_ptr 0x7a000be488 的完整出站流）在
 * `EbpfH2ReplayTest` 里，那组用例守的是 h2 分帧与 HPACK；这里守的是响应体的解码管道。
 */
class FengniaoResponseCodecTest {

    private lateinit var config: DeclarativeConfig

    @Before
    fun setUp() {
        config = BuiltinPluginFixture.declarative("fengniao")
    }

    // ------------------------------------------------------------------ 样本

    /** 形状照 `GET /api/v1/companies/search` 的响应写：外层 code，里层业务体。 */
    private val payload = """
        {"code":20000,"message":"success","data":{"total":2,"list":[
          {"name":"深圳市腾讯计算机系统有限公司","creditCode":"91440300708461136T","status":"存续"},
          {"name":"华为技术有限公司","creditCode":"914403001922038216","status":"存续"}
        ]}}
    """.trimIndent()

    private val payloadBytes: ByteArray get() = payload.toByteArray(StandardCharsets.UTF_8)

    private fun gzip(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(raw) }
        return out.toByteArray()
    }

    private fun zlib(raw: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(raw)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (!deflater.finished()) {
            val n = deflater.deflate(buf)
            out.write(buf, 0, n)
        }
        deflater.end()
        return out.toByteArray()
    }

    /** HTTP/2 下的响应头一律小写,和 HTTP/1.1 抓到的形态不同,两种都要过。 */
    private fun jsonHeaders(encoding: String? = null) = buildList {
        add(HttpHeader("content-type", "application/json;charset=UTF-8"))
        add(HttpHeader("server", "nginx"))
        if (encoding != null) add(HttpHeader("content-encoding", encoding))
    }

    // ------------------------------------------------------------------ 用例

    /**
     * 风鸟真机上出现的就是这一种:`application/json` + `content-encoding: gzip`。
     * "响应只是 gzip、没有业务加密"这句结论正是从这对头推出来的,这里把它坐实。
     */
    @Test
    fun shippedGzipRuleDecodesARealResponse() {
        val body = gzip(payloadBytes)
        assertEquals(
            "样本必须以 gzip 魔数开头,否则这条用例没测到 gzip 规则",
            listOf(0x1f.toByte(), 0x8b.toByte(), 0x08.toByte()),
            body.take(3),
        )

        val decoded = DeclarativeCodecEngine.decode(body, jsonHeaders("gzip"), config.responseCodecs)
        requireNotNull(decoded) { "内置 plugin.json 的 gzip 规则没能解开真响应" }

        assertEquals(payload, String(decoded.bytes, StandardCharsets.UTF_8))
        assertEquals("gzip", decoded.trace)
    }

    /** 规则按魔数而不是按头命中:头被代理抹掉时,gzip 仍然要解。 */
    @Test
    fun gzipRuleMatchesOnMagicEvenWithoutEncodingHeader() {
        val body = gzip(payloadBytes)
        val decoded = DeclarativeCodecEngine.decode(body, jsonHeaders(encoding = null), config.responseCodecs)
        requireNotNull(decoded) { "gzip 魔数已经在了,不该依赖 content-encoding 才解" }
        assertEquals(payload, String(decoded.bytes, StandardCharsets.UTF_8))
    }

    /** `deflate` 在 HTTP 里是 zlib 包装,不是裸 deflate——这条规则必须走 `zlib`。 */
    @Test
    fun deflateRuleTreatsBodyAsZlibWrapped() {
        val body = zlib(payloadBytes)
        val decoded = DeclarativeCodecEngine.decode(body, jsonHeaders("deflate"), config.responseCodecs)
        requireNotNull(decoded) { "deflate 规则没解出 zlib 包装的响应体" }
        assertEquals(payload, String(decoded.bytes, StandardCharsets.UTF_8))
        assertEquals("zlib", decoded.trace)
    }

    /**
     * 这条守的是"别把明文当压缩流"。
     *
     * 风鸟有相当一部分响应本来就不压缩(`content-encoding` 缺省),要是规则误命中,
     * 下游看到的就是一段乱码——比抓不到更糟,因为分不清是加密了还是解错了。
     */
    @Test
    fun plainJsonIsLeftAlone() {
        assertNull(
            "响应已经是明文 JSON,不该被任何一条规则改写",
            DeclarativeCodecEngine.decode(payloadBytes, jsonHeaders(encoding = null), config.responseCodecs),
        )
        // 连头都写着 gzip、但内容其实是明文,也不许动:魔数不在,规则就不该命中。
        assertNull(
            "头说 gzip 但魔数不在,宁可不动也不能解出乱码",
            DeclarativeCodecEngine.decode(payloadBytes, jsonHeaders("gzip"), config.responseCodecs),
        )
    }

    /**
     * br / zstd 在风鸟真机上没出现过,但规则是发给所有人的配置,命中条件必须自洽:
     * br 只能靠头(它没有稳定魔数),zstd 靠 4 字节魔数。
     */
    @Test
    fun brotliAndZstdRulesKeepTheirMatchingContract() {
        val brotli = config.responseCodecs.first { it.id == "brotli" }
        val zstd = config.responseCodecs.first { it.id == "zstd" }
        val opaque = byteArrayOf(0x00, 0x01, 0x02, 0x03)

        assertTrue(
            "br 只能靠 content-encoding 命中(它没有稳定魔数)",
            DeclarativeCodecEngine.matches(brotli, jsonHeaders("br"), opaque),
        )
        assertTrue(
            "content-encoding 的大小写不能影响命中",
            DeclarativeCodecEngine.matches(
                brotli,
                listOf(HttpHeader("Content-Encoding", "gzip, BR")),
                opaque,
            ),
        )
        assertTrue(
            "zstd 应当按 28 B5 2F FD 魔数命中,不需要头",
            DeclarativeCodecEngine.matches(
                zstd,
                jsonHeaders(encoding = null),
                byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte(), 0x00),
            ),
        )
        assertTrue(
            "魔数不对就不是 zstd",
            !DeclarativeCodecEngine.matches(zstd, jsonHeaders("zstd"), opaque),
        )
    }

    /** 域名补全:WebView 的 h2 头是 `:authority`,host 缺失时必须能从它补回来。 */
    @Test
    fun hostIsRecoveredFromPseudoHeaderFirst() {
        val fix = requireNotNull(config.hostFix) { "plugin.json 没配 hostFix,unknown-host 的响应会被丢掉" }
        assertEquals(listOf(":authority", "host"), fix.headerPriority)
        assertEquals("api.m.riskbird.com", fix.defaultHost)
    }

    /**
     * 真机上抓到的响应体:`GET /api/v1/guest/cfg/query?cfgName=app.cfg.index.options.v3`。
     *
     * 这段 gzip 是 2026-11-29 那次冷启动抓包里原样取下的一段——下行 AAUE 帧按 `ssl_ptr` 归组、
     * 按 h2 解帧后,`stream 9` 的 DATA。响应头也是原样抄的:`content-type: application/json`、
     * `content-encoding: gzip`,没有第二层编码、没有业务签名头。
     *
     * 和上面几条的区别:那几条证明"规则对",这条证明"真响应就是规则以为的那个样子"。
     */
    @Test
    fun capturedGuestCfgBodyDecodesWithRealHeaders() {
        val body = Base64.getDecoder().decode(CAPTURED_GUEST_CFG_GZIP)
        val headers = listOf(
            HttpHeader(":status", "200"),
            HttpHeader("server", "nginx"),
            HttpHeader("content-type", "application/json"),
            HttpHeader("cache-control", "private, no-store, no-cache, must-revalidate, max-age=0"),
            HttpHeader("content-encoding", "gzip"),
        )

        val decoded = DeclarativeCodecEngine.decode(body, headers, config.responseCodecs)
        requireNotNull(decoded) { "真机上抓到的响应体解不开了" }
        assertEquals("gzip", decoded.trace)
        assertEquals(2513, decoded.bytes.size)

        val text = String(decoded.bytes, StandardCharsets.UTF_8)
        assertTrue("风鸟的信封在最外层:${text.take(40)}", text.startsWith("""{"code":20000"""))
        assertTrue("data 里是首页的配置项,解错了不会出现这个键", text.contains("schemaVersion"))
        assertTrue("首页入口名应当在里面", text.contains("查老板"))
    }

    private companion object {
        /**
         * 真实响应体(gzip,661B → 明文 2513B),来自本机测试设备的一次冷启动抓包。
         *
         * 不含任何个人信息:内容是首页入口配置(`查老板`/`找客户`/…)与 schema 版本号。
         */
        const val CAPTURED_GUEST_CFG_GZIP =
        "H4sIAAAAAAAAA81WXW8SQRT9K2SeQUwTX3gzfTHxyZj44vowOzvdXdiv7sy2ICEpiQE00db4kVjbUiq1MZKiRksV" +
        "C39md4F/4cwurdCwCBE/eJnde8693JzDnUseIFPCILV0lX3iQCcySAG/suU9qoI4kCCF7D0vGLGYAAhSsA7vYJuo" +
        "piGAVGwpHgIqxTrhgbv8PRbLhweHDKhjjgjArx72N4r+blcA8Z+4hAka4p/3vGY1pHgvSu7pdu/saa+9M0ZXUfjN" +
        "7EmHMiZJHiBJxdRxAmniFbImj/EptGVMecZFT0E4Zw27unFthM8h23QovolzISyahCRWHWznLtEsSJWQYkGUYa3c" +
        "4qSkFTQVJCR5blKEhoFtAZznFkaag05Yg9oOHg1bloaXFYwyHFyBGhlFRSjJQe+Go2lh+LzmZNkfdrzjA7/SipDd" +
        "q2/7uzW3fcL9aR6434tM+Zk1v59RFq45cghlte0EwdBGyhTheTO6o1F12ZBuB+QkNiiTXjUknP0Tok/SYDVL0qEI" +
        "s9hRPRy8eTJ49S7Cjn6z5FXee/WPbrfWP3owKHYn0KdOwUp24Y7YKskkICGYEJ0JPP8o8ALXL/J/255L4FR30hZF" +
        "87jjvyy7X99GuOOett2zZ97W497RB79W8TZb4dTM7s46Wbg7aUeSuawJyUQOfyDzG4SsdTKcoP/XnMa+3+h4r/f8" +
        "5ydR/gS3F6c0OuHcDDaqXqU+x31myQs3CCJkOswfvAY1B9Jgec5tkKlb0OCnpmHEa/yFeZp1xbCp2S/3j5tRm/1L" +
        "a1DeDCm9Tx2vXGL73d/5NosrSIHi4i80UZV+vV2i1roq/YNJoVAeGxR+3BOMAvuTRhyE2C8BpHi9wg+mPEvo0QkA" +
        "AA=="
    }
}
