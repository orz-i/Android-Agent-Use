package com.agent.use.common.network.parser

import com.agent.use.common.network.CaptureMode
import com.agent.use.common.network.HttpRequestEvent
import com.agent.use.common.network.HttpResponseEvent
import com.agent.use.common.network.INetworkEventListener
import com.agent.use.common.network.NetworkCaptureConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * 真实抓包回放：eBPF(SSL_write) 的明文字节流能不能被 HPACK 解成可读请求。
 *
 * 数据来自风鸟 4.7.6（com.xinshucredit.riskbird）冷启动 + 搜索 "Tencent"，
 * 由 `aau_ebpf --uid 10382` 在 libssl.1.1.1j 上抓的 SSL_write 明文，按
 * AAUE 帧拆出来后只留一个连接（ssl_ptr=0x7a000be488）的出向字节。
 *
 * 这条用例锁的是"loader 输出的字节"到"HttpRequestEvent"之间那段：
 * 连接里有 OPTIONS 预检、POST 搜索、GET 字典，覆盖了静态表命中与
 * 增量索引混用的真实形态，不是人工构造的字节。
 */
class EbpfH2ReplayTest {

    private class Captured {
        val requests = mutableListOf<HttpRequestEvent>()
        val responses = mutableListOf<HttpResponseEvent>()

        fun listener(): INetworkEventListener = object : INetworkEventListener.Stub() {
            override fun onRequestWillBeSent(event: HttpRequestEvent) {
                requests.add(event)
            }

            override fun onResponseReceived(event: HttpResponseEvent) {
                responses.add(event)
            }

            override fun onDataChunkReceived(requestId: String, chunk: ByteArray) {}

            override fun onErrorOccurred(requestId: String, error: String) {}
        }
    }

    private val config = NetworkCaptureConfig(
        targetPackage = "com.xinshucredit.riskbird",
        targetUid = 10382,
        captureMode = CaptureMode.MODE_EBPF
    )

    private fun outbound(): ByteArray =
        Base64.getDecoder().decode(
        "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" +
        "DYAAAADbAgdPUFRJT05T2ocElGB1mY7hYkMRJj1DsMVDFhZjHqR/2b/X1tXU09LR0M/OzQAANQElAAAAD4AAAA3bAgdPUFRJT05T" +
        "2ocElmB1mY7hYkMRJj1DsMVDBqpLUJsMVH/Zv9fW1dTT0tHQz87NAAA6ASQAAAARgAAAANuD2ocElGB1mY7hYkMRJj1DsMVDFhZj" +
        "HqR/XAIyNs3My8rJyMfGxdbEw8LB2tfU09XS0dDPzgAAGgABAAAAEWxldmVsPTEmdHlwZT1yZWdpb25pZF9jb2RlAAA5ASQAAAAT" +
        "gAAAEduD24cElmB1mY7hYkMRJj1DsMVDBqpLUJsMVH++zczLysnIx8bF1sTDwsHa19TT1dLR0M/OAAAaAAEAAAATbGV2ZWw9MSZ0" +
        "eXBlPWluZHVzdHJ5X2NvZGUAADQBJAAAABWAAAAA24PbhwSRYHWZjuFgh6ax1GKhhBR2En+/zczLysnIx8bF1sTDwsHa19TT1dLR" +
        "0M/OAABTAAEAAAAVaWRVc2VyPTEwNzk0NzQmc2VhcmNoS2V5PVRlbmNlbnQmcGFnZU5vPTEmcmFuZ2U9MTAmcXVlcnlUeXBlPTEm" +
        "c2VsZWN0Q29uZGl0aW9uRGF0YT0="
        )

    private fun replay(chunkSize: Int): Captured {
        val captured = Captured()
        val parser = TlsStreamParser(config, captured.listener())
        val data = outbound()
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + chunkSize, data.size)
            parser.onOutboundData(CONN, data.copyOfRange(offset, end))
            offset = end
        }
        return captured
    }

    @Test
    fun realCaptureYieldsReadableRequests() {
        val captured = replay(chunkSize = Int.MAX_VALUE)
        assertTrue(
            "应当解析出请求，实际 ${captured.requests.size} 条",
            captured.requests.isNotEmpty()
        )
        val urls = captured.requests.map { it.url }
        assertTrue("host 应还原为 api.m.riskbird.com，实际 $urls", urls.all { it.startsWith("https://api.m.riskbird.com/") })
    }

    @Test
    fun companiesSearchSurvivesHpackDecoding() {
        val captured = replay(chunkSize = Int.MAX_VALUE)
        val search = captured.requests.filter { it.url.contains("/api/v1/companies/search") }
        assertTrue("真实流量里应有搜索请求，实际 ${captured.requests.map { it.url }}", search.isNotEmpty())
        assertTrue("搜索应含 POST，实际 ${search.map { it.method }}", search.any { it.method == "POST" })
    }

    @Test
    fun corsPreflightIsDecodedToo() {
        val captured = replay(chunkSize = Int.MAX_VALUE)
        val options = captured.requests.filter { it.method == "OPTIONS" }
        assertTrue("跨域预检也走同一套 HPACK，应能解出 OPTIONS", options.isNotEmpty())
    }

    @Test
    fun splittingAnywhereDoesNotChangeResult() {
        val whole = replay(chunkSize = Int.MAX_VALUE).requests.map { it.method + " " + it.url }
        for (size in intArrayOf(1, 2, 3, 7, 16, 64, 512)) {
            val split = replay(chunkSize = size).requests.map { it.method + " " + it.url }
            assertEquals("按 $size 字节切分后请求列表应一致", whole, split)
        }
    }

    private companion object {
        const val CONN = "ebpf_replay_0x7a000be488"
    }
}
