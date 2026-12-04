package com.agent.use.api

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int

/**
 * 插件包里的**接口脚本**（`plugin.json` 的 `apis`）。
 *
 * 和 `flows` 是同一层东西的两个方向：`flows` 点界面，`apis` 打接口。一个 App 一个包，
 * 包里既能写解码规则、能写操作脚本，也能写「怎么查一条数据」。
 *
 * 为什么要声明式：
 *
 * - 同一个 App 的接口参数名经常反直觉（风鸟搜索是 `searchKey`/`pageNo`/`range`，写成
 *   `keyword`/`pageNum` 不报错、只返回空），把它写进 JSON 才能现场改、改完立刻生效；
 * - 详情这种「先建单拿 orderNo、再按 orderNo 取」的两步链，用 `chain` 表达比让模型自己
 *   记中间值可靠；
 * - 宿主只需要实现一次 HTTP，不用为每个 App 写 Kotlin。
 *
 * 刻意不做的事：不写脚本表达式、不做条件分支、不解析 HTML。参数只有三种来源
 * （入参 / 常量 / 上一步的响应字段），够查到数据，也不至于变成一门语言。
 *
 * JSON 形态：
 *
 * ```json
 * "apis": [{
 *   "id": "detail",
 *   "title": "企业详情",
 *   "chain": [
 *     { "id": "order", "method": "GET", "path": "/api/v1/query-orders/create-async",
 *       "params": { "businessId": {"type": "string", "required": true},
 *                   "name": {"type": "string", "required": true} },
 *       "const": { "keyType": "ent", "queryType": "1" },
 *       "bind": { "orderNo": "data.orderNo" } },
 *     { "id": "basic", "method": "GET", "path": "/api/v1/companies/basic-info/latest",
 *       "params": { "orderNo": "${orderNo}", "type": {"default": "jbxxInfo"} },
 *       "errors": [{ "path": "data.state", "prefix": "limit:", "code": "need_login" }] }
 *   ]
 * }]
 * ```
 *
 * `errors` 写在 step 上，只管那一步的响应，见 [ApiErrorRule]。
 */
data class AppApi(
    val id: String,
    val packId: String,
    /** 这个包管哪些包名;`*` 表示全都管（兜底包）。 */
    val packages: List<String>,
    /** 接口根地址，如 `https://api.m.riskbird.com`；单步也可以写绝对 URL 覆盖它。 */
    val baseUrl: String,
    val title: String,
    val description: String,
    val steps: List<ApiStep>,
) {
    fun matchesPackage(pkg: String?): Boolean {
        if (pkg.isNullOrBlank()) return packages.isEmpty() || "*" in packages
        return packages.isEmpty() || "*" in packages || packages.any { it.equals(pkg, ignoreCase = true) }
    }

    /** 给模型看的清单行：`search — 企业搜索（POST /api/v1/companies/search）`。 */
    fun brief(): String {
        val first = steps.firstOrNull()
        val where = if (first == null) "" else "（${first.method} ${first.path}）"
        return "$id — $title$where"
    }
}

data class ApiStep(
    val id: String,
    val method: String,
    val path: String,
    /** `form` / `json` / `none`（GET 用 none）。 */
    val encoding: String,
    val params: Map<String, ApiParam> = emptyMap(),
    /** 固定参数，不进模型上下文，比如 `app-env: prod`。 */
    val const: Map<String, String> = emptyMap(),
    val headers: Map<String, String> = emptyMap(),
    val auth: ApiAuth? = null,
    /** 从这一步的响应里抽字段，供后面几步用：`orderNo -> data.orderNo`。 */
    val bind: Map<String, String> = emptyMap(),
    /** 业务层的失败长什么样。HTTP 200 不等于成功，见 [ApiErrorRule]。 */
    val errors: List<ApiErrorRule> = emptyList(),
)

/**
 * 把「HTTP 通了但业务拒绝了」认出来。
 *
 * 风鸟是个典型：没登录时它回 `200 / code:20000 / data.state:"limit:tourist"`——游客额度用完。
 * 只看状态码就当成成功，模型会拿不到数据还硬说查到了；把这条规则写进包里，执行器就能把
 * 「要登录」这件事原样告诉它。
 *
 * @param path 响应里的点路径（`data.state`）
 * @param prefix 命中前缀；`equals` 命中全等。两个都不给等于「这个字段存在就算」
 * @param code 命中的结论：`need_login` 这类词，和 HTTP 层的 `need_token` 分开
 */
data class ApiErrorRule(
    val path: String,
    val prefix: String = "",
    val equals: String = "",
    val code: String = "api_error",
    val message: String = "",
)

/**
 * @param type `string` / `number` / `bool`
 * @param defaultValue 没传时用；`required` 且没默认值时缺失就报 `missing_param`
 * @param inWhere `query` / `body`；`path` 表示参数已经写在 path 里（`${name}` 形式）
 */
data class ApiParam(
    val type: String = "string",
    val required: Boolean = false,
    val defaultValue: String? = null,
    val inWhere: String = "auto",
)

/** 登录态怎么带：头名 + 令牌仓的键 + 可选前缀（有的要 `Bearer `，风鸟不要）。 */
data class ApiAuth(
    val header: String = "authorization",
    val tokenRef: String = "",
    val prefix: String = "",
) {
    fun value(token: String): String = if (prefix.isEmpty()) token else prefix + token
}

data class ApiParseResult(
    val apis: List<AppApi> = emptyList(),
    val errors: List<String> = emptyList(),
)

object AppApiSpec {

    /** 接口格式版本。加字段不涨，改语义才涨。 */
    const val API_VERSION = 1

    private val METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH")
    private val ENCODINGS = setOf("form", "json", "none")
    private val PARAM_TYPES = setOf("string", "number", "bool")

    fun parsePack(text: String, packId: String): ApiParseResult {
        val root = try {
            Json.parseToJsonElement(text).jsonObjectOrNull()
        } catch (t: Throwable) {
            null
        } ?: return ApiParseResult(errors = listOf("$packId: invalid_json"))

        val api = (root["apiVersion"] as? JsonPrimitive)?.contentOrNull?.toIntOrNull() ?: 1
        if (api != API_VERSION) return ApiParseResult(errors = listOf("$packId: unsupported_api_$api"))

        val raw = root["apis"] as? JsonArray ?: return ApiParseResult()
        val packages = (root["packages"] as? JsonArray).orEmpty()
            .mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
        val baseUrl = (root["baseUrl"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()

        val parsed = ArrayList<AppApi>(raw.size)
        val errors = ArrayList<String>()
        for (element in raw) {
            val obj = element as? JsonObject ?: continue
            val id = (obj["id"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
            if (id == null) {
                errors += "$packId: api_without_id"
                continue
            }
            try {
                parsed += parseApi(obj, id, packId, packages, baseUrl)
            } catch (t: Throwable) {
                errors += "$packId/$id: ${t.message ?: "invalid"}"
            }
        }
        return ApiParseResult(parsed, errors)
    }

    private fun parseApi(
        obj: JsonObject,
        id: String,
        packId: String,
        packages: List<String>,
        packBaseUrl: String,
    ): AppApi {
        val steps = parseSteps(obj, "$packId/$id")
        require(steps.isNotEmpty()) { "no_steps" }
        return AppApi(
            id = id,
            packId = packId,
            packages = packages,
            baseUrl = (obj["baseUrl"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty().ifEmpty { packBaseUrl },
            title = (obj["title"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty().ifEmpty { id },
            description = (obj["description"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty(),
            steps = steps,
        )
    }

    private fun parseSteps(api: JsonObject, where: String): List<ApiStep> {
        // 单步写法：直接在 api 对象上写 method/path；多步：chain 数组。两种都支持，
        // 因为大多数接口就是一次请求，逼着写一层 chain 只会让插件包更难读。
        val chain = api["chain"] as? JsonArray
            ?: return listOf(parseStep(api, "0", where))
        val steps = ArrayList<ApiStep>(chain.size)
        for ((index, element) in chain.withIndex()) {
            val obj = element as? JsonObject ?: throw IllegalArgumentException("step_${index}_not_object")
            steps += parseStep(obj, index.toString(), where)
        }
        return steps
    }

    private fun parseStep(obj: JsonObject, index: String, where: String): ApiStep {
        val method = ((obj["method"] as? JsonPrimitive)?.contentOrNull ?: "GET").trim().uppercase()
        require(method in METHODS) { "bad_method_$method" }

        val path = (obj["path"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        require(path.startsWith("/") || path.startsWith("http")) { "bad_path" }

        val encoding = ((obj["encoding"] as? JsonPrimitive)?.contentOrNull ?: if (method == "GET") "none" else "form")
            .trim().lowercase()
        require(encoding in ENCODINGS) { "bad_encoding_$encoding" }

        val params = LinkedHashMap<String, ApiParam>()
        (obj["params"] as? JsonObject)?.forEach { (name, value) ->
            // 允许简写：`"orderNo": "${orderNo}"` 等价于 `{ "default": "${orderNo}" }`。
            if (value is JsonPrimitive) {
                params[name] = ApiParam(defaultValue = value.contentOrNull.orEmpty())
            } else if (value is JsonObject) {
                val type = ((value["type"] as? JsonPrimitive)?.contentOrNull ?: "string").lowercase()
                require(type in PARAM_TYPES) { "bad_type_$name" }
                params[name] = ApiParam(
                    type = type,
                    required = (value["required"] as? JsonPrimitive)?.contentOrNull?.toBoolean() ?: false,
                    defaultValue = (value["default"] as? JsonPrimitive)?.contentOrNull,
                    inWhere = ((value["in"] as? JsonPrimitive)?.contentOrNull ?: "auto").lowercase(),
                )
            }
        }

        val auth = (obj["auth"] as? JsonObject)?.let { a ->
            ApiAuth(
                header = ((a["header"] as? JsonPrimitive)?.contentOrNull ?: "authorization").trim(),
                tokenRef = ((a["tokenRef"] as? JsonPrimitive)?.contentOrNull ?: "").trim(),
                prefix = (a["prefix"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
            )
        }

        return ApiStep(
            id = ((obj["id"] as? JsonPrimitive)?.contentOrNull ?: "step$index").trim(),
            method = method,
            path = path,
            encoding = encoding,
            params = params,
            const = stringMap(obj["const"]),
            headers = stringMap(obj["headers"]),
            auth = auth,
            bind = stringMap(obj["bind"]),
            errors = (obj["errors"] as? JsonArray).orEmpty().mapNotNull { element ->
                val rule = element as? JsonObject ?: return@mapNotNull null
                val where = (rule["path"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
                if (where.isEmpty()) return@mapNotNull null
                ApiErrorRule(
                    path = where,
                    prefix = (rule["prefix"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                    equals = (rule["equals"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                    code = (rule["code"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() } ?: "api_error",
                    message = (rule["message"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                )
            },
        )
    }

    private fun stringMap(value: kotlinx.serialization.json.JsonElement?): Map<String, String> {
        val obj = value as? JsonObject ?: return emptyMap()
        val out = LinkedHashMap<String, String>()
        obj.forEach { (k, v) -> out[k] = (v as? JsonPrimitive)?.contentOrNull.orEmpty() }
        return out
    }

    private fun kotlinx.serialization.json.JsonElement.jsonObjectOrNull(): JsonObject? = this as? JsonObject
}
