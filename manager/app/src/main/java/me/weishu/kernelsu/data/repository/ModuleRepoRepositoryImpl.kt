package me.weishu.kernelsu.data.repository

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import me.weishu.kernelsu.data.model.Author
import me.weishu.kernelsu.data.model.ReleaseAsset
import me.weishu.kernelsu.data.model.RepoModule
import me.weishu.kernelsu.ksuApp
import me.weishu.kernelsu.ui.util.isNetworkAvailable
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject

class ModuleRepoRepositoryImpl : ModuleRepoRepository {

    companion object {
        private const val BASE_URL = "https://modules.kernelsu.org/"
        private const val INDEX_PATH = "api/v1/index.json"
    }

    override suspend fun fetchModules(): Result<List<RepoModule>> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isNetworkAvailable(ksuApp)) {
                throw Exception("Network unavailable")
            }

            val index = fetchJson(INDEX_PATH)
            val schemaVersion = index.optInt("schemaVersion", 0)
            if (schemaVersion != 1) {
                throw Exception("Unsupported registry schema: $schemaVersion")
            }
            val indexBuildId = index.optString("buildId", "")
            val modulesPath = index.optString("modules", "").trim()
            if (modulesPath.isEmpty()) {
                throw Exception("Registry modules path missing")
            }

            val registry = fetchJson(modulesPath)
            val registryBuildId = registry.optString("buildId", "")
            if (indexBuildId.isNotEmpty() && registryBuildId.isNotEmpty() && indexBuildId != registryBuildId) {
                throw Exception("Registry buildId mismatch")
            }

            val modules = registry.optJSONArray("modules") ?: JSONArray()
            (0 until modules.length()).mapNotNull { idx ->
                val item = modules.optJSONObject(idx) ?: return@mapNotNull null
                parseRepoModule(item)
            }
        }
    }

    private fun fetchJson(relativePath: String): JSONObject {
        val path = relativePath.trim().trimStart('/')
        if (path.isEmpty() || path.contains("..") ||
            path.startsWith("http://") || path.startsWith("https://")
        ) {
            throw Exception("Invalid registry path: $relativePath")
        }
        val request = Request.Builder().url(BASE_URL + path).build()
        ksuApp.okhttpClient.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw Exception("Fetch failed: ${response.code}")
            }
            return JSONObject(response.body.string())
        }
    }

    private fun parseRepoModule(item: JSONObject): RepoModule? {
        val moduleId = item.optString("id", item.optString("moduleId", ""))
        if (moduleId.isEmpty()) return null
        val moduleName = item.optString("name", item.optString("moduleName", ""))
        val authorsArray = item.optJSONArray("authors")
        val authorList = if (authorsArray != null) {
            (0 until authorsArray.length())
                .mapNotNull { idx ->
                    val authorObj = authorsArray.optJSONObject(idx) ?: return@mapNotNull null
                    val name = authorObj.optString("name", "").trim()
                    val link = stripTicks(authorObj.optString("url", authorObj.optString("link", "")))
                    if (name.isEmpty()) null else Author(name = name, link = link)
                }
        } else {
            emptyList()
        }
        val authors = if (authorList.isNotEmpty()) authorList.joinToString(", ") { it.name } else item.optString("authors", "")
        val summary = item.optString("summary", "")
        val metamodule = item.optBoolean("metamodule", false)
        val stargazerCount = item.optInt("stars", item.optInt("stargazerCount", 0))
        val updatedAt = item.optString("updatedAt", "")

        var latestRelease = ""
        var latestReleaseTime = ""
        var latestVersionCode = 0
        var latestAsset: ReleaseAsset? = null
        val lr = item.optJSONObject("stable") ?: item.optJSONObject("latestRelease")
        if (lr != null) {
            val lrName = lr.optString("version", lr.optString("name", ""))
            val lrTime = lr.optString("publishedAt", lr.optString("time", ""))
            val vcAny = lr.opt("versionCode")
            latestVersionCode = when (vcAny) {
                is Number -> vcAny.toInt()
                is String -> vcAny.toIntOrNull() ?: 0
                else -> 0
            }
            latestRelease = lrName
            latestReleaseTime = lrTime

            val zip = lr.optJSONObject("zip")
            if (zip != null) {
                val zipUrl = stripTicks(zip.optString("url", ""))
                if (zipUrl.isNotEmpty()) {
                    val fileName = zip.optString("name", zipUrl.substringAfterLast('/'))
                    latestAsset = ReleaseAsset(name = fileName, downloadUrl = zipUrl, size = zip.optLong("size", 0L))
                }
            } else {
                val lrUrl = stripTicks(lr.optString("downloadUrl", ""))
                if (lrUrl.isNotEmpty()) {
                    val fileName = lrUrl.substringAfterLast('/')
                    latestAsset = ReleaseAsset(name = fileName, downloadUrl = lrUrl, size = 0L)
                }
            }
        }
        val createdAt = item.optString("createdAt", "").ifEmpty {
            latestReleaseTime.ifEmpty { updatedAt }
        }

        return RepoModule(
            moduleId = moduleId,
            moduleName = moduleName,
            authors = authors,
            authorList = authorList,
            summary = summary,
            metamodule = metamodule,
            stargazerCount = stargazerCount,
            updatedAt = updatedAt,
            createdAt = createdAt,
            latestRelease = latestRelease,
            latestReleaseTime = latestReleaseTime,
            latestVersionCode = latestVersionCode,
            latestAsset = latestAsset,
        )
    }

    private fun stripTicks(s: String): String {
        val t = s.trim()
        return if (t.startsWith("`") && t.endsWith("`") && t.length >= 2) {
            t.substring(1, t.length - 1)
        } else {
            t
        }
    }
}
