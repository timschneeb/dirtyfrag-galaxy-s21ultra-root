package me.weishu.kernelsu.ui.util.module

import me.weishu.kernelsu.ksuApp
import me.weishu.kernelsu.ui.util.isNetworkAvailable
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject

private const val REGISTRY_BASE_URL = "https://modules.kernelsu.org/"

data class ModuleDetail(
    val readme: String,
    val readmeHtml: String,
    val latestTag: String,
    val latestTime: String,
    val latestAssetName: String?,
    val latestAssetUrl: String?,
    val releases: List<ReleaseInfo>,
    val homepageUrl: String,
    val sourceUrl: String,
    val url: String
)

data class ReleaseInfo(
    val name: String,
    val tagName: String,
    val publishedAt: String,
    val descriptionHTML: String,
    val assets: List<ReleaseAssetInfo>
)

data class ReleaseAssetInfo(
    val name: String,
    val downloadUrl: String,
    val size: Long,
    val downloadCount: Int
)

fun sanitizeVersionString(version: String): String {
    return version.replace(Regex("[^a-zA-Z0-9.\\-_]"), "_")
}

fun stripTicks(s: String): String {
    val t = s.trim()
    return if (t.startsWith("`") && t.endsWith("`") && t.length >= 2) t.substring(1, t.length - 1) else t
}

private fun registryPath(relativePath: String): String? {
    val path = relativePath.trim().trimStart('/')
    if (path.isEmpty() || path.contains("..") ||
        path.startsWith("http://") || path.startsWith("https://")
    ) return null
    return path
}

private fun fetchRegistryJson(relativePath: String): JSONObject? {
    val path = registryPath(relativePath) ?: return null
    return ksuApp.okhttpClient.newCall(Request.Builder().url(REGISTRY_BASE_URL + path).build()).execute().use { resp ->
        if (!resp.isSuccessful) null else JSONObject(resp.body.string())
    }
}

private fun fetchRegistryText(relativePath: String): String? {
    val path = registryPath(relativePath) ?: return null
    return ksuApp.okhttpClient.newCall(Request.Builder().url(REGISTRY_BASE_URL + path).build()).execute().use { resp ->
        if (!resp.isSuccessful) null else resp.body.string()
    }
}

private fun moduleDetailPath(moduleId: String): String? {
    val id = moduleId.trim()
    if (id.isEmpty() || id.contains('/') || id.contains("..")) return null
    return "api/v1/modules/$id.json"
}

private fun releaseDescriptionFrom(detail: JSONObject, latestTag: String): String? {
    val releasesArray = detail.optJSONArray("releases") ?: return null
    var fallbackHtml: String? = null
    for (i in 0 until releasesArray.length()) {
        val r = releasesArray.optJSONObject(i) ?: continue
        val descHtml = r.optString("changelogHtml", r.optString("descriptionHTML", ""))
        if (fallbackHtml == null && descHtml.isNotBlank()) {
            fallbackHtml = descHtml
        }
        val candidates = listOf(
            r.optString("name", ""),
            r.optString("tag", ""),
            r.optString("tagName", ""),
            r.optString("version", "")
        )
        if (descHtml.isNotBlank() && (latestTag.isBlank() || candidates.any { it == latestTag })) {
            return descHtml
        }
    }
    return fallbackHtml
}

fun fetchReleaseDescriptionHtml(moduleId: String, latestTag: String): String? {
    if (!isNetworkAvailable(ksuApp)) return null
    val detailPath = moduleDetailPath(moduleId) ?: return null
    return runCatching {
        val detail = fetchRegistryJson(detailPath) ?: return@runCatching null
        releaseDescriptionFrom(detail, latestTag)
    }.getOrNull()
}

fun fetchModuleDetail(moduleId: String): ModuleDetail? {
    if (!isNetworkAvailable(ksuApp)) return null
    val detailPath = moduleDetailPath(moduleId) ?: return null
    return runCatching {
        val obj = fetchRegistryJson(detailPath) ?: return@runCatching null
        if (obj.optInt("schemaVersion", 1) != 1) return@runCatching null

        val readmePath = obj.optString("readme", "")
        val readmeHtml = if (readmePath.isNotBlank()) {
            fetchRegistryText(readmePath).orEmpty()
        } else {
            obj.optString("readmeHTML", "")
        }

        val source = obj.optJSONObject("source")
        val homepageUrl = stripTicks(obj.optString("homepage", obj.optString("homepageUrl", "")))
        val sourceUrl = stripTicks(obj.optString("sourceUrl", source?.optString("url", "").orEmpty()))
        val webUrl = stripTicks(obj.optString("url", "")).ifEmpty {
            homepageUrl.ifEmpty { sourceUrl }
        }

        val releasesArray = obj.optJSONArray("releases")
        val releases = if (releasesArray != null) {
            (0 until releasesArray.length()).mapNotNull { rIdx ->
                val r = releasesArray.optJSONObject(rIdx) ?: return@mapNotNull null
                val rname = r.optString("name", r.optString("version", r.optString("tagName", "")))
                val tagName = r.optString("tag", r.optString("tagName", rname))
                val publishedAt = r.optString("publishedAt", r.optString("time", ""))
                val descHtml = r.optString("changelogHtml", r.optString("descriptionHTML", ""))

                val assets = mutableListOf<ReleaseAssetInfo>()
                val zip = r.optJSONObject("zip")
                if (zip != null) {
                    val zipName = zip.optString("name", zip.optString("url", "").substringAfterLast('/'))
                    val zipUrl = stripTicks(zip.optString("url", ""))
                    if (zipName.isNotEmpty() && zipUrl.isNotEmpty()) {
                        assets += ReleaseAssetInfo(zipName, zipUrl, zip.optLong("size", 0L), 0)
                    }
                }
                val legacyAssets = r.optJSONArray("releaseAssets")
                if (legacyAssets != null) {
                    for (aIdx in 0 until legacyAssets.length()) {
                        val a = legacyAssets.optJSONObject(aIdx) ?: continue
                        val aname = a.optString("name", "")
                        val adl = stripTicks(a.optString("downloadUrl", ""))
                        val asz = a.optLong("size", 0L)
                        val dcnt = when (val dcAny = a.opt("downloadCount")) {
                            is Number -> dcAny.toInt()
                            is String -> dcAny.toIntOrNull() ?: 0
                            else -> 0
                        }
                        if (aname.isNotEmpty() && adl.isNotEmpty()) {
                            assets += ReleaseAssetInfo(aname, adl, asz, dcnt)
                        }
                    }
                }
                ReleaseInfo(
                    name = rname,
                    tagName = tagName,
                    publishedAt = publishedAt,
                    descriptionHTML = descHtml,
                    assets = assets
                )
            }
        } else emptyList()

        val stable = obj.optJSONObject("stable")
        val firstRelease = releases.firstOrNull()
        val latestTag = stable?.optString("version", "")?.takeIf { it.isNotBlank() }
            ?: firstRelease?.name.orEmpty()
        val latestTime = stable?.optString("publishedAt", "")?.takeIf { it.isNotBlank() }
            ?: firstRelease?.publishedAt.orEmpty()
        val latestAsset = firstRelease?.assets?.firstOrNull()

        ModuleDetail(
            readme = readmePath,
            readmeHtml = readmeHtml,
            latestTag = latestTag,
            latestTime = latestTime,
            latestAssetName = latestAsset?.name,
            latestAssetUrl = latestAsset?.downloadUrl,
            releases = releases,
            homepageUrl = homepageUrl,
            sourceUrl = sourceUrl,
            url = webUrl
        )
    }.getOrNull()
}
