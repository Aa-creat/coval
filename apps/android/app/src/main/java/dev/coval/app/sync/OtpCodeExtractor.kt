package dev.coval.app.sync

data class DetectedOtp(
    val code: String,
    val sourceLabel: String,
    val snippet: String,
    val detectedAtMs: Long,
)

/**
 * Extracts 4–8 digit verification / OTP codes from incoming notification or SMS text
 * without requiring SMS permissions when running on NotificationListenerService.
 */
object OtpCodeExtractor {
    private val contextKeywords = listOf(
        "验证码",
        "校验码",
        "动态码",
        "确认码",
        "安全码",
        "登录码",
        "取件码",
        "verification",
        "verify",
        "passcode",
        "one-time",
        "otp",
        "code",
        "pin",
    )

    // Match 4 to 8 digits not surrounded by other digits, currency symbols, or decimal fractions.
    private val digitCandidateRegex = Regex("""(?<![\d¥$€£]|\d\.)(\d{4,8})(?![\d%元块]|\.\d)""")

    fun extract(rawText: String): String? {
        if (rawText.isBlank()) return null
        val lower = rawText.lowercase()
        val keywordIndex = contextKeywords
            .map { lower.indexOf(it) }
            .filter { it >= 0 }
            .minOrNull() ?: return null

        val candidates = digitCandidateRegex.findAll(rawText)
            .map { match ->
                val value = match.groupValues[1]
                val distance = kotlin.math.abs(match.range.first - keywordIndex)
                value to distance
            }
            .filter { (code, _) -> !isLikelyFalsePositive(code, rawText) }
            .sortedWith(
                compareBy<Pair<String, Int>> { it.second }
                    .thenByDescending { it.first.length == 6 },
            )
            .toList()

        return candidates.firstOrNull()?.first
    }

    private fun isLikelyFalsePositive(code: String, fullText: String): Boolean {
        // Filter common calendar years (e.g., 2024, 2026) when 4 digits
        if (code.length == 4) {
            val numeric = code.toIntOrNull()
            if (numeric != null && numeric in 1990..2039) {
                // Allow 4-digit code only if immediately followed/preceded by keyword without year marker
                if (fullText.contains("${code}年") || fullText.contains("${code}-") || fullText.contains("${code}/")) {
                    return true
                }
            }
        }
        return false
    }
}
