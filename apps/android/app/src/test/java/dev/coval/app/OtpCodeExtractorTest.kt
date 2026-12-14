package dev.coval.app

import dev.coval.app.sync.OtpCodeExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OtpCodeExtractorTest {
    @Test
    fun extractsChineseAndEnglishOtpCodes() {
        assertEquals(
            "849201",
            OtpCodeExtractor.extract("【云服务】您的登录验证码为 849201，5分钟内有效，请勿泄露。"),
        )
        assertEquals(
            "482917",
            OtpCodeExtractor.extract("Your Coval verification code is 482917. Expires in 10 minutes."),
        )
        assertEquals(
            "7319",
            OtpCodeExtractor.extract("安全动态码：7319"),
        )
    }

    @Test
    fun ignoresMessagesWithoutOtpContextOrNonCodeNumbers() {
        assertNull(OtpCodeExtractor.extract("今天下午 1430 会议室见"))
        assertNull(OtpCodeExtractor.extract("验证码服务已于 2026年 升级完成"))
        assertNull(OtpCodeExtractor.extract("本次消费金额 ¥1280 元，请留意账单"))
        assertNull(OtpCodeExtractor.extract("您的验证码将在稍后发送，客服电话 13800138000"))
    }
}
