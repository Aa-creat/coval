package dev.coval.core.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PowerAdaptivePolicyTest {

    @Test
    fun lanBeaconBlocksIndefinitelyWhenBackgrounded() {
        assertEquals(0, PowerAdaptivePolicy.lanBeaconSoTimeoutMs(false, false))
        assertEquals(2_500, PowerAdaptivePolicy.lanBeaconSoTimeoutMs(true, false))
        assertEquals(2_500, PowerAdaptivePolicy.lanBeaconSoTimeoutMs(false, true))
    }

    @Test
    fun lanBeaconSkipsBroadcastWhenAllTrustedConnected() {
        assertFalse(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, true, false))
        assertTrue(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, true, true))
        assertTrue(PowerAdaptivePolicy.shouldBroadcastLanBeacon(true, false, false))
        assertFalse(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, false, true))
    }

    @Test
    fun wanGuardParksWhenUnconfiguredOrAllOnLan() {
        assertEquals(0L, PowerAdaptivePolicy.wanGuardWaitMs(false, false, false, true, 0))
        assertEquals(0L, PowerAdaptivePolicy.wanGuardWaitMs(true, true, false, true, 0))
        assertEquals(20_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, true, true, 0))
        assertEquals(45_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, true, false, 0))
        assertEquals(8_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 0))
        assertEquals(16_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 1))
        assertEquals(120_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 99))
    }

    @Test
    fun wifiLockBleAndHeartbeatAdaptToScreenAndMedia() {
        assertFalse(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = false, mediaCastActive = false))
        assertTrue(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = false, mediaCastActive = true))
        assertTrue(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = true, mediaCastActive = false))

        assertTrue(PowerAdaptivePolicy.bleAdvertiseLowPower(screenInteractive = false))
        assertFalse(PowerAdaptivePolicy.bleAdvertiseLowPower(screenInteractive = true))

        assertEquals(20_000L, PowerAdaptivePolicy.mobileHeartbeatIntervalMs(true))
        assertEquals(45_000L, PowerAdaptivePolicy.mobileHeartbeatIntervalMs(false))
    }
}
