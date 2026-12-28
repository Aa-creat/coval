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
    fun lanBeaconSkipsBroadcastWhenAllConnectedOrDeepStandby() {
        assertFalse(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, true, false))
        assertTrue(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, true, true))
        assertFalse(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, true, true, deepStandby = true))
        assertFalse(PowerAdaptivePolicy.shouldKeepLocalStandbyListeners(deepStandby = true, localStandbyEnabled = false))
        assertTrue(PowerAdaptivePolicy.shouldKeepLocalStandbyListeners(deepStandby = true, localStandbyEnabled = true))
        assertTrue(PowerAdaptivePolicy.shouldKeepLocalStandbyListeners(deepStandby = false, localStandbyEnabled = false))
        assertTrue(PowerAdaptivePolicy.shouldBroadcastLanBeacon(true, false, false, deepStandby = true))
        assertFalse(PowerAdaptivePolicy.shouldBroadcastLanBeacon(false, false, true))
    }

    @Test
    fun wanGuardParksWhenUnconfiguredAllOnLanOrDeepStandby() {
        assertEquals(0L, PowerAdaptivePolicy.wanGuardWaitMs(false, false, false, true, 0))
        assertEquals(0L, PowerAdaptivePolicy.wanGuardWaitMs(true, true, false, true, 0))
        assertEquals(0L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 3, deepStandby = true))
        assertEquals(20_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, true, true, 0))
        assertEquals(45_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, true, false, 0))
        assertEquals(8_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 0))
        assertEquals(16_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 1))
        assertEquals(120_000L, PowerAdaptivePolicy.wanGuardWaitMs(true, false, false, false, 99))
    }

    @Test
    fun deepStandbyThresholdIsThirtyMinutes() {
        assertFalse(PowerAdaptivePolicy.isDeepStandby(29L * 60_000L))
        assertTrue(PowerAdaptivePolicy.isDeepStandby(30L * 60_000L))
    }

    @Test
    fun wifiLockHoldsDuringScreenOnMediaOrFileTransfer() {
        assertFalse(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = false, mediaCastActive = false, transferActive = false))
        assertTrue(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = false, mediaCastActive = true, transferActive = false))
        assertTrue(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = false, mediaCastActive = false, transferActive = true))
        assertTrue(PowerAdaptivePolicy.shouldHoldWifiLock(screenInteractive = true, mediaCastActive = false, transferActive = false))

        assertTrue(PowerAdaptivePolicy.bleAdvertiseLowPower(screenInteractive = false))
        assertFalse(PowerAdaptivePolicy.bleAdvertiseLowPower(screenInteractive = true))

        assertEquals(20_000L, PowerAdaptivePolicy.mobileHeartbeatIntervalMs(true))
        assertEquals(45_000L, PowerAdaptivePolicy.mobileHeartbeatIntervalMs(false))
    }
}
