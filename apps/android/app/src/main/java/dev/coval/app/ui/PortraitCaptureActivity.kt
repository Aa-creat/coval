package dev.coval.app.ui

import com.journeyapps.barcodescanner.CaptureActivity

/**
 * Forces portrait orientation for ZXing QR scanning instead of the library's
 * default `sensorLandscape` manifest declaration.
 */
class PortraitCaptureActivity : CaptureActivity()
