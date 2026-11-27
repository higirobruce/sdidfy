package com.sdid.authenticator.biometrics

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager

/**
 * Registers `SdidBiometrics` with the bridge. See ../android/README.md for
 * how this gets added to `MainApplication`'s package list, and for the
 * `MainActivity.dispatchTouchEvent` wiring `SdidScreenGuard` depends on.
 */
class SdidBiometricsPackage : ReactPackage {
  override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
    listOf(SdidBiometricsModule(reactContext))

  override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> =
    emptyList()
}
