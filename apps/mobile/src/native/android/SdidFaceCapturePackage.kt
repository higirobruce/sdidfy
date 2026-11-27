package com.sdid.authenticator.facecapture

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager

/**
 * Registers `SdidFaceCapture` with the bridge. See ../android/README.md for
 * how this gets added to `MainApplication`'s package list, and for the
 * `AndroidManifest.xml`/Gradle additions `SdidFaceCaptureActivity` needs.
 */
class SdidFaceCapturePackage : ReactPackage {
  override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
    listOf(SdidFaceCaptureModule(reactContext))

  override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> =
    emptyList()
}
