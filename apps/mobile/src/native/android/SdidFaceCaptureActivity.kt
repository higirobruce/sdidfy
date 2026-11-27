package com.sdid.authenticator.facecapture

// Package name is a placeholder — see ../android/README.md.

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.nio.ByteBuffer

/**
 * The native, full-screen capture UI (CONTRACT.md §4) — not a React Native
 * screen or a `Fragment` hosted inside one, because the whole point is that
 * the JS side never sees a camera frame — this class, `SdidCaptureHolder`,
 * and `SdidFaceCaptureModule` are the only three places a face-capture byte
 * can exist on Android.
 *
 * `ComponentActivity`, not plain `Activity`: CameraX's `bindToLifecycle`
 * requires a `LifecycleOwner`, which only `ComponentActivity` and its
 * subclasses implement — found while wiring this into a real Gradle project,
 * not by inspection; a plain `Activity` fails to compile against it.
 *
 * **Liveness trigger is a placeholder.** Real active liveness (CONTRACT.md
 * §4, T8) should have the PAD SDK itself decide the capture moment — e.g. its
 * own blink-detected callback — once one is chosen (still OPEN). Until then
 * this shows a manual capture button so the camera-session and
 * memory-discipline halves of this module are exercisable end-to-end; the
 * button is meant to be DELETED, not extended, once a PAD SDK is wired in.
 */
class SdidFaceCaptureActivity : ComponentActivity() {

  private var cameraProvider: ProcessCameraProvider? = null
  private var imageCapture: ImageCapture? = null
  // Held as a field so onRequestPermissionsResult can call startCamera(previewView)
  // without navigating the view hierarchy — that cast crashes (T9637).
  private lateinit var previewView: PreviewView

  companion object {
    const val EXTRA_INSTRUCTION = "instruction"
    const val EXTRA_CANCEL_LABEL = "cancelLabel"
    const val RESULT_ERROR_CODE = "errorCode"
    const val RESULT_ERROR_DETAIL = "errorDetail"
    private const val CAMERA_PERMISSION_REQUEST = 9001
    private const val TAG = "SdidFaceCapture"
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)

    val instruction = intent.getStringExtra(EXTRA_INSTRUCTION).orEmpty()
    val cancelLabel = intent.getStringExtra(EXTRA_CANCEL_LABEL).orEmpty()

    previewView = PreviewView(this)
    val instructionText = TextView(this).apply {
      text = instruction // already localised (05 §7); rendered verbatim
      gravity = Gravity.CENTER
      setPadding(32, 32, 32, 32)
    }
    val captureButton = Button(this).apply {
      // TEMPORARY manual trigger — see the class doc comment.
      text = "Capture" // developer-only placeholder UI, not citizen-facing copy
      setOnClickListener { takePicture() }
    }
    val cancelButton = Button(this).apply {
      text = cancelLabel
      setOnClickListener { finishCancelled() }
    }

    val root = FrameLayout(this).apply {
      addView(previewView, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
      addView(
        instructionText,
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP),
      )
      addView(
        captureButton,
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL),
      )
      addView(
        cancelButton,
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP or Gravity.END),
      )
    }
    setContentView(root)

    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
      startCamera(previewView)
    } else {
      ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.CAMERA), CAMERA_PERMISSION_REQUEST)
    }
  }

  override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
    super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    if (requestCode != CAMERA_PERMISSION_REQUEST) return
    if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
      startCamera(previewView)
    } else {
      finishWithError("E_CAPTURE_UNAVAILABLE", "camera permission refused")
    }
  }

  private fun startCamera(previewView: PreviewView) {
    val providerFuture = ProcessCameraProvider.getInstance(this)
    providerFuture.addListener({
      val provider = providerFuture.get()
      cameraProvider = provider

      val preview = Preview.Builder().build().also {
        it.setSurfaceProvider(previewView.surfaceProvider)
      }
      val capture = ImageCapture.Builder()
        // No CAPTURE_MODE_MINIMIZE_LATENCY vs MAXIMIZE_QUALITY preference is
        // asserted here — CONTRACT.md doesn't require a specific quality
        // trade-off, and the PAD SDK's own requirements (once chosen) may.
        .build()
      imageCapture = capture

      try {
        provider.unbindAll()
        provider.bindToLifecycle(this, CameraSelector.DEFAULT_FRONT_CAMERA, preview, capture)
      } catch (e: Exception) {
        Log.e(TAG, "bindToLifecycle failed: ${e.javaClass.simpleName}")
        finishWithError("E_CAPTURE_UNAVAILABLE", "camera bind failed: ${e.javaClass.simpleName}")
      }
    }, ContextCompat.getMainExecutor(this))
  }

  private fun takePicture() {
    val capture = imageCapture ?: return
    capture.takePicture(
      ContextCompat.getMainExecutor(this),
      object : ImageCapture.OnImageCapturedCallback() {
        // In-memory callback (`OnImageCapturedCallback`, not
        // `OnImageSavedCallback`) — CONTRACT.md §4 forbids a file or cache
        // path, so `OutputFileOptions` is never used here.
        override fun onCaptureSuccess(image: ImageProxy) {
          try {
            val bytes = jpegBytesOf(image)
            onFrameCaptured(bytes)
          } finally {
            // Releases the camera's frame immediately — "no frame is
            // retained after the session ends" (CONTRACT.md §4) applies to
            // every frame, not only the last one.
            image.close()
          }
        }

        override fun onError(exception: ImageCaptureException) {
          finishWithError("E_CAPTURE_UNAVAILABLE", "takePicture failed: ${exception.message}")
        }
      },
    )
  }

  /** JPEG output from `ImageCapture` is single-plane; copies it into one owned array. */
  private fun jpegBytesOf(image: ImageProxy): ByteArray {
    val buffer: ByteBuffer = image.planes[0].buffer
    val bytes = ByteArray(buffer.remaining())
    buffer.get(bytes)
    return bytes
  }

  private fun onFrameCaptured(jpegBytes: ByteArray) {
    // The mock path only ever activates via a build-time Gradle flag that
    // defaults off (see ../android/README.md) — never a runtime/JS toggle.
    val verifier: PadVerifier = if (PadVerifierConfig.enableMockLiveness) MockPadVerifier else NotConfiguredPadVerifier
    try {
      val verdict = verifier.verify(jpegBytes)
      SdidCaptureHolder.pending = SdidCaptureHolder.Pending(jpegBytes, verdict)
      setResult(RESULT_OK)
      finish()
    } catch (e: PadNotConfiguredException) {
      // The frame is never stashed on this path — nothing to zero, since
      // nothing outlives this method.
      finishWithError("E_CAPTURE_LIVENESS_FAILED", e.message ?: "PAD not configured")
    }
  }

  private fun finishCancelled() {
    setResult(RESULT_CANCELED)
    finish()
  }

  private fun finishWithError(code: String, detail: String) {
    setResult(
      RESULT_FIRST_USER,
      android.content.Intent().apply {
        putExtra(RESULT_ERROR_CODE, code)
        putExtra(RESULT_ERROR_DETAIL, detail)
      },
    )
    finish()
  }

  override fun onDestroy() {
    // Unbinding here (in addition to whatever `bindToLifecycle` does
    // automatically) makes the teardown explicit rather than implied —
    // CONTRACT.md §4's "frees the camera session" applies whether the
    // Activity ends via capture, cancel, or the citizen backing out with the
    // system back button, which none of the explicit finish*() paths above
    // catch on their own.
    cameraProvider?.unbindAll()
    super.onDestroy()
  }
}
