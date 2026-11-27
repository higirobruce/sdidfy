import AVFoundation
import UIKit

/// The native, full-screen capture UI (CONTRACT.md §4) — mirrors Android's
/// `SdidFaceCaptureActivity`. Presented modally by `SdidFaceCapture.swift`;
/// this class never talks to the bridge directly, only through the
/// `onFinished` closure.
///
/// **Liveness trigger is a placeholder** — see the equivalent note in
/// `SdidFaceCaptureActivity`. A manual capture button stands in for whatever
/// signal the eventual PAD SDK provides (e.g. its own blink-detected
/// callback); delete it, don't extend it, once one is wired in.
final class SdidFaceCaptureViewController: UIViewController {

  enum Outcome {
    case captured
    case cancelled
    case failed(code: String, detail: String)
  }

  private let instruction: String
  private let cancelLabel: String
  private let onFinished: (Outcome) -> Void

  private let session = AVCaptureSession()
  private let photoOutput = AVCapturePhotoOutput()
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private let sessionQueue = DispatchQueue(label: "com.sdid.authenticator.facecapture.session")

  init(instruction: String, cancelLabel: String, onFinished: @escaping (Outcome) -> Void) {
    self.instruction = instruction
    self.cancelLabel = cancelLabel
    self.onFinished = onFinished
    super.init(nibName: nil, bundle: nil)
    modalPresentationStyle = .fullScreen
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) { fatalError("not implemented") }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black

    let instructionLabel = UILabel()
    instructionLabel.text = instruction // already localised (05 §7)
    instructionLabel.textColor = .white
    instructionLabel.numberOfLines = 0
    instructionLabel.textAlignment = .center

    let captureButton = UIButton(type: .system)
    captureButton.setTitle("Capture", for: .normal) // placeholder, see class doc
    captureButton.setTitleColor(.white, for: .normal)
    captureButton.addTarget(self, action: #selector(capturePressed), for: .touchUpInside)

    let cancelButton = UIButton(type: .system)
    cancelButton.setTitle(cancelLabel, for: .normal)
    cancelButton.setTitleColor(.white, for: .normal)
    cancelButton.addTarget(self, action: #selector(cancelPressed), for: .touchUpInside)

    for subview in [instructionLabel, captureButton, cancelButton] {
      subview.translatesAutoresizingMaskIntoConstraints = false
      view.addSubview(subview)
    }
    NSLayoutConstraint.activate([
      instructionLabel.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 24),
      instructionLabel.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
      instructionLabel.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),

      cancelButton.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 24),
      cancelButton.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),

      captureButton.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -32),
      captureButton.centerXAnchor.constraint(equalTo: view.centerXAnchor),
    ])

    checkPermissionAndStart()
  }

  private func checkPermissionAndStart() {
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      configureSession()
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        DispatchQueue.main.async {
          if granted {
            self?.configureSession()
          } else {
            self?.finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "camera permission refused"))
          }
        }
      }
    default:
      finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "camera permission previously refused"))
    }
  }

  private func configureSession() {
    sessionQueue.async { [weak self] in
      guard let self = self else { return }
      self.session.beginConfiguration()
      self.session.sessionPreset = .photo

      guard
        let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
        let input = try? AVCaptureDeviceInput(device: device),
        self.session.canAddInput(input)
      else {
        self.session.commitConfiguration()
        DispatchQueue.main.async {
          self.finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "no usable front camera input"))
        }
        return
      }
      self.session.addInput(input)

      guard self.session.canAddOutput(self.photoOutput) else {
        self.session.commitConfiguration()
        DispatchQueue.main.async {
          self.finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "cannot add photo output"))
        }
        return
      }
      self.session.addOutput(self.photoOutput)
      self.session.commitConfiguration()
      self.session.startRunning()

      DispatchQueue.main.async {
        let layer = AVCaptureVideoPreviewLayer(session: self.session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = self.view.bounds
        self.view.layer.insertSublayer(layer, at: 0)
        self.previewLayer = layer
      }
    }
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.bounds
  }

  @objc private func capturePressed() {
    // No in-memory-only requirement is violated by `AVCapturePhotoSettings`
    // itself — despite the "file" vocabulary elsewhere in `AVFoundation`,
    // `photoOutput(_:didFinishProcessingPhoto:)` below hands back an
    // in-memory `AVCapturePhoto`; `fileDataRepresentation()` on it is a
    // format conversion (to JPEG bytes), not a disk write.
    let settings = AVCapturePhotoSettings()
    photoOutput.capturePhoto(with: settings, delegate: self)
  }

  @objc private func cancelPressed() {
    finish(.cancelled)
  }

  private func finish(_ outcome: Outcome) {
    sessionQueue.async { [weak self] in
      self?.session.stopRunning()
    }
    onFinished(outcome)
  }
}

extension SdidFaceCaptureViewController: AVCapturePhotoCaptureDelegate {
  func photoOutput(
    _ output: AVCapturePhotoOutput,
    didFinishProcessingPhoto photo: AVCapturePhoto,
    error: Error?
  ) {
    if let error = error {
      finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "capturePhoto failed: \(error.localizedDescription)"))
      return
    }
    guard let jpegBytes = photo.fileDataRepresentation() else {
      finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "no JPEG representation for captured photo"))
      return
    }
    do {
      let verdict = try NotConfiguredPadVerifier().verify(frameJpeg: jpegBytes)
      SdidCaptureHolder.pending = SdidCaptureHolder.Pending(bytes: jpegBytes, verdict: verdict)
      finish(.captured)
    } catch let padError as PadNotConfiguredError {
      // The frame is never stashed on this path — nothing to zero.
      finish(.failed(code: "E_CAPTURE_LIVENESS_FAILED", detail: padError.message))
    } catch {
      finish(.failed(code: "E_CAPTURE_UNAVAILABLE", detail: "\(error)"))
    }
  }
}
