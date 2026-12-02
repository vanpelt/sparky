import AVFoundation

/// The Pocket as a USB webcam. In the camera's "Webcam" USB mode macOS sees a
/// standard UVC camera with far more resolution than the Wi-Fi live view
/// (up to 3840×2160), while the Wi-Fi link stays up for pan, tilt and settings.
/// So USB carries the picture and Wi-Fi carries the controls.
final class USBCamera: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    /// Each frame, on the capture queue.
    var onFrame: ((CVPixelBuffer, CMTime) -> Void)?

    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "nod.usb", qos: .userInteractive)
    private var device: AVCaptureDevice?

    /// The plugged-in Pocket, if it is presenting itself as a webcam.
    static func find() -> AVCaptureDevice? {
        AVCaptureDevice.DiscoverySession(deviceTypes: [.external], mediaType: .video, position: .unspecified).devices.first {
            let name = $0.localizedName.lowercased()
            return $0.manufacturer == "DJI" || name.contains("osmo") || name.contains("pocket")
        }
    }

    static func allowed() async -> Bool {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: true
        case .notDetermined: await AVCaptureDevice.requestAccess(for: .video)
        default: false
        }
    }

    /// Starts capturing at the largest landscape format the camera offers at up to
    /// `maxHeight` lines. Returns a short description, e.g. "4K 30".
    func start(_ device: AVCaptureDevice, maxHeight: Int32 = 2160) throws -> String {
        let landscape = device.formats.filter {
            let d = CMVideoFormatDescriptionGetDimensions($0.formatDescription)
            return d.width > d.height && d.height <= maxHeight
        }
        // Biggest picture; among equals, the biplanar 4:2:0 the rest of the pipeline uses.
        guard let format = landscape.max(by: { a, b in
            let da = CMVideoFormatDescriptionGetDimensions(a.formatDescription)
            let db = CMVideoFormatDescriptionGetDimensions(b.formatDescription)
            if da.width != db.width { return da.width < db.width }
            return CMFormatDescriptionGetMediaSubType(a.formatDescription) != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        }) else { throw NSError(domain: "Nod", code: 1, userInfo: [NSLocalizedDescriptionKey: "The camera offers no usable video format over USB."]) }
        let fastest = format.videoSupportedFrameRateRanges.max { $0.maxFrameRate < $1.maxFrameRate }

        let input = try AVCaptureDeviceInput(device: device)
        let output = AVCaptureVideoDataOutput()
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)

        session.beginConfiguration()
        session.inputs.forEach(session.removeInput)
        session.outputs.forEach(session.removeOutput)
        guard session.canAddInput(input), session.canAddOutput(output) else {
            session.commitConfiguration()
            throw NSError(domain: "Nod", code: 2, userInfo: [NSLocalizedDescriptionKey: "Couldn't open the camera over USB."])
        }
        session.addInput(input)
        session.addOutput(output)
        session.commitConfiguration()

        // On macOS the chosen format only sticks if the device stays locked across startRunning.
        try device.lockForConfiguration()
        device.activeFormat = format
        if let fastest {
            device.activeVideoMinFrameDuration = fastest.minFrameDuration
            device.activeVideoMaxFrameDuration = fastest.minFrameDuration
        }
        self.device = device
        queue.async { [session] in
            session.startRunning()
            device.unlockForConfiguration()
        }

        let size = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
        let name = size.height >= 2160 ? "4K" : "\(size.height)p"
        return fastest.map { "\(name) \(Int($0.maxFrameRate.rounded()))" } ?? name
    }

    func stop() {
        device = nil
        queue.async { [session] in
            if session.isRunning { session.stopRunning() }
        }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard let image = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        // Host-clock time, the same timeline Wi-Fi frames are stamped on.
        onFrame?(image, CMClockGetTime(CMClockGetHostTimeClock()))
    }
}
