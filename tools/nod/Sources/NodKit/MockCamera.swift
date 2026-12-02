import CoreGraphics
import CoreMedia
import CoreText
import CoreVideo
import Foundation
import VideoToolbox

/// A pretend Pocket on localhost. It speaks the same UDP framing and DUML as
/// the real camera and streams an H.264 view of a synthetic desert at dusk
/// that pans and tilts with gimbal commands — so the whole app can be
/// exercised, end to end, without hardware.
public final class MockCamera {
    public let port: UInt16

    private let queue = DispatchQueue(label: "nod.mock", qos: .userInitiated)
    private let socket: UDPSocket
    private var client: sockaddr_in?
    private var timers: [DispatchSourceTimer] = []
    private let session: UInt16 = 0xD11A
    private var videoSeq: UInt16 = 0
    private var telemetrySeq: UInt16 = 0
    private var lastHeard = Date.distantPast

    // Simulated state
    private var yaw = -24.0
    private var pitch = 6.0
    private var yawSpeed = 0.0
    private var pitchSpeed = 0.0
    private var lastGimbalCommand = Date.distantPast
    private var recording = false
    private var videoFormat: UInt8 = 16  // 4K
    private var videoFps: UInt8 = 1      // 24 fps
    private var colorProfile: UInt8 = 0x17  // D-Log
    private var battery = 87.0
    private var flash = 0.0          // shutter blink after a photo
    private let started = Date()

    private let width = 1280
    private let height = 720
    private let fps = 30
    private var encoder: VTCompressionSession?
    private var frameIndex: Int64 = 0

    public init(port: UInt16 = 0) throws {
        socket = try UDPSocket()
        try socket.bind(host: "127.0.0.1", port: port)
        self.port = socket.localPort
    }

    public func start() {
        socket.startReceiving { [weak self] bytes, from in
            self?.queue.async { self?.receive(bytes, from: from) }
        }
        queue.async { [self] in
            setUpEncoder()
            every(1.0 / Double(fps)) { [weak self] in self?.frameTick() }
            every(0.1) { [weak self] in self?.sendAttitude() }
            every(0.25) { [weak self] in self?.sendStatus() }
        }
    }

    public func stop() {
        queue.async { [self] in
            timers.forEach { $0.cancel() }
            timers = []
            if let encoder { VTCompressionSessionInvalidate(encoder) }
            encoder = nil
            socket.close()
        }
    }

    private func every(_ interval: TimeInterval, _ work: @escaping () -> Void) {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(2))
        t.setEventHandler(handler: work)
        t.resume()
        timers.append(t)
    }

    // MARK: Protocol

    private func receive(_ b: [UInt8], from: sockaddr_in) {
        guard b.count >= 8 else { return }
        lastHeard = Date()
        switch b[6] {
        case DJIFrame.handshake:
            client = from
            videoSeq = b.count >= 10 ? b.u16(8) : 0
            telemetrySeq = videoSeq
            socket.send(DJIFrame.build(type: DJIFrame.handshake, session: session, seq: 0, body: []), to: from)
        case DJIFrame.command:
            for p in DUML.parse(b[8...]) { handle(p) }
        default:
            break
        }
    }

    private func handle(_ p: DUML.Packet) {
        switch (p.cmdSet, p.cmdID) {
        case (DUML.CmdSet.gimbal, 0x01) where p.payload.count >= 6:
            pitchSpeed = (Double(p.payload.u16(0)) - 1024) / 1024
            yawSpeed = (Double(p.payload.u16(4)) - 1024) / 1024
            lastGimbalCommand = Date()
        case (DUML.CmdSet.camera, 0x01):
            flash = 1
            acknowledge(p)
        case (DUML.CmdSet.camera, 0x30) where p.payload.count >= 8:
            acknowledge(p)
        case (DUML.CmdSet.camera, 0x42) where !p.payload.isEmpty:
            colorProfile = p.payload[0]
            acknowledge(p)
        case (DUML.CmdSet.camera, 0x18) where p.payload.count >= 2:
            videoFormat = p.payload[0]
            videoFps = p.payload[1]
            acknowledge(p)
        case (DUML.CmdSet.camera, 0x02) where !p.payload.isEmpty:
            recording = p.payload[0] != 0
            acknowledge(p)
        default: break
        }
    }

    /// Replies "done, no error", echoing the request's sequence number as a real camera does.
    private func acknowledge(_ p: DUML.Packet) {
        sendTelemetry(DUML.Packet(senderType: p.receiverType, receiverType: p.senderType, seq: p.seq,
                                  cmdType: 0x6, cmdSet: p.cmdSet, cmdID: p.cmdID, payload: [0x00]))
    }

    private var listening: Bool { client != nil && Date().timeIntervalSince(lastHeard) < 3 }

    private func sendTelemetry(_ packet: DUML.Packet) {
        guard let client, listening else { return }
        telemetrySeq &+= 1
        // Real telemetry frames lead with window bookkeeping; the client scans past it.
        let body = [UInt8](repeating: 0, count: 24) + DUML.build(packet)
        socket.send(DJIFrame.build(type: DJIFrame.telemetry, session: session, seq: telemetrySeq, body: body), to: client)
    }

    private func sendAttitude() {
        var d = [UInt8](repeating: 0, count: 49)
        func put(_ v: Double, _ at: Int) {
            let raw = UInt16(bitPattern: Int16(max(-32000, min(32000, (v * 10).rounded()))))
            d[at] = UInt8(raw & 0xFF); d[at + 1] = UInt8(raw >> 8)
        }
        put(pitch, 0); put(0, 2); put(yaw, 4)
        sendTelemetry(DUML.Packet(senderType: DUML.Device.gimbal, receiverType: DUML.Device.app,
                                  cmdType: DUML.CmdType.push, cmdSet: DUML.CmdSet.gimbal, cmdID: 0x05, payload: d))
    }

    private func sendStatus() {
        var state = [UInt8](repeating: 0, count: 60)
        state[0] = recording ? 0x41 : 0x01  // connected; record state in bits 6-7
        state[1] = 0x02                      // card inserted
        state[4] = 1                         // video mode
        state[0x09] = 0x24; state[0x0A] = 0xA3; state[0x0B] = 0x01   // ~107 GB free
        state[0x11] = 0x84; state[0x12] = 0x44                       // ~4.9 h left
        sendTelemetry(DUML.Packet(senderType: DUML.Device.camera, receiverType: DUML.Device.app,
                                  cmdType: DUML.CmdType.push, cmdSet: DUML.CmdSet.camera, cmdID: 0x80, payload: state))

        var shot = [UInt8](repeating: 0, count: 104)
        shot[0x0D] = videoFormat
        shot[0x0E] = videoFps
        shot[0x1F] = colorProfile
        sendTelemetry(DUML.Packet(senderType: DUML.Device.camera, receiverType: DUML.Device.app,
                                  cmdType: DUML.CmdType.push, cmdSet: DUML.CmdSet.camera, cmdID: 0x81, payload: shot))

        battery = max(5, battery - 0.25 / 240)  // a percent every four minutes
        var cell = [UInt8](repeating: 0, count: 34)
        cell[20] = UInt8(battery.rounded())
        sendTelemetry(DUML.Packet(senderType: DUML.Device.esc, receiverType: DUML.Device.app,
                                  cmdType: DUML.CmdType.push, cmdSet: DUML.CmdSet.esc, cmdID: 0x02, payload: cell))
    }

    // MARK: Video

    private func setUpEncoder() {
        var made: VTCompressionSession?
        VTCompressionSessionCreate(
            allocator: kCFAllocatorDefault, width: Int32(width), height: Int32(height),
            codecType: kCMVideoCodecType_H264, encoderSpecification: nil, imageBufferAttributes: nil,
            compressedDataAllocator: nil, outputCallback: nil, refcon: nil, compressionSessionOut: &made)
        guard let made else { return }
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_ProfileLevel, value: kVTProfileLevel_H264_Main_AutoLevel)
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: fps))
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: 6_000_000))
        VTSessionSetProperty(made, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: fps))
        VTCompressionSessionPrepareToEncodeFrames(made)
        encoder = made
    }

    private func frameTick() {
        let dt = 1.0 / Double(fps)
        if Date().timeIntervalSince(lastGimbalCommand) > 0.25 { yawSpeed = 0; pitchSpeed = 0 }
        yaw += yawSpeed * 110 * dt
        if yaw > 180 { yaw -= 360 } else if yaw < -180 { yaw += 360 }
        pitch = max(-55, min(65, pitch + pitchSpeed * 80 * dt))
        flash = max(0, flash - dt * 4)

        guard listening, let encoder else { return }
        var pixelBuffer: CVPixelBuffer?
        let attrs: [CFString: Any] = [kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary]
        CVPixelBufferCreate(kCFAllocatorDefault, width, height, kCVPixelFormatType_32BGRA, attrs as CFDictionary, &pixelBuffer)
        guard let pixelBuffer else { return }

        CVPixelBufferLockBaseAddress(pixelBuffer, [])
        if let ctx = CGContext(
            data: CVPixelBufferGetBaseAddress(pixelBuffer), width: width, height: height,
            bitsPerComponent: 8, bytesPerRow: CVPixelBufferGetBytesPerRow(pixelBuffer),
            space: CGColorSpace(name: CGColorSpace.sRGB)!,
            bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue) {
            MockScene.draw(in: ctx, width: CGFloat(width), height: CGFloat(height),
                           yaw: yaw, pitch: pitch, time: Date().timeIntervalSince(started),
                           recording: recording, flash: flash)
        }
        CVPixelBufferUnlockBaseAddress(pixelBuffer, [])

        let pts = CMTime(value: frameIndex, timescale: CMTimeScale(fps))
        frameIndex += 1
        VTCompressionSessionEncodeFrame(
            encoder, imageBuffer: pixelBuffer, presentationTimeStamp: pts,
            duration: CMTime(value: 1, timescale: CMTimeScale(fps)), frameProperties: nil, infoFlagsOut: nil
        ) { [weak self] status, _, sample in
            guard status == noErr, let sample, let self else { return }
            let annexB = Self.annexB(from: sample)
            self.queue.async { self.sendVideo(annexB) }
        }
    }

    private func sendVideo(_ bytes: [UInt8]) {
        guard let client, listening else { return }
        var offset = 0
        while offset < bytes.count {
            let end = min(bytes.count, offset + 1380)
            videoSeq &+= 1
            let body = [UInt8](repeating: 0, count: 12) + bytes[offset..<end]
            socket.send(DJIFrame.build(type: DJIFrame.video, session: session, seq: videoSeq, body: body), to: client)
            offset = end
        }
    }

    /// AVCC sample → Annex B, with parameter sets ahead of every keyframe.
    private static func annexB(from sample: CMSampleBuffer) -> [UInt8] {
        guard let block = CMSampleBufferGetDataBuffer(sample) else { return [] }
        let length = CMBlockBufferGetDataLength(block)
        var avcc = [UInt8](repeating: 0, count: length)
        CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: length, destination: &avcc)

        let startCode: [UInt8] = [0, 0, 0, 1]
        var nals: [UInt8] = []
        var isKey = false
        var i = 0
        while i + 4 <= length {
            let n = Int(avcc[i]) << 24 | Int(avcc[i + 1]) << 16 | Int(avcc[i + 2]) << 8 | Int(avcc[i + 3])
            guard n > 0, i + 4 + n <= length else { break }
            if avcc[i + 4] & 0x1F == 5 { isKey = true }
            nals += startCode + avcc[(i + 4)..<(i + 4 + n)]
            i += 4 + n
        }

        var out: [UInt8] = []
        if isKey, let format = CMSampleBufferGetFormatDescription(sample) {
            for index in 0..<2 {
                var pointer: UnsafePointer<UInt8>?
                var size = 0
                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    format, parameterSetIndex: index, parameterSetPointerOut: &pointer,
                    parameterSetSizeOut: &size, parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr,
                    let pointer {
                    out += startCode + UnsafeBufferPointer(start: pointer, count: size)
                }
            }
        }
        return out + nals
    }
}

// MARK: - The view from the mock camera

enum MockScene {
    private static let stars: [(yaw: Double, pitch: Double, size: Double, phase: Double)] = {
        var rng = SystemRandomNumberGenerator()
        return (0..<420).map { _ in
            (Double.random(in: -180...180, using: &rng), Double.random(in: 8...88, using: &rng),
             Double.random(in: 0.6...2.2, using: &rng), Double.random(in: 0...6.28, using: &rng))
        }
    }()

    private static func rgb(_ r: Double, _ g: Double, _ b: Double, _ a: Double = 1) -> CGColor {
        CGColor(srgbRed: r, green: g, blue: b, alpha: a)
    }

    /// Ridge height in degrees above the horizon; periodic over 360°.
    private static func ridge(_ angle: Double, layer: Int) -> Double {
        let t = angle * .pi / 180
        let l = Double(layer)
        return (7.5 - l * 2.2)
            + 2.4 * sin(3 * t + l * 1.7)
            + 1.5 * sin(7 * t + l * 4.1)
            + 0.8 * sin(17 * t + l * 2.3)
            + 0.35 * sin(41 * t + l)
    }

    static func draw(in ctx: CGContext, width w: CGFloat, height h: CGFloat,
                     yaw: Double, pitch: Double, time: Double, recording: Bool, flash: Double) {
        let ppd = w / 68  // pixels per degree: a 68° horizontal field of view
        let horizon = h / 2 - CGFloat(pitch) * ppd
        func x(forYaw world: Double) -> CGFloat {
            var d = world - yaw
            while d > 180 { d -= 360 }
            while d < -180 { d += 360 }
            return w / 2 + CGFloat(d) * ppd
        }
        let space = CGColorSpace(name: CGColorSpace.sRGB)!

        // Sky: night overhead, ember at the horizon.
        let sky = CGGradient(colorsSpace: space, colors: [
            rgb(1.00, 0.62, 0.30), rgb(0.93, 0.36, 0.33), rgb(0.47, 0.20, 0.45),
            rgb(0.13, 0.10, 0.30), rgb(0.03, 0.03, 0.10),
        ] as CFArray, locations: [0, 0.08, 0.22, 0.48, 1])!
        ctx.drawLinearGradient(sky, start: CGPoint(x: 0, y: horizon), end: CGPoint(x: 0, y: horizon + 90 * ppd),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])

        // Stars, twinkling.
        for s in stars {
            let sx = x(forYaw: s.yaw), sy = horizon + CGFloat(s.pitch) * ppd
            guard sx > -4, sx < w + 4, sy > -4, sy < h + 4 else { continue }
            let fade = min(1, (s.pitch - 8) / 30) * (0.65 + 0.35 * sin(time * 2.2 + s.phase))
            ctx.setFillColor(rgb(1, 0.96, 0.9, fade))
            ctx.fillEllipse(in: CGRect(x: sx, y: sy, width: s.size, height: s.size))
        }

        // The sun, half set, due north.
        let sun = CGPoint(x: x(forYaw: 0), y: horizon + 1.2 * ppd)
        let glow = CGGradient(colorsSpace: space, colors: [
            rgb(1, 0.85, 0.55, 0.85), rgb(1, 0.55, 0.3, 0.25), rgb(1, 0.4, 0.3, 0),
        ] as CFArray, locations: [0, 0.3, 1])!
        ctx.drawRadialGradient(glow, startCenter: sun, startRadius: 0, endCenter: sun, endRadius: 26 * ppd, options: [])
        ctx.setFillColor(rgb(1, 0.95, 0.8))
        ctx.fillEllipse(in: CGRect(x: sun.x - 2.6 * ppd, y: sun.y - 2.6 * ppd, width: 5.2 * ppd, height: 5.2 * ppd))

        // Three ranges of mesas, far to near.
        let ranges: [CGColor] = [rgb(0.42, 0.20, 0.38), rgb(0.25, 0.12, 0.28), rgb(0.12, 0.06, 0.16)]
        for (layer, color) in ranges.enumerated() {
            let path = CGMutablePath()
            path.move(to: CGPoint(x: -10, y: horizon - 3 * ppd))
            var px: CGFloat = -10
            while px <= w + 10 {
                let angle = yaw + Double((px - w / 2) / ppd)
                // Quantizing the fine detail gives the flat-topped look of a mesa.
                let hgt = max(0.4, (ridge(angle, layer: layer) * 2).rounded(.down) / 2 + 0.3 * sin(angle * 0.9))
                path.addLine(to: CGPoint(x: px, y: horizon + CGFloat(hgt) * ppd))
                px += 6
            }
            path.addLine(to: CGPoint(x: w + 10, y: horizon - 3 * ppd))
            path.closeSubpath()
            ctx.addPath(path)
            ctx.setFillColor(color)
            ctx.fillPath()
        }

        // Desert floor.
        if horizon > 0 {
            let floor = CGGradient(colorsSpace: space, colors: [
                rgb(0.10, 0.05, 0.13), rgb(0.19, 0.09, 0.13), rgb(0.32, 0.16, 0.13),
            ] as CFArray, locations: [0, 0.35, 1])!
            ctx.saveGState()
            ctx.clip(to: CGRect(x: 0, y: 0, width: w, height: horizon + 0.5 * ppd))
            ctx.drawLinearGradient(floor, start: CGPoint(x: 0, y: horizon), end: CGPoint(x: 0, y: horizon - 60 * ppd),
                                   options: [.drawsAfterEndLocation])
            // Tracks converging on the vanishing point give the tilt some parallax.
            ctx.setStrokeColor(rgb(1, 0.7, 0.5, 0.10))
            ctx.setLineWidth(1.5)
            for k in stride(from: -180.0, to: 180.0, by: 12) {
                let vx = x(forYaw: k)
                guard vx > -w, vx < 2 * w else { continue }
                ctx.move(to: CGPoint(x: vx, y: horizon))
                ctx.addLine(to: CGPoint(x: vx + (vx - w / 2) * 3.2, y: horizon - 60 * ppd))
            }
            ctx.strokePath()
            ctx.restoreGState()
        }

        // Compass marks on the horizon make panning legible.
        for (label, bearing) in [("N", 0.0), ("NE", 45), ("E", 90), ("SE", 135), ("S", 180), ("SW", -135), ("W", -90), ("NW", -45)] {
            let cx = x(forYaw: bearing)
            guard cx > -40, cx < w + 40 else { continue }
            text(label, in: ctx, at: CGPoint(x: cx, y: horizon + 13.5 * ppd), size: 17, color: rgb(1, 1, 1, 0.5), centered: true)
            ctx.setFillColor(rgb(1, 1, 1, 0.35))
            ctx.fill(CGRect(x: cx - 0.75, y: horizon + 12.2 * ppd, width: 1.5, height: 14))
        }

        // A hot-air balloon drifting by, so the picture is alive even at rest.
        let balloon = CGPoint(x: x(forYaw: -38 + time * 0.9), y: horizon + (15 + 1.5 * sin(time * 0.35)) * ppd)
        if balloon.x > -60, balloon.x < w + 60 {
            ctx.setFillColor(rgb(0.99, 0.80, 0.45))
            ctx.fillEllipse(in: CGRect(x: balloon.x - 17, y: balloon.y - 14, width: 34, height: 40))
            ctx.setFillColor(rgb(0.93, 0.36, 0.33))
            ctx.fillEllipse(in: CGRect(x: balloon.x - 7, y: balloon.y - 14, width: 14, height: 40))
            ctx.setFillColor(rgb(0.2, 0.1, 0.15))
            ctx.fill(CGRect(x: balloon.x - 4, y: balloon.y - 26, width: 8, height: 6))
        }

        if flash > 0 {
            ctx.setFillColor(rgb(1, 1, 1, flash * 0.85))
            ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
        }
    }

    private static func text(_ string: String, in ctx: CGContext, at point: CGPoint,
                             size: CGFloat, color: CGColor, centered: Bool) {
        let font = CTFontCreateUIFontForLanguage(.system, size, nil) ?? CTFontCreateWithName("Helvetica" as CFString, size, nil)
        let attributed = CFAttributedStringCreate(nil, string as CFString, [
            kCTFontAttributeName: font, kCTForegroundColorAttributeName: color, kCTKernAttributeName: 1.5,
        ] as CFDictionary)!
        let line = CTLineCreateWithAttributedString(attributed)
        let width = CTLineGetTypographicBounds(line, nil, nil, nil)
        ctx.textPosition = CGPoint(x: point.x - (centered ? CGFloat(width) / 2 : 0), y: point.y)
        CTLineDraw(line, ctx)
    }
}
