import AVFoundation
import AppKit
import NodKit

/// Where the shutter and record buttons put their results.
enum CaptureTarget: String, CaseIterable, Identifiable {
    case mac, camera, both
    var id: String { rawValue }

    var title: String {
        switch self {
        case .mac: "Save to This Mac"
        case .camera: "Save on the Camera"
        case .both: "Both"
        }
    }

    var detail: String {
        switch self {
        case .mac: "The live view, as you see it"
        case .camera: "Full quality, on the camera's card"
        case .both: "A preview copy here, the original on the card"
        }
    }

    var symbol: String {
        switch self {
        case .mac: "laptopcomputer"
        case .camera: "sdcard"
        case .both: "square.on.square"
        }
    }

    var usesMac: Bool { self != .camera }
    var usesCamera: Bool { self != .mac }
}

/// One thing the user shot this session, for the shelf of recent captures.
struct Capture: Identifiable {
    enum Kind { case photo, clip }
    enum Place { case mac, camera }

    let id = UUID()
    let kind: Kind
    let place: Place
    var url: URL?            // nil for anything that lives on the camera's card
    var thumbnail: CGImage?
    var duration: TimeInterval?
    /// True for the camera's own full-quality file, copied over.
    var isOriginal = false

    var label: String {
        let what = kind == .photo ? "Photo" : "Clip"
        let length = duration.map { String(format: " · %d:%02d", Int($0) / 60, Int($0) % 60) } ?? ""
        if isOriginal { return "The camera's original\(length), copied to this Mac" }
        return "\(what)\(length) \(place == .mac ? "on this Mac" : "on the camera")"
    }
}

/// Records the live view to a movie file. Frames are re-encoded rather than
/// copied: the camera sends keyframes rarely, and a file has to start on one.
final class MovieRecorder: @unchecked Sendable {
    let url: URL
    let began = Date()

    private let writer: AVAssetWriter
    private let input: AVAssetWriterInput
    private let adaptor: AVAssetWriterInputPixelBufferAdaptor
    private let queue = DispatchQueue(label: "nod.recorder")
    private var started = false
    private var finished = false

    init(url: URL, size: CGSize) throws {
        self.url = url
        writer = try AVAssetWriter(outputURL: url, fileType: .mov)
        input = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.hevc,
            AVVideoWidthKey: Int(size.width),
            AVVideoHeightKey: Int(size.height),
            // Generous, so the second encode costs nothing visible: 12 Mb/s at 720p, ~45 at 4K.
            AVVideoCompressionPropertiesKey: [AVVideoAverageBitRateKey: max(12_000_000, Int(size.width * size.height * 5.5))],
        ])
        input.expectsMediaDataInRealTime = true
        adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: input, sourcePixelBufferAttributes: nil)
        writer.add(input)
    }

    func append(_ frame: CVPixelBuffer, at time: CMTime) {
        queue.async { [self] in
            guard !finished else { return }
            if !started {
                started = true
                guard writer.startWriting() else { return }
                writer.startSession(atSourceTime: time)
            }
            guard writer.status == .writing, input.isReadyForMoreMediaData else { return }
            adaptor.append(frame, withPresentationTime: time)
        }
    }

    /// Closes the file; `completion` (on the main queue) says whether a playable movie was written.
    func finish(completion: @escaping (Bool) -> Void) {
        queue.async { [self] in
            finished = true
            guard started, writer.status == .writing else {
                DispatchQueue.main.async { completion(false) }
                return
            }
            input.markAsFinished()
            writer.finishWriting { [writer] in
                DispatchQueue.main.async { completion(writer.status == .completed) }
            }
        }
    }
}

/// Appends what the camera reports — replies to commands, and which bytes of its
/// state pushes change — to ~/Library/Logs/Nod/camera.log. Changing a setting on
/// the camera and reading the log is how its protocol gets decoded.
final class CameraLog {
    static let url = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Logs/Nod/camera.log")

    private var last: [UInt16: [UInt8]] = [:]
    private let queue = DispatchQueue(label: "nod.cameralog", qos: .utility)

    /// State pushes worth diffing: camera state, shot params, storage, and two unknowns.
    private static let watched: Set<UInt16> = [0x0280, 0x0281, 0x02DC, 0x0099, 0x00A6]

    func note(_ line: String) {
        queue.async {
            let url = Self.url
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
            guard let handle = try? FileHandle(forWritingTo: url) else { return }
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            let stamp = Date().formatted(.iso8601.time(includingFractionalSeconds: true))
            try? handle.write(contentsOf: Data("\(stamp)  \(line)\n".utf8))
        }
    }

    func observe(_ p: DUML.Packet) {
        let key = UInt16(p.cmdSet) << 8 | UInt16(p.cmdID)
        let name = String(format: "%02x/%02x", p.cmdSet, p.cmdID)
        if p.cmdType & 0x4 != 0 {
            // Replies to the keep-alives arrive constantly; only the interesting ones are kept.
            guard ![0x028E, 0x02A0, 0x0261, 0x004F].contains(key) else { return }
            note("reply \(name)  \(Self.hex(p.payload))")
            return
        }
        if key == 0x0027 {   // file-list data, sent in answer to a list request
            note("list \(name)  \(Self.hex(p.payload))")
            return
        }
        guard Self.watched.contains(key) else { return }
        guard let old = last[key] else {
            last[key] = p.payload
            note("first \(name)  \(Self.hex(p.payload))")
            return
        }
        guard old != p.payload else { return }
        last[key] = p.payload
        guard old.count == p.payload.count else {
            note("resized \(name)  \(Self.hex(p.payload))")
            return
        }
        let changes = zip(old, p.payload).enumerated().filter { $0.element.0 != $0.element.1 }
            .map { String(format: "[%02x] %02x→%02x", $0.offset, $0.element.0, $0.element.1) }
        note("changed \(name)  \(changes.joined(separator: "  "))")
    }

    func reset() { last = [:] }

    private static func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined(separator: " ") }
}
