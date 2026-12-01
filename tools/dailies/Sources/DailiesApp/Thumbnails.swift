import AppKit
import DailiesKit
import SwiftUI

/// Graded frames from the proxies, decoded a few at a time and kept in memory.
actor Thumbnails {
    static let shared = Thumbnails()

    private var cache: [String: CGImage] = [:]
    private var order: [String] = []
    private var running = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private let limit = 4

    func image(_ clip: Clip, at t: Double, width: Int = 320) async -> CGImage? {
        guard Shoot.hasProxy(clip) else { return nil }
        let key = "\(clip.id)@\(Int(t * 10))@\(width)"
        if let img = cache[key] { return img }
        if running >= limit { await withCheckedContinuation { waiting.append($0) } }
        running += 1
        defer {
            running -= 1
            if !waiting.isEmpty { waiting.removeFirst().resume() }
        }
        if Task.isCancelled { return nil }
        if let img = cache[key] { return img }
        let img = try? await FrameGrab.graded(URL(fileURLWithPath: Shoot.proxyPath(clip)), at: t, log: clip.log,
                                              rotation: clip.rotation, width: width)
        if let img {
            cache[key] = img
            order.append(key)
            if order.count > 1500 { cache[order.removeFirst()] = nil }
        }
        return img
    }
}

/// One graded frame, filling its frame.
struct Thumb: View {
    var clip: Clip
    var time: Double
    var width = 320
    @State private var image: CGImage?

    var body: some View {
        ZStack {
            Rectangle().fill(Color.black.opacity(0.35))
            if let image {
                Image(decorative: image, scale: 1).resizable().scaledToFill()
            }
        }
        .clipped()
        .task(id: "\(clip.id)@\(Int(time * 10))") {
            image = await Thumbnails.shared.image(clip, at: time, width: width)
        }
    }
}
