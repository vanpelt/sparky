import Foundation
import UIKit

/// The a7 V's live view, apart from `SonyWiFi` so only the picture redraws eight times a second,
/// not every view that watches the camera's settings.
final class LiveFeed: ObservableObject {
    @Published private(set) var frame: UIImage?
    /// When the last frame arrived: a picture that stops moving says so (`stalled`).
    @Published private(set) var arrived = Date.distantPast

    /// The last frame as the camera sent it, for `rig-command.sh snap`.
    private(set) var jpeg: Data?
    private let lock = NSLock()
    private var waiting = false

    /// Main queue.
    func show(_ image: UIImage, jpeg: Data) {
        frame = image
        self.jpeg = jpeg
        arrived = Date()
        freeSlot()
    }

    /// Main queue.
    func clear() {
        frame = nil
        jpeg = nil
        freeSlot()
    }

    /// The camera thread asks before fetching a frame; false while the last is still on its way
    /// to the screen.
    func takeSlot() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if waiting { return false }
        waiting = true
        return true
    }

    func freeSlot() {
        lock.lock()
        waiting = false
        lock.unlock()
    }

    #if DEBUG
    /// For screenshots: a still picture in the frame.
    func demo(_ image: UIImage) {
        frame = image
        arrived = .distantFuture
    }
    #endif
}
