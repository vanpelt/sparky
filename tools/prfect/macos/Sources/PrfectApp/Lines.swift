import Foundation

/// The lines a child process writes, as they come.
///
/// Not `FileHandle.bytes.lines`: Foundation serves every AsyncBytes in the
/// process from one serial queue, with a blocking read(). One quiet stream
/// (prfect rex approve, which prints nothing once its forward is up) then
/// holds that queue, and every other stream (prfectd's snapshots) stops
/// being read. readabilityHandler reads each handle on its own dispatch
/// source, only when there's something to read.
func lines(of handle: FileHandle) -> AsyncStream<String> {
    AsyncStream { cont in
        var pending = Data()
        handle.readabilityHandler = { h in
            let chunk = h.availableData
            if chunk.isEmpty { // EOF
                h.readabilityHandler = nil
                if !pending.isEmpty { cont.yield(String(decoding: pending, as: UTF8.self)) }
                cont.finish()
                return
            }
            pending.append(chunk)
            while let nl = pending.firstIndex(of: 0x0A) {
                let line = pending[pending.startIndex..<nl]
                pending.removeSubrange(pending.startIndex...nl)
                cont.yield(String(decoding: line, as: UTF8.self))
            }
        }
        cont.onTermination = { _ in handle.readabilityHandler = nil }
    }
}
