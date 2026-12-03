import Foundation
let url = URL(fileURLWithPath: CommandLine.arguments[1])
let size = (try! FileManager.default.attributesOfItem(atPath: url.path)[.size] as! NSNumber).int64Value
func allocated() -> Int64 { var st = stat(); stat(url.path, &st); return Int64(st.st_blocks) * 512 }
try! FileManager.default.evictUbiquitousItem(at: url); Thread.sleep(forTimeInterval: 2)
print("after evict:", allocated())
let t0 = Date()
try! FileManager.default.startDownloadingUbiquitousItem(at: url)
while true {
    Thread.sleep(forTimeInterval: 2)
    let a = allocated(), dt = Date().timeIntervalSince(t0)
    let st = (try? url.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey]))?.ubiquitousItemDownloadingStatus?.rawValue ?? "?"
    print(String(format: "%5.0fs %6.0f MB  %5.0f Mbit/s  %@", dt, Double(a)/1e6, Double(a)*8/dt/1e6, st))
    if a >= size || st.hasSuffix("Current") || dt > 240 { break }
}
