import Foundation
let url = URL(fileURLWithPath: CommandLine.arguments[1])
let keys: Set<URLResourceKey> = [.ubiquitousItemDownloadingStatusKey, .isUbiquitousItemKey, .fileAllocatedSizeKey]
func show(_ tag: String) {
    let v = try? url.resourceValues(forKeys: keys)
    print(tag, "ubiquitous=\(v?.isUbiquitousItem as Any) status=\(v?.ubiquitousItemDownloadingStatus?.rawValue as Any) allocated=\(v?.fileAllocatedSize as Any)")
}
show("before")
do { try FileManager.default.evictUbiquitousItem(at: url); print("evict ok") } catch { print("evict error:", error) }
Thread.sleep(forTimeInterval: 3)
show("after")
