import Foundation
import zlib

extension Data {
  fileprivate mutating func wide(_ value: UInt64) {
    word(UInt32(truncatingIfNeeded: value))
    word(UInt32(value >> 32))
  }
  fileprivate mutating func fields(_ values: UInt16...) {
    for var v in values { Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) } }
  }
  fileprivate mutating func word(_ value: UInt32) {
    fields(UInt16(truncatingIfNeeded: value), UInt16(value >> 16))
  }
}

// Read only the stored ZIP layout produced by Mugshot. No extraction or
// path interpretation. Copy the existing directory to preserve entry offsets.
private struct StoredDirectory {
  let offset: UInt64
  let count: UInt16
  let bytes: Data
  var entries = [String: (UInt64, Int, UInt32)]()
  init(_ file: FileHandle) throws {
    let bad = CocoaError(.fileReadCorruptFile)
    let size = try file.seekToEnd()
    guard size >= 22 else { throw bad }
    func read(_ start: UInt64, _ length: Int) throws -> Data {
      try file.seek(toOffset: start)
      guard let data = try file.read(upToCount: length), data.count == length else { throw bad }
      return data
    }
    func value<T: FixedWidthInteger>(_ data: Data, _ start: Int, _ type: T.Type) -> T {
      data.withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: start, as: T.self)) }
    }
    let tail = try read(size - 22, 22)
    guard value(tail, 0, UInt32.self) == 0x0605_4b50, value(tail, 20, UInt16.self) == 0 else {
      throw bad
    }
    count = value(tail, 10, UInt16.self)
    let length = value(tail, 12, UInt32.self)
    guard length > 0, length <= 32_000_000, count > 0 else { throw bad }
    let start = value(tail, 16, UInt32.self)
    var end = size - 22
    if start == UInt32.max {
      guard end >= 76 else { throw bad }
      end -= 76
      let wide = try read(end, 76)
      guard value(wide, 0, UInt32.self) == 0x0606_4b50, value(wide, 56, UInt32.self) == 0x0706_4b50,
        value(wide, 32, UInt64.self) == count, value(wide, 40, UInt64.self) == length
      else { throw bad }
      offset = value(wide, 48, UInt64.self)
    } else {
      offset = UInt64(start)
    }
    guard end >= length, offset == end - UInt64(length) else { throw bad }
    bytes = try read(offset, Int(length))
    var pos = 0
    var metadata = false
    for _ in 0..<count {
      guard pos + 46 <= bytes.count, value(bytes, pos, UInt32.self) == 0x0201_4b50 else {
        throw bad
      }
      let length = Int(value(bytes, pos + 28, UInt16.self))
      let next =
        pos + 46 + length + Int(value(bytes, pos + 30, UInt16.self))
        + Int(value(bytes, pos + 32, UInt16.self))
      guard next <= bytes.count else { throw bad }
      let name = String(decoding: bytes[(pos + 46)..<(pos + 46 + length)], as: UTF8.self)
      guard value(bytes, pos + 10, UInt16.self) == 0, entries[name] == nil else { throw bad }
      let relative = value(bytes, pos + 42, UInt32.self)
      var location = UInt64(relative)
      if relative == .max {
        let extra = pos + 46 + length
        guard extra + 12 <= next, value(bytes, extra, UInt16.self) == 1 else { throw bad }
        location = value(bytes, extra + 4, UInt64.self)
      }
      guard location < offset else { throw bad }
      entries[name] = (
        location, Int(value(bytes, pos + 24, UInt32.self)), value(bytes, pos + 16, UInt32.self)
      )
      if name == "metadata.json" { metadata = true }
      pos = next
    }
    guard metadata, pos == bytes.count else { throw bad }
  }
}

// Stored ZIP entries avoid recompressing JPEGs and preserve float payloads.
func archive(_ root: URL, to destination: URL, forceWide: Bool = false, addingTo source: URL? = nil)
  throws
{
  let fm = FileManager.default
  let temp = destination.appendingPathExtension("partial")
  if let source { try fm.copyItem(at: source, to: temp) } else { try Data().write(to: temp) }
  defer { try? fm.removeItem(at: temp) }
  let file = try FileHandle(forUpdating: temp)
  var directory = Data()
  var count: UInt16 = 0
  if source != nil {
    let index = try StoredDirectory(file)
    directory = index.bytes
    count = index.count
    try file.truncate(atOffset: index.offset)
    try file.seek(toOffset: index.offset)
  }
  func visit(_ folder: URL, prefix: String) throws {
    for url in try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.isDirectoryKey])
    {
      let path = prefix + url.lastPathComponent
      if try url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true {
        try visit(url, prefix: path + "/")
        continue
      }
      try autoreleasepool {
        guard count < UInt16.max - 1 else { throw CocoaError(.fileWriteOutOfSpace) }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        let name = Data(path.utf8)
        let offset = try file.offset()
        let wide = forceWide || offset >= UInt32.max
        var body = Data()
        body.fields(wide ? 45 : 20, 0x800, 0, 0, 33)
        body.word(
          data.withUnsafeBytes {
            UInt32(crc32(0, $0.bindMemory(to: Bytef.self).baseAddress, UInt32(data.count)))
          })
        body.word(UInt32(data.count))
        body.word(UInt32(data.count))
        body.fields(UInt16(name.count), 0)
        var header = Data()
        header.word(0x0403_4b50)
        header += body + name
        try file.write(contentsOf: header)
        try file.write(contentsOf: data)
        directory.word(0x0201_4b50)
        directory.fields(wide ? 45 : 20)
        if wide {
          body.removeLast(2)
          body.fields(12)
        }
        directory += body
        directory.fields(0, 0, 0)
        directory.word(0)
        directory.word(wide ? .max : UInt32(offset))
        directory += name
        if wide {
          directory.fields(1, 8)
          directory.wide(offset)
        }
        count += 1
      }
    }
  }
  try visit(root, prefix: "")
  let start = try file.offset()
  try file.write(contentsOf: directory)
  let location = try file.offset()
  var end = Data()
  let large = forceWide || location >= UInt32.max
  if large {
    end.word(0x0606_4b50)
    end.wide(44)
    end.fields(45, 45)
    end.word(0)
    end.word(0)
    end.wide(UInt64(count))
    end.wide(UInt64(count))
    end.wide(UInt64(directory.count))
    end.wide(start)
    end.word(0x0706_4b50)
    end.word(0)
    end.wide(location)
    end.word(1)
  }
  end.word(0x0605_4b50)
  end.fields(0, 0, count, count)
  end.word(UInt32(directory.count))
  end.word(large ? .max : UInt32(start))
  end.fields(0)
  try file.write(contentsOf: end)
  try file.close()
  try fm.moveItem(at: temp, to: destination)
}

// Keep one file handle per open scan. Only load the requested frame.
final class ScanReader {
  private let file: FileHandle
  private let index: StoredDirectory
  private let lock = NSLock()
  var names: [String] { Array(index.entries.keys) }
  init(_ url: URL) throws {
    file = try FileHandle(forReadingFrom: url)
    index = try StoredDirectory(file)
  }
  func data(_ name: String) throws -> Data {
    try lock.withLock {
      let bad = CocoaError(.fileReadCorruptFile)
      guard let (offset, count, checksum) = index.entries[name], count > 0,
        count <= 64 * 1024 * 1024
      else { throw bad }
      try file.seek(toOffset: offset)
      guard let header = try file.read(upToCount: 30), header.count == 30,
        header.starts(with: [80, 75, 3, 4])
      else { throw bad }
      let skip = header.withUnsafeBytes { raw in
        Int(raw.loadUnaligned(fromByteOffset: 26, as: UInt16.self))
          + Int(raw.loadUnaligned(fromByteOffset: 28, as: UInt16.self))
      }
      try file.seek(toOffset: offset + 30 + UInt64(skip))
      guard let data = try file.read(upToCount: count), data.count == count else { throw bad }
      let crc = data.withUnsafeBytes {
        UInt32(crc32(0, $0.bindMemory(to: Bytef.self).baseAddress, UInt32(count)))
      }
      guard crc == checksum else { throw bad }
      return data
    }
  }
}

// Photo bundles have no depth stream. Derive counts from the passes so a
// second pass can be appended without rewriting the original metadata.
func writePhotoMetadata(in root: URL) throws {
  let info: [String: Any] = [
    "format": 2, "mode": "Rear", "sessionType": "photos", "synchronized": false,
    "photoManifests": "rear/<pass UUID>/manifest.json",
  ]
  try JSONSerialization.data(withJSONObject: info).write(
    to: root.appendingPathComponent("metadata.json"), options: .atomic)
}
extension ScanReader {
  var rearPhotos: [String] {
    names.filter { $0.hasPrefix("rear/") && $0.hasSuffix(".jpg") }.sorted()
  }
  var rearManifests: [String] {
    names.filter { $0.hasPrefix("rear/") && $0.hasSuffix("/manifest.json") }.sorted()
  }
  var photoTitle: String {
    guard rearManifests.count == 1, let path = rearManifests.first, let bytes = try? data(path),
      let manifest = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
      let purpose = manifest["purpose"] as? String
    else { return "Photo bundle" }
    return [
      "eyeDetail": "Eye detail", "mouth": "Mouth photos", "portrait": "Portraits",
      "head": "Head photos",
    ][purpose] ?? "Photo bundle"
  }
}

// Validate the local copy before publishing it. Never unpack paths from an archive.
func validateImport(_ url: URL) throws {
  let reader = try ScanReader(url)
  let bad = Failure("Choose an original Mugshot scan or photo bundle.")
  guard
    let info = try JSONSerialization.jsonObject(with: reader.data("metadata.json"))
      as? [String: Any]
  else { throw bad }
  let names = Set(reader.names)
  guard
    !names.contains(where: {
      $0.hasPrefix("/") || $0.contains("\\") || $0.split(separator: "/").contains("..")
    })
  else { throw bad }
  if info["sessionType"] as? String == "photos" {
    let photos = Set(reader.rearPhotos)
    guard !photos.isEmpty else { throw bad }
    var listed = Set<String>()
    for path in reader.rearManifests {
      guard
        let manifest = try JSONSerialization.jsonObject(with: reader.data(path)) as? [String: Any],
        let records = manifest["photos"] as? [[String: Any]], !records.isEmpty
      else { throw bad }
      for entry in records {
        guard let photo = entry["path"] as? String, photos.contains(photo),
          listed.insert(photo).inserted,
          photo.hasPrefix(String(path.dropLast("manifest.json".count))),
          try reader.data(photo).starts(with: [0xff, 0xd8])
        else { throw bad }
        if let crops = entry["eyeCrops"] as? [String: String] {
          guard crops.values.allSatisfy({ names.contains($0) }) else { throw bad }
        }
      }
    }
    guard listed == photos else { throw bad }
    return
  }
  guard let count = info["frames"] as? Int, (1...65000).contains(count),
    let dims = info["depthSize"] as? [Int], dims.count == 2,
    dims.allSatisfy({ (1...4096).contains($0) })
  else { throw bad }
  for i in 1...count {
    let stem = String(format: "frames/%06d", i)
    guard names.contains(stem + ".jpg"), names.contains(stem + ".depth.f32"),
      names.contains(stem + ".json")
    else { throw bad }
  }
  guard try reader.data("frames/000001.depth.f32").count == dims[0] * dims[1] * 4,
    try reader.data("frames/000001.jpg").starts(with: [0xff, 0xd8]),
    try JSONSerialization.jsonObject(with: reader.data("frames/000001.json")) is [String: Any]
  else { throw bad }
}
