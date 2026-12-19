import ImageIO
import SwiftUI
import UniformTypeIdentifiers

private struct SavedScan: Identifiable {
  let id: URL
  let date: Date
  let bytes: Int64
  var size: String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file) }
  init?(_ url: URL) {
    guard url.pathExtension == "zip", url.lastPathComponent.hasPrefix("Mugshot-"),
      let values = try? url.resourceValues(forKeys: [
        .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey,
      ]),
      values.isRegularFile == true, values.isSymbolicLink == false,
      let date = values.contentModificationDate, let size = values.fileSize
    else { return nil }
    self.date = date
    bytes = Int64(size)
    id = url
  }
}

private struct ScanDetails {
  let title: String
  let detail: String
  var thumbnail: UIImage?
  init(_ url: URL) throws {
    let zip = try ScanReader(url)
    let info = try zip.object("metadata.json")
    let photoOnly = info["sessionType"] as? String == "photos"
    title =
      photoOnly
      ? zip.photoTitle
      : info["sessionType"] as? String == "expressions"
        ? "Expressions" : info["mode"] as? String == "ARKit" ? "Tracked scan" : "Raw scan"
    var parts = [String]()
    if let duration = info["durationSeconds"] as? Double {
      parts.append(String(format: "%.0f sec", duration))
    }
    if let count = info["frames"] as? Int { parts.append("\(count) pairs") }
    let photos = zip.rearPhotos.count
    if photos > 0 { parts.append(photoOnly ? "\(photos) photos" : "\(photos) rear") }
    detail = parts.joined(separator: " · ")
    if let data = try? zip.data(photoOnly ? (zip.rearPhotos.first ?? "") : "preview.jpg"),
      let source = CGImageSourceCreateWithData(data as CFData, nil),
      let image = CGImageSourceCreateThumbnailAtIndex(
        source, 0,
        [
          kCGImageSourceCreateThumbnailFromImageAlways: true,
          kCGImageSourceCreateThumbnailWithTransform: photoOnly,
          kCGImageSourceThumbnailMaxPixelSize: 200,
          kCGImageSourceShouldCacheImmediately: true,
        ] as CFDictionary)
    {
      thumbnail = UIImage(cgImage: image, scale: 1, orientation: photoOnly ? .up : .right)
    }
  }
}

private struct ScanRow: View {
  let file: SavedScan
  @State private var details: ScanDetails?
  var body: some View {
    HStack(spacing: 14) {
      ZStack {
        Color.secondary.opacity(0.12)
        if let image = details?.thumbnail {
          Image(uiImage: image).resizable().scaledToFill()
        } else {
          Image(systemName: "person.crop.square").foregroundStyle(.secondary)
        }
      }.frame(width: 52, height: 66).clipShape(RoundedRectangle(cornerRadius: 11))
      VStack(alignment: .leading, spacing: 4) {
        Text(details?.title ?? "Scan").font(.headline)
        Text("\(file.date,style:.time) · \(file.size)")
        if let details { Text(details.detail).font(.caption).foregroundStyle(.secondary) }
      }.font(.subheadline)
    }.padding(.vertical, 3)
      .task(id: file.id) {
        let url = file.id
        let result = await Task.detached(priority: .utility) { try? ScanDetails(url) }.value
        if !Task.isCancelled { details = result }
      }
  }
}

struct ScanLibrary: View {
  @ObservedObject var camera: Capture
  @State var selected: ScanSource?
  var standalone = false
  @State private var picking = false
  @State private var importing = false
  @Environment(\.scenePhase) private var scenePhase
  @State private var showMonitor = false
  @State private var newBundle = false
  @State private var rear: ScanSource?
  @State private var files = [SavedScan]()
  @State private var pending: SavedScan?
  @State private var failure: String?
  @Environment(\.dismiss) var dismiss
  private var groups: [Date: [SavedScan]] {
    Dictionary(grouping: files) { Calendar.current.startOfDay(for: $0.date) }
  }
  private func reload() {
    do {
      files = try FileManager.default.contentsOfDirectory(
        at: Scan.documents, includingPropertiesForKeys: nil
      )
      .compactMap(SavedScan.init).sorted { $0.date > $1.date }
    } catch { failure = error.localizedDescription }
  }
  private func importScan(_ source: URL) {
    importing = true
    Task {
      defer { importing = false }
      do {
        let url = try await Task.detached(priority: .userInitiated) {
          let scoped = source.startAccessingSecurityScopedResource()
          defer { if scoped { source.stopAccessingSecurityScopedResource() } }
          let fm = FileManager.default
          let tmp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
          defer { try? fm.removeItem(at: tmp) }
          guard
            (try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]))
              .isRegularFile == true,
            (try source.resourceValues(forKeys: [.isSymbolicLinkKey])).isSymbolicLink != true
          else { throw Failure("Select a Mugshot ZIP file.") }
          try fm.copyItem(at: source, to: tmp)
          try validateImport(tmp)
          let destination = Scan.documents.appendingPathComponent(
            "Mugshot-Imported-" + UUID().uuidString + ".zip")
          var flags = URLResourceValues()
          flags.isExcludedFromBackup = true
          var staged = tmp
          try staged.setResourceValues(flags)
          try fm.moveItem(at: tmp, to: destination)
          return destination
        }.value
        reload()
        selected = ScanSource(url: url)
      } catch { failure = "Could not import this Mugshot ZIP. " + error.localizedDescription }
    }
  }
  private func delete(_ file: SavedScan) {
    do {
      let url = Scan.documents.appendingPathComponent(file.id.lastPathComponent)
      guard let current = SavedScan(url), current.date == file.date, current.bytes == file.bytes
      else {
        throw Failure("The scan changed. Check the list and try again.")
      }
      try FileManager.default.removeItem(at: url)
      if camera.result?.lastPathComponent == file.id.lastPathComponent { camera.result = nil }
      withAnimation { files.removeAll { $0.id == file.id } }
    } catch {
      reload()
      failure = error.localizedDescription
    }
  }
  var body: some View {
    NavigationStack {
      List {
        if !files.isEmpty {
          let size = ByteCountFormatter.string(
            fromByteCount: files.reduce(0) { $0 + $1.bytes }, countStyle: .file)
          Text("\(files.count) \(files.count==1 ? "scan":"scans") · \(size) on this iPhone")
            .font(.subheadline).foregroundStyle(.secondary).listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())
        }
        let sections = groups
        ForEach(sections.keys.sorted(by: >), id: \.self) { day in
          Section(
            Calendar.current.isDateInToday(day)
              ? "Today"
              : Calendar.current.isDateInYesterday(day)
                ? "Yesterday" : day.formatted(date: .abbreviated, time: .omitted)
          ) {
            ForEach(sections[day] ?? []) { file in
              NavigationLink(value: ScanSource(url: file.id)) { ScanRow(file: file) }
                .accessibilityIdentifier("savedScan")
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                  Button {
                    pending = file
                  } label: {
                    Text("Delete")
                  }.tint(.red)
                }
            }
          }
        }
      }.listStyle(.insetGrouped)
        .overlay {
          if files.isEmpty {
            ContentUnavailableView(
              "No scans yet", systemImage: "viewfinder",
              description: Text("Start a photo bundle or import a Mugshot ZIP from Files.")
            )
          }
        }
        .safeAreaInset(edge: .bottom) {
          VStack(spacing: 8) {
            Button("Remote monitor", systemImage: "rectangle.connected.to.line.below") {
              showMonitor = true
            }
            .buttonStyle(.bordered).controlSize(.large)
            Button {
              newBundle = true
            } label: {
              Label("New photo bundle", systemImage: "camera.fill").font(.headline)
                .frame(maxWidth: .infinity).padding(.vertical, 6)
            }.buttonStyle(.borderedProminent).foregroundStyle(.black)
          }.padding()
        }
        .navigationTitle("Saved scans")
        .toolbar {
          ToolbarItem(placement: .topBarLeading) {
            Button("Import ZIP", systemImage: "square.and.arrow.down") { picking = true }.disabled(
              importing)
          }
          if !standalone {
            ToolbarItem(placement: .confirmationAction) {
              Button("Done") { dismiss() }.disabled(importing)
            }
          }
        }
        .disabled(importing)
        .interactiveDismissDisabled(importing)
        .overlay {
          if importing {
            ProgressView("Checking scan…").padding(24).background(
              .regularMaterial, in: RoundedRectangle(cornerRadius: 16))
          }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.zip]) { result in
          do { importScan(try result.get()) } catch { failure = error.localizedDescription }
        }
        .onChange(of: scenePhase) { if scenePhase == .active { reload() } }
        .onAppear(perform: reload)
        .navigationDestination(for: ScanSource.self) { item in
          ScanPreview(source: item) { rear = item }.id(item.id)
        }
        .navigationDestination(item: $selected) { item in
          ScanPreview(source: item) { rear = item }.id(item.id)
        }
        .alert(
          "Delete this scan?",
          isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
          presenting: pending
        ) { file in
          Button("Delete scan", role: .destructive) { delete(file) }
          Button("Cancel", role: .cancel) {}
        } message: { file in
          Text(
            "The ZIP from \(file.date.formatted()) (\(file.size)) will be permanently deleted from this iPhone."
          )
        }
        .alert(
          "Saved scans",
          isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })
        ) {
          Button("OK") {}
        } message: {
          Text(failure ?? "")
        }
    }
    .fullScreenCover(isPresented: $showMonitor) { RemoteMonitor() }
    .fullScreenCover(isPresented: $newBundle) {
      RearView(source: nil) { url in
        reload()
        selected = ScanSource(url: url)
      }
    }
    .fullScreenCover(item: $rear) { item in
      RearView(source: item) { url in
        camera.result = url
        selected = ScanSource(url: url)
      }
    }
  }
}
