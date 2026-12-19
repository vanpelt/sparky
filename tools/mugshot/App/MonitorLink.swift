import Combine
import Foundation
import Network
import Security

struct ViewfinderFrame: Codable {
  let jpeg: Data
  let kind: String
  let lens: String
  let distance: Int
  let cue: String
  let alignment: String
  let eyes: [[Double]]
  let count: Int
  let total: Int
  let running: Bool
  let teleAvailable: Bool
  let wide: Bool
}

enum MonitorAction: String, Codable {
  case next, start, pause, save, portrait, eyes, mouth, head, wide, tele
}

// One invitation per photo session. Only the service name is advertised.
// The random secret passes between screens in the QR code.
struct MonitorTicket {
  let service: String
  private let key: Data
  static let type = "_mugshot-cam._tcp"
  init() {
    service = "Mug-" + UUID().uuidString
    key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
  }
  var code: String { "MUG1:" + service + ":" + key.base64EncodedString() }
  init?(_ code: String) {
    let fields = code.components(separatedBy: ":")
    guard fields.count == 3, fields[0] == "MUG1", fields[1].hasPrefix("Mug-"),
      UUID(uuidString: String(fields[1].dropFirst(4))) != nil,
      let secret = Data(base64Encoded: fields[2]), secret.count == 32
    else { return nil }
    service = fields[1]
    key = secret
  }
  var parameters: NWParameters {
    let tls = NWProtocolTLS.Options()
    let opts = tls.securityProtocolOptions
    let secret = key.withUnsafeBytes { DispatchData(bytes: $0) }
    let identity = Data(service.utf8).withUnsafeBytes { DispatchData(bytes: $0) }
    sec_protocol_options_add_pre_shared_key(
      opts, secret as __DispatchData, identity as __DispatchData)
    sec_protocol_options_append_tls_ciphersuite(
      opts, tls_ciphersuite_t(rawValue: UInt16(TLS_PSK_WITH_AES_128_GCM_SHA256))!)
    let tcp = NWProtocolTCP.Options()
    tcp.noDelay = true
    let p = NWParameters(tls: tls, tcp: tcp)
    p.includePeerToPeer = true
    return p
  }
}

// All state and network callbacks run on the main queue. A monitor requests
// the next image after consuming one, so a slow link can't queue old pictures.
final class MonitorLink: ObservableObject {
  @Published private(set) var ticket: MonitorTicket?
  @Published private(set) var connected = false
  @Published private(set) var problem = ""
  private var listener: NWListener?
  private var browser: NWBrowser?
  private var connection: NWConnection?
  private var timeout: DispatchWorkItem?
  private var wantsFrame = false
  var onFrame: ((ViewfinderFrame) -> Void)?
  var onAction: ((MonitorAction) -> Void)?
  var onClose: (() -> Void)?

  func stop(_ message: String = "") {
    let active = connected
    timeout?.cancel()
    listener?.cancel()
    listener = nil
    browser?.cancel()
    browser = nil
    connection?.cancel()
    connection = nil
    ticket = nil
    connected = false
    wantsFrame = false
    problem = message
    if active { onClose?() }
  }
  private func expire(_ delay: Double, _ reason: String) {
    timeout?.cancel()
    let item = DispatchWorkItem { [weak self] in self?.stop(reason) }
    timeout = item
    DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
  }
  private let networkError =
    "Check Local Network access in Settings and Wi-Fi on both phones. Then pair again."
  func host() {
    stop()
    let t = MonitorTicket()
    do {
      let server = try NWListener(using: t.parameters)
      listener = server
      server.service = NWListener.Service(name: t.service, type: MonitorTicket.type)
      server.stateUpdateHandler = { [weak self, weak server] state in
        guard let self, let server, self.listener === server else { return }
        switch state {
        case .ready:
          self.problem = ""
          self.ticket = t
        case .failed: self.stop(self.networkError)
        case .waiting: self.expire(20, self.networkError)
        default: break
        }
      }
      server.newConnectionHandler = { [weak self, weak server] peer in
        guard let self, let server, self.listener === server, self.connection == nil else {
          peer.cancel()
          return
        }
        self.attach(peer, host: true)
      }
      server.start(queue: .main)
      expire(120, "Pairing expired. Tap Link monitor to try again.")
    } catch { stop(networkError) }
  }
  func join(_ ticket: MonitorTicket) {
    stop()
    let params = NWParameters()
    params.includePeerToPeer = true
    let finder = NWBrowser(for: .bonjour(type: MonitorTicket.type, domain: nil), using: params)
    browser = finder
    finder.stateUpdateHandler = { [weak self, weak finder] state in
      guard let self, let finder, self.browser === finder else { return }
      if case .failed = state { self.stop(self.networkError) }
    }
    finder.browseResultsChangedHandler = { [weak self, weak finder] results, _ in
      guard let self, let finder, self.browser === finder else { return }
      for result in results {
        if case .service(let name, _, _, _) = result.endpoint, name == ticket.service {
          finder.cancel()
          self.browser = nil
          self.attach(NWConnection(to: result.endpoint, using: ticket.parameters), host: false)
          break
        }
      }
    }
    finder.start(queue: .main)
    expire(25, networkError)
  }
  private func attach(_ peer: NWConnection, host: Bool) {
    connection = peer
    expire(15, networkError)
    peer.stateUpdateHandler = { [weak self, weak peer] state in
      guard let self, let peer, self.connection === peer else { return }
      switch state {
      case .ready:
        self.listener?.cancel()
        self.listener = nil
        self.ticket = nil
        self.problem = ""
        self.connected = true
        self.expire(12, "No preview received. Pair again.")
        self.receive(peer, host: host)
        if !host { self.command(.next) }
      case .failed, .cancelled: self.stop("Connection ended. Pair again.")
      default: break
      }
    }
    peer.start(queue: .main)
  }
  func push(_ frame: ViewfinderFrame) {
    guard connected, wantsFrame else { return }
    wantsFrame = false
    send(frame)
  }
  func saving() {
    guard connected else { return }
    expire(120, "Saving took too long. Check the camera phone.")
    notice("Saving")
  }
  func acknowledgeSave() {
    if connected { notice("Saved") }
  }
  private func notice(_ message: String) {
    send(
      ViewfinderFrame(
        jpeg: Data(), kind: "", lens: "", distance: 0, cue: message, alignment: "", eyes: [],
        count: 0, total: 0, running: false, teleAvailable: false, wide: false))
  }
  func command(_ action: MonitorAction) { if connected { send(action) } }
  private func send<T: Encodable>(_ packet: T) {
    guard let peer = connection, let data = try? JSONEncoder().encode(packet),
      data.count <= 1024 * 1024
    else { return }
    var size = UInt32(data.count).bigEndian
    let header = withUnsafeBytes(of: &size) { Data($0) }
    peer.send(
      content: header + data,
      completion: .contentProcessed { [weak self, weak peer] error in
        guard let self, let peer, self.connection === peer, error != nil else { return }
        self.stop("Monitor disconnected.")
      })
  }
  private func receive(_ peer: NWConnection, host: Bool, length: Int? = nil) {
    let expected = length ?? 4
    peer.receive(minimumIncompleteLength: expected, maximumLength: expected) {
      [weak self, weak peer] bytes, _, _, _ in
      guard let self, let peer, self.connection === peer else { return }
      guard let bytes, bytes.count == expected else {
        self.stop("Monitor disconnected.")
        return
      }
      if length == nil {
        let n = Int(bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian)
        guard n > 0, n <= (host ? 64 : 1024 * 1024) else {
          self.stop("Invalid packet.")
          return
        }
        self.receive(peer, host: host, length: n)
        return
      }
      self.expire(12, "Preview interrupted. Pair again.")
      do {
        if host {
          let action = try JSONDecoder().decode(MonitorAction.self, from: bytes)
          if action == .next { self.wantsFrame = true } else { self.onAction?(action) }
        } else {
          let frame = try JSONDecoder().decode(ViewfinderFrame.self, from: bytes)
          self.onFrame?(frame)
          if frame.jpeg.isEmpty && frame.cue == "Saving" {
            self.expire(120, "Check the camera phone for save status.")
          } else {
            self.command(.next)
          }
        }
        if self.connection === peer { self.receive(peer, host: host) }
      } catch { self.stop("Incompatible monitor. Update both phones.") }
    }
  }
}
