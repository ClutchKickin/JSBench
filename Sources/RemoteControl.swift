// Remote control: a tiny HTTP server so a machine on the same network can run a script on the device and read
// its log without touching the phone.
//
//   POST /exec?token=jsbench-remote   body is JavaScript, answered with what it printed
//   GET  /status                      device, build, uptime
//   GET  /log                         the whole session log
//   GET  /quit?token=jsbench-remote   close the app
//
// The listener accepts connections from the local network; nothing is required from the caller beyond the
// token. It is meant for a lab device on a network the owner controls.

import Foundation
import Network
import Darwin

final class RemoteControl {

    static let shared = RemoteControl()

    static let token = "jsbench-remote"
    static let port: UInt16 = 8080

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "jsbench.remote", qos: .userInitiated)
    private weak var target: BenchCore?
    private let started = Date()

    var isRunning: Bool { listener != nil }

    private init() {}

    /// Starts listening once; later calls only refresh the target.
    func start(target: BenchCore) {
        self.target = target
        guard listener == nil else { return }
        do {
            let parameters = NWParameters.tcp
            parameters.allowLocalEndpointReuse = true
            guard let endpointPort = NWEndpoint.Port(rawValue: RemoteControl.port) else { return }
            let listener = try NWListener(using: parameters, on: endpointPort)
            listener.newConnectionHandler = { [weak self] connection in
                self?.accept(connection)
            }
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    Logger.shared.log("remote: listening on \(RemoteControl.address()):\(RemoteControl.port)")
                    Logger.shared.log("remote: token \(RemoteControl.token)")
                case .failed(let error):
                    Logger.shared.log("remote: listener failed · \(error)")
                default:
                    break
                }
            }
            listener.start(queue: queue)
            self.listener = listener
        } catch {
            Logger.shared.log("remote: cannot listen · \(error)")
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        Logger.shared.log("remote: stopped")
    }

    // MARK: - connections

    private func accept(_ connection: NWConnection) {
        connection.start(queue: queue)
        receive(connection, buffer: Data())
    }

    private func receive(_ connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] chunk, _, done, error in
            guard let self else { return }
            var data = buffer
            if let chunk { data.append(chunk) }
            if error != nil { connection.cancel(); return }
            guard let headerEnd = data.range(of: Data("\r\n\r\n".utf8)) else {
                if done || data.count > 65536 { connection.cancel(); return }
                self.receive(connection, buffer: data)
                return
            }
            let head = String(decoding: data[..<headerEnd.lowerBound], as: UTF8.self)
            let length = Self.contentLength(head)
            let bodyStart = headerEnd.upperBound
            if data.count - bodyStart < length {
                if data.count > 32 * 1024 * 1024 { connection.cancel(); return }
                self.receive(connection, buffer: data)
                return
            }
            let body = String(decoding: data[bodyStart..<bodyStart + length], as: UTF8.self)
            self.handle(head, body: body, on: connection)
        }
    }

    private static func contentLength(_ head: String) -> Int {
        for line in head.split(separator: "\r\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].lowercased() == "content-length" {
                return Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        return 0
    }

    private func handle(_ head: String, body: String, on connection: NWConnection) {
        let firstLine = head.split(separator: "\r\n").first.map(String.init) ?? ""
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { respond(connection, status: 400, body: "bad request\n"); return }
        let target = String(parts[1])
        guard let pathEnd = target.firstIndex(of: "?") else {
            route(path: target, query: [:], body: body, head: head, on: connection)
            return
        }
        let path = String(target[..<pathEnd])
        let queryString = String(target[target.index(after: pathEnd)...])
        var query: [String: String] = [:]
        for pair in queryString.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            if kv.count == 2 { query[String(kv[0])] = String(kv[1]) }
        }
        route(path: path, query: query, body: body, head: head, on: connection)
    }


    private static var mediaRequestCounter = 0

    private func mediaControl() -> [String: Any] {
        let controlURL = FileManager.default.temporaryDirectory.appendingPathComponent("media-ctl.json")
        guard let data = try? Data(contentsOf: controlURL),
              let object = try? JSONSerialization.jsonObject(with: data),
              let dictionary = object as? [String: Any] else {
            return [:]
        }
        return dictionary
    }

    private func route(path: String, query: [String: String], body: String, head: String, on connection: NWConnection) {
        let mediaPathName = path.hasPrefix("/media/") ? String(path.dropFirst("/media/".count)) : nil
        switch path {
        case "/exec":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            guard BenchMode.current == .server else {
                respond(connection, status: 403, body: "offline\n"); return
            }
            guard !Exec.isBusy else {
                respond(connection, status: 503, body: "busy\n"); return
            }
            let script = query["s"] ?? body
            guard !script.isEmpty else {
                respond(connection, status: 400, body: "s or body\n"); return
            }
            guard target != nil else {
                respond(connection, status: 503, body: "bench not ready\n"); return
            }
            Exec.run(script) { text in
                self.respond(connection, status: 200, body: text)
            }
        case "/status":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            let info = Bundle.main.infoDictionary ?? [:]
            let version = info["CFBundleShortVersionString"] as? String ?? "?"
            let build = info["CFBundleVersion"] as? String ?? "?"
            let body = """
            jsbench \(version) (\(build))
            device \(Device.marketingName(Device.identifier)) \(Device.identifier)
            os \(ProcessInfo.processInfo.operatingSystemVersionString)
            uptime \(Int(Date().timeIntervalSince(started)))s
            token \(RemoteControl.token)
            """
            respond(connection, status: 200, body: body + "\n")
        case "/state":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            let body = Exec.currentActivity
                + "uptime \(Int(Date().timeIntervalSince(started)))s\n"
            respond(connection, status: 200, body: body)
        case "/file":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            guard let name = query["name"], !name.contains("/") else {
                respond(connection, status: 400, body: "name\n"); return
            }
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let url = documents.appendingPathComponent(name)
            let allowed = name == "crash.log" || name == "state.json" || name == "last-script.js"
                || (name.hasPrefix("session-") && name.hasSuffix(".log"))
            guard allowed, let text = try? String(contentsOf: url, encoding: .utf8) else {
                respond(connection, status: 404, body: "no such file\n"); return
            }
            respond(connection, status: 200, body: text)
        case "/mode":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            guard let name = query["set"], let mode = BenchMode(rawValue: name) else {
                respond(connection, status: 400, body: "set=offline|server\n"); return
            }
            DispatchQueue.main.async {
                BenchMode.current = mode
                Logger.shared.log("remote: mode \(mode.rawValue)")
            }
            respond(connection, status: 200, body: "mode \(mode.rawValue)\n")
        case "/log":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            respond(connection, status: 200, body: readLog())
        case _ where mediaPathName != nil:
            fallthrough
        case "/media":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            guard let name = query["name"] ?? mediaPathName, !name.contains("/"),
                  name.hasPrefix("media-") else {
                respond(connection, status: 400, body: "name\n"); return
            }
            let temporary = FileManager.default.temporaryDirectory.appendingPathComponent(name)
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                .appendingPathComponent(name)
            guard let fileURL = [temporary, documents].first(where: { FileManager.default.fileExists(atPath: $0.path) }),
                  let data = try? Data(contentsOf: fileURL) else {
                respond(connection, status: 404, body: "no such media\n"); return
            }
            let lower = name.lowercased()
            let contentType = lower.hasSuffix(".m3u8") || lower.hasSuffix(".m3u") ? "application/vnd.apple.mpegurl"
                : lower.hasSuffix(".m4a") ? "audio/mp4"
                : lower.hasSuffix(".mov") ? "video/quicktime"
                : lower.hasSuffix(".ts") ? "video/mp2t"
                : "video/mp4"
            var rangeStart = 0
            var rangeEnd = data.count - 1
            var partial = false
            for line in head.split(separator: "\r\n") {
                let pieces = line.split(separator: ":", maxSplits: 1)
                if pieces.count == 2, pieces[0].lowercased() == "range" {
                    let value = pieces[1].trimmingCharacters(in: .whitespaces)
                    if value.hasPrefix("bytes=") {
                        let spec = value.dropFirst("bytes=".count).split(separator: "-")
                        if let first = spec.first, let start = Int(first) {
                            rangeStart = max(0, min(start, data.count - 1))
                            if spec.count > 1, let end = Int(spec[1]) {
                                rangeEnd = max(rangeStart, min(end, data.count - 1))
                            }
                            partial = true
                        }
                    }
                }
            }
            let control = mediaControl()
            RemoteControl.mediaRequestCounter += 1
            let counter = RemoteControl.mediaRequestCounter
            let mode = (control["mode"] as? String) ?? "ok"
            let delayMs = (control["delayMs"] as? Double) ?? 0
            let threshold = (control["threshold"] as? Double) ?? 0
            let delta = (control["delta"] as? Double) ?? 0
            let blockSize = (control["blockSize"] as? Double) ?? 4096
            var body = data.subdata(in: rangeStart..<(rangeEnd + 1))
            var status = partial ? 206 : 200
            var extra: [String: String] = ["Accept-Ranges": "bytes"]
            if partial {
                extra["Content-Range"] = "bytes \(rangeStart)-\(rangeEnd)/\(data.count)"
            }
            switch mode {
            case "full":
                body = data
                status = 200
                extra.removeValue(forKey: "Content-Range")
            case "extend":
                if partial {
                    extra["Content-Range"] = "bytes \(rangeStart)-\(rangeEnd)/\(Int(Double(data.count) + delta))"
                }
            case "wrongrange":
                if partial {
                    extra["Content-Range"] = "bytes \(rangeStart)-\(rangeEnd)/\(data.count + Int(delta))"
                }
            case "short":
                if body.count > 64 {
                    body = body.prefix(64)
                }
            case "corrupt":
                if Double(rangeStart) >= threshold {
                    body = Data(repeating: 0x41, count: body.count)
                }
            case "repeat":
                let size = min(Int(blockSize), data.count)
                body = data.subdata(in: 0..<size)
                if partial {
                    extra["Content-Range"] = "bytes \(rangeStart)-\(rangeStart + max(0, body.count - 1))/\(data.count)"
                }
            case "delay":
                Thread.sleep(forTimeInterval: delayMs / 1000.0)
            case "flip":
                if counter % 2 == 0, Double(rangeStart) >= threshold {
                    body = Data(repeating: 0x5A, count: body.count)
                }
            default:
                break
            }
            if mode == "delay" {
                Thread.sleep(forTimeInterval: delayMs / 1000.0)
            }
            respondData(connection, status: status, data: body, contentType: contentType, extraHeaders: extra)
        case "/quit":
            guard query["token"] == RemoteControl.token else {
                respond(connection, status: 403, body: "token\n"); return
            }
            // An install over a running app waits for it to release the container, which turns a
            // one-second upgrade into two minutes. Quitting first keeps the cycle fast.
            respond(connection, status: 200, body: "closing\n")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                Logger.shared.log("remote: quit requested")
                exit(0)
            }
        default:
            respond(connection, status: 404, body: "unknown path\n")
        }
    }

    // MARK: - answers

    private func respond(_ connection: NWConnection, status: Int, body: String) {
        let data = Data(body.utf8)
        let reason = status == 200 ? "OK" : "Error"
        let head = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: text/plain; charset=utf-8\r\n"
            + "Content-Length: \(data.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(data)
        connection.send(content: out, completion: .contentProcessed { _ in connection.cancel() })
    }

    private func respondData(_ connection: NWConnection, status: Int, data: Data, contentType: String,
                             extraHeaders: [String: String] = [:]) {
        let reason = status == 200 ? "OK" : (status == 206 ? "Partial Content" : "Error")
        var head = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: \(contentType)\r\n"
        head += "Content-Length: \(data.count)\r\nConnection: close\r\n"
        for (key, value) in extraHeaders {
            head += "\(key): \(value)\r\n"
        }
        head += "\r\n"
        var out = Data(head.utf8)
        out.append(data)
        connection.send(content: out, completion: .contentProcessed { _ in connection.cancel() })
    }

    private func readLog() -> String {
        (try? String(contentsOf: Logger.shared.logURL, encoding: .utf8)) ?? ""
    }

    // MARK: - addresses

    /// Every non-loopback IPv4 address with its interface name.
    static func addresses() -> [(String, String)] {
        var result: [(String, String)] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return result }
        defer { freeifaddrs(head) }
        var cursor = first
        while true {
            let interface = cursor.pointee
            if let addr = interface.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let length = socklen_t(addr.pointee.sa_len)
                if getnameinfo(addr, length, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let name = String(cString: interface.ifa_name)
                    let text = String(cString: buffer)
                    if !text.hasPrefix("127.") {
                        result.append((text, name))
                    }
                }
            }
            guard let next = interface.ifa_next else { break }
            cursor = next
        }
        return result
    }

    /// The address a machine on the same network should use.
    static func address() -> String {
        let all = addresses()
        if let wifi = all.first(where: { $0.1 == "en0" }) { return wifi.0 }
        return all.first?.0 ?? "127.0.0.1"
    }
}
