import Foundation

/// Runs a script sent over the network, keeps a journal of what was running, and survives a fault.
///
/// The journal writes the script to `last-script.js` and the current activity to `state.json` before the
/// engine is touched, so after any failure the host can see exactly what was in flight. The guarded block
/// means a fault inside the script is caught, recorded and turned into an error line instead of a dead app.
enum Exec {

    private static let queue = DispatchQueue(label: "jsbench.exec")
    private static let flagLock = NSLock()
    private static var busy = false
    private static var runToken = 0
    private static var sequence = 0

    /// True while a script is executing. The HTTP layer refuses new work instead of queueing it.
    static var isBusy: Bool {
        flagLock.lock()
        defer { flagLock.unlock() }
        return busy
    }

    private static func setBusy(_ value: Bool) {
        flagLock.lock()
        busy = value
        flagLock.unlock()
    }

    static func run(_ script: String, respond: @escaping (String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            queue.sync {
                guard !isBusy else { return }
                setBusy(true)
                defer { setBusy(false) }
                sequence += 1
                let number = sequence
                let started = Date()

                journal(script: script, running: true, sequence: number, started: started, result: nil)
                flagLock.lock()
                runToken += 1
                let token = runToken
                flagLock.unlock()
                DispatchQueue.global().asyncAfter(deadline: .now() + 240) {
                    flagLock.lock()
                    let stuck = busy && runToken == token
                    flagLock.unlock()
                    if stuck {
                        CrashGuard.shared.note("watchdog: script stuck over 240s, exiting\n")
                        Logger.shared.log("watchdog: script stuck over 240s, exiting")
                        exit(0)
                    }
                }
                CrashGuard.shared.note("exec #\(number) start \(script.count) bytes\n")

                var output = ""
                var faulted = false
                let logStart = logSize()
                faulted = CrashGuard.shared.protect {
                    output = JSBench.shared.run(script)
                }

                var body: String
                if faulted {
                    JSBench.shared.reset()
                    let hit = CrashGuard.shared.hits
                    body = "fault caught by the guard (hit \(hit)); the script did not finish\n"
                    CrashGuard.shared.note("exec #\(number) faulted, engine reset\n")
                } else {
                    let produced = logDelta(from: logStart)
                    body = output
                    if !produced.isEmpty {
                        body += "--- log ---\n" + produced
                    }
                }

                let elapsed = Date().timeIntervalSince(started)
                journal(script: script, running: false, sequence: number, started: started,
                        result: String(format: "%.2fs %@", elapsed, faulted ? "fault" : "ok"))

                DispatchQueue.main.async {
                    ConsoleViewController.shared?.present(script: script, output: body)
                }
                respond(body)
            }
        }
    }

    static var currentActivity: String {
        (try? String(contentsOf: stateURL, encoding: .utf8)) ?? "activity unknown"
    }

    // MARK: - journal

    private static var documents: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    private static var stateURL: URL { documents.appendingPathComponent("state.json") }
    private static var scriptURL: URL { documents.appendingPathComponent("last-script.js") }

    private static func journal(script: String, running: Bool, sequence: Int, started: Date, result: String?) {
        let stamp = ISO8601DateFormatter()
        var state = "sequence \(sequence)\n"
        state += running ? "activity running\n" : "activity idle\n"
        state += "started \(stamp.string(from: started))\n"
        state += "bytes \(script.count)\n"
        if let result { state += "result \(result)\n" }
        state += "crashes \(CrashGuard.shared.hits)\n"
        try? state.write(to: stateURL, atomically: true, encoding: .utf8)
        if running {
            try? script.write(to: scriptURL, atomically: true, encoding: .utf8)
        }
    }

    private static func logSize() -> UInt64 {
        let attributes = try? FileManager.default.attributesOfItem(atPath: Logger.shared.logURL.path)
        return (attributes?[.size] as? NSNumber)?.uint64Value ?? 0
    }

    private static func logDelta(from offset: UInt64) -> String {
        guard let handle = try? FileHandle(forReadingFrom: Logger.shared.logURL) else { return "" }
        defer { try? handle.close() }
        try? handle.seek(toOffset: offset)
        let data = (try? handle.readToEnd()) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}
