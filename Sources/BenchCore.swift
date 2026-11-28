import Foundation
import Metal
import UIKit

// MARK: - device

enum Device {
    /// Marketing name for a hardware identifier, best effort.
    static func marketingName(_ id: String) -> String {
        let table: [String: String] = [
            "iPhone14,2": "iPhone 13 Pro", "iPhone14,3": "iPhone 13 Pro Max",
            "iPhone14,4": "iPhone 13 mini", "iPhone14,5": "iPhone 13",
            "iPhone14,6": "iPhone SE (3rd gen)",
            "iPhone15,2": "iPhone 14 Pro", "iPhone15,3": "iPhone 14 Pro Max",
            "iPhone15,4": "iPhone 14 Plus", "iPhone15,5": "iPhone 14",
            "iPhone16,1": "iPhone 15 Pro", "iPhone16,2": "iPhone 15 Pro Max",
            "iPhone16,3": "iPhone 15", "iPhone16,4": "iPhone 15 Plus",
            "iPhone17,1": "iPhone 16 Pro", "iPhone17,2": "iPhone 16 Pro Max",
            "iPhone17,3": "iPhone 16", "iPhone17,4": "iPhone 16 Plus",
            "iPhone17,5": "iPhone 16e",
            "iPhone18,1": "iPhone 17 Pro", "iPhone18,2": "iPhone 17 Pro Max",
            "iPhone18,3": "iPhone 17", "iPhone18,4": "iPhone 17 Air",
        ]
        return table[id] ?? id
    }

    /// Hardware identifier, e.g. iPhone18,1.
    static var identifier: String {
        var sys = utsname()
        uname(&sys)
        return withUnsafePointer(to: &sys.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
    }

    /// GPU name without the "Apple" prefix and "GPU" suffix, e.g. A19 Pro.
    static var chip: String {
        let name = MTLCreateSystemDefaultDevice()?.name ?? ""
        return name
            .replacingOccurrences(of: "Apple ", with: "")
            .replacingOccurrences(of: " GPU", with: "")
    }

    static var systemVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }
}

// MARK: - logger

/// Writes a timestamped log for the whole session into <Documents>/, one file per launch.
final class Logger {
    static let shared = Logger()

    private let stamp: DateFormatter
    let logURL: URL
    var sink: ((String) -> Void)?

    private init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]

        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        logURL = docs.appendingPathComponent("session-\(f.string(from: Date())).log")

        stamp = DateFormatter()
        stamp.dateFormat = "HH:mm:ss.SSS"

        _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
        writeSessionHeader()
    }

    private func writeSessionHeader() {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? "?"
        let build = info["CFBundleVersion"] as? String ?? "?"
        let bundle = info["CFBundleIdentifier"] as? String ?? "?"
        let lines = [
            "",
            "========== JSBench session ==========",
            "started   \(ISO().string(from: Date()))",
            "device    \(Device.marketingName(Device.identifier)) (\(Device.identifier))",
            "chip      \(Device.chip)",
            "system    \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "app       \(version) (\(build))",
            "bundle    \(bundle)",
            "log       \(logURL.lastPathComponent)",
            "=====================================",
        ]
        for line in lines { append(line, toScreen: false) }
    }

    private func ISO() -> DateFormatter {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS Z"
        return f
    }

    /// Truncates the session file.
    func clear() {
        _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
        writeSessionHeader()
    }

    func log(_ message: String) { append(message) }

    func note(_ text: String) { append(text) }

    private func append(_ message: String, toScreen: Bool = true) {
        let line = message.isEmpty ? "" : "[\(stamp.string(from: Date()))] \(message)"
        // POSIX append: FileHandle raises when a write times out under load, and an uncaught
        // exception aborts the process.
        let fd = open(logURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o644)
        if fd >= 0 {
            let text = line + "\n"
            _ = text.withCString { write(fd, $0, strlen($0)) }
            fsync(fd)
            close(fd)
        }
        if !message.isEmpty { NSLog("[B27] %@", message) }
        guard toScreen else { return }
        DispatchQueue.main.async { [weak self] in self?.sink?(line) }
    }
}

// MARK: - service

/// The app is a console: it runs scripts and reports what they print. There is nothing else in it, and in
/// particular no compiled probes — the bench itself contains no experiments.
final class Bench {
    static let shared = Bench()
    private init() {}
}
