import Foundation
import Darwin

/// Keeps a long run alive.
///
/// The C part installs handlers for the fatal signals, writes a record of the fault from inside the handler
/// with `write(2)`, and jumps back to the point where the guarded block started. A fault inside a script
/// therefore costs one script, not the process.
final class CrashGuard {

    static let shared = CrashGuard()

    private var installed = false

    private init() {}

    func install() {
        guard !installed else { return }
        installed = true
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let path = documents.appendingPathComponent("crash.log").path
        _ = b27_guard_install(path)
        NSSetUncaughtExceptionHandler { exception in
            CrashGuard.shared.note("exception \(exception.name.rawValue): \(exception.reason ?? "")\n")
        }
        note("guard installed\n")
    }

    /// Appends a line to the crash log, from signal context or from ordinary code.
    func note(_ text: String) {
        text.withCString { b27_guard_note($0) }
    }

    /// Runs `body` with the guard armed. Returns true when a fault was caught and the block did not finish.
    @discardableResult
    func protect(_ body: @escaping () -> Void) -> Bool {
        let box = Block(body)
        return b27_guard_run(guardTrampoline, Unmanaged.passUnretained(box).toOpaque()) != 0
    }

    var hits: Int { Int(b27_guard_hits()) }

    /// The last fault the C side recorded, as one line.
    var lastFault: String { String(cString: b27_guard_last()) }
}

private final class Block {
    let body: () -> Void
    init(_ body: @escaping () -> Void) { self.body = body }
}

private func guardTrampoline(_ context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    Unmanaged<Block>.fromOpaque(context).takeUnretainedValue().body()
}
