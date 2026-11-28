import Foundation

/// How the bench is driven.
///
/// In `.offline` the console is editable and a script can be run from the app itself, including one picked from
/// the Files app. In `.server` the console only displays what arrives over the network: the code field is read
/// only and there is no run button, because the machine on the network is the one driving.
enum BenchMode: String {
    case offline
    case server

    private static let key = "bench.mode"

    static var current: BenchMode {
        get { BenchMode(rawValue: UserDefaults.standard.string(forKey: key) ?? "") ?? .server }
        set {
            guard newValue != current else { return }
            UserDefaults.standard.set(newValue.rawValue, forKey: key)
            NotificationCenter.default.post(name: .benchModeChanged, object: newValue)
        }
    }
}

extension Notification.Name {
    static let benchModeChanged = Notification.Name("bench.mode.changed")
}
