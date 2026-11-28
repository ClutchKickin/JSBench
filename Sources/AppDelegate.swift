import UIKit

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        CrashGuard.shared.install()
        Logger.shared.log("app launched, guard installed")

        // A watchdog: a script that runs for minutes is not necessarily stuck, but the host should see it.
        Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { _ in
            let state = Exec.currentActivity
            if state.contains("activity running") {
                CrashGuard.shared.note("watchdog: script still running\n")
            }
        }
        return true
    }

    func application(_ application: UIApplication,
                     configurationForConnecting connectingSceneSession: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: "Default Configuration",
                                                 sessionRole: connectingSceneSession.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }
}
