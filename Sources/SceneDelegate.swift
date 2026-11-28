import UIKit

/// The scene delegate exists because of a hard runtime check, not by preference.
///
/// Apps linked against the current iOS SDK must adopt scene lifecycle: without a
/// `UIApplicationSceneManifest` UIKit traps at launch inside
/// `UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption`, before any of our
/// code runs. The GitHub `macos-15` image built with an older SDK and only logged a
/// warning; the CI runner's Xcode 27.1 made it fatal, which is why the app stopped
/// launching once the build moved to that toolchain.
@objc(SceneDelegate)
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene,
               willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = BenchRoot.makeRoot()
        window.makeKeyAndVisible()
        self.window = window
    }
}

/// Shared tab construction, used by the scene delegate.
enum BenchRoot {
    /// Two tabs: the console where scripts arrive and print, and the settings screen.
    static func makeRoot() -> UIViewController {
        let tabs = UITabBarController()
        let console = UINavigationController(rootViewController: ConsoleViewController())
        console.tabBarItem = UITabBarItem(title: "Console", image: UIImage(systemName: "terminal"), tag: 0)
        let settings = UINavigationController(rootViewController: SettingsViewController())
        settings.tabBarItem = UITabBarItem(title: "Settings", image: UIImage(systemName: "gearshape"), tag: 1)
        tabs.viewControllers = [console, settings]
        return tabs
    }
}
