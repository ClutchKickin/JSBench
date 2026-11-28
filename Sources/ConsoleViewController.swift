import UIKit
import UniformTypeIdentifiers

/// Console: the script and its output, in two panes of the same size.
///
/// Server mode: read only, driven from the network. Offline mode: editable, with an Open Script and a Run item in
/// the bottom toolbar, which is where system apps put actions of this kind.
final class ConsoleViewController: UIViewController, UIDocumentPickerDelegate {

    static weak var shared: ConsoleViewController?

    private let bench = Bench.shared
    private let addressLabel = UILabel()
    private let codeView = UITextView()
    private let outputView = UITextView()
    private let statusLabel = UILabel()
    private let toolbar = UIToolbar()
    private var runItem: UIBarButtonItem!
    private var openItem: UIBarButtonItem!

    override func viewDidLoad() {
        super.viewDidLoad()
        ConsoleViewController.shared = self
        title = "Console"
        view.backgroundColor = .systemBackground

        addressLabel.font = .preferredFont(forTextStyle: .footnote)
        addressLabel.textColor = .secondaryLabel
        addressLabel.numberOfLines = 2

        statusLabel.font = .preferredFont(forTextStyle: .footnote)
        statusLabel.textColor = .secondaryLabel

        for view in [codeView, outputView] {
            view.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
            view.backgroundColor = .secondarySystemBackground
            view.layer.cornerRadius = 10
            view.textContainerInset = UIEdgeInsets(top: 10, left: 8, bottom: 10, right: 8)
            view.autocapitalizationType = .none
            view.autocorrectionType = .no
            view.spellCheckingType = .no
            view.smartQuotesType = .no
            view.smartDashesType = .no
        }
        outputView.isEditable = false
        codeView.text = "// Scripts sent to /exec appear here."

        let panes = UIStackView(arrangedSubviews: [codeView, outputView])
        panes.axis = .vertical
        panes.distribution = .fillEqually
        panes.spacing = 8

        let stack = UIStackView(arrangedSubviews: [addressLabel, statusLabel, panes])
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        runItem = UIBarButtonItem(title: "Run", style: .done, target: self, action: #selector(runLocal))
        openItem = UIBarButtonItem(title: "Open Script", style: .plain, target: self, action: #selector(openScript))
        let space = UIBarButtonItem(systemItem: .flexibleSpace)
        toolbar.items = [openItem, space, runItem]
        toolbar.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(toolbar)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 12),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -16),

            toolbar.topAnchor.constraint(equalTo: stack.bottomAnchor, constant: 12),
            toolbar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            toolbar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            toolbar.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor),
        ])

        NotificationCenter.default.addObserver(self, selector: #selector(applyMode),
                                               name: .benchModeChanged, object: nil)
        applyMode()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        applyMode()
    }

    @objc private func applyMode() {
        let offline = BenchMode.current == .offline
        addressLabel.isHidden = offline
        codeView.isEditable = offline
        toolbar.isHidden = !offline
        if !RemoteControl.shared.isRunning { RemoteControl.shared.start(target: bench) }
        statusLabel.text = offline ? "Offline" : "Server"
        updateAddress()
    }

    private func updateAddress() {
        addressLabel.text = RemoteControl.shared.isRunning
            ? "\(RemoteControl.address()):\(RemoteControl.port) · token \(RemoteControl.token)"
            : "Start the server to run scripts from this network."
    }

    @objc private func runLocal() {
        codeView.resignFirstResponder()
        outputView.text = "running…"
        let script = codeView.text ?? ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let result = JSBench.shared.run(script)
            DispatchQueue.main.async {
                self.outputView.text = result
                self.statusLabel.text = "Last run \(Self.stamp.string(from: Date()))"
            }
        }
    }

    @objc private func openScript() {
        let types: [UTType] = [.plainText, .sourceCode, .text, UTType(filenameExtension: "js") ?? .plainText]
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
        picker.delegate = self
        picker.allowsMultipleSelection = false
        present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first, let text = try? String(contentsOf: url, encoding: .utf8) else {
            statusLabel.text = "Could not read that file"
            return
        }
        codeView.text = text
        statusLabel.text = url.lastPathComponent
    }

    /// Called from the network path: the script goes to the top pane, its output below.
    func present(script: String, output: String) {
        codeView.text = script
        outputView.text = output
        statusLabel.text = "Last run \(Self.stamp.string(from: Date()))"
        outputView.scrollRangeToVisible(NSRange(location: outputView.text.count, length: 0))
    }

    private static let stamp: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()
}

/// Settings: the server switch, the author links, the project, and this build and device.
final class SettingsViewController: UITableViewController {

    private struct Row {
        let title: String
        let value: String
        let action: (() -> Void)?
        let toggle: Bool
    }

    private struct Section {
        let title: String?
        let rows: [Row]
    }

    private var sections: [Section] = []
    private let modeSwitch = UISwitch()

    init() {
        super.init(style: .insetGrouped)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not used")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Settings"
        modeSwitch.isOn = BenchMode.current == .server
        modeSwitch.addTarget(self, action: #selector(toggleMode), for: .valueChanged)
        sections = makeSections()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
    }

    @objc private func toggleMode() {
        BenchMode.current = modeSwitch.isOn ? .server : .offline
    }

    private func makeSections() -> [Section] {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? "?"
        let build = info["CFBundleVersion"] as? String ?? "?"
        let bundle = info["CFBundleIdentifier"] as? String ?? "?"

        func open(_ text: String) -> (() -> Void)? {
            guard let url = URL(string: text) else { return nil }
            return { UIApplication.shared.open(url) }
        }

        return [
            Section(title: "Connection", rows: [
                Row(title: "Server", value: "", action: nil, toggle: true),
            ]),
            Section(title: "Author", rows: [
                Row(title: "GitHub", value: "@SKVLENT", action: open("https://github.com/SKVLENT"), toggle: false),
                Row(title: "X", value: "@SKVLENT", action: open("https://x.com/SKVLENT"), toggle: false),
            ]),
            Section(title: "Project", rows: [
                Row(title: "Repository", value: "JSBench",
                    action: open("https://github.com/SKVLENT/JSBench"), toggle: false),
            ]),
            Section(title: "App", rows: [
                Row(title: "Version", value: version, action: nil, toggle: false),
                Row(title: "Build", value: build, action: nil, toggle: false),
                Row(title: "Bundle", value: bundle, action: nil, toggle: false),
            ]),
            Section(title: "Device", rows: [
                Row(title: "Model", value: Device.marketingName(Device.identifier), action: nil, toggle: false),
                Row(title: "Identifier", value: Device.identifier, action: nil, toggle: false),
                Row(title: "Chip", value: Device.chip, action: nil, toggle: false),
                Row(title: "System", value: ProcessInfo.processInfo.operatingSystemVersionString, action: nil, toggle: false),
            ]),
        ]
    }

    override func numberOfSections(in tableView: UITableView) -> Int {
        sections.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        sections[section].rows.count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        sections[section].title
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let row = sections[indexPath.section].rows[indexPath.row]
        var content = cell.defaultContentConfiguration()
        content.text = row.title
        content.secondaryText = row.value
        content.secondaryTextProperties.color = row.action == nil ? .secondaryLabel : .tintColor
        cell.contentConfiguration = content
        if row.toggle {
            cell.accessoryView = modeSwitch
            cell.selectionStyle = .none
        } else {
            cell.accessoryView = nil
            cell.accessoryType = row.action == nil ? .none : .disclosureIndicator
            cell.selectionStyle = row.action == nil ? .none : .default
        }
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        sections[indexPath.section].rows[indexPath.row].action?()
    }

}
