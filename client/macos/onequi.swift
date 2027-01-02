import Cocoa

// Version shown in the window titles. Single source for this app; keep equal to the crate version
// (client/core/Cargo.toml) and the Flutter pubspec, which are the project's canonical version numbers.
let oneqVersion = "0.0.19"

// MARK: - FlippedView (top→bottom layout in scroll views)
class FlippedView: NSView { override var isFlipped: Bool { true } }

// MARK: - API
final class OneqAPI {
    private static var backend: Process?
    private static var startedAt = Date.distantPast

    /// Read on each use: the port and the token change every time `oneqclient ui` starts.
    var base: URL? {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let candidates = [
            home.appendingPathComponent(".config/oneq/ui.url"),
            URL(fileURLWithPath: "/Library/Application Support/oneq/ui.url"),
            home.appendingPathComponent("Library/Application Support/oneq/ui.url"),
        ]
        for f in candidates {
            if let s = try? String(contentsOf: f, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
               !s.isEmpty, let u = URL(string: s) { return u }
        }
        return nil
    }

    /// Nothing answers at that address: start the local server this window talks to.
    static func startBackend() {
        if backend?.isRunning == true || Date().timeIntervalSince(startedAt) < 10 { return }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = ["\(home)/Library/Application Support/oneq/bin/oneqclient",
                     "/Library/Application Support/oneq/bin/oneqclient", "/usr/local/bin/oneqclient"]
        guard let exe = paths.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else { return }
        startedAt = Date()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe); p.arguments = ["ui", "--no-open"]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        if (try? p.run()) != nil { backend = p }
    }

    private func answer(_ d: Data?, _ cb: @escaping ([String:Any]?)->Void) {
        let j = d.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String:Any] }
        DispatchQueue.main.async { if j == nil { OneqAPI.startBackend() }; cb(j) }
    }
    func get(_ path: String, _ cb: @escaping ([String:Any]?)->Void) {
        guard let b = base, let u = URL(string: path, relativeTo: b) else { answer(nil, cb); return }
        URLSession.shared.dataTask(with: u) { d,_,_ in self.answer(d, cb) }.resume()
    }
    func post(_ path: String, _ body: [String:Any], _ cb: @escaping ([String:Any]?)->Void) {
        guard let b = base, let u = URL(string: path, relativeTo: b),
              let data = try? JSONSerialization.data(withJSONObject: body) else { answer(nil, cb); return }
        var req = URLRequest(url: u); req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type"); req.httpBody = data
        URLSession.shared.dataTask(with: req) { d,_,_ in self.answer(d, cb) }.resume()
    }
}

func fmtBytes(_ b: Int) -> String {
    let u = ["B","KB","MB","GB"]; var v = Double(b); var i = 0
    while v >= 1024 && i < 3 { v /= 1024; i += 1 }
    return i == 0 ? "\(b) B" : String(format: "%.1f %@", v, u[i])
}

// MARK: - Settings model (mirrors Flutter Settings)
struct OSettings {
    var relays:       [String] = []
    var community:    String   = ""
    var user:         String   = ""
    var name:         String   = ""
    var caPem:        String   = ""
    var forceRelay:   Bool     = false
    var acceptRoutes: Bool     = false
    var exitNode:     String   = ""
    var startHidden:  Bool     = false
    var autoStart:    Bool     = false
    var updateCheck:  Bool     = true

    var relaysText: String {
        get { relays.joined(separator: "\n") }
        set { relays = newValue.components(separatedBy: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
    }
    var configured: Bool { !relays.isEmpty && !community.isEmpty && !user.isEmpty }

    func toJSON() -> [String:Any] {
        let m: [String:Any] = ["relays": relays, "community": community, "user": user,
                                "name": name, "ca_pem": caPem, "force_relay": forceRelay,
                                "accept_routes": acceptRoutes, "exit_node": exitNode,
                                "start_hidden": startHidden, "auto_start": autoStart,
                                "update_check": updateCheck]
        return m
    }

    static func fromJSON(_ j: [String:Any]) -> OSettings {
        var s = OSettings()
        s.relays       = (j["relays"] as? [String]) ?? []
        s.community    = j["community"]    as? String ?? ""
        s.user         = j["user"]         as? String ?? ""
        s.name         = j["name"]         as? String ?? ""
        s.caPem        = j["ca_pem"]       as? String ?? ""
        s.forceRelay   = j["force_relay"]  as? Bool ?? false
        s.acceptRoutes = j["accept_routes"] as? Bool ?? false
        s.exitNode     = j["exit_node"]    as? String ?? ""
        s.startHidden  = j["start_hidden"] as? Bool ?? false
        s.autoStart    = j["auto_start"]   as? Bool ?? false
        s.updateCheck  = j["update_check"] as? Bool ?? true
        return s
    }
}

// MARK: - Shared state (controller)
final class OState {
    var settings   = OSettings()
    var password   = ""
    var active     = false
    var busy       = false
    var error: String?
    var snap: [String:Any]?
    var peers: [[String:Any]] { snap?["peers"] as? [[String:Any]] ?? [] }
    var updateMessage = ""
    var updateBusy  = false
    /// admin logins answered here, hidden until the node drops them
    var answered    = Set<String>()
    var seenLogins  = Set<String>()
    var loginWaiting = false
    /// ways out of the chosen exit node (see egress.dart)
    var egress: [[String:Any]] = []
    var egressSelected = "auto"
    var egressNode  = ""
    var egressAt    = Date.distantPast
}

func keyFilePath() -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return "\(home)/.config/oneq/client.key"
}

// MARK: - Settings panel (SettingsPage equivalent)
final class SettingsVC: NSViewController {
    let api: OneqAPI
    let state: OState
    var onChanged: (() -> Void)?

    // connection fields
    let relaysField   = NSTextView(); let communityField = NSTextField()
    let userField     = NSTextField(); let passwordField  = NSSecureTextField()
    let nameField     = NSTextField(); let caField        = NSTextView()
    let forceRelayChk = NSButton();   let acceptRoutesChk = NSButton()
    let exitNodePop   = NSPopUpButton()
    let startHiddenChk = NSButton();  let autoStartChk   = NSButton()
    let updateCheckChk = NSButton()
    let checkUpdateBtn = NSButton()
    let updateMsgLbl   = NSTextField(labelWithString: "")
    let saveBtn        = NSButton()
    // nothing set up yet: the settings may be sent from /admin
    let waitLbl        = NSTextField(wrappingLabelWithString: "")
    var waitTimer: Timer?
    var asking         = false
    let noteLabel      = NSTextField(labelWithString: "")

    // export
    let withKeyChk = NSButton()
    let exportFileBtn   = NSButton()
    let importFileBtn   = NSButton()

    // service
    let serviceLbl  = NSTextField(labelWithString: "Status: unknown")
    let svcStartBtn = NSButton(); let svcStopBtn = NSButton(); let svcUninstallBtn = NSButton()

    var onBack: (() -> Void)?
    private var content: NSView?
    private var builtConfigured = false

    init(api: OneqAPI, state: OState) { self.api = api; self.state = state; super.init(nibName: nil, bundle: nil) }
    required init?(coder: NSCoder) { fatalError() }

    // container: header (fixed) + scroll (fills rest)
    override func loadView() { view = NSView() }

    override func viewDidLoad() {
        super.viewDidLoad()
        buildChrome()
    }

    // called by RootVC before showing this VC
    func fillFormAndRefresh() { fillForm(); refreshService() }

    func buildChrome() {
        // header
        let header = NSView(); header.translatesAutoresizingMaskIntoConstraints = false
        let backBtn = NSButton(title: "‹ Back", target: self, action: #selector(goBack))
        backBtn.bezelStyle = .inline; backBtn.isBordered = false; backBtn.font = .systemFont(ofSize: 13)
        backBtn.translatesAutoresizingMaskIntoConstraints = false
        let titleLbl = NSTextField(labelWithString: "Settings")
        titleLbl.font = .boldSystemFont(ofSize: 13); titleLbl.translatesAutoresizingMaskIntoConstraints = false
        header.addSubview(backBtn); header.addSubview(titleLbl)
        NSLayoutConstraint.activate([
            header.heightAnchor.constraint(equalToConstant: 40),
            backBtn.leadingAnchor.constraint(equalTo: header.leadingAnchor, constant: 10),
            backBtn.centerYAnchor.constraint(equalTo: header.centerYAnchor),
            titleLbl.centerXAnchor.constraint(equalTo: header.centerXAnchor),
            titleLbl.centerYAnchor.constraint(equalTo: header.centerYAnchor),
        ])
        let sep = NSBox(); sep.boxType = .separator; sep.translatesAutoresizingMaskIntoConstraints = false
        sep.heightAnchor.constraint(equalToConstant: 1).isActive = true // without it the line takes the whole page

        // scroll view — documentView is FlippedView so layout flows top→bottom
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true; scroll.autohidesScrollers = true
        scroll.drawsBackground = false; scroll.translatesAutoresizingMaskIntoConstraints = false
        let docFV = FlippedView(); docFV.translatesAutoresizingMaskIntoConstraints = false
        scroll.documentView = docFV
        // width tracks scroll width; height grows from content via bottom spacer in buildUI
        docFV.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor).isActive = true

        view.addSubview(header); view.addSubview(sep); view.addSubview(scroll)
        NSLayoutConstraint.activate([
            header.topAnchor.constraint(equalTo: view.topAnchor),
            header.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            header.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            sep.topAnchor.constraint(equalTo: header.bottomAnchor),
            sep.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            sep.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scroll.topAnchor.constraint(equalTo: sep.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        // build fields directly into docFV (one layer, no extra wrapper)
        content = docFV
        builtConfigured = state.settings.configured
        buildUI(in: docFV)
        fillForm()
        refreshService()
    }

    @objc func goBack() { onBack?() }

    /// The page opens at "Connection", not wherever the first layout left it.
    func scrollToTop() { view.layoutSubtreeIfNeeded(); content?.scroll(.zero) }

    func fillForm() {
        // the page has two shapes (only the import, or everything but it): rebuild when that changes
        if let c = content, builtConfigured != state.settings.configured {
            c.subviews.forEach { $0.removeFromSuperview() }
            builtConfigured = state.settings.configured
            buildUI(in: c)
        }
        let s = state.settings
        let locked = state.active || state.busy
        relaysField.string   = s.relaysText
        communityField.stringValue = s.community
        userField.stringValue      = s.user
        passwordField.stringValue  = state.password
        nameField.stringValue      = s.name
        caField.string             = s.caPem
        forceRelayChk.state    = s.forceRelay   ? .on : .off
        acceptRoutesChk.state  = s.acceptRoutes  ? .on : .off
        startHiddenChk.state   = s.startHidden   ? .on : .off
        autoStartChk.state     = s.autoStart     ? .on : .off
        updateCheckChk.state   = s.updateCheck   ? .on : .off
        for f in [communityField, userField, nameField] { f.isEnabled = !locked }
        [forceRelayChk, acceptRoutesChk, startHiddenChk, autoStartChk].forEach { $0.isEnabled = !locked }
        saveBtn.isEnabled = !locked
        importFileBtn.isEnabled = !locked
        rebuildExitNodePopup(reset: true)
    }

    func readForm() {
        state.settings.relaysText  = relaysField.string
        state.settings.community   = communityField.stringValue.trimmingCharacters(in: .whitespaces)
        state.settings.user        = userField.stringValue.trimmingCharacters(in: .whitespaces)
        state.settings.name        = nameField.stringValue.trimmingCharacters(in: .whitespaces)
        state.settings.caPem       = caField.string
        state.password             = passwordField.stringValue
        state.settings.forceRelay  = forceRelayChk.state == .on
        state.settings.acceptRoutes = acceptRoutesChk.state == .on
        state.settings.startHidden  = startHiddenChk.state == .on
        state.settings.autoStart    = autoStartChk.state == .on
        state.settings.updateCheck  = updateCheckChk.state == .on
        if let sel = exitNodePop.selectedItem?.representedObject as? String { state.settings.exitNode = sel }
    }

    func rebuildExitNodePopup(reset: Bool = false) {
        var items: [(value: String, title: String)] = [("", "None — direct internet")]
        for p in state.peers where p["exit_node"] as? Bool == true {
            let nm = p["name"] as? String ?? ""; let pub = p["public_ip"] as? String ?? ""
            items.append((nm, pub.isEmpty ? nm : "\(nm)  (\(pub))"))
        }
        let saved = state.settings.exitNode
        let want = reset ? saved : (exitNodePop.selectedItem?.representedObject as? String ?? saved)
        for v in [saved, want] where !items.contains(where: { $0.value == v }) { items.append((v, "\(v)  (not seen now)")) }
        if !reset && exitNodePop.itemArray.map({ $0.title }) == items.map({ $0.title }) { return }
        exitNodePop.removeAllItems()
        for i in items {
            let it = NSMenuItem(title: i.title, action: nil, keyEquivalent: "")
            it.representedObject = i.value
            exitNodePop.menu?.addItem(it)
            if i.value == want { exitNodePop.select(it) }
        }
    }

    func say(_ msg: String, error: Bool = false) {
        noteLabel.stringValue = msg
        noteLabel.textColor   = error ? .systemRed : .systemGreen
        noteLabel.isHidden    = false
    }

    @objc func doSave() {
        readForm()
        let j = state.settings.toJSON()
        api.post("api/settings", j) { [weak self] resp in
            guard let r = resp else { self?.say("Not saved: oneqclient did not answer. Try again.", error: true); return }
            if let err = r["error"] as? String { self?.say(err, error: true) }
            else { self?.onChanged?(); self?.onBack?() } // back to the main page
        }
    }

    @objc func doCheckUpdate() {
        state.updateBusy = true; updateMsgLbl.stringValue = "Checking..."
        api.post("api/update", ["force": true]) { [weak self] resp in
            self?.state.updateBusy = false
            if let msg = resp?["message"] as? String { self?.updateMsgLbl.stringValue = msg }
            else { self?.updateMsgLbl.stringValue = "No update info available." }
        }
    }

    // Export and import always go through `oneqclient ui`, which encrypts the file with the user's password.
    private func exportText(_ done: @escaping (String) -> Void) {
        readForm()
        let body: [String:Any] = ["settings": state.settings.toJSON(), "password": state.password, "with_key": withKeyChk.state == .on]
        api.post("api/export", body) { [weak self] resp in
            if let t = resp?["text"] as? String { done(t) }
            else { self?.say("Export failed: \(resp?["error"] as? String ?? "oneqclient is not running")", error: true) }
        }
    }

    @objc func doExportFile() {
        exportText { [weak self] text in
            guard let self = self, let window = self.view.window else { return }
            let panel = NSSavePanel(); panel.nameFieldStringValue = "oneq-settings.json"
            panel.allowedFileTypes = ["json"]
            panel.beginSheetModal(for: window) { r in
                guard r == .OK, let url = panel.url else { return }
                do { try text.write(to: url, atomically: true, encoding: .utf8); self.say("Exported (encrypted) to \(url.path)") }
                catch { self.say("Export failed: \(error)", error: true) }
            }
        }
    }

    func askForSettings() {
        if state.settings.configured { waitTimer?.invalidate(); waitTimer = nil; return }
        if asking { return }
        asking = true
        api.post("api/waiting", [:]) { [weak self] resp in
            guard let self = self else { return }
            self.asking = false
            if let sj = resp?["settings"] as? [String:Any], !self.state.settings.configured {
                self.state.settings = OSettings.fromJSON(sj)
                self.fillForm(); self.say(resp?["message"] as? String ?? "Settings received."); self.onChanged?()
            } else if let code = resp?["code"] as? String {
                self.waitLbl.stringValue = "Waiting for the settings · code \(code)\nOr ask your administrator to send them from /admin to \"\(resp?["name"] as? String ?? "this Mac")\"."
            } else {
                self.waitLbl.stringValue = ""
            }
        }
    }

    /// A one-time link from /admin: the user agrees to the relay it names, then it is traded for the settings.
    func enroll(_ link: String) {
        let a = NSAlert(); a.messageText = "Set up this device?"
        let url = URLComponents(string: link)
        let relay = (url?.host ?? "?") + (url?.port.map { ":\($0)" } ?? "")
        let replaces = state.settings.configured ? "They replace the ones this Mac has now. " : ""
        a.informativeText = "The settings come from the relay \(relay)\n\n\(replaces)Accept only if your administrator gave you this."
        a.addButton(withTitle: "Set up"); a.addButton(withTitle: "Cancel")
        guard a.runModal() == .alertFirstButtonReturn else { return }
        api.post("api/enroll", ["link": link]) { [weak self] resp in
            guard let self = self else { return }
            guard let sj = resp?["settings"] as? [String:Any] else {
                self.say("Setup failed: \(resp?["error"] as? String ?? "oneqclient is not running")", error: true); return
            }
            self.state.settings = OSettings.fromJSON(sj)
            self.fillForm(); self.say(resp?["message"] as? String ?? "Set up."); self.onChanged?()
        }
    }

    private func importText(_ text: String) {
        let link = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if link.hasPrefix("oneq://") || (link.hasPrefix("https://") && link.contains("/enroll#")) { enroll(link); return }
        var pass = passwordField.stringValue
        if pass.isEmpty {
            let a = NSAlert(); a.messageText = "Password the file was encrypted with"
            let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
            a.accessoryView = field
            a.addButton(withTitle: "Import"); a.addButton(withTitle: "Cancel")
            guard a.runModal() == .alertFirstButtonReturn else { return }
            pass = field.stringValue
        }
        api.post("api/import", ["text": text, "passphrase": pass]) { [weak self] resp in
            guard let self = self else { return }
            guard let sj = resp?["settings"] as? [String:Any] else {
                self.say("Import failed: \(resp?["error"] as? String ?? "oneqclient is not running")", error: true); return
            }
            self.state.settings = OSettings.fromJSON(sj)
            if let pw = resp?["password"] as? String, !pw.isEmpty { self.state.password = pw }
            self.fillForm(); self.say(resp?["message"] as? String ?? "Imported."); self.onChanged?()
        }
    }

    @objc func doImportFile() {
        let panel = NSOpenPanel(); panel.allowedFileTypes = ["json"]
        panel.beginSheetModal(for: view.window!) { [weak self] r in
            guard let self = self, r == .OK, let url = panel.url else { return }
            do { self.importText(try String(contentsOf: url, encoding: .utf8)) }
            catch { self.say("Import failed: \(error.localizedDescription)", error: true) }
        }
    }

    var svcTimer: Timer?
    func refreshService() {
        if svcTimer == nil {
            svcTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.refreshService() }
        }
        api.get("api/status") { [weak self] j in
            guard let self = self else { return }
            let running = j?["running"] as? Bool ?? false
            let state   = (j?["snapshot"] as? [String:Any])?["state"] as? String ?? ""
            self.serviceLbl.stringValue = running ? "running (\(state))" : "not running"
            // only the action that makes sense now
            self.svcStartBtn.isHidden = running
            self.svcStopBtn.isHidden = !running
        }
    }

    @objc func doSvcAction(_ sender: NSButton) {
        let action = sender.identifier?.rawValue ?? "stop"
        svcStartBtn.isEnabled = false; svcStopBtn.isEnabled = false; svcUninstallBtn.isEnabled = false
        api.post("api/service", ["action": action]) { [weak self] resp in
            guard let self = self else { return }
            self.svcStartBtn.isEnabled = true; self.svcStopBtn.isEnabled = true; self.svcUninstallBtn.isEnabled = true
            if resp == nil { self.say("Service: oneqclient did not answer. Try again.", error: true) }
            else if let err = resp?["error"] as? String { self.say(err, error: true) }
            else { self.say("Service: \(action) done."); self.refreshService(); self.onChanged?() }
        }
    }

    // MARK: - Build UI

    func buildUI(in container: NSView) {
        let p: CGFloat = 16
        var cursor: NSView? = nil

        func head(_ t: String) -> NSTextField {
            let l = NSTextField(labelWithString: t); l.font = .boldSystemFont(ofSize: 13); return l
        }
        func sub(_ t: String) -> NSTextField {
            let l = NSTextField(labelWithString: t); l.font = .systemFont(ofSize: 11); l.textColor = .secondaryLabelColor
            l.maximumNumberOfLines = 0; l.lineBreakMode = .byWordWrapping; return l
        }
        func lbl(_ t: String) -> NSTextField {
            let l = NSTextField(labelWithString: t); l.font = .systemFont(ofSize: 11); l.textColor = .secondaryLabelColor; return l
        }
        func chk(_ t: String, _ b: NSButton) { b.setButtonType(.switch); b.title = t }
        func btn(_ b: NSButton, _ t: String, _ act: Selector) { b.title = t; b.target = self; b.action = act; b.bezelStyle = .rounded }
        func obtn(_ b: NSButton, _ t: String, _ act: Selector) { b.title = t; b.target = self; b.action = act; b.bezelStyle = .rounded }

        func addV(_ v: NSView, spacing: CGFloat = 8) {
            v.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(v)
            let topC = cursor == nil ? v.topAnchor.constraint(equalTo: container.topAnchor, constant: p)
                                     : v.topAnchor.constraint(equalTo: cursor!.bottomAnchor, constant: spacing)
            NSLayoutConstraint.activate([topC,
                v.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: p),
                v.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -p)])
            cursor = v
        }

        func addScrollTV(_ tv: NSTextView, height: CGFloat) {
            let sv = NSScrollView(); sv.hasVerticalScroller = true; sv.autohidesScrollers = true
            sv.documentView = tv; sv.borderType = .bezelBorder
            tv.isVerticallyResizable = true; tv.autoresizingMask = .width
            sv.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(sv)
            let topC = cursor == nil ? sv.topAnchor.constraint(equalTo: container.topAnchor, constant: p)
                                     : sv.topAnchor.constraint(equalTo: cursor!.bottomAnchor, constant: 4)
            NSLayoutConstraint.activate([topC, sv.heightAnchor.constraint(equalToConstant: height),
                sv.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: p),
                sv.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -p)])
            cursor = sv
        }

        func divider() {
            let box = NSBox(); box.boxType = .separator
            box.translatesAutoresizingMaskIntoConstraints = false; box.heightAnchor.constraint(equalToConstant: 1).isActive = true
            addV(box, spacing: 16)
        }

        func hrow(_ views: [NSView], spacing: CGFloat = 8) -> NSView {
            let s = NSStackView(views: views); s.spacing = spacing; s.alignment = .centerY; return s
        }

        importFileBtn.title = "Import from file…"; importFileBtn.bezelStyle = .rounded; importFileBtn.target = self; importFileBtn.action = #selector(doImportFile)

        func finish() {
            noteLabel.isHidden = true; noteLabel.font = .systemFont(ofSize: 12); noteLabel.maximumNumberOfLines = 3
            addV(noteLabel, spacing: 12)
            // bottom spacer — pins container height for scroll
            let bottom = NSView(); bottom.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(bottom)
            NSLayoutConstraint.activate([
                bottom.topAnchor.constraint(equalTo: cursor!.bottomAnchor, constant: p),
                bottom.heightAnchor.constraint(equalToConstant: 1),
                bottom.leadingAnchor.constraint(equalTo: container.leadingAnchor),
                bottom.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            ])
        }

        // nothing set up yet: only the import
        if !state.settings.configured {
            addV(hrow([importFileBtn]), spacing: p)
            waitLbl.stringValue = ""
            waitLbl.maximumNumberOfLines = 0
            addV(waitLbl, spacing: p)
            if waitTimer == nil {
                waitTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.askForSettings() }
                askForSettings()
            }
            finish()
            return
        }

        // ── Connection ──────────────────────────────────────────────────────
        addV(head("Connection"), spacing: p)
        addV(lbl("Relays (https://host:port, one per line)"), spacing: 10)
        addScrollTV(relaysField, height: 52)
        addV(lbl("Community"), spacing: 8); addV(communityField, spacing: 4)
        addV(lbl("User"), spacing: 8); addV(userField, spacing: 4)
        addV(lbl("Password (not saved)"), spacing: 8); addV(passwordField, spacing: 4)
        addV(lbl("Device name (optional)"), spacing: 8); addV(nameField, spacing: 4)
        addV(lbl("Private CA certificate, PEM (empty = public CAs)"), spacing: 8)
        addScrollTV(caField, height: 60)

        chk("Send everything through the relay", forceRelayChk); addV(forceRelayChk, spacing: 10)

        chk("Use routed networks", acceptRoutesChk); addV(acceptRoutesChk, spacing: 6)
        addV(sub("Reach the private networks routed through a gateway member."), spacing: 0)

        addV(lbl("Exit node (route internet traffic through)"), spacing: 10)
        exitNodePop.bezelStyle = .rounded; addV(exitNodePop, spacing: 4)

        chk("Start hidden in the tray", startHiddenChk); addV(startHiddenChk, spacing: 10)

        chk("Start at boot", autoStartChk); addV(autoStartChk, spacing: 6)
        addV(sub("The node runs as a background service. With this on, the service starts at boot, before anyone logs in."), spacing: 0)

        chk("Check for updates automatically", updateCheckChk); addV(updateCheckChk, spacing: 10)
        updateMsgLbl.textColor = .secondaryLabelColor; updateMsgLbl.font = .systemFont(ofSize: 12)
        checkUpdateBtn.title = "Check for updates"; checkUpdateBtn.bezelStyle = .rounded
        checkUpdateBtn.target = self; checkUpdateBtn.action = #selector(doCheckUpdate)
        addV(hrow([checkUpdateBtn, updateMsgLbl]), spacing: 6)

        saveBtn.title = "Save"; saveBtn.bezelStyle = .rounded; saveBtn.keyEquivalent = "\r"
        saveBtn.target = self; saveBtn.action = #selector(doSave)
        addV(saveBtn, spacing: 12)

        // ── Export ──────────────────────────────────────────────────────────
        divider()
        addV(head("Export"), spacing: p)
        addV(sub("The exported file is encrypted with your account password."), spacing: 4)

        chk("Include this device's node key (keeps its address; moves the identity)", withKeyChk)
        addV(withKeyChk, spacing: 10)

        exportFileBtn.title = "Export to file…"; exportFileBtn.bezelStyle = .rounded; exportFileBtn.target = self; exportFileBtn.action = #selector(doExportFile)
        addV(hrow([exportFileBtn]), spacing: 6)

        // ── Background service ──────────────────────────────────────────────
        divider()
        addV(head("Background service"), spacing: p)
        addV(sub("Keeps the node connected from boot, even when nobody is logged in and this window is closed."), spacing: 4)
        addV(serviceLbl, spacing: 8)

        svcStartBtn.title = "Start"; svcStartBtn.bezelStyle = .rounded; svcStartBtn.target = self; svcStartBtn.action = #selector(doSvcAction(_:))
        svcStartBtn.identifier = NSUserInterfaceItemIdentifier("start")
        svcStopBtn.title = "Stop"; svcStopBtn.bezelStyle = .rounded; svcStopBtn.target = self; svcStopBtn.action = #selector(doSvcAction(_:))
        svcStopBtn.identifier = NSUserInterfaceItemIdentifier("stop")
        svcUninstallBtn.title = "Uninstall"; svcUninstallBtn.bezelStyle = .rounded; svcUninstallBtn.target = self; svcUninstallBtn.action = #selector(doSvcAction(_:))
        svcUninstallBtn.identifier = NSUserInterfaceItemIdentifier("uninstall")
        addV(hrow([svcStartBtn, svcStopBtn, svcUninstallBtn]), spacing: 6)

        finish()
    }
}

// MARK: - Navigation container
final class RootVC: NSViewController {
    let api   = OneqAPI()
    let state = OState()
    lazy var mainVC = MainVC(api: api, state: state)
    lazy var settVC = SettingsVC(api: api, state: state)

    override func loadView() { view = NSView() }
    override func viewDidLoad() {
        super.viewDidLoad()
        mainVC.onOpenSettings = { [weak self] in self?.showSettings() }
        mainVC.onShowMain     = { [weak self] in self?.showMain() }
        settVC.onBack         = { [weak self] in self?.showMain() }
        settVC.onChanged      = { [weak self] in self?.mainVC.fetchStatus() }
        showMain()
        firstStatus(triesLeft: 5)
    }

    /// First start with nothing set up goes straight to the import; the local server may still be starting.
    private func firstStatus(triesLeft: Int) {
        api.get("api/status") { [weak self] j in
            guard let self = self else { return }
            guard let j = j else {
                if triesLeft > 0 { DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.firstStatus(triesLeft: triesLeft - 1) } }
                return
            }
            if let fa = j["settings"] as? [String:Any] { self.state.settings = OSettings.fromJSON(fa) }
            if !self.state.settings.configured { self.showSettings() }
        }
    }

    func showMain() {
        swap(to: mainVC)
        view.window?.title = "oneq \(oneqVersion)"
    }
    func showSettings() {
        settVC.fillForm()
        swap(to: settVC)
        view.window?.title = "oneq \(oneqVersion)"
        DispatchQueue.main.async { self.settVC.scrollToTop() }
    }
    private func swap(to child: NSViewController) {
        for c in children { c.view.removeFromSuperview(); c.removeFromParent() }
        addChild(child)
        child.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(child.view)
        NSLayoutConstraint.activate([
            child.view.topAnchor.constraint(equalTo: view.topAnchor),
            child.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            child.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            child.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
    }
}

// MARK: - Main window (HomePage equivalent)
final class MainVC: NSViewController {
    let api:   OneqAPI
    let state: OState
    var onOpenSettings: (() -> Void)?
    var onShowMain: (() -> Void)?
    init(api: OneqAPI, state: OState) { self.api = api; self.state = state; super.init(nibName: nil, bundle: nil) }
    required init?(coder: NSCoder) { fatalError() }
    var timer: Timer?

    // header
    let statusChip  = NSTextField(labelWithString: "●")
    // body
    let scrollView  = NSScrollView()
    let docView     = FlippedView()
    let bodyStack   = NSStackView()
    // static
    let configCard  = NSBox()         // "set up" card (no config)
    let connCard    = NSBox()         // configured summary card
    let connCardLbl = NSTextField(labelWithString: "")
    let pwField     = NSSecureTextField()
    let errorLbl    = NSTextField(labelWithString: "")
    let connectBtn  = NSButton()

    override func loadView() { view = NSView(frame: NSRect(x:0,y:0,width:480,height:700)) }

    override func viewDidLoad() {
        super.viewDidLoad()
        buildChrome()
        buildStaticBody()
        startPolling()
    }

    // MARK: Chrome (header + separator + scroll)
    func buildChrome() {
        let header = NSView(); header.translatesAutoresizingMaskIntoConstraints = false
        statusChip.font = .systemFont(ofSize: 13); statusChip.textColor = .secondaryLabelColor
        statusChip.translatesAutoresizingMaskIntoConstraints = false
        let gear = NSImage(named: NSImage.actionTemplateName) ?? NSImage()
        let gearBtn = NSButton(image: gear, target: self, action: #selector(openSettings))
        gearBtn.bezelStyle = .texturedRounded; gearBtn.isBordered = false; gearBtn.toolTip = "Settings"
        gearBtn.translatesAutoresizingMaskIntoConstraints = false
        header.addSubview(statusChip); header.addSubview(gearBtn)
        NSLayoutConstraint.activate([
            header.heightAnchor.constraint(equalToConstant: 40),
            statusChip.leadingAnchor.constraint(equalTo: header.leadingAnchor, constant: 14),
            statusChip.centerYAnchor.constraint(equalTo: header.centerYAnchor),
            gearBtn.trailingAnchor.constraint(equalTo: header.trailingAnchor, constant: -10),
            gearBtn.centerYAnchor.constraint(equalTo: header.centerYAnchor),
            gearBtn.widthAnchor.constraint(equalToConstant: 26), gearBtn.heightAnchor.constraint(equalToConstant: 26),
        ])
        let sep = NSBox(); sep.boxType = .separator; sep.translatesAutoresizingMaskIntoConstraints = false
        sep.heightAnchor.constraint(equalToConstant: 1).isActive = true // without it the line takes the whole page
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.hasVerticalScroller = true; scrollView.autohidesScrollers = true; scrollView.drawsBackground = false
        docView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.documentView = docView
        docView.widthAnchor.constraint(equalTo: scrollView.contentView.widthAnchor).isActive = true
        bodyStack.orientation = .vertical; bodyStack.spacing = 12; bodyStack.alignment = .leading
        bodyStack.edgeInsets = NSEdgeInsets(top: 14, left: 16, bottom: 16, right: 16)
        bodyStack.translatesAutoresizingMaskIntoConstraints = false
        docView.addSubview(bodyStack)
        NSLayoutConstraint.activate([
            bodyStack.topAnchor.constraint(equalTo: docView.topAnchor),
            bodyStack.leadingAnchor.constraint(equalTo: docView.leadingAnchor),
            bodyStack.trailingAnchor.constraint(equalTo: docView.trailingAnchor),
            bodyStack.bottomAnchor.constraint(equalTo: docView.bottomAnchor),
        ])
        view.addSubview(header); view.addSubview(sep); view.addSubview(scrollView)
        NSLayoutConstraint.activate([
            header.topAnchor.constraint(equalTo: view.topAnchor),
            header.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            header.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            sep.topAnchor.constraint(equalTo: header.bottomAnchor),
            sep.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            sep.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.topAnchor.constraint(equalTo: sep.bottomAnchor),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
    }

    // MARK: Static body rows
    func buildStaticBody() {
        // "Set up the connection" info card
        configCard.boxType = .custom; configCard.cornerRadius = 8; configCard.borderWidth = 0
        configCard.fillColor = .controlBackgroundColor; configCard.contentViewMargins = .zero
        let configIcon = NSTextField(labelWithString: "ℹ️"); configIcon.font = .systemFont(ofSize: 20)
        let configTitle = mklbl("Set up the connection", 13, .semibold)
        let configSub   = mklbl("Open Settings to import a settings file.", 12, color: .secondaryLabelColor)
        configSub.maximumNumberOfLines = 0; configSub.lineBreakMode = .byWordWrapping
        let cRow = NSStackView(views: [configIcon]); cRow.orientation = .horizontal; cRow.spacing = 10; cRow.alignment = .top
        let cText = NSStackView(views: [configTitle, configSub]); cText.orientation = .vertical; cText.spacing = 3; cText.alignment = .leading
        cRow.addArrangedSubview(cText)
        let configBtn = NSButton(title: "Open Settings →", target: self, action: #selector(openSettings))
        configBtn.bezelStyle = .inline
        let cInner = NSStackView(views: [cRow, configBtn]); cInner.orientation = .vertical; cInner.spacing = 8; cInner.alignment = .leading
        cInner.translatesAutoresizingMaskIntoConstraints = false
        configCard.contentView?.addSubview(cInner)
        pin(cInner, in: configCard, t:12,l:12,b2:12,r:12)
        addRow(configCard)

        // connection summary card (configured, not active) — hidden until first poll
        connCard.isHidden = true
        connCard.boxType = .custom; connCard.cornerRadius = 8; connCard.borderWidth = 0
        connCard.fillColor = .controlBackgroundColor; connCard.contentViewMargins = .zero
        connCardLbl.font = .systemFont(ofSize: 13); connCardLbl.maximumNumberOfLines = 0; connCardLbl.lineBreakMode = .byWordWrapping
        let editBtn = NSButton(); editBtn.image = NSImage(named: NSImage.actionTemplateName)
        editBtn.bezelStyle = .texturedRounded; editBtn.isBordered = false; editBtn.target = self; editBtn.action = #selector(openSettings)
        let spacer = NSView(); spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let ccRow = NSStackView(views: [connCardLbl, spacer, editBtn])
        ccRow.spacing = 8; ccRow.alignment = .centerY
        ccRow.translatesAutoresizingMaskIntoConstraints = false
        connCard.contentView?.addSubview(ccRow)
        pin(ccRow, in: connCard, t:10,l:12,b2:10,r:12)
        addRow(connCard)

        // password + connect
        pwField.placeholderString = "Password"
        connectBtn.title = "Connect"
        connectBtn.bezelStyle = .rounded; connectBtn.target = self; connectBtn.action = #selector(toggleConnect)
        connectBtn.setContentHuggingPriority(.required, for: .horizontal)
        let pwRow = NSStackView(views: [pwField, connectBtn]); pwRow.spacing = 8; pwRow.alignment = .centerY
        addRow(pwRow)

        errorLbl.textColor = .systemRed; errorLbl.font = .systemFont(ofSize: 12)
        errorLbl.isHidden = true; errorLbl.maximumNumberOfLines = 3; errorLbl.lineBreakMode = .byWordWrapping
        addRow(errorLbl)
    }

    func addRow(_ v: NSView) {
        bodyStack.addArrangedSubview(v)
        v.translatesAutoresizingMaskIntoConstraints = false
        v.setContentHuggingPriority(.defaultLow, for: .horizontal)
    }

    // MARK: Polling
    func startPolling() {
        fetchStatus()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.fetchStatus() }
    }
    func fetchStatus() {
        api.get("api/status") { [weak self] j in self?.applyStatus(j) }
    }

    func applyStatus(_ json: [String:Any]?) {
        guard let json = json else { return }
        state.active = json["running"] as? Bool ?? false
        let fromAPI  = json["settings"] as? [String:Any]
        // settings pushed from /admin are taken over while connected too
        let pushed = (json["snapshot"] as? [String:Any])?["pushed"] is [String:Any]
        if let fa = fromAPI, !state.active || pushed || state.settings.community.isEmpty {
            state.settings = OSettings.fromJSON(fa)
        }
        let snap  = json["snapshot"] as? [String:Any]
        let peers = snap?["peers"] as? [[String:Any]] ?? []
        state.snap = snap
        takeRequests(snap)
        refreshEgress(peers)

        // header chip
        let st = snap?["state"] as? String ?? ""
        let hasSess = peers.contains { $0["session"] as? Bool == true }
        if state.active && st == "connected" && hasSess {
            statusChip.stringValue = "●"; statusChip.textColor = .systemGreen; statusChip.toolTip = "connected"
        } else if state.active {
            statusChip.stringValue = "●"; statusChip.textColor = .systemOrange; statusChip.toolTip = st.isEmpty ? "connecting" : st
        } else {
            statusChip.stringValue = "●"; statusChip.textColor = .tertiaryLabelColor; statusChip.toolTip = "offline"
        }

        // connect button
        connectBtn.isEnabled = !state.busy
        connectBtn.title = state.busy ? (state.active ? "Disconnecting…" : "Connecting…") : (state.active ? "Disconnect" : "Connect")

        // card visibility
        let configured = state.settings.configured
        configCard.isHidden = configured || state.active
        connCard.isHidden   = !configured || state.active
        if configured && !state.active {
            let relayLine = state.settings.relays.joined(separator: "\n")
            connCardLbl.stringValue = "\(state.settings.user) @ \(state.settings.community)\n\(relayLine)"
        }
        pwField.isHidden = state.active

        rebuildDynamic(snap: snap, peers: peers)
        (parent as? RootVC)?.settVC.rebuildExitNodePopup()
    }

    // MARK: Dynamic rebuild
    func rebuildDynamic(snap: [String:Any]?, peers: [[String:Any]]) {
        let keep = 4  // configCard + connCard + pwRow + errorLbl
        for v in bodyStack.arrangedSubviews where v.identifier?.rawValue == "approval" {
            bodyStack.removeArrangedSubview(v); v.removeFromSuperview()
        }
        // the log stays open across refreshes
        let logOpen = bodyStack.arrangedSubviews.contains { $0.identifier?.rawValue == "log-box" && !$0.isHidden }
        while bodyStack.arrangedSubviews.count > keep {
            let v = bodyStack.arrangedSubviews.last!
            bodyStack.removeArrangedSubview(v); v.removeFromSuperview()
        }
        guard state.active, let snap = snap else { return }
        for (i, a) in waitingLogins(snap).enumerated() { addApprovalCard(a, at: i) }

        let ip = snap["ip"] as? String ?? ""; let prefix = snap["prefix"] as? Int ?? 0
        let comm = snap["community"] as? String ?? ""; let mtu = snap["mtu"] as? Int ?? 0
        let relay = snap["relay_connected"] as? Bool ?? false
        let tx = snap["tx_bytes"] as? Int ?? 0; let rx = snap["rx_bytes"] as? Int ?? 0
        let nat = snap["nat_type"] as? String ?? ""; let natPub = snap["nat_public"] as? String ?? ""
        let msg = snap["message"] as? String ?? ""

        // status card
        var infoText = "\(comm)  ·  MTU \(mtu)  ·  relay \(relay ? "✓" : "✗")\n↑ \(fmtBytes(tx))   ↓ \(fmtBytes(rx))"
        if !nat.isEmpty { infoText += "\nNAT: \(nat)\(natPub.isEmpty ? "" : "  ·  \(natPub)")" }
        if !msg.isEmpty { infoText += "\n\(msg)" }
        let card = mkBox(false)
        let ipL  = mklbl("\(ip)/\(prefix)", 15, .semibold)
        let infoL = mklbl(infoText, 12, color: .secondaryLabelColor)
        infoL.maximumNumberOfLines = 6; infoL.lineBreakMode = .byWordWrapping
        let cs = NSStackView(views: [ipL, infoL]); cs.orientation = .vertical; cs.alignment = .leading; cs.spacing = 4
        cs.translatesAutoresizingMaskIntoConstraints = false
        pin(cs, in: card, t:10,l:12,b2:10,r:12)
        addRow(card)

        // relays: the first one is the preferred one
        if !state.settings.relays.isEmpty {
            addRow(mklbl("Relays", 13, .semibold))
            let current = snap["relay_url"] as? String ?? ""
            for (i, r) in state.settings.relays.enumerated() {
                let on = r == current && relay
                let name = mklbl("\(on ? "☁︎ " : "  ")\(r)", 12, color: on ? .systemGreen : .labelColor)
                let sub = mklbl(r == current ? (relay ? "Connected" : "Disconnected") : "Standby", 11, color: .secondaryLabelColor)
                let sp = NSView(); sp.setContentHuggingPriority(.defaultLow, for: .horizontal)
                var views: [NSView] = [name, sub, sp]
                if i > 0 {
                    let b = NSButton(title: "Prefer", target: self, action: #selector(preferRelay(_:)))
                    b.bezelStyle = .inline; b.identifier = NSUserInterfaceItemIdentifier(r); b.isEnabled = !state.busy
                    views.append(b)
                }
                let row = NSStackView(views: views); row.spacing = 6; row.alignment = .centerY
                addRow(row)
            }
        }

        // exit node selector
        let exitPeers = peers.filter { $0["exit_node"] as? Bool == true }
        if !exitPeers.isEmpty {
            let exitBox = mkBox(true)
            let col = FlippedView(); col.translatesAutoresizingMaskIntoConstraints = false
            exitBox.contentView?.addSubview(col)
            if let cv = exitBox.contentView {
                NSLayoutConstraint.activate([col.topAnchor.constraint(equalTo: cv.topAnchor), col.bottomAnchor.constraint(equalTo: cv.bottomAnchor), col.leadingAnchor.constraint(equalTo: cv.leadingAnchor), col.trailingAnchor.constraint(equalTo: cv.trailingAnchor)])
            }
            var last: NSView? = nil
            func addExit(_ val: String, _ title: String, _ sub: String, _ enabled: Bool = true) {
                let row = makeRadioRow(val: val, title: title, sub: sub, enabled: enabled)
                col.addSubview(row); row.translatesAutoresizingMaskIntoConstraints = false
                let tc = last == nil ? row.topAnchor.constraint(equalTo: col.topAnchor) : row.topAnchor.constraint(equalTo: last!.bottomAnchor)
                NSLayoutConstraint.activate([tc, row.heightAnchor.constraint(equalToConstant: 46), row.leadingAnchor.constraint(equalTo: col.leadingAnchor), row.trailingAnchor.constraint(equalTo: col.trailingAnchor)])
                last = row
            }
            addExit("", "No exit node", "Direct internet")
            for p in exitPeers {
                let nm = p["name"] as? String ?? ""; let pip = p["ip"] as? String ?? ""
                let pub = p["public_ip"] as? String ?? ""; let on = p["online"] as? Bool ?? false
                addExit(nm, nm, pub.isEmpty ? pip : "\(pip)  ·  \(pub)", on)
            }
            last?.bottomAnchor.constraint(equalTo: col.bottomAnchor).isActive = true
            addRow(mklbl("Exit nodes", 13, .semibold))
            addRow(exitBox)
        }

        // exit address
        if !state.egress.isEmpty {
            addRow(mklbl("Exit address", 13, .semibold))
            for o in state.egress {
                let id = o["id"] as? String ?? ""; let ips = o["ips"] as? [String] ?? []
                let how = id == "auto" ? (ips.count > 1 ? "Automatic: the network behind the exit node rotates these" : "Automatic (default route)") : "Through \(id)"
                let radio = NSButton(); radio.setButtonType(.radio)
                radio.title = "\(ips.isEmpty ? "address not known yet" : ips.joined(separator: ", "))  —  \(how)"
                radio.state = id == state.egressSelected ? .on : .off
                radio.identifier = NSUserInterfaceItemIdentifier(id); radio.target = self; radio.action = #selector(egressTapped(_:))
                addRow(radio)
            }
        }

        // remote LAN
        let routes = snap["announced_routes"] as? [[String:Any]] ?? []
        if !routes.isEmpty {
            addRow(mklbl("Remote LAN", 13, .semibold))
            for r in routes {
                let gw = r["gateway"] as? String ?? ""; let via = r["via"] as? String ?? ""
                let box = NSButton(checkboxWithTitle: "\(r["net"] as? String ?? "")  —  via \(gw.isEmpty ? via : gw)", target: self, action: #selector(lanTapped(_:)))
                box.state = state.settings.acceptRoutes ? .on : .off; box.isEnabled = !state.busy
                addRow(box)
            }
        }

        // members
        addRow(mklbl("Members", 13, .semibold))

        // peer rows
        for p in peers {
            let nm = p["name"] as? String ?? ""; let pip = p["ip"] as? String ?? ""
            let on = p["online"] as? Bool ?? false; let sess = p["session"] as? Bool ?? false
            let path = p["path"] as? String ?? ""
            let col: NSColor = sess ? .systemGreen : (on ? .systemOrange : .tertiaryLabelColor)
            let icon  = mklbl(sess ? "🔒" : "🔓", 14)
            let nameL = mklbl(nm, 13, .medium)
            let ipL   = mklbl(pip, 12, color: .secondaryLabelColor)
            let tr    = mklbl(sess ? path : (on ? "connecting" : "offline"), 12, color: col)
            tr.setContentHuggingPriority(.required, for: .horizontal)
            let sp = NSView(); sp.setContentHuggingPriority(.defaultLow, for: .horizontal)
            let row = NSStackView(views: [icon, nameL, ipL, sp, tr]); row.spacing = 6; row.alignment = .centerY
            addRow(row)
        }

        // log (disclosure)
        if let logArr = snap["log"] as? [String], !logArr.isEmpty {
            let logBox = NSBox(); logBox.boxType = .custom; logBox.cornerRadius = 6; logBox.borderWidth = 1
            logBox.borderColor = .separatorColor; logBox.fillColor = .controlBackgroundColor; logBox.contentViewMargins = .zero
            let logTV = NSTextView(); logTV.string = logArr.reversed().prefix(60).joined(separator: "\n")
            logTV.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
            logTV.isEditable = false; logTV.backgroundColor = .clear
            logTV.isVerticallyResizable = true; logTV.autoresizingMask = .width
            let sv = NSScrollView(); sv.hasVerticalScroller = true; sv.autohidesScrollers = true
            sv.documentView = logTV; sv.drawsBackground = false
            sv.translatesAutoresizingMaskIntoConstraints = false
            sv.heightAnchor.constraint(equalToConstant: 120).isActive = true
            let disc = NSButton(title: "Log", target: nil, action: nil); disc.bezelStyle = .disclosure
            disc.setButtonType(.onOff); disc.state = .off
            disc.action = #selector(toggleLog(_:)); disc.target = self
            disc.translatesAutoresizingMaskIntoConstraints = false
            logBox.contentView?.addSubview(sv)
            sv.translatesAutoresizingMaskIntoConstraints = false
            if let cv = logBox.contentView {
                NSLayoutConstraint.activate([sv.topAnchor.constraint(equalTo: cv.topAnchor), sv.bottomAnchor.constraint(equalTo: cv.bottomAnchor), sv.leadingAnchor.constraint(equalTo: cv.leadingAnchor), sv.trailingAnchor.constraint(equalTo: cv.trailingAnchor)])
            }
            logBox.isHidden = !logOpen
            disc.state = logOpen ? .on : .off
            addRow(disc)
            addRow(logBox)
            disc.identifier = NSUserInterfaceItemIdentifier("log-disc")
            logBox.identifier = NSUserInterfaceItemIdentifier("log-box")
        }
    }

    // MARK: Admin logins waiting for a confirmation
    func waitingLogins(_ snap: [String:Any]) -> [[String:Any]] {
        (snap["approvals"] as? [[String:Any]] ?? []).filter { !state.answered.contains($0["key"] as? String ?? "") }
    }

    /// A new request switches to this page and brings the window up; "Settings…" of the menu is honoured here too.
    func takeRequests(_ snap: [String:Any]?) {
        if state.active, let snap = snap {
            var fresh = false
            for a in waitingLogins(snap) where state.seenLogins.insert(a["key"] as? String ?? "").inserted { fresh = true }
            if fresh {
                onShowMain?()
                NSApp.activate(ignoringOtherApps: true)
                NSApp.windows.first?.makeKeyAndOrderFront(nil)
            }
        }
        // answered on another device, or expired: nothing left to ask, so the window goes away
        if let snap = snap {
            let waiting = !(snap["approvals"] as? [[String:Any]] ?? []).isEmpty
            if state.loginWaiting && !waiting { view.window?.close() }
            state.loginWaiting = waiting
        }
        let show = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/oneq/ui.show")
        if FileManager.default.fileExists(atPath: show.path) {
            try? FileManager.default.removeItem(at: show)
            onOpenSettings?()
        }
    }

    func addApprovalCard(_ a: [String:Any], at index: Int) {
        let card = mkBox(true); card.borderColor = .systemOrange
        card.identifier = NSUserInterfaceItemIdentifier("approval")
        let agent = a["agent"] as? String ?? ""
        var lines = "Relay: \(a["relay"] as? String ?? "")\nFrom: \(a["ip"] as? String ?? "")"
        if !agent.isEmpty { lines += "\n\(agent)" }
        lines += "\nAsked \(a["age"] as? Int ?? 0) s ago\nApprove only if you are logging in right now."
        let text = NSTextField(wrappingLabelWithString: lines); text.font = .systemFont(ofSize: 12)
        func button(_ title: String, _ action: Selector) -> NSButton {
            let b = NSButton(title: title, target: self, action: action)
            b.identifier = NSUserInterfaceItemIdentifier(a["key"] as? String ?? ""); return b
        }
        let buttons = NSStackView(views: [button("Refuse", #selector(refuseLogin(_:))), button("Approve", #selector(approveLogin(_:)))])
        let col = NSStackView(views: [mklbl("Admin login waiting", 13, .semibold), text, buttons])
        col.orientation = .vertical; col.alignment = .leading; col.spacing = 6
        pin(col, in: card, t:10,l:12,b2:10,r:12)
        bodyStack.insertArrangedSubview(card, at: index)
        card.translatesAutoresizingMaskIntoConstraints = false
        card.widthAnchor.constraint(equalTo: bodyStack.widthAnchor, constant: -32).isActive = true
    }

    @objc func approveLogin(_ sender: NSButton) { decide(sender, true) }
    @objc func refuseLogin(_ sender: NSButton) { decide(sender, false) }
    private func decide(_ sender: NSButton, _ approve: Bool) {
        let key = sender.identifier?.rawValue ?? ""
        // the window closes once nothing else waits for an answer
        let last = bodyStack.arrangedSubviews.filter { $0.identifier?.rawValue == "approval" }.count <= 1
        state.answered.insert(key)
        api.post("api/approval", ["key": key, "approve": approve]) { [weak self] resp in
            if resp?["ok"] == nil {
                self?.state.answered.remove(key)
                self?.showError("Admin login: \(resp?["error"] as? String ?? "oneqclient is not running")")
            } else if last {
                self?.view.window?.close()
            }
            self?.fetchStatus()
        }
        fetchStatus()
    }

    // MARK: Changes handed to the running node
    func showError(_ msg: String) { errorLbl.stringValue = msg; errorLbl.isHidden = false }

    /// `service routing` / `service relays` ask for the administrator password; on refusal the old choice comes back.
    func apply(_ body: [String:Any], undo: @escaping () -> Void) {
        errorLbl.isHidden = true
        let save = { [weak self] in
            guard let self = self else { return }
            self.api.post("api/settings", self.state.settings.toJSON()) { _ in self.fetchStatus() }
        }
        guard state.active else { save(); return }
        state.busy = true
        api.post("api/service", body) { [weak self] resp in
            self?.state.busy = false
            if let err = resp?["error"] as? String { undo(); self?.showError(err); self?.fetchStatus() } else { save() }
        }
    }

    func applyRouting(exitNode: String, acceptRoutes: Bool) {
        let before = (state.settings.exitNode, state.settings.acceptRoutes)
        state.settings.exitNode = exitNode; state.settings.acceptRoutes = acceptRoutes
        apply(["action": "routing", "exit_node": exitNode, "accept_routes": acceptRoutes]) { [weak self] in
            self?.state.settings.exitNode = before.0; self?.state.settings.acceptRoutes = before.1
        }
    }

    @objc func lanTapped(_ sender: NSButton) { applyRouting(exitNode: state.settings.exitNode, acceptRoutes: sender.state == .on) }

    @objc func preferRelay(_ sender: NSButton) {
        let relay = sender.identifier?.rawValue ?? ""
        let before = state.settings.relays
        guard !state.busy, before.contains(relay) else { return }
        state.settings.relays = [relay] + before.filter { $0 != relay }
        apply(["action": "relays", "relays": state.settings.relays]) { [weak self] in self?.state.settings.relays = before }
    }

    // MARK: Exit address (served by the exit node on its mesh address)
    func refreshEgress(_ peers: [[String:Any]]) {
        let peer = peers.first { $0["exit_node"] as? Bool == true && $0["session"] as? Bool == true && ($0["name"] as? String) == state.settings.exitNode }
        let ip = state.active ? (peer?["ip"] as? String ?? "") : ""
        if ip == state.egressNode && (ip.isEmpty || Date().timeIntervalSince(state.egressAt) < 30) { return }
        if ip != state.egressNode { state.egress = [] }
        state.egressNode = ip; state.egressAt = Date()
        if !ip.isEmpty { egressRequest(ip, select: nil) }
    }

    func egressRequest(_ ip: String, select: String?) {
        guard let url = URL(string: "http://\(ip):8470/v1/egress") else { return }
        var req = URLRequest(url: url, timeoutInterval: 8)
        if let id = select {
            req.httpMethod = "POST"
            req.setValue("1", forHTTPHeaderField: "X-Oneq")
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["id": id])
        }
        let config = URLSessionConfiguration.ephemeral; config.connectionProxyDictionary = [:]
        let session = URLSession(configuration: config)
        session.dataTask(with: req) { [weak self] data, resp, err in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            let j = ok ? data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String:Any] } : nil
            DispatchQueue.main.async {
                guard let self = self, ip == self.state.egressNode else { return }
                let options = j?["egress"] as? [[String:Any]] ?? []
                // nothing to show when there is only one way out with one address
                if options.count > 1 || options.contains(where: { ($0["ips"] as? [String] ?? []).count > 1 }) {
                    self.state.egress = options; self.state.egressSelected = j?["selected"] as? String ?? "auto"
                } else if select == nil {
                    self.state.egress = []
                } else {
                    self.showError("exit node: \(err?.localizedDescription ?? "refused")")
                }
            }
        }.resume()
        session.finishTasksAndInvalidate()
    }

    @objc func egressTapped(_ sender: NSButton) {
        if !state.egressNode.isEmpty { egressRequest(state.egressNode, select: sender.identifier?.rawValue ?? "auto") }
    }

    @objc func toggleLog(_ sender: NSButton) {
        for v in bodyStack.arrangedSubviews {
            if v.identifier?.rawValue == "log-box" { v.isHidden = sender.state == .off }
        }
    }

    func makeRadioRow(val: String, title: String, sub: String, enabled: Bool) -> NSView {
        let row = FlippedView()
        let radio = NSButton(); radio.setButtonType(.radio); radio.title = ""
        radio.state = (state.settings.exitNode == val) ? .on : .off
        radio.identifier = NSUserInterfaceItemIdentifier("exit:\(val)")
        radio.target = self; radio.action = #selector(radioTapped(_:)); radio.isEnabled = enabled
        radio.translatesAutoresizingMaskIntoConstraints = false
        let tl = mklbl(title, 13, color: enabled ? .labelColor : .tertiaryLabelColor)
        let sl = mklbl(sub, 11, color: .secondaryLabelColor)
        let col = NSStackView(views: [tl, sl]); col.orientation = .vertical; col.spacing = 2; col.alignment = .leading
        col.translatesAutoresizingMaskIntoConstraints = false
        row.addSubview(radio); row.addSubview(col)
        NSLayoutConstraint.activate([radio.leadingAnchor.constraint(equalTo: row.leadingAnchor, constant: 12), radio.centerYAnchor.constraint(equalTo: row.centerYAnchor), col.leadingAnchor.constraint(equalTo: radio.trailingAnchor, constant: 6), col.trailingAnchor.constraint(equalTo: row.trailingAnchor, constant: -12), col.centerYAnchor.constraint(equalTo: row.centerYAnchor)])
        if !enabled { row.alphaValue = 0.4 }
        return row
    }

    @objc func radioTapped(_ sender: NSButton) {
        let id = sender.identifier?.rawValue ?? ""; let val = id.hasPrefix("exit:") ? String(id.dropFirst(5)) : ""
        func walk(_ v: NSView) { for sub in v.subviews { if let btn = sub as? NSButton, let bid = btn.identifier?.rawValue, bid.hasPrefix("exit:") { btn.state = bid == "exit:\(val)" ? .on : .off }; walk(sub) } }
        walk(bodyStack)
        applyRouting(exitNode: val, acceptRoutes: state.settings.acceptRoutes)
    }

    @objc func toggleConnect() {
        errorLbl.isHidden = true; state.busy = true
        connectBtn.isEnabled = false
        if state.active {
            connectBtn.title = "Disconnecting…"
            api.post("api/service", ["action": "stop"]) { [weak self] _ in
                self?.state.busy = false; self?.fetchStatus()
            }
        } else {
            let pw = pwField.stringValue
            guard !pw.isEmpty else {
                state.busy = false; errorLbl.stringValue = "Enter the password."; errorLbl.isHidden = false
                connectBtn.isEnabled = true; return
            }
            state.password = pw; connectBtn.title = "Connecting…"
            let j = state.settings.toJSON()
            api.post("api/connect", ["settings": j, "password": pw]) { [weak self] resp in
                self?.state.busy = false
                if let err = resp?["error"] as? String { self?.errorLbl.stringValue = err; self?.errorLbl.isHidden = false }
                self?.fetchStatus()
            }
        }
    }

    @objc func openSettings() {
        onOpenSettings?()
    }

    // MARK: UI helpers
    func mklbl(_ t: String, _ sz: CGFloat = 13, _ w: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
        let f = NSTextField(labelWithString: t); f.font = .systemFont(ofSize: sz, weight: w)
        f.textColor = color; f.lineBreakMode = .byTruncatingTail; return f
    }
    func mkBox(_ border: Bool) -> NSBox {
        let b = NSBox(); b.boxType = .custom; b.cornerRadius = 8; b.borderWidth = border ? 1 : 0
        b.borderColor = .separatorColor; b.fillColor = .controlBackgroundColor; b.contentViewMargins = .zero; return b
    }
    func pin(_ v: NSView, in b: NSBox, t: CGFloat, l: CGFloat, b2: CGFloat = 0, r: CGFloat) {
        v.translatesAutoresizingMaskIntoConstraints = false
        guard let cv = b.contentView else { return }
        cv.addSubview(v)
        NSLayoutConstraint.activate([v.topAnchor.constraint(equalTo: cv.topAnchor, constant: t), v.bottomAnchor.constraint(equalTo: cv.bottomAnchor, constant: -b2), v.leadingAnchor.constraint(equalTo: cv.leadingAnchor, constant: l), v.trailingAnchor.constraint(equalTo: cv.trailingAnchor, constant: -r)])
    }
}

// MARK: - App
class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    private var pendingLink: String? // a oneq:// link that arrived before the window
    func applicationDidFinishLaunching(_ n: Notification) {
        if OneqAPI().base == nil { OneqAPI.startBackend() } // later failures start it too
        let root = RootVC()
        window = NSWindow(contentViewController: root); window.title = "oneq \(oneqVersion)"
        window.setContentSize(NSSize(width: 480, height: 700)); window.minSize = NSSize(width: 380, height: 500)
        window.setFrameAutosaveName("OneqUI"); window.isReleasedWhenClosed = false
        window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        openPendingLink()
    }
    func application(_ application: NSApplication, open urls: [URL]) {
        guard let u = urls.first(where: { $0.scheme == "oneq" }) else { return }
        pendingLink = u.absoluteString
        if window != nil { openPendingLink() }
    }
    private func openPendingLink() {
        guard let link = pendingLink, let root = window.contentViewController as? RootVC else { return }
        pendingLink = nil
        window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async { root.showSettings(); root.settVC.enroll(link) }
    }
    // closing the window only hides it, as on Windows: the password stays in memory and a login request can show it
    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ s: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        return true
    }
}

let app = NSApplication.shared; app.setActivationPolicy(.regular)
let del = AppDelegate(); app.delegate = del; app.run()
