# oneq on macOS (Flutter runner)

The core builds as `liboneq_core.dylib` (`cargo build --release -p oneq-core --target aarch64-apple-darwin` / `x86_64-apple-darwin`,
tun-rs creates a `utun` device) and the sandbox is off in the entitlements. The app needs:

1. `liboneq_core.dylib` in `Contents/Frameworks` of the app (an Xcode "Copy Files" phase), signed.
2. Root to create the utun device: start the app with `sudo`, or add a privileged helper (SMAppService daemon) that runs
   `oneq_prepare/oneq_run` and that the UI talks to instead of loading the library itself.
3. Notarisation if the app is distributed outside the App Store.
