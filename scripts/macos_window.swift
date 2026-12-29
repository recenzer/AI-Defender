import AppKit
import CoreGraphics

let args = CommandLine.arguments
guard args.count == 2 || args.count == 3 || args.count == 4 else { exit(2) }
let bundle = URL(fileURLWithPath: args[1]).standardizedFileURL.resolvingSymlinksInPath().path
let apps = NSRunningApplication.runningApplications(withBundleIdentifier: "io.github.recenzer.ai-defender")
    .filter { !$0.isTerminated && $0.bundleURL?.standardizedFileURL.resolvingSymlinksInPath().path == bundle }
if args.count >= 3 {
    guard let pid = Int32(args[2]), pid > 0 else { exit(2) }
    guard let app = apps.first(where: { $0.processIdentifier == pid }) else { exit(1) }
    if args.count == 3 { exit(0) }
    if args[3] == "terminate" { exit(app.terminate() ? 0 : 3) }
    if args[3] == "force" { exit(app.forceTerminate() ? 0 : 3) }
    exit(2)
}
let pids = Set(apps.map { Int($0.processIdentifier) })
let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                         kCGNullWindowID) as? [[String: Any]] ?? []
for window in windows {
    guard let pid = window[kCGWindowOwnerPID as String] as? Int, pids.contains(pid),
          let layer = window[kCGWindowLayer as String] as? Int, layer == 0,
          let id = window[kCGWindowNumber as String] as? Int,
          let bounds = window[kCGWindowBounds as String] as? [String: NSNumber],
          let width = bounds["Width"], let height = bounds["Height"],
          width.doubleValue >= 400, height.doubleValue >= 300
    else { continue }
    print("\(pid) \(id)")
    exit(0)
}
exit(1)
