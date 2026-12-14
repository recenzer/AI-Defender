import AppKit
import CoreGraphics

let apps = NSRunningApplication.runningApplications(withBundleIdentifier: "io.github.recenzer.ai-defender")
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
