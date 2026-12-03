import AppKit
import Foundation

// Build with Sources/App/GuardArtwork.swift to share the exact same vector glyph.
@main
struct MakeIcon {
    static func main() throws {
        let root = URL(fileURLWithPath: CommandLine.arguments[1])
        let iconset = root.appendingPathComponent("build/AppIcon.iconset")
        try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
        for size in [16, 32, 64, 128, 256, 512, 1024] {
            let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
                bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)
            let c = NSGraphicsContext.current!.cgContext
            let s = CGFloat(size)
            c.translateBy(x: 0, y: s); c.scaleBy(x: 1, y: -1)
            let colors = CGColorSpaceCreateDeviceRGB()
            let tile = CGPath(roundedRect: CGRect(x: 0.055*s, y: 0.055*s, width: 0.89*s, height: 0.89*s),
                              cornerWidth: 0.2*s, cornerHeight: 0.2*s, transform: nil)
            c.saveGState()
            c.addPath(tile); c.clip()
            let backdrop = CGGradient(colorsSpace: colors, colors: [
                NSColor(calibratedRed: 0.98, green: 0.96, blue: 0.93, alpha: 1).cgColor,
                NSColor(calibratedRed: 0.81, green: 0.78, blue: 0.73, alpha: 1).cgColor
            ] as CFArray, locations: [0, 1])!
            c.drawLinearGradient(backdrop, start: CGPoint(x: 0.2*s, y: 0), end: CGPoint(x: 0.8*s, y: s), options: [])
            c.restoreGState()
            c.addPath(tile); c.setLineWidth(0.009*s)
            c.setStrokeColor(NSColor.white.withAlphaComponent(0.7).cgColor); c.strokePath()

            let shield = GuardArtwork.shield(in: CGRect(x: 0.07*s, y: 0.06*s, width: 0.86*s, height: 0.86*s))
            c.saveGState()
            c.setShadow(offset: CGSize(width: 0, height: 0.018*s), blur: 0.035*s,
                        color: NSColor(calibratedWhite: 0.2, alpha: 0.12).cgColor)
            c.addPath(shield); c.setFillColor(NSColor.white.withAlphaComponent(0.24).cgColor); c.fillPath()
            c.restoreGState()
            c.saveGState(); c.addPath(shield); c.clip()
            let glass = CGGradient(colorsSpace: colors, colors: [NSColor.white.withAlphaComponent(0.68).cgColor,
                NSColor.white.withAlphaComponent(0.08).cgColor] as CFArray, locations: [0, 1])!
            c.drawLinearGradient(glass, start: CGPoint(x: 0.25*s, y: 0.15*s), end: CGPoint(x: 0.75*s, y: 0.85*s), options: [])
            c.restoreGState()
            c.saveGState(); c.addPath(shield); c.setLineWidth(max(1, 0.012*s))
            c.replacePathWithStrokedPath(); c.clip()
            let rim = CGGradient(colorsSpace: colors, colors: [NSColor.white.withAlphaComponent(0.95).cgColor,
                NSColor(calibratedWhite: 0.52, alpha: 0.45).cgColor] as CFArray, locations: [0, 1])!
            c.drawLinearGradient(rim, start: CGPoint(x: 0.1*s, y: 0.1*s), end: CGPoint(x: 0.9*s, y: 0.9*s), options: [])
            c.restoreGState()
            c.addPath(GuardArtwork.clawd(in: CGRect(x: 0.29*s, y: 0.325*s, width: 0.42*s, height: 0.315*s)))
            c.setFillColor(GuardArtwork.clay.cgColor); c.fillPath(using: .evenOdd)
            c.addPath(GuardArtwork.eyes(in: CGRect(x: 0.29*s, y: 0.325*s, width: 0.42*s, height: 0.315*s)))
            c.setFillColor(NSColor(calibratedRed: 0.23, green: 0.16, blue: 0.13, alpha: 1).cgColor); c.fillPath()
            NSGraphicsContext.restoreGraphicsState()
            let name: String
            if size == 1024 { name = "icon_512x512@2x.png" }
            else if size == 64 { name = "icon_32x32@2x.png" }
            else { name = "icon_\(size)x\(size).png" }
            try image.representation(using: .png, properties: [:])!.write(to: iconset.appendingPathComponent(name))
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
        process.arguments = ["-c", "icns", iconset.path, "-o", root.appendingPathComponent("Resources/AppIcon.icns").path]
        try process.run(); process.waitUntilExit()
        guard process.terminationStatus == 0 else { fatalError("Icon generation failed") }
    }
}
