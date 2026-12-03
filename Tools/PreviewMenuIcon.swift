import AppKit

@main
struct PreviewMenuIcon {
    static func main() throws {
        let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 240, pixelsHigh: 72,
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
            colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
        let c = NSGraphicsContext.current!.cgContext
        c.setFillColor(NSColor(calibratedWhite: 0.96, alpha: 1).cgColor)
        c.fill(CGRect(x: 0, y: 0, width: 120, height: 72))
        c.setFillColor(NSColor(calibratedWhite: 0.12, alpha: 1).cgColor)
        c.fill(CGRect(x: 120, y: 0, width: 120, height: 72))
        for (offset, color) in [(CGFloat(40), NSColor.black), (CGFloat(160), NSColor.white)] {
            c.saveGState()
            c.translateBy(x: offset, y: 58)
            c.scaleBy(x: 2, y: -2)
            c.setStrokeColor(color.cgColor); c.setFillColor(color.cgColor); c.setLineWidth(1.2); c.setLineJoin(.round)
            c.addPath(GuardArtwork.shield(in: CGRect(x: 0, y: 0.5, width: 20, height: 21)))
            c.strokePath()
            c.addPath(GuardArtwork.clawd(in: CGRect(x: 4.25, y: 6.8, width: 11.5, height: 8)))
            c.fillPath(using: .evenOdd)
            c.restoreGState()
        }
        NSGraphicsContext.restoreGraphicsState()
        try bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
    }
}
