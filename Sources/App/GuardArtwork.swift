import AppKit
import CoreGraphics

/// One vector drawing for the window, menu bar, and application icon.
enum GuardArtwork {
    static let clay = NSColor(calibratedRed: 0.79, green: 0.39, blue: 0.28, alpha: 1)
    static let panelClawdColor = NSColor(srgbRed: 217 / 255, green: 119 / 255, blue: 87 / 255, alpha: 1)
    static let panelClawdGrid = CGSize(width: 24, height: 16)

    /// Opaque outline of Claude Code's front-facing Clawd-Still.png, on its original pixel grid.
    static func panelClawdBody(in rect: CGRect) -> CGPath {
        let body = CGMutablePath()
        body.addLines(between: [
            .init(x: 4, y: 0), .init(x: 20, y: 0), .init(x: 20, y: 4), .init(x: 24, y: 4),
            .init(x: 24, y: 8), .init(x: 20, y: 8), .init(x: 20, y: 16), .init(x: 18, y: 16),
            .init(x: 18, y: 12), .init(x: 16, y: 12), .init(x: 16, y: 16), .init(x: 14, y: 16),
            .init(x: 14, y: 12), .init(x: 10, y: 12), .init(x: 10, y: 16), .init(x: 8, y: 16),
            .init(x: 8, y: 12), .init(x: 6, y: 12), .init(x: 6, y: 16), .init(x: 4, y: 16),
            .init(x: 4, y: 8), .init(x: 0, y: 8), .init(x: 0, y: 4), .init(x: 4, y: 4)
        ])
        body.closeSubpath()
        var transform = CGAffineTransform(translationX: rect.minX, y: rect.minY)
            .scaledBy(x: rect.width / panelClawdGrid.width, y: rect.height / panelClawdGrid.height)
        return body.copy(using: &transform)!
    }

    /// Coordinates use a 100 × 100 canvas, with the origin at the top left.
    static func shield(in rect: CGRect) -> CGPath {
        let p = CGMutablePath()
        p.move(to: CGPoint(x: 50, y: 5))
        p.addCurve(to: CGPoint(x: 84, y: 17), control1: CGPoint(x: 63, y: 12), control2: CGPoint(x: 72, y: 15))
        p.addLine(to: CGPoint(x: 81, y: 49))
        p.addCurve(to: CGPoint(x: 50, y: 93), control1: CGPoint(x: 79, y: 69), control2: CGPoint(x: 65, y: 84))
        p.addCurve(to: CGPoint(x: 19, y: 49), control1: CGPoint(x: 35, y: 84), control2: CGPoint(x: 21, y: 69))
        p.addLine(to: CGPoint(x: 16, y: 17))
        p.addCurve(to: CGPoint(x: 50, y: 5), control1: CGPoint(x: 28, y: 15), control2: CGPoint(x: 37, y: 12))
        p.closeSubpath()
        var transform = CGAffineTransform(translationX: rect.minX, y: rect.minY)
            .scaledBy(x: rect.width / 100, y: rect.height / 100)
        return p.copy(using: &transform)!
    }

    /// Clawd's blocky body, raised arms, four little feet, and two cutout eyes.
    static func clawd(in rect: CGRect, cutOutEyes: Bool = true) -> CGPath {
        let p = CGMutablePath()
        let outline: [CGPoint] = [
            .init(x: 2, y: 1), .init(x: 11, y: 1), .init(x: 11, y: 2),
            .init(x: 13, y: 2), .init(x: 13, y: 5), .init(x: 12, y: 5),
            .init(x: 12, y: 3), .init(x: 11, y: 3), .init(x: 11, y: 6),
            .init(x: 10, y: 6), .init(x: 10, y: 7), .init(x: 11, y: 7),
            .init(x: 11, y: 8), .init(x: 9, y: 8), .init(x: 9, y: 7),
            .init(x: 8, y: 7), .init(x: 8, y: 8), .init(x: 7, y: 8),
            .init(x: 7, y: 6), .init(x: 6, y: 6), .init(x: 6, y: 8),
            .init(x: 5, y: 8), .init(x: 5, y: 7), .init(x: 4, y: 7),
            .init(x: 4, y: 8), .init(x: 2, y: 8), .init(x: 2, y: 7),
            .init(x: 3, y: 7), .init(x: 3, y: 6), .init(x: 2, y: 6),
            .init(x: 2, y: 3), .init(x: 1, y: 3), .init(x: 1, y: 5),
            .init(x: 0, y: 5), .init(x: 0, y: 2), .init(x: 2, y: 2)
        ]
        p.addLines(between: outline)
        p.closeSubpath()
        if cutOutEyes {
            p.addRect(CGRect(x: 4, y: 2.6, width: 1, height: 1.6))
            p.addRect(CGRect(x: 8, y: 2.6, width: 1, height: 1.6))
        }
        var transform = CGAffineTransform(translationX: rect.minX, y: rect.minY)
            .scaledBy(x: rect.width / 13, y: rect.height / 9)
        return p.copy(using: &transform)!
    }

    static func eyes(in rect: CGRect) -> CGPath {
        let p = CGMutablePath()
        for x: CGFloat in [4, 8] {
            p.addRect(CGRect(x: rect.minX + x * rect.width / 13, y: rect.minY + 2.6 * rect.height / 9,
                             width: rect.width / 13, height: 1.6 * rect.height / 9))
        }
        return p
    }

    enum Badge: Equatable { case off, checking, protected, attention }

    static func menuIcon(_ badge: Badge = .off) -> NSImage {
        let image = NSImage(size: NSSize(width: 26, height: 22), flipped: true) { bounds in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            context.setStrokeColor(NSColor.black.cgColor)
            context.setFillColor(NSColor.black.cgColor)
            context.setLineWidth(1.2)
            context.setLineJoin(.round)
            context.addPath(shield(in: CGRect(x: 0, y: 0.5, width: 20, height: 21)))
            context.strokePath()
            context.addPath(clawd(in: CGRect(x: 4.25, y: 6.8, width: 11.5, height: 8)))
            context.fillPath(using: .evenOdd)
            context.setLineWidth(1.6)
            context.setLineCap(.round)
            switch badge {
            case .off:
                context.move(to: CGPoint(x: 19, y: 12.5))
                context.addLine(to: CGPoint(x: 24, y: 17.5))
                context.move(to: CGPoint(x: 24, y: 12.5))
                context.addLine(to: CGPoint(x: 19, y: 17.5))
                context.strokePath()
            case .checking:
                context.fillEllipse(in: CGRect(x: 20, y: 13, width: 3.2, height: 3.2))
            case .protected:
                context.move(to: CGPoint(x: 18.5, y: 15))
                context.addLine(to: CGPoint(x: 20.5, y: 17))
                context.addLine(to: CGPoint(x: 24.5, y: 12.5))
                context.strokePath()
            case .attention:
                context.move(to: CGPoint(x: 21.5, y: 10.5))
                context.addLine(to: CGPoint(x: 21.5, y: 14.5))
                context.strokePath()
                context.fillEllipse(in: CGRect(x: 20.75, y: 16, width: 1.5, height: 1.5))
            }
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Жучок Claude в щите"
        return image
    }
}
