import SwiftUI

struct GuardEmblem: View {
    private enum Expression { case neutral, curious, happy, focused, worried }

    let state: GuardController.State
    let checking: Bool
    let attention: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    private var expression: Expression {
        if state == .setup { return .neutral }
        if attention || state == .error { return .worried }
        if checking { return .curious }
        return state == .allowed ? .happy : .focused
    }

    private var accent: Color {
        switch state {
        case .setup: return Color(nsColor: GuardArtwork.clay)
        case .loading, .checking: return Color(red: 0.91, green: 0.54, blue: 0.39)
        case .allowed where !attention: return colorScheme == .dark
            ? Color(red: 0.48, green: 0.78, blue: 0.60)
            : Color(red: 0.22, green: 0.56, blue: 0.37)
        case .allowed, .blocked, .error: return colorScheme == .dark
            ? Color(red: 0.96, green: 0.70, blue: 0.34)
            : Color(red: 0.72, green: 0.41, blue: 0.12)
        }
    }

    var body: some View {
        Group {
            if checking && !reduceMotion {
                TimelineView(.animation(minimumInterval: 1.0 / 30)) { frame in
                    let pulse = (1 + sin(frame.date.timeIntervalSinceReferenceDate * .pi / 1.6)) / 2
                    artwork(glow: pulse)
                }
            } else {
                artwork(glow: 0)
            }
        }
        .frame(width: 104, height: 104)
        .accessibilityHidden(true)
    }

    private func artwork(glow: Double) -> some View {
        Canvas { context, size in
            let shield = Path(GuardArtwork.shield(in: CGRect(x: 5, y: 3, width: 94, height: 98)))
            let outline = state == .setup ? Color.primary.opacity(0.26) : accent.opacity(0.72)
            var halo = context
            halo.addFilter(.blur(radius: 13))
            halo.fill(shield, with: .color(accent.opacity(0.09 + glow * 0.14)))
            context.fill(shield, with: .linearGradient(
                Gradient(stops: [
                    .init(color: .white.opacity(0.27 + glow * 0.20), location: 0),
                    .init(color: accent.opacity(0.16 + glow * 0.12), location: 0.45),
                    .init(color: accent.opacity(0.035), location: 1)
                ]),
                startPoint: CGPoint(x: 20, y: 1), endPoint: CGPoint(x: 89, y: 95)
            ))
            context.stroke(shield, with: .color(outline), style: StrokeStyle(lineWidth: 1.35, lineJoin: .round))

            let creature = CGRect(x: 28, y: 33, width: 48, height: 32)
            context.fill(Path(GuardArtwork.panelClawdBody(in: creature)),
                         with: .color(Color(nsColor: GuardArtwork.panelClawdColor)))
            context.fill(face(in: creature), with: .color(.black))
            if checking || state == .allowed || state == .blocked || state == .error {
                drawBadge(in: context)
            }
        }
    }

    private func face(in rect: CGRect) -> Path {
        var face = Path()
        let width = rect.width / GuardArtwork.panelClawdGrid.width
        let height = rect.height / GuardArtwork.panelClawdGrid.height
        func pixel(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) {
            face.addRect(CGRect(x: rect.minX + x * width, y: rect.minY + y * height,
                                width: w * width, height: h * height))
        }
        switch expression {
        case .neutral:
            pixel(6, 2, 2, 2)
            pixel(16, 2, 2, 2)
        case .curious:
            pixel(7, 2, 2, 2)
            pixel(17, 3, 2, 2)
            pixel(11, 6, 2, 1)
            pixel(10, 7, 1, 1)
            pixel(13, 7, 1, 1)
            pixel(11, 8, 2, 1)
        case .happy:
            pixel(6, 3, 3, 1)
            pixel(15, 3, 3, 1)
            pixel(9, 6, 1, 2)
            pixel(14, 6, 1, 2)
            pixel(10, 8, 4, 1)
        case .focused:
            pixel(6, 2, 2, 1)
            pixel(8, 3, 1, 1)
            pixel(16, 2, 2, 1)
            pixel(15, 3, 1, 1)
            pixel(7, 4, 2, 1)
            pixel(15, 4, 2, 1)
            pixel(10, 8, 4, 1)
        case .worried:
            pixel(7, 1, 2, 1)
            pixel(15, 1, 2, 1)
            pixel(6, 3, 2, 2)
            pixel(16, 3, 2, 2)
            pixel(11, 7, 2, 1)
            pixel(10, 8, 1, 1)
            pixel(13, 8, 1, 1)
        }
        return face
    }

    private func drawBadge(in context: GraphicsContext) {
        let medal = Path(ellipseIn: CGRect(x: 72, y: 68, width: 23, height: 23))
        let fill = state == .allowed && !checking && !attention ? Color(red: 0.17, green: 0.41, blue: 0.28)
            : Color(red: 0.48, green: 0.31, blue: 0.16)
        context.fill(medal, with: .color(fill))
        context.stroke(medal, with: .color(accent.opacity(0.85)), lineWidth: 1.1)
        var symbol = Path()
        if !attention && (checking || state == .blocked) {
            context.fill(Path(ellipseIn: CGRect(x: 81, y: 77, width: 5, height: 5)), with: .color(.white))
            return
        } else if !attention && state == .allowed {
            symbol.move(to: CGPoint(x: 78.1, y: 79.8))
            symbol.addLine(to: CGPoint(x: 81.8, y: 83.3))
            symbol.addLine(to: CGPoint(x: 88.8, y: 75.7))
        } else {
            symbol.move(to: CGPoint(x: 83.5, y: 74.4))
            symbol.addLine(to: CGPoint(x: 83.5, y: 81))
            context.fill(Path(ellipseIn: CGRect(x: 82.4, y: 83, width: 2.2, height: 2.2)), with: .color(.white))
        }
        context.stroke(symbol, with: .color(.white), style: StrokeStyle(lineWidth: 1.8, lineCap: .round, lineJoin: .round))
    }
}
