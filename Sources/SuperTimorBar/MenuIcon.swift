import AppKit
import SwiftUI

/// Icona della barra dei menu: lo stesso scudo dell'icona dell'app, disegnato come immagine
/// «template», così macOS la colora da solo per il tema chiaro, scuro e per lo stato selezionato.
enum MenuIcon {
    enum State { case ok, warning, danger, scanning }

    static func image(_ state: State) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { rect in
            let r = rect.insetBy(dx: 2.5, dy: 1.2)
            let p = NSBezierPath()
            func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: r.minX + x * r.width, y: r.minY + y * r.height) }
            p.move(to: pt(0.5, 1.0))
            p.curve(to: pt(0.0, 0.84), controlPoint1: pt(0.33, 0.93), controlPoint2: pt(0.16, 0.88))
            p.line(to: pt(0.0, 0.52))
            p.curve(to: pt(0.5, 0.0), controlPoint1: pt(0.0, 0.25), controlPoint2: pt(0.2, 0.1))
            p.curve(to: pt(1.0, 0.52), controlPoint1: pt(0.8, 0.1), controlPoint2: pt(1.0, 0.25))
            p.line(to: pt(1.0, 0.84))
            p.curve(to: pt(0.5, 1.0), controlPoint1: pt(0.84, 0.88), controlPoint2: pt(0.67, 0.93))
            p.close()
            NSColor.black.set()

            switch state {
            case .ok:
                p.lineWidth = 1.4; p.stroke()
                let c = NSBezierPath()
                c.move(to: pt(0.27, 0.52)); c.line(to: pt(0.44, 0.34)); c.line(to: pt(0.74, 0.68))
                c.lineWidth = 1.6; c.lineCapStyle = .round; c.lineJoinStyle = .round; c.stroke()
            case .warning, .danger:
                if state == .danger { p.fill() } else { p.lineWidth = 1.4; p.stroke() }
                // Punto esclamativo: «bucato» nello scudo pieno, disegnato su quello vuoto.
                let ctx = NSGraphicsContext.current!
                if state == .danger { ctx.compositingOperation = .clear }
                let bar = NSBezierPath(roundedRect: NSRect(x: pt(0.5, 0).x - 0.9, y: pt(0, 0.42).y, width: 1.8, height: r.height * 0.36),
                                       xRadius: 0.9, yRadius: 0.9)
                bar.fill()
                NSBezierPath(ovalIn: NSRect(x: pt(0.5, 0).x - 1.05, y: pt(0, 0.2).y, width: 2.1, height: 2.1)).fill()
                ctx.compositingOperation = .sourceOver
            case .scanning:
                p.lineWidth = 1.4; p.stroke()
                // Fascio di scansione orizzontale.
                NSGraphicsContext.saveGraphicsState()
                p.addClip()
                NSBezierPath(rect: NSRect(x: r.minX, y: pt(0, 0.5).y - 0.8, width: r.width, height: 1.6)).fill()
                NSColor.black.withAlphaComponent(0.3).set()
                NSBezierPath(rect: NSRect(x: r.minX, y: pt(0, 0.5).y - 3.8, width: r.width, height: 3)).fill()
                NSGraphicsContext.restoreGraphicsState()
            }
            return true
        }
        img.isTemplate = true
        img.accessibilityDescription = "SuperTimor"
        return img
    }
}
