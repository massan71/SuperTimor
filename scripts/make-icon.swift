// Disegna l'icona dell'app (1024×1024) e crea Resources/AppIcon.icns.
// Uso: swift scripts/make-icon.swift
import AppKit

let size: CGFloat = 1024
let out = URL(fileURLWithPath: "Resources")

func shieldPath(in r: CGRect) -> NSBezierPath {
    // Scudo: spalle arrotondate in alto, punta in basso.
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
    return p
}

let image = NSImage(size: NSSize(width: size, height: size), flipped: false) { _ in
    let ctx = NSGraphicsContext.current!.cgContext

    // Sfondo: quadrato arrotondato in stile macOS, con margine e ombra.
    let inset: CGFloat = 100
    let bg = CGRect(x: inset, y: inset, width: size - 2 * inset, height: size - 2 * inset)
    let bgPath = NSBezierPath(roundedRect: bg, xRadius: 185, yRadius: 185)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
    NSColor.black.setFill(); bgPath.fill()
    ctx.restoreGState()
    ctx.saveGState()
    bgPath.addClip()
    NSGradient(colors: [NSColor(red: 0.05, green: 0.11, blue: 0.24, alpha: 1),
                        NSColor(red: 0.04, green: 0.30, blue: 0.42, alpha: 1)])!
        .draw(in: bg, angle: 70)
    // Cerchi del radar sullo sfondo.
    NSColor.white.withAlphaComponent(0.06).setStroke()
    for k in 1...4 {
        let rad = CGFloat(k) * 120
        let c = NSBezierPath(ovalIn: CGRect(x: size / 2 - rad, y: size / 2 - rad, width: 2 * rad, height: 2 * rad))
        c.lineWidth = 6; c.stroke()
    }
    ctx.restoreGState()

    // Scudo bianco con leggero gradiente.
    let shieldRect = CGRect(x: 292, y: 228, width: 440, height: 560)
    let shield = shieldPath(in: shieldRect)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: NSColor.black.withAlphaComponent(0.4).cgColor)
    NSColor.white.setFill(); shield.fill()
    ctx.restoreGState()
    ctx.saveGState()
    shield.addClip()
    NSGradient(colors: [NSColor(white: 1, alpha: 1), NSColor(red: 0.84, green: 0.92, blue: 0.97, alpha: 1)])!
        .draw(in: shieldRect, angle: -90)
    // Fascio di scansione.
    let beam = CGRect(x: shieldRect.minX, y: 470, width: shieldRect.width, height: 120)
    NSGradient(colors: [NSColor(red: 0.1, green: 0.85, blue: 0.75, alpha: 0),
                        NSColor(red: 0.1, green: 0.85, blue: 0.75, alpha: 0.45),
                        NSColor(red: 0.1, green: 0.85, blue: 0.75, alpha: 0)])!
        .draw(in: beam, angle: 90)
    NSColor(red: 0.1, green: 0.75, blue: 0.68, alpha: 0.9).setFill()
    NSBezierPath(rect: CGRect(x: shieldRect.minX, y: 526, width: shieldRect.width, height: 8)).fill()
    ctx.restoreGState()

    // Spunta.
    let check = NSBezierPath()
    check.move(to: NSPoint(x: 405, y: 500))
    check.line(to: NSPoint(x: 482, y: 420))
    check.line(to: NSPoint(x: 628, y: 600))
    check.lineWidth = 58; check.lineCapStyle = .round; check.lineJoinStyle = .round
    NSColor(red: 0.04, green: 0.30, blue: 0.42, alpha: 1).setStroke()
    check.stroke()
    return true
}

func png(_ img: NSImage, _ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: px, height: px)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    img.draw(in: NSRect(x: 0, y: 0, width: px, height: px))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let iconset = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AppIcon.iconset")
try? FileManager.default.removeItem(at: iconset)
try! FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
try! FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    try! png(image, base).write(to: iconset.appendingPathComponent("icon_\(base)x\(base).png"))
    try! png(image, base * 2).write(to: iconset.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
try! png(image, 1024).write(to: out.appendingPathComponent("AppIcon.png"))
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", iconset.path, "-o", out.appendingPathComponent("AppIcon.icns").path]
try! p.run(); p.waitUntilExit()
print(p.terminationStatus == 0 ? "Creato Resources/AppIcon.icns" : "iconutil non riuscito")
