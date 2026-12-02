// Draws Resources/AppIcon.png (1024², artwork on the 824² macOS icon grid).
//   swift Scripts/make-icon.swift Resources/AppIcon.png
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let out = CommandLine.arguments.dropFirst().first ?? "Resources/AppIcon.png"
let space = CGColorSpace(name: CGColorSpace.sRGB)!
let ctx = CGContext(data: nil, width: 1024, height: 1024, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
func rgb(_ r: Double, _ g: Double, _ b: Double, _ a: Double = 1) -> CGColor { CGColor(srgbRed: r, green: g, blue: b, alpha: a) }
func gradient(_ colors: [CGColor], _ stops: [CGFloat]) -> CGGradient { CGGradient(colorsSpace: space, colors: colors as CFArray, locations: stops)! }

let tile = CGRect(x: 100, y: 100, width: 824, height: 824)
let shape = CGPath(roundedRect: tile, cornerWidth: 186, cornerHeight: 186, transform: nil)

// Soft drop shadow under the tile.
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: rgb(0, 0, 0, 0.35))
ctx.addPath(shape); ctx.setFillColor(rgb(0.05, 0.04, 0.12)); ctx.fillPath()
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(shape); ctx.clip()

// Dusk sky.
ctx.drawLinearGradient(gradient([rgb(1.0, 0.64, 0.32), rgb(0.93, 0.36, 0.35), rgb(0.42, 0.19, 0.45), rgb(0.10, 0.08, 0.26), rgb(0.04, 0.03, 0.11)],
                                [0, 0.16, 0.42, 0.72, 1]),
                       start: CGPoint(x: 0, y: 250), end: CGPoint(x: 0, y: 924), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
// Sun glow on the horizon.
let sun = CGPoint(x: 512, y: 300)
ctx.drawRadialGradient(gradient([rgb(1, 0.88, 0.6, 0.9), rgb(1, 0.6, 0.35, 0.3), rgb(1, 0.4, 0.3, 0)], [0, 0.35, 1]),
                       startCenter: sun, startRadius: 0, endCenter: sun, endRadius: 420, options: [])
// Stars.
var seed: UInt64 = 42
func rnd() -> CGFloat { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return CGFloat(seed >> 33) / CGFloat(1 << 31) }
for _ in 0..<60 {
    let p = CGPoint(x: 100 + rnd() * 824, y: 620 + rnd() * 300), r = 1.5 + rnd() * 2.5
    ctx.setFillColor(rgb(1, 0.97, 0.9, 0.3 + Double(rnd()) * 0.6))
    ctx.fillEllipse(in: CGRect(x: p.x, y: p.y, width: r, height: r))
}
// Mesas.
for (i, color) in [rgb(0.40, 0.19, 0.38), rgb(0.20, 0.10, 0.24), rgb(0.09, 0.05, 0.13)].enumerated() {
    let path = CGMutablePath()
    let base: CGFloat = 330 - CGFloat(i) * 62
    path.move(to: CGPoint(x: 100, y: 100))
    var x: CGFloat = 100
    while x <= 940 {
        let t = Double(x) / 824 * .pi * 2
        let h = (sin(t * 2 + Double(i) * 2) * 30 + sin(t * 5 + Double(i)) * 16) / 22
        path.addLine(to: CGPoint(x: x, y: base + CGFloat(h.rounded(.down)) * 22))
        x += 14
    }
    path.addLine(to: CGPoint(x: 924, y: 100)); path.closeSubpath()
    ctx.addPath(path); ctx.setFillColor(color); ctx.fillPath()
}

// The gimbal, mid-nod: handle, arm, and a head tipped toward the viewer.
func rounded(_ r: CGRect, _ radius: CGFloat) -> CGPath { CGPath(roundedRect: r, cornerWidth: radius, cornerHeight: radius, transform: nil) }
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 36, color: rgb(0, 0, 0, 0.5))
let handle = CGRect(x: 446, y: 60, width: 150, height: 420)
ctx.saveGState(); ctx.addPath(rounded(handle, 44)); ctx.clip()
ctx.drawLinearGradient(gradient([rgb(0.34, 0.33, 0.37), rgb(0.12, 0.11, 0.15)], [0, 1]),
                       start: CGPoint(x: handle.minX, y: 0), end: CGPoint(x: handle.maxX, y: 0), options: [])
ctx.restoreGState()
ctx.setShadow(offset: .zero, blur: 0, color: nil)
// Its little screen.
let screen = CGRect(x: 478, y: 300, width: 86, height: 132)
ctx.saveGState(); ctx.addPath(rounded(screen, 18)); ctx.clip()
ctx.drawLinearGradient(gradient([rgb(1.0, 0.66, 0.32), rgb(0.95, 0.38, 0.36), rgb(0.36, 0.27, 0.75)], [0, 0.5, 1]),
                       start: CGPoint(x: 0, y: screen.minY), end: CGPoint(x: 0, y: screen.maxY), options: [])
ctx.restoreGState()
// Arm.
ctx.setFillColor(rgb(0.16, 0.15, 0.19))
ctx.addPath(rounded(CGRect(x: 350, y: 440, width: 44, height: 190), 22)); ctx.fillPath()
ctx.addPath(rounded(CGRect(x: 350, y: 440, width: 170, height: 44), 22)); ctx.fillPath()
// Head, tilted.
ctx.saveGState()
ctx.translateBy(x: 520, y: 640); ctx.rotate(by: -0.14)
ctx.setShadow(offset: CGSize(width: 0, height: -16), blur: 40, color: rgb(0, 0, 0, 0.55))
let head = CGRect(x: -128, y: -128, width: 256, height: 256)
ctx.addPath(rounded(head, 72)); ctx.setFillColor(rgb(0.2, 0.19, 0.23)); ctx.fillPath()
ctx.setShadow(offset: .zero, blur: 0, color: nil)
ctx.saveGState(); ctx.addPath(rounded(head, 72)); ctx.clip()
ctx.drawLinearGradient(gradient([rgb(0.42, 0.41, 0.46), rgb(0.14, 0.13, 0.17)], [0, 1]),
                       start: CGPoint(x: head.minX, y: head.maxY), end: CGPoint(x: head.maxX, y: head.minY), options: [])
ctx.restoreGState()
ctx.addPath(rounded(head.insetBy(dx: 2, dy: 2), 70)); ctx.setStrokeColor(rgb(1, 1, 1, 0.16)); ctx.setLineWidth(4); ctx.strokePath()
ctx.setFillColor(rgb(0.02, 0.02, 0.04)); ctx.fillEllipse(in: head.insetBy(dx: 34, dy: 34))
ctx.drawRadialGradient(gradient([rgb(0.50, 0.40, 0.95), rgb(0.16, 0.11, 0.40), rgb(0.02, 0.02, 0.05)], [0, 0.55, 1]),
                       startCenter: CGPoint(x: -10, y: 12), startRadius: 0, endCenter: .zero, endRadius: 70, options: [])
ctx.setFillColor(rgb(1, 1, 1, 0.8)); ctx.fillEllipse(in: CGRect(x: -44, y: 20, width: 26, height: 26))
ctx.setFillColor(rgb(1, 1, 1, 0.35)); ctx.fillEllipse(in: CGRect(x: 14, y: -36, width: 12, height: 12))
ctx.restoreGState()
ctx.restoreGState()

let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: out) as CFURL, UTType.png.identifier as CFString, 1, nil)!
CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
CGImageDestinationFinalize(dest)
print("wrote \(out)")
