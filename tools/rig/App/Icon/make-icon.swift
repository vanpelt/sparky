// Draws Rig's app icon: two lenses, the a7 V's and the Pocket's, overlapping, with the shared
// take lit red where they meet. Same proportions as `RigMark` in the app.
//
//   swift Icon/make-icon.swift Sources/Assets.xcassets/AppIcon.appiconset
//
// Writes the light, dark and tinted 1024 px icons iOS asks for.
import AppKit
import CoreGraphics

let size: CGFloat = 1024
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."

func rgb(_ hex: UInt32, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255, alpha: alpha)
}

struct Style {
    let name: String
    let background: (CGColor, CGColor)?
    let body: CGColor
    let glass: (CGColor, CGColor)
    let take: (CGColor, CGColor)
    let glow: CGColor?
    let highlight: CGFloat
}

let styles = [
    // Anodised aluminium plate, graphite lenses: the cheese plate the cameras share.
    Style(name: "light", background: (rgb(0xEEEFEC), rgb(0xC9CCC7)), body: rgb(0x1E2125),
          glass: (rgb(0x4A525C), rgb(0x24292F)), take: (rgb(0xFF4A3D), rgb(0xD9221A)),
          glow: rgb(0xF0302A, 0.35), highlight: 0.22),
    Style(name: "dark", background: (rgb(0x2A2D31), rgb(0x121315)), body: rgb(0xD5D8D3),
          glass: (rgb(0x6B727A), rgb(0x3A3F45)), take: (rgb(0xFF5045), rgb(0xE0261D)),
          glow: rgb(0xF0302A, 0.5), highlight: 0.18),
    // Grey on transparent; iOS tints it. The take is brightest so it carries the tint colour.
    Style(name: "tinted", background: nil, body: rgb(0x8A8A8A),
          glass: (rgb(0x5A5A5A), rgb(0x3C3C3C)), take: (rgb(0xFFFFFF), rgb(0xE6E6E6)),
          glow: nil, highlight: 0.12),
]

// The mark, 0.74 of the icon wide, centred.
let width = size * 0.74
let bigR = width * 0.361, smallR = width * 0.25
let x0 = (size - width) / 2
let big = CGRect(x: x0, y: size / 2 - bigR, width: 2 * bigR, height: 2 * bigR)
let small = CGRect(x: x0 + width - 2 * smallR, y: size / 2 - smallR, width: 2 * smallR, height: 2 * smallR)

func linear(_ ctx: CGContext, _ colors: (CGColor, CGColor), _ rect: CGRect) {
    let gradient = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: [colors.0, colors.1] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(gradient, start: CGPoint(x: rect.minX, y: rect.maxY), end: CGPoint(x: rect.maxX, y: rect.minY), options: [])
}

func lens(_ ctx: CGContext, _ rect: CGRect, _ style: Style) {
    ctx.setFillColor(style.body)
    ctx.fillEllipse(in: rect)
    let glass = rect.insetBy(dx: rect.width * 0.18, dy: rect.width * 0.18)
    ctx.saveGState()
    ctx.addEllipse(in: glass)
    ctx.clip()
    linear(ctx, style.glass, glass)
    // A soft reflection, upper left, so it reads as glass.
    let shine = CGRect(x: glass.minX + glass.width * 0.16, y: glass.midY + glass.height * 0.06,
                       width: glass.width * 0.38, height: glass.height * 0.28)
    ctx.setFillColor(CGColor(gray: 1, alpha: style.highlight))
    ctx.fillEllipse(in: shine)
    ctx.restoreGState()
}

for style in styles {
    let ctx = CGContext(data: nil, width: Int(size), height: Int(size), bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let canvas = CGRect(x: 0, y: 0, width: size, height: size)
    if let background = style.background {
        ctx.saveGState()
        let gradient = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                                  colors: [background.0, background.1] as CFArray, locations: [0, 1])!
        ctx.drawLinearGradient(gradient, start: CGPoint(x: 0, y: size), end: CGPoint(x: 0, y: 0), options: [])
        ctx.restoreGState()
    }
    // A soft contact shadow under the lenses, on the light plate only.
    if style.name == "light" {
        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 40, color: rgb(0x000000, 0.28))
        ctx.setFillColor(style.body)
        ctx.fillEllipse(in: big)
        ctx.fillEllipse(in: small)
        ctx.restoreGState()
    }
    lens(ctx, big, style)
    lens(ctx, small, style)
    // The take: where the lenses overlap.
    ctx.saveGState()
    if let glow = style.glow { ctx.setShadow(offset: .zero, blur: 36, color: glow) }
    ctx.beginTransparencyLayer(auxiliaryInfo: nil)
    ctx.addEllipse(in: big)
    ctx.clip()
    ctx.addEllipse(in: small)
    ctx.clip()
    linear(ctx, style.take, big.union(small))
    ctx.endTransparencyLayer()
    ctx.restoreGState()
    _ = canvas

    let image = ctx.makeImage()!
    let rep = NSBitmapImageRep(cgImage: image)
    let url = URL(fileURLWithPath: out).appendingPathComponent("icon-\(style.name).png")
    try! rep.representation(using: .png, properties: [:])!.write(to: url)
    print("Wrote \(url.path)")
}
