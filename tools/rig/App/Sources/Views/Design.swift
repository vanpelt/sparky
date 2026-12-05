import SwiftUI

/// Rig's few colours and type styles. Everything else is the system's, so the app reads as an
/// iPhone app first; the character is in the mark and in how state is shown.
extension Color {
    /// Rolling. The red of a tally lamp, a touch warmer than system red so it holds in sunlight.
    static let tally = Color(red: 0.94, green: 0.19, blue: 0.16)
    /// The cameras agree.
    static let cue = Color(red: 0.18, green: 0.70, blue: 0.44)
    /// A setting differs between the cameras.
    static let drift = Color(red: 0.95, green: 0.63, blue: 0.19)
}

extension Font {
    /// Numbers that matter at arm's length: the take clock, frame rates. SF Pro Expanded with
    /// figures that don't jitter as they count.
    static func readout(_ size: CGFloat, _ weight: Font.Weight = .semibold) -> Font {
        .system(size: size, weight: weight).width(.expanded).monospacedDigit()
    }
}

/// The Rig mark: the a7 V's lens and the Pocket's lens, overlapping. The overlap is the shared
/// take; it lights only when both cameras are rolling. A camera rolling alone lights its own
/// rim, so a one-sided take is visible at a glance.
struct RigMark: View {
    var sony: Lamp = .off
    var pocket: Lamp = .off
    /// Breathe the overlap while rolling (off with Reduce Motion).
    var animated = true

    enum Lamp {
        case off, standby, rolling
    }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        GeometryReader { geometry in
            let g = Geometry(width: geometry.size.width)
            let both = sony == .rolling && pocket == .rolling
            ZStack(alignment: .topLeading) {
                lens(g.big, lamp: sony)
                lens(g.small, lamp: pocket)
                overlap(g)
                    .fill(both ? Color.tally : body2.opacity(0.55))
                    .shadow(color: both ? .tally.opacity(0.7) : .clear, radius: g.width * 0.06)
                    .phaseAnimator([false, true], trigger: both) { view, phase in
                        view.opacity(both && animated && !reduceMotion && phase ? 0.78 : 1)
                    } animation: { _ in .easeInOut(duration: 1.1) }
            }
            .frame(width: g.width, height: g.height)
        }
        .aspectRatio(Geometry.aspect, contentMode: .fit)
    }

    /// Lens bodies: graphite on light, pale aluminium on dark.
    private var body1: Color { scheme == .dark ? Color(white: 0.86) : Color(white: 0.16) }
    /// The idle overlap.
    private var body2: Color { scheme == .dark ? Color(white: 0.55) : Color(white: 0.42) }
    private var glassTop: Color { Color(red: 0.29, green: 0.32, blue: 0.36) }
    private var glassBottom: Color { Color(red: 0.14, green: 0.16, blue: 0.18) }

    private func lens(_ circle: Geometry.Circle, lamp: Lamp) -> some View {
        ZStack {
            Circle().fill(body1.opacity(lamp == .off ? 0.35 : 1))
            // The glass: lit from the upper left, with a soft reflection, as in the icon.
            Circle()
                .fill(LinearGradient(colors: [glassTop, glassBottom], startPoint: .topLeading, endPoint: .bottomTrailing))
                .overlay(alignment: .topLeading) {
                    Ellipse()
                        .fill(.white.opacity(0.22))
                        .frame(width: circle.r * 0.5, height: circle.r * 0.36)
                        .offset(x: circle.r * 0.2, y: circle.r * 0.2)
                }
                .opacity(lamp == .off ? 0.3 : 1)
                .padding(circle.r * 0.36)
            if lamp == .rolling {
                Circle().strokeBorder(Color.tally, lineWidth: max(2, circle.r * 0.1))
            }
        }
        .frame(width: circle.r * 2, height: circle.r * 2)
        .offset(x: circle.x - circle.r, y: circle.y - circle.r)
    }

    private func overlap(_ g: Geometry) -> Path {
        let big = Path(ellipseIn: g.big.rect)
        let small = Path(ellipseIn: g.small.rect)
        return big.intersection(small)
    }

    /// Proportions shared with the app icon (App/Icon/make-icon.swift).
    struct Geometry {
        struct Circle {
            let x, y, r: CGFloat
            var rect: CGRect { CGRect(x: x - r, y: y - r, width: 2 * r, height: 2 * r) }
        }

        static let bigR: CGFloat = 0.361
        static let smallR: CGFloat = 0.25
        static let aspect: CGFloat = 1 / (2 * bigR)

        let width: CGFloat
        var height: CGFloat { width * 2 * Self.bigR }
        var big: Circle { Circle(x: width * Self.bigR, y: height / 2, r: width * Self.bigR) }
        var small: Circle { Circle(x: width * (1 - Self.smallR), y: height / 2, r: width * Self.smallR) }
    }
}

/// A small status lamp with its words, e.g. a red dot and "Rolling".
struct Tally: View {
    let text: String
    let color: Color

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 8, height: 8)
                .shadow(color: color == .tally ? .tally.opacity(0.8) : .clear, radius: 3)
            Text(text).lineLimit(1).minimumScaleFactor(0.8)
        }
        .font(.subheadline.weight(.medium))
    }
}

#Preview {
    VStack(spacing: 40) {
        RigMark(sony: .rolling, pocket: .rolling).frame(width: 220)
        RigMark(sony: .rolling, pocket: .standby).frame(width: 220)
        RigMark(sony: .standby, pocket: .off).frame(width: 220)
    }
    .padding()
}
