import SwiftUI

/// Nod's mascot: a little gimbal camera, drawn in code, whose head turns to
/// look at whatever `gaze` points to and nods when `nodding` is set.
struct GimbalGlyph: View {
    /// Where to look, in -1...1 on each axis.
    var gaze: CGPoint = .zero
    var nodding = false
    var size: CGFloat = 150

    var body: some View {
        TimelineView(.animation(paused: !nodding)) { timeline in
            let t = timeline.date.timeIntervalSinceReferenceDate
            let nod = nodding ? sin(t * 3.4) * 9 : 0
            figure(nod: nod)
        }
        .frame(width: size, height: size * 1.5)
        .animation(.spring(response: 0.5, dampingFraction: 0.7), value: gaze)
        .accessibilityHidden(true)
    }

    private func figure(nod: Double) -> some View {
        let u = size / 100  // design unit
        return ZStack(alignment: .top) {
            // Handle
            RoundedRectangle(cornerRadius: 9 * u, style: .continuous)
                .fill(LinearGradient(colors: [Color(white: 0.30), Color(white: 0.13)], startPoint: .leading, endPoint: .trailing))
                .overlay(alignment: .top) {
                    // The little screen, glowing like dusk
                    RoundedRectangle(cornerRadius: 4 * u, style: .continuous)
                        .fill(LinearGradient(colors: [.nodIndigo, .nodCoral, .nodAmber], startPoint: .top, endPoint: .bottom))
                        .frame(width: 22 * u, height: 30 * u)
                        .padding(.top, 9 * u)
                        .opacity(0.9)
                }
                .frame(width: 34 * u, height: 86 * u)
                .offset(y: 62 * u)

            // Arm
            Capsule()
                .fill(Color(white: 0.2))
                .frame(width: 9 * u, height: 30 * u)
                .offset(x: -24 * u, y: 36 * u)
            Capsule()
                .fill(Color(white: 0.2))
                .frame(width: 30 * u, height: 9 * u)
                .offset(x: -12 * u, y: 58 * u)

            // Head
            ZStack {
                RoundedRectangle(cornerRadius: 13 * u, style: .continuous)
                    .fill(LinearGradient(colors: [Color(white: 0.36), Color(white: 0.16)], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .overlay {
                        RoundedRectangle(cornerRadius: 13 * u, style: .continuous)
                            .strokeBorder(.white.opacity(0.14), lineWidth: 1)
                    }
                Circle()
                    .fill(Color.black)
                    .padding(6 * u)
                Circle()
                    .fill(RadialGradient(colors: [Color.nodIndigo.opacity(0.9), .black], center: .center, startRadius: 0, endRadius: 15 * u))
                    .padding(10 * u)
                    .offset(x: gaze.x * 3 * u, y: gaze.y * 3 * u)
                Circle()
                    .fill(.white.opacity(0.75))
                    .frame(width: 5 * u, height: 5 * u)
                    .offset(x: -6 * u + gaze.x * 5 * u, y: -7 * u + gaze.y * 5 * u)
            }
            .frame(width: 46 * u, height: 46 * u)
            .rotationEffect(.degrees(gaze.x * 10))
            .rotation3DEffect(.degrees(nod + gaze.y * -14), axis: (x: 1, y: 0, z: 0), perspective: 0.5)
            .offset(x: 2 * u + gaze.x * 3 * u, y: 8 * u)
            .shadow(color: .black.opacity(0.5), radius: 8 * u, y: 5 * u)
        }
        .frame(width: size, height: size * 1.5, alignment: .top)
    }
}

extension Color {
    // The palette: the last ten minutes of a desert sunset.
    static let nodAmber = Color(red: 1.00, green: 0.66, blue: 0.32)
    static let nodCoral = Color(red: 0.95, green: 0.38, blue: 0.36)
    static let nodIndigo = Color(red: 0.36, green: 0.27, blue: 0.75)
    static let nodNight = Color(red: 0.05, green: 0.04, blue: 0.12)
}
