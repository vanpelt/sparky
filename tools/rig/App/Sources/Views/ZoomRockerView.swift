import SwiftUI

/// A spring-return zoom rocker: drag right for tele, left for wide, further for faster.
/// Let go and it springs back to the centre and the zoom stops.
struct ZoomRockerView: View {
    var onMove: (Double) -> Void
    var onRelease: () -> Void
    @State private var offset: CGFloat = 0
    /// Speed steps the thumb has crossed, for a tick under the finger at each.
    @State private var step = 0

    var body: some View {
        GeometryReader { geometry in
            let half = max(1, geometry.size.width / 2 - 32)
            ZStack {
                Capsule().fill(.clear).glassEffect(.regular, in: .capsule)
                // Ticks get taller towards the ends: further is faster.
                HStack(spacing: 0) {
                    ForEach(-6...6, id: \.self) { i in
                        Capsule()
                            .fill(.tertiary)
                            .frame(width: 2, height: i == 0 ? 0 : 6 + CGFloat(abs(i)) * 2.5)
                            .frame(maxWidth: .infinity)
                    }
                }
                .padding(.horizontal, 44)
                HStack {
                    Text("W")
                    Spacer()
                    Text("T")
                }
                .font(.readout(15))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 20)
                Circle()
                    .fill(.primary)
                    .overlay(Image(systemName: "chevron.left.chevron.right")
                        .font(.footnote.weight(.bold))
                        .foregroundStyle(Color(.systemBackground)))
                    .frame(width: 48, height: 48)
                    .shadow(color: .black.opacity(0.18), radius: 6, y: 2)
                    .offset(x: offset)
                    .gesture(
                        DragGesture(minimumDistance: 0)
                            .onChanged { drag in
                                offset = min(max(drag.translation.width, -half), half)
                                step = Int((offset / half * 4).rounded())
                                onMove(Double(offset / half))
                            }
                            .onEnded { _ in
                                withAnimation(.spring(response: 0.25, dampingFraction: 0.7)) { offset = 0 }
                                step = 0
                                onRelease()
                            }
                    )
            }
        }
        .sensoryFeedback(.selection, trigger: step)
        .accessibilityElement()
        .accessibilityLabel("Zoom")
        .accessibilityHint("Drag right to zoom in, left to zoom out.")
        .accessibilityAdjustableAction { direction in
            onMove(direction == .increment ? 0.5 : -0.5)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { onRelease() }
        }
    }
}
