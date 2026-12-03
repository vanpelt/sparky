import SwiftUI

/// A spring-return zoom rocker: drag right for tele, left for wide, further for faster.
/// Let go and it springs back to the centre and the zoom stops.
struct ZoomRockerView: View {
    var onMove: (Double) -> Void
    var onRelease: () -> Void
    @State private var offset: CGFloat = 0

    var body: some View {
        GeometryReader { geometry in
            let half = max(1, geometry.size.width / 2 - 28)
            ZStack {
                Capsule().fill(.quaternary)
                HStack {
                    Text("W").font(.headline)
                    Spacer()
                    Text("T").font(.headline)
                }
                .padding(.horizontal, 16)
                .foregroundStyle(.secondary)
                Circle()
                    .fill(.tint)
                    .frame(width: 48, height: 48)
                    .offset(x: offset)
                    .gesture(
                        DragGesture(minimumDistance: 0)
                            .onChanged { drag in
                                offset = min(max(drag.translation.width, -half), half)
                                onMove(Double(offset / half))
                            }
                            .onEnded { _ in
                                withAnimation(.spring(response: 0.25, dampingFraction: 0.7)) { offset = 0 }
                                onRelease()
                            }
                    )
            }
        }
    }
}
