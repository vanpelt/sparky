import SwiftUI

struct CoverageMap: View {
  let guide: Guide
  let recording: Bool
  var body: some View {
    VStack(spacing: 5) {
      HStack {
        Label(
          guide.done ? "Basic complete" : "Basic \(guide.hits.filter{$0>=Guide.required}.count)/5",
          systemImage: guide.done ? "checkmark.circle.fill" : "circle"
        )
        .foregroundStyle(guide.done ? Color.mint : .secondary)
        Spacer()
        Text("Detailed  \(guide.regions.filter(\.complete).count)/13").monospacedDigit()
      }.font(.caption.bold())
      if recording, let i = guide.destination {
        HStack(spacing: 5) {
          Text(guide.pass == 1 ? "Now" : "Retry").foregroundStyle(.secondary)
          Text(guide.regions[i].name).bold()
          Spacer()
          if let next = guide.nextDestination {
            Image(systemName: "arrow.right").foregroundStyle(.secondary)
            Text(guide.regions[next].name).foregroundStyle(.secondary)
          }
          Text(String(format: "%.1fs", guide.secondsLeft)).monospacedDigit().frame(
            width: 40, alignment: .trailing)
        }.font(.caption).lineLimit(1).minimumScaleFactor(0.72)
      }
      HStack {
        Text("YOUR LEFT")
        Spacer()
        Text("YOUR RIGHT")
      }.font(.caption2.bold()).foregroundStyle(.secondary)
      GeometryReader { area in
        let sx = area.size.width / 106
        let sy = area.size.height / 56
        ZStack {
          ForEach(guide.regions.indices, id: \.self) { i in
            let r = guide.regions[i]
            let active = recording && guide.goal == i
            Circle().fill(r.complete ? Color.green : r.hits > 0 ? .yellow : Color(white: 0.32))
              .frame(width: 15, height: 15)
              .overlay {
                if r.complete {
                  Image(systemName: "checkmark").font(.system(size: 9, weight: .heavy))
                    .foregroundStyle(.black)
                }
              }
              .overlay {
                if active { Circle().stroke(.white, lineWidth: 2).padding(-5) }
                if recording && guide.destination == i {
                  Circle().trim(from: 0, to: guide.fractionLeft)
                    .stroke(Color.mint, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                    .rotationEffect(.degrees(-90)).padding(-9)
                }
              }
              .position(
                x: area.size.width / 2 + CGFloat(Guide.userX(r.yaw)) * sx,
                y: area.size.height / 2 - CGFloat(r.pitch) * sy
              )
              .accessibilityLabel(r.name + " " + String(r.hits))
          }
          if recording && guide.visible {
            Circle().stroke(.black, lineWidth: 5).overlay(Circle().stroke(.cyan, lineWidth: 3))
              .frame(width: 20, height: 20)
              .position(
                x: area.size.width / 2 + CGFloat(Guide.userX(min(48, max(-48, guide.yaw)))) * sx,
                y: area.size.height / 2 - CGFloat(min(22, max(-22, guide.pitch))) * sy
              )

          }
        }
      }.frame(height: 108)
    }
  }
}
