// SPDX-License-Identifier: MPL-2.0
import SwiftUI

struct Palette {
    let paper: Bool
    let contrast: Bool
    var canvas: Color { Color(rgb: paper ? 0xF4F3EF : 0x0B0B0C) }
    var panel: Color { canvas }
    var field: Color { Color(rgb: paper ? 0xEAE7E1 : 0x1A1A1D) }
    var ink: Color { Color(rgb: paper ? 0x121213 : 0xF4F4F2) }
    var secondary: Color {
        contrast ? ink : Color(rgb: paper ? 0x575652 : 0x9A9A9E)
    }
    var line: Color { ink.opacity(contrast ? 0.40 : 0.12) }
    var outline: Color { ink.opacity(contrast ? 1 : 0.34) }
}

extension Color {
    init(rgb: Int) {
        self.init(red: Double((rgb >> 16) & 255) / 255,
                  green: Double((rgb >> 8) & 255) / 255,
                  blue: Double(rgb & 255) / 255)
    }
}

func mono(_ size: CGFloat = 12) -> Font {
    L10n.usesArabicScript ? .system(size: size) : .custom("JetBrainsMono-Regular", size: size)
}
func sans(_ size: CGFloat = 14) -> Font { .custom("Inter-Regular", size: size) }

struct InkButton: ButtonStyle {
    var ink: Color
    var paper: Color
    var outline: Color
    var solid = false
    var dashed = false
    @Environment(\.isEnabled) var enabled
    @Environment(\.isFocused) var focused

    func makeBody(configuration: Configuration) -> some View {
        let shape = Capsule()
        configuration.label
            .font(sans().weight(.medium))
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            .foregroundStyle(solid ? paper : ink)
            .background(shape.fill(solid ? ink : Color.clear))
            .overlay(shape.stroke(focused ? ink : outline,
                                  style: StrokeStyle(lineWidth: focused ? 2 : 1, dash: dashed ? [4, 3] : [])))
            .opacity(enabled ? (configuration.isPressed ? 0.72 : 1) : 0.46)
            .contentShape(shape)
    }
}

/// One-of-many setting, with the same inverted capsule used in the navigation.
struct InkChoices<Value: Hashable>: View {
    let title: String
    let values: [Value]
    @Binding var selection: Value
    let text: (Value) -> String
    let palette: Palette
    @Environment(\.isEnabled) private var enabled
    @Environment(\.layoutDirection) private var layoutDirection
    @FocusState private var focus: Value?

    var body: some View {
        HStack(spacing: 2) {
            ForEach(values, id: \.self) { value in
                Button { selection = value } label: {
                    Text(text(value))
                        .font(sans(12).weight(.medium))
                        .frame(maxWidth: .infinity, minHeight: 36)
                        .foregroundStyle(selection == value ? palette.canvas : palette.ink)
                        .background(Capsule().fill(selection == value ? palette.ink : .clear))
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .focused($focus, equals: value)
                .overlay(Capsule().strokeBorder(focus == value ? palette.outline : .clear, lineWidth: 2))
                .accessibilityAddTraits(selection == value ? .isSelected : [])
            }
        }
        .padding(3)
        .overlay(Capsule().strokeBorder(palette.outline))
        .opacity(enabled ? 1 : 0.46)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(title)
        .onMoveCommand { direction in
            guard enabled, let index = values.firstIndex(of: focus ?? selection),
                  direction == .left || direction == .right else { return }
            let movesForward = (direction == .right) == (layoutDirection == .leftToRight)
            let next = values[min(max(0, index + (movesForward ? 1 : -1)), values.count - 1)]
            selection = next
            focus = next
        }
    }
}

struct InkSwitch: ToggleStyle {
    let palette: Palette
    @Environment(\.isEnabled) private var enabled
    @FocusState private var focused: Bool
    func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            HStack(spacing: 12) {
                configuration.label.font(sans(13).weight(.medium))
                Spacer(minLength: 8)
                Capsule()
                    .fill(configuration.isOn ? palette.ink : palette.field)
                    .overlay(Capsule().strokeBorder(palette.outline))
                    .overlay(alignment: configuration.isOn ? .trailing : .leading) {
                        Circle().fill(configuration.isOn ? palette.canvas : palette.secondary)
                            .frame(width: 20, height: 20).padding(2)
                    }
                    .frame(width: 44, height: 24)
            }.frame(minHeight: 44).contentShape(Rectangle())
        }.buttonStyle(.plain).focused($focused)
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(focused ? palette.outline : .clear))
            .opacity(enabled ? 1 : 0.46)
            .accessibilityRepresentation {
                Toggle(isOn: configuration.$isOn) { configuration.label }.toggleStyle(.switch)
            }
    }
}
