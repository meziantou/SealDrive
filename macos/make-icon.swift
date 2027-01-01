// Draws macos/AppIcon.icns: the icon of the web app (web/public/icon.svg) in the shape of macOS icons.
// Only needed to change the icon:   swift macos/make-icon.swift
import AppKit
import SwiftUI

struct Icon: View {
    // The macOS grid: an 824 points tile in a canvas of 1024. The web icon is 64 points wide.
    private let unit = 824.0 / 64
    private let blue = Color(red: 0x2f / 255, green: 0x5b / 255, blue: 0xd3 / 255)
    private let light = Color(red: 0x4f / 255, green: 0x7d / 255, blue: 0xf0 / 255)

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 185, style: .continuous)
                .fill(LinearGradient(colors: [light, blue], startPoint: .top, endPoint: .bottom))
                .frame(width: 824, height: 824)
                .shadow(color: .black.opacity(0.3), radius: 10, y: 10)
            ZStack(alignment: .topLeading) {
                Path { p in
                    p.move(to: CGPoint(x: 24, y: 30))
                    p.addLine(to: CGPoint(x: 24, y: 22))
                    p.addArc(center: CGPoint(x: 32, y: 22), radius: 8, startAngle: .degrees(180), endAngle: .degrees(0), clockwise: false)
                    p.addLine(to: CGPoint(x: 40, y: 30))
                }
                .stroke(.white, lineWidth: 5)
                Path(roundedRect: CGRect(x: 18, y: 28, width: 28, height: 22), cornerRadius: 4).fill(.white)
                Path(ellipseIn: CGRect(x: 28.5, y: 35.5, width: 7, height: 7)).fill(blue)
            }
            .frame(width: 64, height: 64)
            .scaleEffect(unit)
        }
        .frame(width: 1024, height: 1024)
    }
}

@MainActor
func draw() throws {
    let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    let set = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).iconset")
    try FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: set) }
    // Not the smaller sizes: macOS scales the others down, but puts a gray frame around the small ones it is given.
    for points in [128, 256, 512] {
        for scale in [1, 2] {
            let renderer = ImageRenderer(content: Icon())
            renderer.scale = Double(points * scale) / 1024
            let png = NSBitmapImageRep(cgImage: renderer.cgImage!).representation(using: .png, properties: [:])!
            try png.write(to: set.appendingPathComponent("icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
        }
    }
    let p = try Process.run(URL(fileURLWithPath: "/usr/bin/iconutil"), arguments: ["-c", "icns", set.path, "-o", folder.appendingPathComponent("AppIcon.icns").path])
    p.waitUntilExit()
    exit(p.terminationStatus)
}

try MainActor.assumeIsolated { try draw() }
