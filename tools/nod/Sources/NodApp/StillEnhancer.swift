import CoreImage
import Foundation
import ImageIO
import UniformTypeIdentifiers
import VideoToolbox

/// Makes a zoomed still as large as an unzoomed one. Zooming the preview crops the
/// frame, so a 2× still has a quarter of the pixels; this scales the crop back up to
/// the full frame size with the best scaler the Mac has:
///
/// 1. VideoToolbox's super-resolution model (4×, then reduced to size) — the sharpest,
///    about two seconds a still. macOS downloads the model the first time it's wanted.
/// 2. VideoToolbox's low-latency scaler, for small crops while that model isn't there.
/// 3. Lanczos resampling, always available.
enum StillEnhancer {
    private static let context = CIContext()
    private static let sRGB = CGColorSpace(name: CGColorSpace.sRGB)!

    /// Scales `crop` up to `target` pixels. Returns the image and the method used, for the log.
    static func upscale(_ crop: CGImage, to target: CGSize) async -> (image: CGImage, method: String) {
        let source = CIImage(cgImage: crop)
        let space = crop.colorSpace ?? sRGB
        var scaled: CIImage?
        var method = "Lanczos"

        if let result = await superResolution(source) {
            scaled = result
            method = "super-resolution"
        } else if let result = await lowLatency(source, wanting: target.height / CGFloat(crop.height)) {
            scaled = result
            method = "fast super-resolution"
        }

        // Whatever came out (or the crop itself), land exactly on the target size.
        let base = scaled ?? source
        let fitted = base.applyingFilter("CILanczosScaleTransform", parameters: [
            kCIInputScaleKey: target.height / base.extent.height,
            kCIInputAspectRatioKey: (target.width / base.extent.width) / (target.height / base.extent.height),
        ])
        let frame = CGRect(origin: fitted.extent.origin, size: target).integral
        guard let image = context.createCGImage(fitted, from: frame, format: .RGBA8, colorSpace: space) else {
            return (crop, "none")
        }
        return (image, method)
    }

    /// Writes HEIC (smaller and cleaner than JPEG at the same size), or JPEG where HEIC can't be encoded.
    /// Returns the URL actually written.
    static func write(_ image: CGImage, to url: URL) throws -> URL {
        for type in [UTType.heic, UTType.jpeg] {
            let target = url.deletingPathExtension().appendingPathExtension(type.preferredFilenameExtension ?? "jpg")
            guard let destination = CGImageDestinationCreateWithURL(target as CFURL, type.identifier as CFString, 1, nil) else { continue }
            CGImageDestinationAddImage(destination, image, [kCGImageDestinationLossyCompressionQuality: 0.92] as CFDictionary)
            if CGImageDestinationFinalize(destination) { return target }
        }
        throw CocoaError(.fileWriteUnknown)
    }

    // MARK: Scalers

    private static func superResolution(_ source: CIImage) async -> CIImage? {
        let width = Int(source.extent.width), height = Int(source.extent.height)
        guard VTSuperResolutionScalerConfiguration.isSupported,
              let factor = VTSuperResolutionScalerConfiguration.supportedScaleFactors.max(),
              let configuration = VTSuperResolutionScalerConfiguration(
                frameWidth: width, frameHeight: height, scaleFactor: factor, inputType: .image,
                usePrecomputedFlow: false, qualityPrioritization: .normal, revision: .revision1)
        else { return nil }

        guard configuration.configurationModelStatus == .ready else {
            // Fetch it for next time; this still makes do with a lesser scaler.
            if configuration.configurationModelStatus == .downloadRequired {
                Task.detached { try? await configuration.downloadConfigurationModel() }
            }
            return nil
        }
        return await run(configuration, source: source, outputWidth: width * factor, outputHeight: height * factor) { input, output in
            VTSuperResolutionScalerParameters(sourceFrame: input, previousFrame: nil, previousOutputFrame: nil,
                                              opticalFlow: nil, submissionMode: .random, destinationFrame: output)
        }
    }

    private static func lowLatency(_ source: CIImage, wanting scale: CGFloat) async -> CIImage? {
        let width = Int(source.extent.width), height = Int(source.extent.height)
        guard VTLowLatencySuperResolutionScalerConfiguration.isSupported else { return nil }
        let factors = VTLowLatencySuperResolutionScalerConfiguration.supportedScaleFactors(frameWidth: width, frameHeight: height).sorted()
        // The smallest factor that covers the zoom, or failing that the largest on offer.
        guard let factor = factors.first(where: { CGFloat($0) >= scale - 0.01 }) ?? factors.last else { return nil }
        let configuration = VTLowLatencySuperResolutionScalerConfiguration(frameWidth: width, frameHeight: height, scaleFactor: factor)
        return await run(configuration, source: source,
                         outputWidth: Int(Float(width) * factor), outputHeight: Int(Float(height) * factor)) { input, output in
            VTLowLatencySuperResolutionScalerParameters(sourceFrame: input, destinationFrame: output)
        }
    }

    private static func run(_ configuration: any VTFrameProcessorConfiguration, source: CIImage,
                            outputWidth: Int, outputHeight: Int,
                            parameters: (VTFrameProcessorFrame, VTFrameProcessorFrame) -> (any VTFrameProcessorParameters)?) async -> CIImage? {
        guard let input = buffer(Int(source.extent.width), Int(source.extent.height), configuration.sourcePixelBufferAttributes),
              let output = buffer(outputWidth, outputHeight, configuration.destinationPixelBufferAttributes),
              let inputFrame = VTFrameProcessorFrame(buffer: input, presentationTimeStamp: .zero),
              let outputFrame = VTFrameProcessorFrame(buffer: output, presentationTimeStamp: .zero),
              let parameters = parameters(inputFrame, outputFrame)
        else { return nil }

        // Both buffers carry the same colour description, so the round trip is neutral.
        context.render(source.transformed(by: CGAffineTransform(translationX: -source.extent.minX, y: -source.extent.minY)),
                       to: input, bounds: CGRect(x: 0, y: 0, width: source.extent.width, height: source.extent.height), colorSpace: sRGB)
        let processor = VTFrameProcessor()
        do {
            try processor.startSession(configuration: configuration)
            defer { processor.endSession() }
            try await processor.process(parameters: parameters)
        } catch {
            return nil
        }
        return CIImage(cvPixelBuffer: output, options: [.colorSpace: sRGB])
    }

    private static func buffer(_ width: Int, _ height: Int, _ attributes: [String: Any]) -> CVPixelBuffer? {
        let raw = attributes[kCVPixelBufferPixelFormatTypeKey as String]
        let format = (raw as? [NSNumber])?.first?.uint32Value ?? (raw as? NSNumber)?.uint32Value ?? kCVPixelFormatType_32BGRA
        var attributes = attributes
        attributes[kCVPixelBufferIOSurfacePropertiesKey as String] = [:] as CFDictionary
        var made: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, width, height, format, attributes as CFDictionary, &made)
        guard let made else { return nil }
        // For the Y'CbCr formats the fast scaler uses, say how to convert to and from RGB.
        CVBufferSetAttachment(made, kCVImageBufferYCbCrMatrixKey, kCVImageBufferYCbCrMatrix_ITU_R_709_2, .shouldPropagate)
        CVBufferSetAttachment(made, kCVImageBufferColorPrimariesKey, kCVImageBufferColorPrimaries_ITU_R_709_2, .shouldPropagate)
        CVBufferSetAttachment(made, kCVImageBufferTransferFunctionKey, kCVImageBufferTransferFunction_sRGB, .shouldPropagate)
        return made
    }
}
