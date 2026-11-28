import AVFoundation
import CoreVideo
import IOSurface
import UIKit
import QuartzCore
import ObjectiveC

private var benchDoviWindow: UIWindow?
private var benchDoviController: UIViewController?
private var benchDoviLayer: AVSampleBufferDisplayLayer?
private var benchDoviSample: CMSampleBuffer?
private var benchDoviPixelBuffer: CVPixelBuffer?
private var benchDoviViewsReady = false
var benchDoviHeadroom: Double = 4.0
var benchDoviBrightness: Double = 1.0
var benchDoviDynamicRange: AVSampleBufferDisplayLayer.DynamicRange = .high

private func benchDoviLookupKey(_ symbol: String, _ fallback: String) -> CFString {
    let handle = dlopen(nil, RTLD_NOW)
    guard let rawPointer = dlsym(handle, symbol) else {
        return fallback as CFString
    }
    let keyPointer = rawPointer.assumingMemoryBound(to: CFString.self)
    return keyPointer.pointee
}

private func benchDoviPrepareViews() -> String {
    if benchDoviViewsReady, let layer = benchDoviLayer, layer.superlayer != nil {
        return "ready"
    }
    var host: UIViewController? = nil
    if let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene {
        let keyWindow = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first
        host = keyWindow?.rootViewController
    }
    if host == nil {
        host = UIApplication.shared.windows.first(where: { $0.isKeyWindow })?.rootViewController
    }
    guard let controller = host else { return "no-host" }
    let layer = AVSampleBufferDisplayLayer()
    layer.frame = controller.view.bounds
    layer.videoGravity = .resizeAspectFill
    UIScreen.main.brightness = CGFloat(max(0.0, min(1.0, benchDoviBrightness)))
    layer.wantsExtendedDynamicRangeContent = true
    if #available(iOS 17.0, *) {
        layer.toneMapMode = .automatic
        layer.preferredDynamicRange = benchDoviDynamicRange
        layer.contentsHeadroom = max(8.0, benchDoviHeadroom)
    }
    layer.backgroundColor = UIColor.black.cgColor
    controller.view.layer.addSublayer(layer)
    benchDoviController = controller
    benchDoviLayer = layer
    benchDoviViewsReady = true
    return "views-created host=\(type(of: controller)) bounds=\(controller.view.bounds)"
}

private func benchDoviFillPlanes(_ pixelBuffer: CVPixelBuffer) {
    CVPixelBufferLockBaseAddress(pixelBuffer, [])
    defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, []) }

    let yWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
    let yHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
    let yStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
    if let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0) {
        for row in 0..<yHeight {
            let pixels = (yBase + row * yStride).assumingMemoryBound(to: UInt16.self)
            for column in 0..<yWidth {
                pixels[column] = UInt16(256 << 6)
            }
        }
    }

    let uvWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 1)
    let uvHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1)
    let uvStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
    if let uvBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1) {
        for row in 0..<uvHeight {
            let pixels = (uvBase + row * uvStride).assumingMemoryBound(to: UInt16.self)
            for column in 0..<(uvWidth * 2) {
                pixels[column] = UInt16(512 << 6)
            }
        }
    }
}

private func benchDoviSubmitLocked(_ payload: Data) -> String {
    let viewStatus = benchDoviPrepareViews()
    guard viewStatus != "no-scene", let layer = benchDoviLayer else {
        return "views-failed:" + viewStatus
    }

    let attributes: [String: Any] = [
        kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any],
        kCVPixelBufferMetalCompatibilityKey as String: true,
    ]
    var pixelBuffer: CVPixelBuffer?
    let pixelStatus = CVPixelBufferCreate(kCFAllocatorDefault, 1920, 1080,
                                          kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
                                          attributes as CFDictionary, &pixelBuffer)
    guard pixelStatus == kCVReturnSuccess, let pixelBuffer else {
        return "CVPixelBufferCreate=\(pixelStatus)"
    }
    benchDoviFillPlanes(pixelBuffer)

    CVBufferSetAttachment(pixelBuffer, kCVImageBufferColorPrimariesKey,
                          kCVImageBufferColorPrimaries_ITU_R_2020, .shouldPropagate)
    CVBufferSetAttachment(pixelBuffer, kCVImageBufferTransferFunctionKey,
                          kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ, .shouldPropagate)
    CVBufferSetAttachment(pixelBuffer, kCVImageBufferYCbCrMatrixKey,
                          kCVImageBufferYCbCrMatrix_ITU_R_2020, .shouldPropagate)

    let rpuKey = benchDoviLookupKey("kCVImageBufferDolbyVisionRPUDataKey", "DolbyVisionRPUData")
    CVBufferSetAttachment(pixelBuffer, rpuKey, payload as CFData, .shouldPropagate)

    let dmVersionKey = benchDoviLookupKey("kCVImageBufferDolbyDMVersionKey", "DolbyDMVersion")
    CVBufferSetAttachment(pixelBuffer, dmVersionKey, "4" as CFString, .shouldPropagate)
    let compatKey = benchDoviLookupKey("kCVImageBufferDolbyCompatibilityIDKey", "DolbyCompatibilityID")
    CVBufferSetAttachment(pixelBuffer, compatKey, "1" as CFString, .shouldPropagate)

    if let surface = CVPixelBufferGetIOSurface(pixelBuffer)?.takeUnretainedValue() {
        IOSurfaceSetValue(surface, "IOSurfaceContentHeadroom" as CFString, NSNumber(value: benchDoviHeadroom))
    }

    var format: CMVideoFormatDescription?
    let formatStatus = CMVideoFormatDescriptionCreateForImageBuffer(allocator: kCFAllocatorDefault,
                                                                   imageBuffer: pixelBuffer,
                                                                   formatDescriptionOut: &format)
    guard formatStatus == noErr, let format else {
        return "format=\(formatStatus)"
    }

    var timing = CMSampleTimingInfo(duration: CMTimeMake(value: 1, timescale: 60),
                                    presentationTimeStamp: .zero,
                                    decodeTimeStamp: .invalid)
    var sample: CMSampleBuffer?
    let sampleStatus = CMSampleBufferCreateReadyWithImageBuffer(allocator: kCFAllocatorDefault,
                                                               imageBuffer: pixelBuffer,
                                                               formatDescription: format,
                                                               sampleTiming: &timing,
                                                               sampleBufferOut: &sample)
    guard sampleStatus == noErr, let sample else {
        return "sample=\(sampleStatus)"
    }

    if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true),
       CFArrayGetCount(attachments) > 0 {
        let first = CFArrayGetValueAtIndex(attachments, 0)
        let dictionary = Unmanaged<CFMutableDictionary>.fromOpaque(first!).takeUnretainedValue()
        CFDictionarySetValue(dictionary,
                             Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                             Unmanaged.passUnretained(kCFBooleanTrue!).toOpaque())
    }

    benchDoviSample = sample
    benchDoviPixelBuffer = pixelBuffer

    var bulkInfo = "bulk=0 rpu=-1"
    if let surface = CVPixelBufferGetIOSurface(pixelBuffer)?.takeUnretainedValue() {
        if let bulk = IOSurfaceCopyAllValues(surface) as? [String: Any] {
            let copied = bulk["DolbyVisionRPUData"] as? Data
            bulkInfo = "bulk=\(bulk.count) rpu=\(copied?.count ?? -1)"
        }
    }

    layer.flushAndRemoveImage()
    for _ in 0..<3 {
        layer.enqueue(sample)
        CATransaction.flush()
        usleep(20000)
    }
    CATransaction.flush()
    usleep(150000)
    return "submitted rpu=\(payload.count) \(bulkInfo) status=\(layer.status.rawValue) ready=\(layer.isReadyForDisplay) error=\(String(describing: layer.error))"
}

func benchDoviSubmit(_ base64: String) -> String {
    guard let framed = Data(base64Encoded: base64), framed.count > 4 else {
        return "bad-base64"
    }
    let payload = framed.subdata(in: 4..<framed.count)
    var result = "pending"
    DispatchQueue.main.sync {
        result = benchDoviSubmitLocked(payload)
    }
    return result
}

func benchDoviCleanup() -> String {
    DispatchQueue.main.sync {
        benchDoviLayer?.flushAndRemoveImage()
        benchDoviLayer?.removeFromSuperlayer()
        benchDoviWindow?.isHidden = true
        benchDoviWindow = nil
        benchDoviController = nil
        benchDoviLayer = nil
        benchDoviSample = nil
        benchDoviPixelBuffer = nil
        benchDoviViewsReady = false
    }
    return "cleaned"
}

private var benchDoviPlayer: AVPlayer?
private var benchDoviPlayerLayer: AVPlayerLayer?

func benchDoviDisplay(_ urlString: String, _ seconds: Double) -> String {
    guard let url = URL(string: urlString) else { return "bad-url" }
    DispatchQueue.main.sync {
        if benchDoviLayer == nil {
            _ = benchDoviPrepareViews()
        }
        let player = AVPlayer(url: url)
        let layer = AVPlayerLayer(player: player)
        layer.frame = UIScreen.main.bounds
        layer.videoGravity = .resizeAspectFill
        UIScreen.main.brightness = CGFloat(max(0.0, min(1.0, benchDoviBrightness)))
        layer.wantsExtendedDynamicRangeContent = true
        if #available(iOS 17.0, *) {
            layer.preferredDynamicRange = benchDoviDynamicRange
        }
        if let controllerView = benchDoviController?.view {
            controllerView.layer.addSublayer(layer)
        }
        benchDoviPlayer = player
        benchDoviPlayerLayer = layer
        player.play()
        CATransaction.flush()
    }
    usleep(UInt32(max(0.1, seconds) * 1_000_000))
    var result = "pending"
    DispatchQueue.main.sync {
        if let player = benchDoviPlayer {
            result = "played time=\(player.currentTime().seconds) status=\(player.status.rawValue) layerReady=\(benchDoviPlayerLayer?.isReadyForDisplay ?? false) error=\(String(describing: player.error))"
            player.pause()
        } else {
            result = "no-player"
        }
    }
    return result
}

func benchDoviDisplayCleanup() -> String {
    DispatchQueue.main.sync {
        benchDoviPlayer?.pause()
        benchDoviPlayerLayer?.removeFromSuperlayer()
        benchDoviPlayer = nil
        benchDoviPlayerLayer = nil
    }
    return "display-cleaned"
}
