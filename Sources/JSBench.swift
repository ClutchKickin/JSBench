import Foundation
import ObjectiveC
import JavaScriptCore
import ImageIO
import VideoToolbox
import AudioToolbox
import AVFoundation
import WebKit
import CoreVideo
import CoreMedia
import CoreText
import UIKit
import QuickLookThumbnailing
import CoreGraphics
import CoreText
import Compression

/// The script layer.
///
/// iOS does not let an app download and run native code: unsigned pages are refused by the code-signing monitor
/// and W^X blocks turning data into instructions. What it does allow is a scripting engine inside the process, and
/// JavaScriptCore ships with the system. So the bench runs JavaScript that calls a small set of native primitives,
/// which is arbitrary code in practice: loops, arithmetic, strings, and memory work where the platform allows it.
private var benchPendingImage = Data()
private var benchPendingResult: (Int, Int, UInt64)?

private func benchDecodeImage(_ bytes: Data) -> (Int, Int, UInt64)? {
    guard let source = CGImageSourceCreateWithData(bytes as CFData, nil) else { return nil }
    guard let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { return nil }
    let width = image.width
    let height = image.height
    guard width > 0, height > 0, width <= 4096, height <= 4096 else { return nil }
    var pixels = [UInt8](repeating: 0, count: width * height * 4)
    let space = CGColorSpaceCreateDeviceRGB()
    guard let context = pixels.withUnsafeMutableBytes({ raw -> CGContext? in
        CGContext(data: raw.baseAddress, width: width, height: height, bitsPerComponent: 8,
                  bytesPerRow: width * 4, space: space,
                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
    }) else { return nil }
    context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
    var hash: UInt64 = 0xcbf29ce484222325
    for byte in pixels {
        hash = (hash ^ UInt64(byte)) &* 0x100000001b3
    }
    return (width, height, hash)
}

private var benchSpray: [UnsafeMutableRawPointer] = []
private var benchSpraySize = 16384
private var benchSprayPattern: UInt8 = 0xAA

private func benchSprayAllocate(_ count: Int, _ pattern: UInt8 = 0xAA) {
    benchSprayPattern = pattern
    benchSprayFree()
    for _ in 0..<count {
        let block = UnsafeMutableRawPointer.allocate(byteCount: benchSpraySize, alignment: 16)
        memset(block, Int32(benchSprayPattern), benchSpraySize)
        benchSpray.append(block)
    }
}

private func benchSprayFree() {
    for block in benchSpray { block.deallocate() }
    benchSpray.removeAll()
}

private func benchSprayCheck() -> String {
    for (index, block) in benchSpray.enumerated() {
        let bytes = block.bindMemory(to: UInt8.self, capacity: benchSpraySize)
        for offset in 0..<benchSpraySize {
            if bytes[offset] != benchSprayPattern {
                var hex = ""
                for step in 0..<16 where offset + step < benchSpraySize {
                    hex += String(format: "%02x", bytes[offset + step])
                }
                return "block=" + String(index) + " offset=" + String(offset) + " bytes=" + hex
            }
        }
    }
    return "clean"
}

private var benchEvalError = ""
private var benchPendingCode = ""
private var benchReadAddress: UInt64 = 0
private var benchWriteData = Data()
private var benchReadValue: UInt64 = 0
private var benchCFRefCell: UInt64 = 0
private var benchCFIndex = 0
private var benchCFBytesHex = ""
private var benchCFBytesBuffer: [UInt8] = []
private var benchCFOffset = 0
private var benchCFCount = 0
private var benchCFRefResult = ""
private var benchPendingOutcome = ""
private var benchPendingLeak: [Double] = []
private var benchPendingFlag = false
private var benchQLResult = "idle"
private var benchQLHash = "0"

/// Normalized pixel hash of a CGImage: render into 64x64 RGBA8 with nearest sampling and
/// FNV-1a the bytes. Used as an oracle for silent rendering changes made by the QL service.
private func benchHashImage(_ image: CGImage) -> String {
    let w = 64, h = 64
    var data = [UInt8](repeating: 0, count: w * h * 4)
    let space = CGColorSpaceCreateDeviceRGB()
    let info = CGImageAlphaInfo.premultipliedLast.rawValue
    let ok: Bool = data.withUnsafeMutableBytes { raw -> Bool in
        guard let base = raw.baseAddress,
              let ctx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8,
                                  bytesPerRow: w * 4, space: space, bitmapInfo: info) else { return false }
        ctx.interpolationQuality = .none
        ctx.setBlendMode(.copy)
        ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
        return true
    }
    if !ok { return "ctx-fail" }
    var hash: UInt64 = 0xcbf29ce484222325
    for byte in data {
        hash ^= UInt64(byte)
        hash = hash &* 0x100000001b3
    }
    return String(hash, radix: 16)
}


private func benchEvalIsolated(_ code: String) -> String {
    let vm = JSVirtualMachine()
    guard let context = JSContext(virtualMachine: vm) else { return "no-context" }
    benchEvalError = ""
    context.exceptionHandler = { _, exception in
        benchEvalError = exception?.toString() ?? "exception"
    }
    let result = context.evaluateScript(code)
    if !benchEvalError.isEmpty { return "error: " + benchEvalError }
    if let result = result, !result.isUndefined { return result.toString() }
    return "undefined"
}

private func benchEvalPair(_ codeA: String, _ codeB: String) -> String {
    let vm = JSVirtualMachine()
    guard let first = JSContext(virtualMachine: vm), let second = JSContext(virtualMachine: vm) else {
        return "no-context"
    }
    var error = ""
    first.exceptionHandler = { _, exception in error = exception?.toString() ?? "exception" }
    second.exceptionHandler = { _, exception in error = exception?.toString() ?? "exception" }
    _ = first.evaluateScript(codeA)
    if !error.isEmpty { return "error-a: " + error }
    if let shared = first.objectForKeyedSubscript("shared") {
        second.setObject(shared, forKeyedSubscript: "shared" as NSString)
    }
    let result = second.evaluateScript(codeB)
    if !error.isEmpty { return "error-b: " + error }
    if let result = result, !result.isUndefined { return result.toString() }
    return "undefined"
}

private var benchCFDatas: [CFData] = []
private var benchCFMutables: [CFMutableData] = []
private var benchCFBuffers: [UnsafeMutableRawPointer] = []

private func benchCFSpray(_ count: Int, _ size: Int) -> Int {
    for data in benchCFDatas { _ = data }
    benchCFDatas.removeAll()
    for buffer in benchCFBuffers { buffer.deallocate() }
    benchCFBuffers.removeAll()
    for index in 0..<count {
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
        memset(buffer, Int32(0x40 + (index % 26)), size)
        if let data = CFDataCreateWithBytesNoCopy(nil, buffer.bindMemory(to: UInt8.self, capacity: size),
                                                  size, kCFAllocatorNull) {
            benchCFDatas.append(data)
            benchCFBuffers.append(buffer)
        } else {
            buffer.deallocate()
        }
    }
    return benchCFDatas.count
}




private func benchMemFind(_ markerHex: String, _ start: UInt64, _ maxSize: UInt64) -> String {
    var marker: [UInt8] = []
    var index = markerHex.startIndex
    while index < markerHex.endIndex {
        let next = markerHex.index(index, offsetBy: 2, limitedBy: markerHex.endIndex) ?? markerHex.endIndex
        let chunk = markerHex[index..<next]
        if let byte = UInt8(chunk, radix: 16) {
            marker.append(byte)
        }
        index = next
    }
    if marker.isEmpty { return "bad-marker" }
    return marker.withUnsafeBufferPointer { pointer in
        String(cString: b27_mem_find(pointer.baseAddress, Int32(marker.count), start, maxSize))
    }
}

private func benchMemScan(_ markerHex: String, _ start: UInt64, _ maxSize: UInt64) -> String {
    var marker: [UInt8] = []
    var index = markerHex.startIndex
    while index < markerHex.endIndex {
        let next = markerHex.index(index, offsetBy: 2, limitedBy: markerHex.endIndex) ?? markerHex.endIndex
        let chunk = markerHex[index..<next]
        if let byte = UInt8(chunk, radix: 16) {
            marker.append(byte)
        }
        index = next
    }
    if marker.isEmpty { return "bad-marker" }
    return marker.withUnsafeBufferPointer { pointer in
        String(cString: b27_mem_scan(pointer.baseAddress, Int32(marker.count), start, maxSize))
    }
}

private func benchCFScan(_ markerHex: String) -> String {
    var marker: [UInt8] = []
    var index = markerHex.startIndex
    while index < markerHex.endIndex {
        let next = markerHex.index(index, offsetBy: 2, limitedBy: markerHex.endIndex) ?? markerHex.endIndex
        let chunk = markerHex[index..<next]
        if let byte = UInt8(chunk, radix: 16) {
            marker.append(byte)
        }
        index = next
    }
    guard !marker.isEmpty else { return "bad-marker" }
    var hits: [String] = []
    for (dataIndex, data) in benchCFDatas.enumerated() {
        let length = CFDataGetLength(data)
        guard length >= marker.count, let pointer = CFDataGetBytePtr(data) else { continue }
        var offset = 0
        while offset + marker.count <= length {
            if memcmp(pointer + offset, marker, marker.count) == 0 {
                hits.append(String(dataIndex) + ":" + String(offset))
                if hits.count >= 24 { return hits.joined(separator: ",") }
                offset += marker.count
            } else {
                offset += 1
            }
        }
    }
    return hits.isEmpty ? "none" : hits.joined(separator: ",")
}

private func benchCFAddress(_ index: Int) -> UInt64 {
    guard index >= 0 && index < benchCFDatas.count else { return 0 }
    return UInt64(UInt(bitPattern: Unmanaged.passUnretained(benchCFDatas[index]).toOpaque()))
}

private func benchCFLength(_ index: Int) -> Int {
    guard index >= 0 && index < benchCFDatas.count else { return -1 }
    return CFDataGetLength(benchCFDatas[index])
}

private func benchCFBase(_ index: Int) -> UInt64 {
    guard index >= 0 && index < benchCFDatas.count else { return 0 }
    guard let pointer = CFDataGetBytePtr(benchCFDatas[index]) else { return 0 }
    return UInt64(UInt(bitPattern: pointer))
}

private func benchCFReadAt(_ cell: UInt64) -> String {
    guard let pointer = UnsafeRawPointer(bitPattern: UInt(cell)) else { return "bad-cell" }
    let refBits = pointer.load(as: UInt.self)
    guard refBits != 0, let objectPointer = UnsafeRawPointer(bitPattern: refBits) else { return "null-ref" }
    let data = Unmanaged<CFData>.fromOpaque(objectPointer).takeUnretainedValue()
    let length = CFDataGetLength(data)
    let base = CFDataGetBytePtr(data)
    let baseText = base == nil ? "nil" : String(UInt(bitPattern: base!), radix: 16)
    return "len=" + String(length) + " base=" + baseText
}

private var benchVTOffset = 0
private var benchAudioData = Data()
private var benchAudioChunk = 0
private var benchAudioExt = "bin"
private var benchWebTimeout: Double = 10
private var benchWebIsPDF = false
private var benchWebURLString = ""
private var benchAVLimit = 8
private var benchCFRefIndex = 0
private var benchCFRefCount = 0
private var benchCFRefSize = 0
private var benchSpotNeedle = ""
var benchCFRefHex = ""
private var benchCallValue = 0.0
private var benchCallText = ""
private var benchPendingFlag2 = 0.0
private var benchCallOp = 0.0
private var benchPgfreeSec = 0.0
private var benchPgfreeFree = 1.0
private var benchCgTriggerPath = ""
private var benchCgTriggerMode = 0.0
private var benchCFRefAddress: UInt64 = 0
private var benchAudioChannels = 0
private var benchAudioRate = 0
private var benchAudioFrames = 0
private var benchVTFake: UInt64 = 0
private var benchVTSessions: [VTCompressionSession] = []
private var benchVTSurfaces: [IOSurface] = []
private var benchVTPixelBuffer: CVPixelBuffer?

private func benchVTPrepare(_ sessionCount: Int) -> String {
    if benchVTSessions.isEmpty {
        for _ in 0..<max(1, sessionCount) {
            var session: VTCompressionSession?
            let status = VTCompressionSessionCreate(allocator: kCFAllocatorDefault,
                                                    width: 1920, height: 1080,
                                                    codecType: kCMVideoCodecType_HEVC,
                                                    encoderSpecification: nil,
                                                    imageBufferAttributes: nil,
                                                    compressedDataAllocator: nil,
                                                    outputCallback: nil,
                                                    refcon: nil,
                                                    compressionSessionOut: &session)
            if status == noErr, let created = session { benchVTSessions.append(created) }
        }
    }
    if benchVTPixelBuffer == nil {
        var pixelBuffer: CVPixelBuffer?
        let attributes: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
            kCVPixelBufferWidthKey as String: 1920,
            kCVPixelBufferHeightKey as String: 1080,
            kCVPixelBufferIOSurfacePropertiesKey as String: [:]
        ]
        _ = CVPixelBufferCreate(kCFAllocatorDefault, 1920, 1080,
                                kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
                                attributes as CFDictionary, &pixelBuffer)
        benchVTPixelBuffer = pixelBuffer
    }
    return "sessions=" + String(benchVTSessions.count) + " surfaces=" + String(benchVTSurfaces.count)
}

private func benchVTGroom(_ sessionCount: Int, _ surfaceCount: Int) -> String {
    if benchVTSessions.isEmpty {
        for _ in 0..<max(1, sessionCount) {
            var session: VTCompressionSession?
            let status = VTCompressionSessionCreate(allocator: kCFAllocatorDefault,
                                                    width: 1920, height: 1080,
                                                    codecType: kCMVideoCodecType_HEVC,
                                                    encoderSpecification: nil,
                                                    imageBufferAttributes: nil,
                                                    compressedDataAllocator: nil,
                                                    outputCallback: nil,
                                                    refcon: nil,
                                                    compressionSessionOut: &session)
            if status == noErr, let created = session { benchVTSessions.append(created) }
        }
    }
    let properties: [String: Any] = [
        kIOSurfaceWidth as String: 64,
        kIOSurfaceHeight as String: 64,
        kIOSurfaceBytesPerElement as String: 4,
        kIOSurfaceBytesPerRow as String: 64 * 4,
        kIOSurfaceAllocSize as String: 64 * 64 * 4
    ]
    while benchVTSurfaces.count < surfaceCount {
        if let surface = IOSurfaceCreate(properties as CFDictionary) {
            benchVTSurfaces.append(surface)
        } else {
            break
        }
    }
    _ = benchVTPrepare(sessionCount)
    return "sessions=" + String(benchVTSessions.count) + " surfaces=" + String(benchVTSurfaces.count)
}

private func benchVTProbe(_ offset: Int, _ fakeAddress: UInt64, _ sessionIndex: Int) -> String {
    _ = benchVTPrepare(1)
    guard !benchVTSessions.isEmpty, let pixel = benchVTPixelBuffer else { return "no-session" }
    let session = benchVTSessions[abs(sessionIndex) % benchVTSessions.count]

    var deltas: [Any] = []
    for _ in 0..<max(0, offset) {
        deltas.append(NSNumber(value: Int16(0)))
    }
    for index in 0..<4 {
        let half = Int16(truncatingIfNeeded: (fakeAddress >> (16 * UInt64(index))) & 0xFFFF)
        deltas.append(NSNumber(value: half))
    }
    let rpsInfo: [String: Any] = [
        "ShortTermRefPicSetSPSFlag": false,
        "NumNegativePics": NSNumber(value: Int32(offset + 4)),
        "DeltaPOCS0Minus1": deltas
    ]
    let props: [String: Any] = ["RPSInfo": rpsInfo]

    var flags = VTEncodeInfoFlags()
    let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixel,
                                                 presentationTimeStamp: CMTime(value: 1, timescale: 14400000),
                                                 duration: CMTime(value: 1, timescale: 30),
                                                 frameProperties: props as CFDictionary,
                                                 sourceFrameRefcon: nil,
                                                 infoFlagsOut: &flags)
    VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
    return "offset=\(offset) session=\(sessionIndex) status=\(status) hits=\(benchVTMarkerHits)"
}


private var benchVTSetKey = ""
private var benchVTSetJSON = ""
private var benchVTEncodeJSON = ""
private var benchVTNewSpec = ""
private var benchVTNewCodec: UInt32 = 0
private var benchVTNewWidth = 0
private var benchVTNewHeight = 0

private func benchVTParseJSON(_ text: String) -> Any? {
    guard !text.isEmpty, let data = text.data(using: .utf8) else { return nil }
    return try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
}

private func benchVTConvert(_ object: Any) -> Any? {
    if object is NSNull { return NSNull() }
    if let dict = object as? [String: Any] {
        if dict.count == 1, let encoded = dict["$data"] as? String {
            return Data(base64Encoded: encoded)
        }
        if dict.count == 1, let special = dict["$null"] as? Bool, special {
            return NSNull()
        }
        var converted: [String: Any] = [:]
        for (key, value) in dict {
            if let item = benchVTConvert(value) { converted[key] = item }
        }
        return converted
    }
    if let array = object as? [Any] {
        var converted: [Any] = []
        for value in array {
            if let item = benchVTConvert(value) { converted.append(item) }
        }
        return converted
    }
    return object
}

private func benchVTSetRaw() -> String {
    _ = benchVTPrepare(1)
    guard let session = benchVTSessions.last else { return "no-session" }
    guard let parsed = benchVTParseJSON(benchVTSetJSON) else { return "bad-json" }
    guard let converted = benchVTConvert(parsed) else { return "bad-value" }
    let status = VTSessionSetProperty(session, key: benchVTSetKey as CFString, value: converted as CFTypeRef)
    return "set status=\(status)"
}

private func benchVTSetIndex(_ index: Int, _ key: String, _ json: String) -> String {
    _ = benchVTPrepare(1)
    guard !benchVTSessions.isEmpty else { return "no-session" }
    let session = benchVTSessions[abs(index) % benchVTSessions.count]
    guard let parsed = benchVTParseJSON(json) else { return "bad-json" }
    guard let converted = benchVTConvert(parsed) else { return "bad-value" }
    let status = VTSessionSetProperty(session, key: key as CFString, value: converted as CFTypeRef)
    return "idxset \(index) status=\(status)"
}

private func benchVTEncodeIndex(_ index: Int, _ json: String) -> String {
    _ = benchVTPrepare(1)
    guard !benchVTSessions.isEmpty, let pixel = benchVTPixelBuffer else { return "no-session" }
    let session = benchVTSessions[abs(index) % benchVTSessions.count]
    var properties: CFDictionary? = nil
    if !json.isEmpty, let parsed = benchVTParseJSON(json) {
        if let converted = benchVTConvert(parsed) as? [String: Any] {
            properties = converted as CFDictionary
        }
    }
    var flags = VTEncodeInfoFlags()
    let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixel,
                                                 presentationTimeStamp: CMTime(value: 1, timescale: 600),
                                                 duration: .invalid,
                                                 frameProperties: properties,
                                                 sourceFrameRefcon: nil,
                                                 infoFlagsOut: &flags)
    let cf = VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
    return "idxenc \(index) status=\(status) cf=\(cf) flags=\(flags.rawValue)"
}

private func benchVTEncodeIndexNoCF(_ index: Int, _ json: String) -> String {
    _ = benchVTPrepare(1)
    guard !benchVTSessions.isEmpty, let pixel = benchVTPixelBuffer else { return "no-session" }
    let session = benchVTSessions[abs(index) % benchVTSessions.count]
    var properties: CFDictionary? = nil
    if !json.isEmpty, let parsed = benchVTParseJSON(json) {
        if let converted = benchVTConvert(parsed) as? [String: Any] {
            properties = converted as CFDictionary
        }
    }
    var flags = VTEncodeInfoFlags()
    let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixel,
                                                 presentationTimeStamp: CMTime(value: 1, timescale: 600),
                                                 duration: .invalid,
                                                 frameProperties: properties,
                                                 sourceFrameRefcon: nil,
                                                 infoFlagsOut: &flags)
    return "idxencnc \(index) status=\(status) flags=\(flags.rawValue)"
}

private func benchVTEncodeRaw() -> String {
    _ = benchVTPrepare(1)
    guard let session = benchVTSessions.last, let pixel = benchVTPixelBuffer else { return "no-session" }
    var properties: CFDictionary? = nil
    if !benchVTEncodeJSON.isEmpty, let parsed = benchVTParseJSON(benchVTEncodeJSON) {
        if let converted = benchVTConvert(parsed) as? [String: Any] {
            properties = converted as CFDictionary
        }
    }
    var flags = VTEncodeInfoFlags()
    let status = VTCompressionSessionEncodeFrame(session, imageBuffer: pixel,
                                                 presentationTimeStamp: CMTime(value: 1, timescale: 600),
                                                 duration: .invalid,
                                                 frameProperties: properties,
                                                 sourceFrameRefcon: nil,
                                                 infoFlagsOut: &flags)
    VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
    return "encode status=\(status) flags=\(flags.rawValue)"
}

private func benchVTNewSession() -> String {
    var session: VTCompressionSession?
    var spec: CFDictionary? = nil
    if !benchVTNewSpec.isEmpty, let parsed = benchVTParseJSON(benchVTNewSpec),
       let converted = benchVTConvert(parsed) as? [String: Any] {
        spec = converted as CFDictionary
    }
    let status = VTCompressionSessionCreate(allocator: kCFAllocatorDefault,
                                            width: Int32(benchVTNewWidth),
                                            height: Int32(benchVTNewHeight),
                                            codecType: benchVTNewCodec,
                                            encoderSpecification: spec,
                                            imageBufferAttributes: nil,
                                            compressedDataAllocator: nil,
                                            outputCallback: nil,
                                            refcon: nil,
                                            compressionSessionOut: &session)
    if status == noErr, let created = session { benchVTSessions.append(created) }
    return "create status=\(status) sessions=\(benchVTSessions.count)"
}


private func benchVTClear() -> String {
    benchVTSessions.removeAll()
    return "cleared"
}


private var benchAVPlayURL = ""
private var benchAVPlaySeconds = 0.0
private var benchAVPlayFormat = kCVPixelFormatType_32BGRA
private var benchAVPlayers: [AVPlayer] = []

private func benchAVPlayRaw() -> String {
    guard !benchAVPlayURL.isEmpty, let url = URL(string: benchAVPlayURL) else { return "bad-url" }
    let item = AVPlayerItem(url: url)
    let output = AVPlayerItemVideoOutput(pixelBufferAttributes: [
        kCVPixelBufferPixelFormatTypeKey as String: Int(benchAVPlayFormat)
    ])
    item.add(output)
    let player = AVPlayer(playerItem: item)
    benchAVPlayers.append(player)
    player.play()
    let deadline = Date().addingTimeInterval(max(0.2, benchAVPlaySeconds))
    var status = -1
    var error = ""
    var frames = 0
    while Date() < deadline {
        status = item.status.rawValue
        if let itemError = item.error { error = String(describing: itemError) }
        if status == AVPlayerItem.Status.failed.rawValue { break }
        let time = player.currentTime()
        if output.hasNewPixelBuffer(forItemTime: time) {
            var displayTime = CMTime.zero
            if output.copyPixelBuffer(forItemTime: time, itemTimeForDisplay: &displayTime) != nil {
                frames += 1
            }
        }
        Thread.sleep(forTimeInterval: 0.02)
    }
    let position = player.currentTime().seconds
    player.pause()
    return "status=\(status) time=\(String(format: "%.2f", position)) frames=\(frames) err=\(error.prefix(120))"
}

private func benchAVPlayClear() -> String {
    for player in benchAVPlayers { player.pause() }
    benchAVPlayers.removeAll()
    return "cleared"
}


private var benchVTRawKey = ""
private var benchVTRawJSON = ""
private var benchVTIdx = 0
private var benchVTIdxKey = ""
private var benchVTIdxJSON = ""
private var benchVTEncIdx = 0
private var benchVTEncJSON = ""

private func benchVTRawSetProperty() -> String {
    _ = benchVTPrepare(1)
    guard let session = benchVTSessions.last else { return "no-session" }
    guard let parsed = benchVTParseJSON(benchVTRawJSON) else { return "bad-json" }
    guard let converted = benchVTConvert(parsed) else { return "bad-value" }
    guard let symbol = b27_videotoolbox_symbol(0x18eb0eed8) else { return "no-symbol" }
    typealias RemoteSetFn = @convention(c) (CFTypeRef, CFString, CFTypeRef) -> OSStatus
    let remoteSet = unsafeBitCast(symbol, to: RemoteSetFn.self)
    let status = remoteSet(session as CFTypeRef, benchVTRawKey as CFString, converted as CFTypeRef)
    return "rawset status=\(status)"
}


private var benchVTCBKey = ""
private var benchVTCBJSON = ""

private func benchVTCallbacks() -> (UnsafeMutableRawPointer?, UnsafeRawPointer?) {
    guard let handle = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_NOW) else {
        return (nil, nil)
    }
    typealias GetTypeIDFn = @convention(c) () -> CFTypeID
    typealias GetCallbacksFn = @convention(c) (CFTypeID) -> UnsafeRawPointer?
    guard let typeIDSym = dlsym(handle, "VTCompressionSessionGetTypeID"),
          let callbacksSym = dlsym(handle, "VTSessionGetCallbacksWithTypeID") else {
        return (handle, nil)
    }
    let getTypeID = unsafeBitCast(typeIDSym, to: GetTypeIDFn.self)
    let getCallbacks = unsafeBitCast(callbacksSym, to: GetCallbacksFn.self)
    let typeID = getTypeID()
    guard let callbacks = getCallbacks(typeID) else { return (handle, nil) }
    return (handle, callbacks)
}

private func benchVTCBInfo() -> String {
    let (handle, callbacks) = benchVTCallbacks()
    guard let handle else { return "no-dlopen" }
    guard let callbacks else { return "no-callbacks" }
    let setter = callbacks.load(fromByteOffset: 0x10, as: UnsafeRawPointer?.self)
    guard let setterPtr = setter else { return "no-setter" }
    var slideText = "?"
    if let anchor = dlsym(handle, "VTSessionSetProperty") {
        let slide = UnsafeRawPointer(anchor) - 0x18e8bff74
        slideText = String(UInt(bitPattern: slide), radix: 16)
    }
    let cache = UInt(bitPattern: setterPtr) - (UInt(slideText, radix: 16) ?? 0)
    return "callbacks=\(UInt(bitPattern: callbacks).hex) setter=\(UInt(bitPattern: setterPtr).hex) slide=\(slideText) setterCache=\(cache.hex)"
}

private func benchVTCBSet() -> String {
    _ = benchVTPrepare(1)
    guard let session = benchVTSessions.last else { return "no-session" }
    guard let parsed = benchVTParseJSON(benchVTCBJSON) else { return "bad-json" }
    guard let converted = benchVTConvert(parsed) else { return "bad-value" }
    let (_, callbacks) = benchVTCallbacks()
    guard let callbacks else { return "no-callbacks" }
    guard let setter = callbacks.load(fromByteOffset: 0x10, as: UnsafeRawPointer?.self) else { return "no-setter" }
    typealias SetFn = @convention(c) (CFTypeRef, CFString, CFTypeRef) -> OSStatus
    let set = unsafeBitCast(setter, to: SetFn.self)
    let status = set(session as CFTypeRef, benchVTCBKey as CFString, converted as CFTypeRef)
    return "cbset status=\(status)"
}

extension UInt {
    fileprivate var hex: String { String(self, radix: 16) }
}

private var benchVTMarkerHits = 0
private var benchVTSessionIndex = 0

@_cdecl("bench_vt_marker")
public func bench_vt_marker() {
    benchVTMarkerHits += 1
}

private var benchBlockHits = 0
private var benchBlock: (@convention(block) () -> Void)?
private var benchBlockPointer: UnsafeMutableRawPointer?

private func benchBlockMake() -> String {
    let block: @convention(block) () -> Void = {
        benchBlockHits += 1
    }
    benchBlock = block
    let pointer = UnsafeMutableRawPointer(mutating: unsafeBitCast(block, to: UnsafeRawPointer.self))
    benchBlockPointer = pointer
    let isa = pointer.load(fromByteOffset: 0, as: UInt64.self)
    let flags = pointer.load(fromByteOffset: 8, as: UInt64.self)
    let invoke = pointer.load(fromByteOffset: 0x10, as: UInt64.self)
    return "block=" + String(UInt(bitPattern: pointer), radix: 16)
        + " isa=" + String(isa, radix: 16)
        + " flags=" + String(flags, radix: 16)
        + " invoke=" + String(invoke, radix: 16)
}

private func benchBlockPatch(_ target: UInt64) -> String {
    guard let pointer = benchBlockPointer else { return "no-block" }
    pointer.storeBytes(of: target, toByteOffset: 0x10, as: UInt64.self)
    let invoke = pointer.load(fromByteOffset: 0x10, as: UInt64.self)
    return "patched invoke=" + String(invoke, radix: 16)
}

private func benchBlockCall() -> String {
    guard let block = benchBlock else { return "no-block" }
    block()
    return "blockHits=" + String(benchBlockHits) + " markerHits=" + String(benchVTMarkerHits)
}

private func benchCFBytes(_ index: Int, _ offset: Int, _ length: Int) -> String {
    guard index >= 0 && index < benchCFDatas.count else { return "bad-index" }
    let data = benchCFDatas[index]
    let total = CFDataGetLength(data)
    guard offset >= 0, offset <= total else { return "bad-offset total=" + String(total) }
    var count = length <= 0 ? 256 : length
    if offset + count > total { count = max(0, total - offset) }
    var buffer = [UInt8](repeating: 0, count: count)
    buffer.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            CFDataGetBytes(data, CFRange(location: offset, length: count), base.assumingMemoryBound(to: UInt8.self))
        }
    }
    let hex = buffer.map { String(format: "%02x", $0) }.joined()
    return "len=" + String(total) + " count=" + String(count) + " hex=" + hex
}

private func benchCFMutableSpray(_ count: Int, _ size: Int) -> Int {
    benchCFMutables.removeAll()
    for _ in 0..<count {
        let data = CFDataCreateMutable(nil, size)
        guard let mutable = data else { break }
        CFDataSetLength(mutable, size)
        if let bytes = CFDataGetMutableBytePtr(mutable) {
            memset(bytes, 0x55, size)
        }
        benchCFMutables.append(mutable)
    }
    return benchCFMutables.count
}

private func benchCFMutableAddress(_ index: Int) -> UInt64 {
    guard index >= 0 && index < benchCFMutables.count else { return 0 }
    return UInt64(UInt(bitPattern: Unmanaged.passUnretained(benchCFMutables[index]).toOpaque()))
}

private func benchCFMutableLength(_ index: Int) -> Int {
    guard index >= 0 && index < benchCFMutables.count else { return -1 }
    return CFDataGetLength(benchCFMutables[index])
}

private func benchCFAppend(_ index: Int, _ bytes: [UInt8]) -> String {
    guard index >= 0 && index < benchCFMutables.count else { return "bad-index" }
    let mutable = benchCFMutables[index]
    let before = CFDataGetLength(mutable)
    CFDataAppendBytes(mutable, bytes, bytes.count)
    let after = CFDataGetLength(mutable)
    return "before=" + String(before) + " after=" + String(after)
}

private func benchCFMBytes(_ index: Int, _ offset: Int, _ length: Int) -> String {
    guard index >= 0 && index < benchCFMutables.count else { return "bad-index" }
    let data = benchCFMutables[index]
    let total = CFDataGetLength(data)
    guard offset >= 0, offset <= total else { return "bad-offset total=" + String(total) }
    var count = length <= 0 ? 256 : length
    if offset + count > total { count = max(0, total - offset) }
    var buffer = [UInt8](repeating: 0, count: count)
    buffer.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            CFDataGetBytes(data, CFRange(location: offset, length: count), base.assumingMemoryBound(to: UInt8.self))
        }
    }
    return "len=" + String(total) + " count=" + String(count) + " hex="
        + buffer.map { String(format: "%02x", $0) }.joined()
}

private func benchCFReplace(_ index: Int, _ offset: Int, _ bytes: [UInt8]) -> String {
    guard index >= 0 && index < benchCFMutables.count else { return "bad-index" }
    let mutable = benchCFMutables[index]
    let before = CFDataGetLength(mutable)
    CFDataReplaceBytes(mutable, CFRange(location: offset, length: bytes.count), bytes, bytes.count)
    let after = CFDataGetLength(mutable)
    return "before=" + String(before) + " after=" + String(after) + " offset=" + String(offset)
}

private func benchCFMutableBase(_ index: Int) -> UInt64 {
    guard index >= 0 && index < benchCFMutables.count else { return 0 }
    guard let pointer = CFDataGetMutableBytePtr(benchCFMutables[index]) else { return 0 }
    return UInt64(UInt(bitPattern: pointer))
}

private var benchBlocks: [(@convention(block) () -> Void)] = []

private func benchBlockSpray(_ count: Int) -> Int {
    benchBlocks.removeAll()
    for _ in 0..<count {
        let block: @convention(block) () -> Void = {
            benchBlockHits += 1
        }
        benchBlocks.append(block)
    }
    return benchBlocks.count
}

private func benchBlockAddressAt(_ index: Int) -> UInt64 {
    guard index >= 0 && index < benchBlocks.count else { return 0 }
    let block = benchBlocks[index]
    return UInt64(UInt(bitPattern: unsafeBitCast(block, to: UnsafeRawPointer.self)))
}

private func benchBlockCallAt(_ index: Int) -> String {
    guard index >= 0 && index < benchBlocks.count else { return "bad-index" }
    benchBlocks[index]()
    return "blockHits=" + String(benchBlockHits) + " markerHits=" + String(benchVTMarkerHits)
}

private func fourChar(_ value: UInt32) -> String {
    let bytes = [UInt8((value >> 24) & 0xFF), UInt8((value >> 16) & 0xFF),
                 UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    let text = String(bytes: bytes, encoding: .isoLatin1) ?? "????"
    return text.trimmingCharacters(in: .whitespaces)
}

private func benchAudioProbe(_ data: Data, _ frames: Int) -> String {
    let url = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("bench-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: url) }
    do { try data.write(to: url) } catch { return "write-failed" }

    var fileID: AudioFileID?
    let openStatus = AudioFileOpenURL(url as CFURL, .readPermission, 0, &fileID)
    guard openStatus == noErr, let file = fileID else { return "open=\(openStatus)" }
    defer { AudioFileClose(file) }

    var fileFormat: UInt32 = 0
    var size = UInt32(MemoryLayout<UInt32>.size)
    let formatStatus = AudioFileGetProperty(file, kAudioFilePropertyFileFormat, &size, &fileFormat)

    var asbd = AudioStreamBasicDescription()
    var asbdSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
    let streamStatus = AudioFileGetProperty(file, kAudioFilePropertyDataFormat, &asbdSize, &asbd)

    let requested = UInt32(max(1, min(frames, 4096)))
    var packets = requested
    var bytes = UInt32(requested) * 8
    var buffer = [UInt8](repeating: 0, count: Int(bytes))
    var packetDescriptions = [AudioStreamPacketDescription](repeating: AudioStreamPacketDescription(),
                                                            count: Int(requested))
    let readStatus = buffer.withUnsafeMutableBytes { raw -> OSStatus in
        guard let base = raw.baseAddress else { return -1 }
        return AudioFileReadPacketData(file, false, &bytes, &packetDescriptions, 0, &packets, base)
    }
    // a corrupted header can carry a NaN or an enormous sample rate; converting that to Int traps in Swift
    let rawRate = asbd.mSampleRate
    let safeRate = rawRate.isFinite ? Int(max(-1.0, min(rawRate, 1_000_000_000.0))) : -1
    return "open=0 format=\(formatStatus) fmt=\(fourChar(fileFormat))"
        + " stream=\(streamStatus) ch=\(asbd.mChannelsPerFrame) sr=\(safeRate)"
        + " bits=\(asbd.mBitsPerChannel) frames=" + String(packets)
        + " bytes=" + String(bytes) + " read=\(readStatus)"
}

private func benchAudioStream(_ data: Data, _ chunk: Int) -> String {
    var stream: AudioFileStreamID?
    let openStatus = AudioFileStreamOpen(UnsafeMutableRawPointer(bitPattern: 1),
                                      benchAudioPropertyProc, benchAudioPacketsProc, 0, &stream)
    guard openStatus == noErr, let identifier = stream else { return "open=\(openStatus)" }
    defer { AudioFileStreamClose(identifier) }

    var offset = 0
    var status: OSStatus = 0
    let step = max(1, chunk)
    while offset < data.count {
        let size = min(step, data.count - offset)
        status = data.withUnsafeBytes { raw -> OSStatus in
            guard let base = raw.baseAddress else { return -1 }
            return AudioFileStreamParseBytes(identifier, UInt32(size), base.advanced(by: offset), [])
        }
        offset += size
        if status != noErr { break }
    }

    var fileFormat: UInt32 = 0
    var formatSize = UInt32(MemoryLayout<UInt32>.size)
    _ = AudioFileStreamGetProperty(identifier, kAudioFileStreamProperty_FileFormat, &formatSize, &fileFormat)
    var asbd = AudioStreamBasicDescription()
    var asbdSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
    _ = AudioFileStreamGetProperty(identifier, kAudioFileStreamProperty_DataFormat, &asbdSize, &asbd)
    var packets: UInt64 = 0
    var packetsSize = UInt32(MemoryLayout<UInt64>.size)
    _ = AudioFileStreamGetProperty(identifier, kAudioFileStreamProperty_AudioDataPacketCount, &packetsSize, &packets)
    let rawRate = asbd.mSampleRate
    let safeRate = rawRate.isFinite ? Int(max(-1.0, min(rawRate, 1_000_000_000.0))) : -1
    return "open=0 parse=\(status) fmt=\(fourChar(fileFormat)) packets=\(packets)"
        + " ch=\(asbd.mChannelsPerFrame) sr=\(safeRate) chunk=\(step)"
}

private func benchAudioConvert(_ channels: Int, _ rate: Int, _ frames: Int) -> String {
    let clampedChannels = UInt32(max(1, min(channels, 1024)))
    let clampedRate = Float64(max(1, min(rate, 1_000_000)))
    let bytesPerFrame = clampedChannels * 2
    var input = AudioStreamBasicDescription(mSampleRate: clampedRate,
                                            mFormatID: kAudioFormatLinearPCM,
                                            mFormatFlags: kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
                                            mBytesPerPacket: bytesPerFrame,
                                            mFramesPerPacket: 1,
                                            mBytesPerFrame: bytesPerFrame,
                                            mChannelsPerFrame: clampedChannels,
                                            mBitsPerChannel: 16,
                                            mReserved: 0)
    var output = input
    output.mSampleRate = 44100
    output.mChannelsPerFrame = 2
    output.mBytesPerPacket = 4
    output.mBytesPerFrame = 4

    var converter: AudioConverterRef?
    let status = AudioConverterNew(&input, &output, &converter)
    if let converter = converter { AudioConverterDispose(converter) }
    return "status=\(status) ch=\(clampedChannels) rate=\(Int(clampedRate)) frames=\(frames)"
}

private func benchAudioPropertyProc(_ clientData: UnsafeMutableRawPointer,
                                   _ streamID: OpaquePointer,
                                   _ propertyID: UInt32,
                                   _ flags: UnsafeMutablePointer<AudioFileStreamPropertyFlags>) {
}

private func benchAudioPacketsProc(_ clientData: UnsafeMutableRawPointer,
                                   _ numberBytes: UInt32,
                                   _ numberPackets: UInt32,
                                   _ data: UnsafeRawPointer,
                                   _ descriptions: UnsafeMutablePointer<AudioStreamPacketDescription>?) {
}

private func benchHexData(_ hex: String) -> Data? {
    let cleaned = hex.filter { $0.isHexDigit }
    guard cleaned.count % 2 == 0 else { return nil }
    var data = Data()
    var index = cleaned.startIndex
    while index < cleaned.endIndex {
        let next = cleaned.index(index, offsetBy: 2)
        guard let byte = UInt8(cleaned[index..<next], radix: 16) else { return nil }
        data.append(byte)
        index = next
    }
    return data
}

private var benchAFGPProp: UInt32 = 0
private var benchAFGPInfoOnly = false
private var benchAFGPASBD = Data()
private var benchAFGPCookie = Data()

// Public AudioFormatGetProperty/AudioFormatGetPropertyInfo with a caller supplied
// AudioFormatInfo specifier: 40-byte AudioStreamBasicDescription, u32 magic cookie size,
// 8-byte magic cookie pointer (56 bytes total). Used to ask a codec for its immersive
// renderer data property while controlling the magic cookie bytes.
private func benchAudioFormatProperty(_ infoOnly: Bool) -> String {
    guard benchAFGPASBD.count == 40 else { return "bad-asbd" }
    let cookie = benchAFGPCookie
    var specifier = [UInt8](repeating: 0, count: 56)
    specifier.replaceSubrange(0..<40, with: [UInt8](benchAFGPASBD))
    let cookieSize = UInt32(cookie.count)
    specifier[40] = UInt8(cookieSize & 0xFF)
    specifier[41] = UInt8((cookieSize >> 8) & 0xFF)
    specifier[42] = UInt8((cookieSize >> 16) & 0xFF)
    specifier[43] = UInt8((cookieSize >> 24) & 0xFF)
    var outSize = UInt32(8192)
    var out = [UInt8](repeating: 0, count: 8192)
    var status: OSStatus = -1
    cookie.withUnsafeBytes { cookieRaw in
        var pointer = UInt64(UInt(bitPattern: cookieRaw.baseAddress))
        withUnsafeBytes(of: &pointer) { pointerRaw in
            specifier.withUnsafeMutableBytes { destination in
                guard let base = destination.baseAddress else { return }
                base.advanced(by: 48).copyMemory(from: pointerRaw.baseAddress!, byteCount: 8)
            }
        }
        specifier.withUnsafeMutableBytes { raw in
            out.withUnsafeMutableBytes { outRaw in
                if infoOnly {
                    status = AudioFormatGetPropertyInfo(benchAFGPProp, UInt32(56),
                                                        raw.baseAddress, &outSize)
                } else {
                    status = AudioFormatGetProperty(benchAFGPProp, UInt32(56),
                                                    raw.baseAddress, &outSize, outRaw.baseAddress)
                }
            }
        }
    }
    var result = "status=\(status) outSize=\(outSize)"
    if !infoOnly, status == 0, outSize > 0, Int(outSize) <= 128 {
        result += " data=" + out.prefix(Int(outSize)).map { String(format: "%02x", $0) }.joined()
    }
    return result
}

private func benchAVProbe(_ data: Data, _ ext: String) -> String {
    let url = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("bench-av-" + UUID().uuidString + "." + ext)
    defer { try? FileManager.default.removeItem(at: url) }
    do { try data.write(to: url) } catch { return "write-failed" }

    let asset = AVURLAsset(url: url)
    let semaphore = DispatchSemaphore(value: 0)
    var report = "pending"

    Task.detached {
        do {
            let tracks = try await asset.loadTracks(withMediaType: .audio)
            guard let track = tracks.first else { report = "tracks=0"; semaphore.signal(); return }
            guard let reader = try? AVAssetReader(asset: asset) else {
                report = "reader=no"; semaphore.signal(); return
            }
            let output = AVAssetReaderTrackOutput(track: track, outputSettings: nil)
            guard reader.canAdd(output) else { report = "add=no"; semaphore.signal(); return }
            reader.add(output)
            reader.startReading()

            var samples = 0
            var bytes = 0
            while samples < 64, let buffer = output.copyNextSampleBuffer() {
                if let block = CMSampleBufferGetDataBuffer(buffer) {
                    bytes += CMBlockBufferGetDataLength(block)
                }
                samples += 1
            }
            report = "tracks=\(tracks.count) samples=\(samples) bytes=\(bytes)"
                + " status=\(reader.status.rawValue)"
            reader.cancelReading()
        } catch {
            report = "error=" + error.localizedDescription
        }
        semaphore.signal()
    }

    if semaphore.wait(timeout: .now() + 10) == .timedOut { return "timeout" }
    return report
}

private func benchAVDebug(_ data: Data, _ ext: String) -> String {
    let url = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("bench-avd-" + UUID().uuidString + "." + ext)
    defer { try? FileManager.default.removeItem(at: url) }
    do { try data.write(to: url) } catch { return "write-failed" }

    let asset = AVURLAsset(url: url)
    let semaphore = DispatchSemaphore(value: 0)
    var report = "pending"
    var trackKinds: [String] = []

    Task.detached {
        do {
            let tracks = try await asset.loadTracks(withMediaType: .audio)
            trackKinds = tracks.map { $0.mediaType.rawValue }
            let playable = try await asset.load(.isPlayable)
            report = "tracks=" + String(tracks.count) + " playable=" + String(playable)
        } catch {
            report = "error=" + error.localizedDescription
        }
        semaphore.signal()
    }

    let waited = semaphore.wait(timeout: .now() + 10)
    if waited == .timedOut { return "timeout" }
    return report + " kinds=" + trackKinds.joined(separator: ",")
}

private func fontTag(_ text: String) -> CTFontTableTag {
    var value: UInt32 = 0
    for byte in text.utf8.prefix(4) {
        value = (value << 8) | UInt32(byte)
    }
    return CTFontTableTag(value)
}

private func benchFontProbe(_ data: Data) -> String {
    guard let provider = CGDataProvider(data: data as CFData) else { return "provider=no" }
    guard let font = CGFont(provider) else { return "cgfont=no" }
    let name = (font.postScriptName as String?) ?? "?"
    let units = font.unitsPerEm

    var registration = "skipped"
    var error: Unmanaged<CFError>?
    let registered = CTFontManagerRegisterGraphicsFont(font, &error)
    registration = registered ? "ok" : "fail"

    let ctFont = CTFontCreateWithGraphicsFont(font, 12.0, nil, nil)
    var tables: [String] = []
    for tag in ["head", "cmap", "glyf", "loca", "hmtx", "name", "OS/2", "CFF ", "CFF2", "maxp"] {
        if let table = CTFontCopyTable(ctFont, fontTag(tag), []) {
            tables.append(tag + ":" + String(CFDataGetLength(table)))
        }
    }
    let glyphs = CTFontGetGlyphCount(ctFont)
    return "ps=\(name) units=\(units) reg=\(registration) glyphs=\(glyphs)"
        + " tables=" + tables.joined(separator: ",")
}

private var benchWebResult = "pending"
private var benchWebSemaphore: DispatchSemaphore?

final class BenchWebDelegate: NSObject, WKNavigationDelegate {
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        benchWebResult = "finished"
        benchWebSemaphore?.signal()
        benchWebSemaphore = nil
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        benchWebResult = "failed: " + error.localizedDescription
        benchWebSemaphore?.signal()
        benchWebSemaphore = nil
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        benchWebResult = "provisional: " + error.localizedDescription
        benchWebSemaphore?.signal()
        benchWebSemaphore = nil
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        benchWebTerminationCount += 1
        benchWebResult = "webcontent-terminated"
        benchWebSemaphore?.signal()
        benchWebSemaphore = nil
    }
}


private var benchWebTerminationCount = 0
private var benchSurfaceRaceMode: Int32 = 0
private var benchWebEvalDelegate: BenchWebDelegate?
private var benchWebEvalView: WKWebView?
private var benchWebEvalScript = ""
private var benchWebEvalTimeout = 5.0
private var benchWebEvalResult = "pending"

private func benchWebEval(_ script: String, _ timeout: Double) -> String {
    let semaphore = DispatchSemaphore(value: 0)
    benchWebEvalResult = "pending"
    DispatchQueue.main.async {
        if benchWebEvalView == nil {
            let configuration = WKWebViewConfiguration()
            let webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: configuration)
            if benchWebEvalDelegate == nil { benchWebEvalDelegate = BenchWebDelegate() }
            webView.navigationDelegate = benchWebEvalDelegate
            if let window = UIApplication.shared.windows.first {
                webView.alpha = 0.01
                window.addSubview(webView)
            }
            webView.loadHTMLString("<html><body></body></html>", baseURL: URL(string: "https://jsbench.local"))
            benchWebEvalView = webView
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
            guard let webView = benchWebEvalView else {
                benchWebEvalResult = "no-view"
                semaphore.signal()
                return
            }
            webView.evaluateJavaScript(script) { value, error in
                if let text = value as? String {
                    benchWebEvalResult = text
                } else if let value = value {
                    benchWebEvalResult = String(describing: value)
                } else if let error = error {
                    benchWebEvalResult = "js-error: " + String(describing: error)
                } else {
                    benchWebEvalResult = "nil"
                }
                semaphore.signal()
            }
        }
    }
    let before = benchWebTerminationCount
    if semaphore.wait(timeout: .now() + timeout) == .timedOut {
        if benchWebTerminationCount != before {
            let previous = benchWebEvalView
            benchWebEvalView = nil
            previous?.navigationDelegate = nil
            return "wc-terminated:timeout"
        }
        return "js-timeout"
    }
    if benchWebTerminationCount != before {
        let previous = benchWebEvalView
        benchWebEvalView = nil
        previous?.navigationDelegate = nil
        return "wc-terminated:" + benchWebEvalResult
    }
    return benchWebEvalResult
}

private var benchWebDelegate: BenchWebDelegate?
private var benchWebView: WKWebView?

private func benchWebProbe(_ data: Data, _ isPDF: Bool, _ timeout: Double) -> String {
    var result = "no-main"
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.main.sync {
        benchWebResult = "pending"
        benchWebSemaphore = semaphore
        if benchWebDelegate == nil { benchWebDelegate = BenchWebDelegate() }
        let configuration = WKWebViewConfiguration()
        let webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: configuration)
        webView.navigationDelegate = benchWebDelegate
        benchWebView = webView
        if let window = UIApplication.shared.windows.first {
            webView.frame = CGRect(x: 0, y: 0, width: 320, height: 320)
            webView.alpha = 0.01
            window.addSubview(webView)
        }
        if isPDF {
            webView.load(data, mimeType: "application/pdf", characterEncodingName: "", baseURL: URL(string: "about:blank")!)
        } else {
            let html = String(data: data, encoding: .utf8) ?? "<html></html>"
            webView.loadHTMLString(html, baseURL: nil)
        }
        result = "started"
    }
    if semaphore.wait(timeout: .now() + timeout) == .timedOut {
        return "timeout"
    }
    return benchWebResult
}


private func benchWebEvalFile(_ fileURL: URL, _ timeout: Double) -> String {
    let navSemaphore = DispatchSemaphore(value: 0)
    let jsSemaphore = DispatchSemaphore(value: 0)
    var jsResult = "no-js"
    DispatchQueue.main.sync {
        benchWebResult = "pending"
        benchWebSemaphore = navSemaphore
        if benchWebDelegate == nil { benchWebDelegate = BenchWebDelegate() }
        let configuration = WKWebViewConfiguration()
        configuration.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
        let webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: configuration)
        webView.navigationDelegate = benchWebDelegate
        benchWebView = webView
        if let window = UIApplication.shared.windows.first {
            webView.alpha = 0.01
            window.addSubview(webView)
        }
        webView.loadFileURL(fileURL, allowingReadAccessTo: fileURL.deletingLastPathComponent())
    }
    if navSemaphore.wait(timeout: .now() + timeout) == .timedOut {
        return "timeout"
    }
    Thread.sleep(forTimeInterval: 2.0)
    DispatchQueue.main.sync {
        guard let webView = benchWebView else { jsSemaphore.signal(); return }
        webView.evaluateJavaScript("window.__benchResult || 'unset'") { value, error in
            if let text = value as? String {
                jsResult = text
            } else if let error = error {
                jsResult = "js-error: " + String(describing: error)
            }
            jsSemaphore.signal()
        }
    }
    if jsSemaphore.wait(timeout: .now() + 5) == .timedOut {
        return "js-timeout"
    }
    return jsResult
}

private func benchBrotliDecode(_ data: Data) -> String {
    let capacity = 4 * 1024 * 1024
    var output = [UInt8](repeating: 0, count: capacity)
    var written = -1
    output.withUnsafeMutableBytes { out in
        data.withUnsafeBytes { raw in
            guard let source = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            written = compression_decode_buffer(out.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                                capacity,
                                                source,
                                                data.count,
                                                nil,
                                                COMPRESSION_BROTLI)
        }
    }
    var hash: UInt64 = 0xcbf29ce484222325
    if written > 0 {
        for index in 0..<min(written, 4096) {
            hash = (hash ^ UInt64(output[index])) &* 0x100000001b3
        }
    }
    return "in=" + String(data.count) + " out=" + String(written) + " hash=" + String(hash, radix: 16)
}

private func benchWebLoad(_ urlString: String, _ timeout: Double) -> String {
    guard let url = URL(string: urlString) else { return "bad-url" }
    var result = "no-main"
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.main.sync {
        benchWebResult = "pending"
        benchWebSemaphore = semaphore
        if benchWebDelegate == nil { benchWebDelegate = BenchWebDelegate() }
        if benchWebView == nil {
            let configuration = WKWebViewConfiguration()
            let webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: configuration)
            if let window = UIApplication.shared.windows.first {
                webView.alpha = 0.01
                window.addSubview(webView)
            }
            benchWebView = webView
        }
        benchWebView?.navigationDelegate = benchWebDelegate
        benchWebView?.load(URLRequest(url: url))
        result = "started"
    }
    if semaphore.wait(timeout: .now() + timeout) == .timedOut { return "timeout" }
    return benchWebResult
}

private func benchAVDecode(_ data: Data, _ ext: String, _ limit: Int) -> String {
    let url = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("bench-avd-" + UUID().uuidString + "." + ext)
    defer { try? FileManager.default.removeItem(at: url) }
    do { try data.write(to: url) } catch { return "write-failed" }

    let asset = AVURLAsset(url: url)
    let semaphore = DispatchSemaphore(value: 0)
    var report = "pending"

    Task.detached {
        do {
            let tracks = try await asset.loadTracks(withMediaType: .video)
            guard let track = tracks.first else { report = "tracks=0"; semaphore.signal(); return }
            let size = try await track.load(.naturalSize)
            guard let reader = try? AVAssetReader(asset: asset) else {
                report = "reader=no"; semaphore.signal(); return
            }
            let settings: [String: Any] = [
                kCVPixelBufferPixelFormatTypeKey as String: Int(kCVPixelFormatType_32BGRA),
            ]
            let output = AVAssetReaderTrackOutput(track: track, outputSettings: settings)
            guard reader.canAdd(output) else { report = "add=no"; semaphore.signal(); return }
            reader.add(output)
            reader.startReading()

            var frames = 0
            var bytes = 0
            while frames < limit, let buffer = output.copyNextSampleBuffer() {
                if let pixels = CMSampleBufferGetImageBuffer(buffer) {
                    bytes += CVPixelBufferGetDataSize(pixels)
                }
                frames += 1
            }
            report = "w=" + String(Int(size.width)) + " h=" + String(Int(size.height))
                + " frames=" + String(frames) + " bytes=" + String(bytes)
                + " status=" + String(reader.status.rawValue)
            reader.cancelReading()
        } catch {
            report = "error=" + error.localizedDescription
        }
        semaphore.signal()
    }

    if semaphore.wait(timeout: .now() + 15) == .timedOut { return "timeout" }
    return report
}

private var benchCFStale: [UInt64] = []

private func benchCFRelease(_ index: Int) -> String {
    guard index >= 0 && index < benchCFDatas.count else { return "bad-index" }
    let address = benchCFAddress(index)
    benchCFStale.append(address)
    // Drop the reference CoreFoundation holds without letting ARC drop it again:
    // the slot keeps pointing at freed memory on purpose, which is the stale pointer.
    b27_cf_release(Unmanaged.passUnretained(benchCFDatas[index]).toOpaque())
    return "released=0x" + String(address, radix: 16) + " stale=" + String(benchCFStale.count)
}

private func benchCFSprayBytes(_ count: Int, _ size: Int, _ bytes: [UInt8]) -> String {
    guard !bytes.isEmpty, size > 0 else { return "bad-args" }
    for _ in 0..<count {
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
        let typed = buffer.bindMemory(to: UInt8.self, capacity: size)
        for offset in 0..<size {
            typed[offset] = bytes[offset % bytes.count]
        }
        if let data = CFDataCreateWithBytesNoCopy(nil, typed, size, kCFAllocatorNull) {
            benchCFDatas.append(data)
            benchCFBuffers.append(buffer)
        } else {
            buffer.deallocate()
        }
    }
    return "count=" + String(benchCFDatas.count)
}

private func benchCFProbe(_ address: UInt64) -> String {
    guard let pointer = UnsafeRawPointer(bitPattern: UInt(address)) else { return "bad-address" }
    let isa = pointer.load(as: UInt.self)
    let asData = Unmanaged<CFData>.fromOpaque(pointer).takeUnretainedValue()
    let length = CFDataGetLength(asData)
    let base = CFDataGetBytePtr(asData).map { UInt(bitPattern: $0) } ?? 0
    return "isa=0x" + String(isa, radix: 16) + " len=" + String(length)
        + " base=0x" + String(base, radix: 16)
}

private func benchCFCopy(_ size: Int, _ bytes: [UInt8]) -> String {
    guard size > 0, !bytes.isEmpty else { return "bad-args" }
    var buffer = [UInt8](repeating: 0, count: size)
    for offset in 0..<size { buffer[offset] = bytes[offset % bytes.count] }
    guard let data = CFDataCreate(nil, buffer, size) else { return "create-failed" }
    benchCFDatas.append(data)
    return "count=" + String(benchCFDatas.count) + " addr=0x" + String(benchCFAddress(benchCFDatas.count - 1), radix: 16)
}

final class JSBench {

    static let shared = JSBench()

    private var context: JSContext?
    private var output: [String] = []
    private let lock = NSLock()

    private init() {}

    private func buildContext() {
        guard let context = JSContext() else { return }
        self.context = context

        context.exceptionHandler = { [weak self] _, exception in
            self?.append("js error: \(exception?.toString() ?? "unknown")")
        }

        let log: @convention(block) (JSValue?) -> Void = { [weak self] value in
            self?.append(value?.toString() ?? "undefined")
        }
        context.setObject(log, forKeyedSubscript: "log" as NSString)

        let sleepFn: @convention(block) (Double) -> Void = { milliseconds in
            Thread.sleep(forTimeInterval: min(30.0, max(0.0, milliseconds / 1000.0)))
        }
        context.setObject(sleepFn, forKeyedSubscript: "sleep" as NSString)

        let now: @convention(block) () -> Double = { Date().timeIntervalSince1970 }
        context.setObject(now, forKeyedSubscript: "now" as NSString)

        let mmapFn: @convention(block) (String, Double) -> Bool = { address, size in
            guard let value = UInt(address, radix: 16), size > 0 else { return false }
            let pointer = mmap(UnsafeMutableRawPointer(bitPattern: value), Int(size),
                               PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0)
            return pointer != MAP_FAILED
        }
        context.setObject(mmapFn, forKeyedSubscript: "mmap" as NSString)

        let mmapxFn: @convention(block) (String, Double) -> Bool = { address, size in
            guard let value = UInt(address, radix: 16), size > 0 else { return false }
            let pointer = mmap(UnsafeMutableRawPointer(bitPattern: value), Int(size),
                               PROT_READ | PROT_WRITE | PROT_EXEC,
                               MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0)
            return pointer != MAP_FAILED
        }
        context.setObject(mmapxFn, forKeyedSubscript: "mmapx" as NSString)

        let mprotectFn: @convention(block) (String, Double, Double) -> Bool = { address, size, prot in
            guard let value = UInt(address, radix: 16), size > 0 else { return false }
            guard let pointer = UnsafeMutableRawPointer(bitPattern: value) else { return false }
            return mprotect(pointer, Int(size), Int32(prot)) == 0
        }
        context.setObject(mprotectFn, forKeyedSubscript: "mprotect" as NSString)

        let memsetFn: @convention(block) (String, Double, Double) -> Bool = { address, byte, length in
            guard let value = UInt(address, radix: 16),
                  let pointer = UnsafeMutableRawPointer(bitPattern: value), length > 0 else { return false }
            memset(pointer, Int32(UInt8(truncatingIfNeeded: Int(byte))), Int(length))
            return true
        }
        context.setObject(memsetFn, forKeyedSubscript: "memset" as NSString)

        let dumpFn: @convention(block) (String, Double) -> String = { address, length in
            guard let value = UInt(address, radix: 16),
                  let pointer = UnsafeMutableRawPointer(bitPattern: value) else { return "" }
            let bytes = pointer.assumingMemoryBound(to: UInt8.self)
            var text = ""
            for index in 0..<min(Int(length), 4096) {
                text += String(format: "%02x", bytes[index])
            }
            return text
        }
        context.setObject(dumpFn, forKeyedSubscript: "dump" as NSString)

        let read64: @convention(block) (String) -> Double = { address in
            guard let value = UInt(address, radix: 16),
                  let pointer = UnsafeMutableRawPointer(bitPattern: value) else { return 0 }
            return Double(pointer.load(as: UInt64.self))
        }
        context.setObject(read64, forKeyedSubscript: "read64" as NSString)

        let write64: @convention(block) (String, Double) -> Bool = { address, value in
            guard let target = UInt(address, radix: 16),
                  let pointer = UnsafeMutableRawPointer(bitPattern: target) else { return false }
            pointer.storeBytes(of: UInt64(value), as: UInt64.self)
            return true
        }
        context.setObject(write64, forKeyedSubscript: "write64" as NSString)


        let surfaceInfo: @convention(block) (Double) -> String = { identifier in
            Surface.shared.describe(UInt32(truncatingIfNeeded: Int(identifier)))
        }
        context.setObject(surfaceInfo, forKeyedSubscript: "surface" as NSString)

        let surfaceHash: @convention(block) (Double) -> String = { identifier in
            Surface.shared.hash(UInt32(truncatingIfNeeded: Int(identifier)))
        }
        context.setObject(surfaceHash, forKeyedSubscript: "surfaceHash" as NSString)

        let surfaceHex: @convention(block) (Double, Double, Double) -> String = { identifier, offset, length in
            Surface.shared.hex(UInt32(truncatingIfNeeded: Int(identifier)),
                               offset: Int(offset), length: Int(length))
        }
        context.setObject(surfaceHex, forKeyedSubscript: "surfaceHex" as NSString)

        let surfaceMake: @convention(block) (Double, Double) -> Double = { width, height in
            Double(Surface.shared.make(width: Int(width), height: Int(height)) ?? 0)
        }
        context.setObject(surfaceMake, forKeyedSubscript: "surfaceMake" as NSString)

        let surfaceScan: @convention(block) (Double, Double, Double) -> String = { from, to, limit in
            var lines: [String] = []
            var found = 0
            let first = UInt32(truncatingIfNeeded: Int(from))
            let last = UInt32(truncatingIfNeeded: Int(to))
            guard first <= last else { return "range" }
            var identifier = first
            while identifier <= last {
                let described = Surface.shared.describe(identifier)
                if described != "no" {
                    found += 1
                    if lines.count < Int(limit) {
                        lines.append("\(identifier): \(described)")
                    }
                }
                if identifier == UInt32.max { break }
                identifier += 1
            }
            return "found \(found)\n" + lines.joined(separator: "\n")
        }
        context.setObject(surfaceScan, forKeyedSubscript: "surfaceScan" as NSString)


        // A guarded render: a fault inside CoreGraphics is caught and reported as "fault" instead of taking
        // the process, which makes a fuzzing loop possible from a single script.
        let pdfGuard: @convention(block) (String, Double, Double) -> String = { base64, width, height in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.pdf(base64, width: Int(width), height: Int(height), hashed: false)
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(pdfGuard, forKeyedSubscript: "pdfguard" as NSString)


        // Address of an exported symbol in this process, so a fault address can be turned into a dylib offset
        // without guessing the shared-cache slide.

        let cgbase: @convention(block) (String) -> Double = { symbol in
            benchCFRefHex = symbol
            benchReadValue = 0
            let ran = b27_guard_run({ _ in
                benchReadValue = benchCFRefHex.withCString { b27_dladdr_base($0) }
            }, nil)
            if ran != 0 { return 0 }
            return Double(benchReadValue)
        }
        context.setObject(cgbase, forKeyedSubscript: "cgbase" as NSString)

        let sym: @convention(block) (String) -> Double = { name in
            guard let pointer = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else { return 0 }
            return Double(UInt(bitPattern: pointer))
        }
        context.setObject(sym, forKeyedSubscript: "sym" as NSString)


        let lastFault: @convention(block) () -> String = {
            CrashGuard.shared.lastFault
        }
        context.setObject(lastFault, forKeyedSubscript: "lastfault" as NSString)


        // Guarded pixel hash: a fault inside one render must not abort the whole scan.
        let pdfPixelsGuard: @convention(block) (String, Double, Double) -> String = { base64, width, height in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.pdf(base64, width: Int(width), height: Int(height), hashed: true)
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(pdfPixelsGuard, forKeyedSubscript: "pdfpixelsguard" as NSString)

        // Two-stage CMYK render; reproduces the page-bitmap conversion path used by CGPDFService.
        let pdfCmykGuard: @convention(block) (String, Double, Double) -> String = { base64, width, height in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.pdfCMYK(base64, width: Int(width), height: Int(height))
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(pdfCmykGuard, forKeyedSubscript: "pdfcmyk" as NSString)

        // Force a calibrated CMYK -> sRGB ColorSync transform in the current process.
        let cmmCreate: @convention(block) () -> String = {
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                guard let cmyk = CGColorSpace(name: CGColorSpace.genericCMYK),
                      let rgb = CGColorSpace(name: CGColorSpace.sRGB) else {
                    outcome = "no-space"
                    return
                }
                outcome = CGColorConversionInfo(src: cmyk, dst: rgb) != nil ? "created" : "null"
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(cmmCreate, forKeyedSubscript: "cmmcreate" as NSString)

        let cmmConvert: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_cmm_convert())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(cmmConvert, forKeyedSubscript: "cmmconvert" as NSString)

        // CVE-2026-112474: Mach IPC entry UAF trigger (fileport race family).
        let ipcuf: @convention(block) (Double) -> String = { mode in
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_ipcuf_run(benchCallOp))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(ipcuf, forKeyedSubscript: "ipcuf" as NSString)

        let ipcuflog: @convention(block) () -> String = {
            return String(cString: b27_ipcuf_log())
        }
        let ipcufRsSetup: @convention(block) () -> Int = {
            return Int(b27_ipcuf_rs_setup())
        }
        context.setObject(ipcufRsSetup, forKeyedSubscript: "ipcufRsSetup" as NSString)
        let ipcufRsStep: @convention(block) (Double) -> Int = { n in
            return Int(b27_ipcuf_rs_step(n))
        }
        context.setObject(ipcufRsStep, forKeyedSubscript: "ipcufRsStep" as NSString)
        let ipcufRsStop: @convention(block) () -> Int = {
            b27_ipcuf_rs_stop()
            return 0
        }
        context.setObject(ipcufRsStop, forKeyedSubscript: "ipcufRsStop" as NSString)
        let ipcufRsState: @convention(block) () -> String = {
            return String(cString: b27_ipcuf_rs_state())
        }
        context.setObject(ipcufRsState, forKeyedSubscript: "ipcufRsState" as NSString)
        let ipcufRsSpin: @convention(block) (Double) -> Void = { v in
            b27_ipcuf_rs_spin(v)
        }
        context.setObject(ipcufRsSpin, forKeyedSubscript: "ipcufRsSpin" as NSString)
        let ipcufRsWindow: @convention(block) (Double, Double) -> Void = { on, win in
            b27_ipcuf_rs_window(on, win)
        }
        context.setObject(ipcufRsWindow, forKeyedSubscript: "ipcufRsWindow" as NSString)

        context.setObject(ipcuflog, forKeyedSubscript: "ipcuflog" as NSString)

        let ipcufprobe: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_ipcuf_probe())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(ipcufprobe, forKeyedSubscript: "ipcufprobe" as NSString)


        // IOKit: open a service and call one external method, so driver surfaces can be walked from a script.
        let ioOpen: @convention(block) (String) -> Double = { name in
            Double(b27_io_open(name))
        }
        context.setObject(ioOpen, forKeyedSubscript: "ioopen" as NSString)

        let ioClose: @convention(block) (Double) -> Double = { connection in
            Double(b27_io_close(UInt64(connection)))
        }
        context.setObject(ioClose, forKeyedSubscript: "ioclose" as NSString)

        let ioCall: @convention(block) (Double, Double, String, Double) -> String = { connection, selector, input64, outSize in
            let input = Data(base64Encoded: input64) ?? Data()
            let size = max(1, Int(outSize))
            var output = [UInt8](repeating: 0, count: size)
            var outputSize = size
            let result: Int32 = input.withUnsafeBytes { raw in
                output.withUnsafeMutableBytes { out in
                    Int32(b27_io_call(UInt64(connection), UInt32(selector),
                                      raw.baseAddress, input.count,
                                      out.baseAddress, &outputSize))
                }
            }
            var text = "kr=\(result) out=\(outputSize) "
            text += output.prefix(min(outputSize, 64)).map { String(format: "%02x", $0) }.joined()
            return text
        }
        context.setObject(ioCall, forKeyedSubscript: "iocall" as NSString)

        let ioCallScalar: @convention(block) (Double, Double, Double) -> String = { connection, selector, value in
            var input = [UInt64(value)]
            var output = [UInt64](repeating: 0, count: 16)
            var outputCount: UInt32 = 16
            let result = b27_io_call_scalar(UInt64(connection), UInt32(selector),
                                            &input, 1, &output, &outputCount)
            return "kr=\(result) count=\(outputCount) first=\(output[0])"
        }
        context.setObject(ioCallScalar, forKeyedSubscript: "iocallscalar" as NSString)


        // Where does a pointer live? Gives the VM region around it, so an allocation can be measured.
        let vmRegion: @convention(block) (Double) -> String = { address in
            var start: UInt64 = 0
            var size: UInt64 = 0
            var protection: Int32 = 0
            let result = b27_vm_region(UInt64(bitPattern: Int64(address)), &start, &size, &protection)
            if result != 0 { return "kr=" + String(result) }
            let offset = UInt64(bitPattern: Int64(address)) - start
            return "start=" + String(start) + " size=" + String(size) + " offset=" + String(offset)
                + " prot=" + String(protection)
        }
        context.setObject(vmRegion, forKeyedSubscript: "vmregion" as NSString)


        // Size of the malloc block at a pointer taken from a fault record.
        let mallocSize: @convention(block) (Double) -> String = { address in
            let pointer = UInt64(bitPattern: Int64(address))
            let size = b27_malloc_size(pointer)
            return "size=" + String(size) + " size_hex=0x" + String(size, radix: 16)
        }
        context.setObject(mallocSize, forKeyedSubscript: "mallsize" as NSString)




        let imageDecode: @convention(block) (String) -> String = { encoded in
            guard let bytes = Data(base64Encoded: encoded) else { return "bad-base64" }
            guard let result = benchDecodeImage(bytes) else { return "no-image" }
            return "w=" + String(result.0) + " h=" + String(result.1)
                + " hash=" + String(result.2, radix: 16)
        }
        context.setObject(imageDecode, forKeyedSubscript: "imgdecode" as NSString)

        let imageGuard: @convention(block) (String) -> String = { encoded in
            guard let bytes = Data(base64Encoded: encoded) else { return "bad-base64" }
            benchPendingImage = bytes
            benchPendingResult = nil
            let ran = b27_guard_run({ _ in
                benchPendingResult = benchDecodeImage(benchPendingImage)
            }, nil)
            if ran != 0 { return "fault" }
            guard let result = benchPendingResult else { return "no-image" }
            return "w=" + String(result.0) + " h=" + String(result.1)
                + " hash=" + String(result.2, radix: 16)
        }
        context.setObject(imageGuard, forKeyedSubscript: "imgguard" as NSString)


        let heapSpray: @convention(block) (Double) -> String = { count in
            benchSprayAllocate(Int(count))
            return "blocks=" + String(benchSpray.count)
        }
        context.setObject(heapSpray, forKeyedSubscript: "heapspray" as NSString)

        let heapCheck: @convention(block) () -> String = { benchSprayCheck() }
        context.setObject(heapCheck, forKeyedSubscript: "heapcheck" as NSString)

        let heapFree: @convention(block) () -> String = { benchSprayFree(); return "freed" }
        context.setObject(heapFree, forKeyedSubscript: "heapfree" as NSString)


        let heapSprayPattern: @convention(block) (Double, Double) -> String = { count, pattern in
            benchSprayAllocate(Int(count), UInt8(UInt32(bitPattern: Int32(pattern)) & 0xFF))
            return "blocks=" + String(benchSpray.count) + " pattern=" + String(benchSprayPattern)
        }
        context.setObject(heapSprayPattern, forKeyedSubscript: "heapsprayp" as NSString)


        let heapSpraySized: @convention(block) (Double, Double, Double) -> String = { count, size, pattern in
            benchSpraySize = max(16, Int(size))
            benchSprayAllocate(Int(count), UInt8(UInt32(bitPattern: Int32(pattern)) & 0xFF))
            return "blocks=" + String(benchSpray.count) + " size=" + String(benchSpraySize)
        }
        context.setObject(heapSpraySized, forKeyedSubscript: "heapsprayps" as NSString)


        let jsEval: @convention(block) (String) -> String = { code in benchEvalIsolated(code) }
        context.setObject(jsEval, forKeyedSubscript: "jseval" as NSString)

        let jsGuard: @convention(block) (String) -> String = { code in
            benchPendingCode = code
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchEvalIsolated(benchPendingCode)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(jsGuard, forKeyedSubscript: "jsguard" as NSString)


        let jsPair: @convention(block) (String, String) -> String = { codeA, codeB in
            benchEvalPair(codeA, codeB)
        }
        context.setObject(jsPair, forKeyedSubscript: "jspair" as NSString)


        // Read without dying: a faulting address comes back as "unmapped" instead of ending the script.
        let safeRead: @convention(block) (String) -> String = { hex in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            benchReadAddress = address
            benchReadValue = 0
            let ran = b27_guard_run({ _ in
                if let pointer = UnsafeRawPointer(bitPattern: UInt(benchReadAddress)) {
                    benchReadValue = pointer.load(as: UInt64.self)
                }
            }, nil)
            if ran != 0 { return "unmapped" }
            return String(benchReadValue)
        }
        context.setObject(safeRead, forKeyedSubscript: "saferead" as NSString)

        // Write a small byte string at an address under the fault guard, so a scan can
        // restore a global variable after probing it.
        let safeWrite: @convention(block) (String, String) -> String = { hex, bytesHex in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            guard let data = benchHexData(bytesHex), !data.isEmpty, data.count <= 64 else { return "bad-bytes" }
            benchWriteData = data
            benchReadAddress = address
            let ran = b27_guard_run({ _ in
                if let pointer = UnsafeMutableRawPointer(bitPattern: UInt(benchReadAddress)) {
                    benchWriteData.withUnsafeBytes { raw in
                        if let base = raw.baseAddress {
                            pointer.copyMemory(from: base, byteCount: benchWriteData.count)
                        }
                    }
                }
            }, nil)
            if ran != 0 { return "unmapped" }
            return "ok"
        }
        context.setObject(safeWrite, forKeyedSubscript: "safewrite" as NSString)

        // Progress markers go to the system log so a run that kills the process
        // still leaves an observable trace for the host side collector.
        let mark: @convention(block) (String) -> String = { label in
            NSLog("B27MARK %@", label)
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("b27-marks.txt")
            let line = label + "\n"
            if let handle = try? FileHandle(forWritingTo: url) {
                handle.seekToEndOfFile()
                if let data = line.data(using: .utf8) { handle.write(data) }
                try? handle.synchronize()
                try? handle.close()
            } else if let data = line.data(using: .utf8) {
                try? data.write(to: url)
            }
            return "marked"
        }
        context.setObject(mark, forKeyedSubscript: "mark" as NSString)

        let marks: @convention(block) () -> String = {
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("b27-marks.txt")
            return (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        }
        context.setObject(marks, forKeyedSubscript: "marks" as NSString)

        // Tail of the guard fault log that survives a process death.
        let guardlog: @convention(block) () -> String = {
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let url = documents.appendingPathComponent("crash.log")
            let text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            if text.count > 24000 { return String(text.suffix(24000)) }
            return text
        }
        context.setObject(guardlog, forKeyedSubscript: "guardlog" as NSString)

        // Which loaded image owns a runtime address (for mapping crash records to binaries).
        let imgat: @convention(block) (String) -> String = { hex in
            guard let value = UInt64(hex, radix: 16) else { return "bad-address" }
            var info = Dl_info()
            let result = dladdr(UnsafeRawPointer(bitPattern: UInt(value)), &info)
            if result == 0 || info.dli_fname == nil { return "nomap" }
            let name = String(cString: info.dli_fname)
            let base = UInt(bitPattern: info.dli_fbase)
            return name + " base=" + String(base, radix: 16)
        }
        context.setObject(imgat, forKeyedSubscript: "imgat" as NSString)
        let guardlogclear: @convention(block) () -> String = {
            b27_guard_log_clear()
            return "cleared"
        }
        context.setObject(guardlogclear, forKeyedSubscript: "guardlogclear" as NSString)


        let redirect: @convention(block) (String) -> String = { hex in
            guard let target = UInt64(hex, radix: 16) else { return "bad-address" }
            b27_guard_redirect(target)
            return "armed"
        }
        context.setObject(redirect, forKeyedSubscript: "redirect" as NSString)

        let wasRedirected: @convention(block) () -> Bool = { b27_guard_was_redirected() != 0 }
        context.setObject(wasRedirected, forKeyedSubscript: "wasredirected" as NSString)


        let cfSpray: @convention(block) (Double, Double) -> String = { count, size in
            "count=" + String(benchCFSpray(Int(count), Int(size)))
        }
        context.setObject(cfSpray, forKeyedSubscript: "cfspray" as NSString)




        let memFind: @convention(block) (String, String, String) -> String = { markerHex, startHex, sizeHex in
            guard let start = UInt64(startHex, radix: 16), let size = UInt64(sizeHex, radix: 16) else {
                return "bad-range"
            }
            benchCFRefHex = markerHex
            benchReadAddress = start
            benchReadValue = size
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchMemFind(benchCFRefHex, benchReadAddress, benchReadValue)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(memFind, forKeyedSubscript: "memfind" as NSString)

        let mtraceAvailable: @convention(block) () -> Double = {
            Double(b27_mtrace_available())
        }
        context.setObject(mtraceAvailable, forKeyedSubscript: "mtraceAvailable" as NSString)

        let mtraceStart: @convention(block) () -> Double = {
            Double(b27_mtrace_start())
        }
        context.setObject(mtraceStart, forKeyedSubscript: "mtraceStart" as NSString)

        let mtraceStop: @convention(block) () -> Double = {
            Double(b27_mtrace_stop())
        }
        context.setObject(mtraceStop, forKeyedSubscript: "mtraceStop" as NSString)

        let mtraceDump: @convention(block) (Double, Double, Double) -> String = { minimumSize, maximumSize, allocationOnly in
            benchPendingOutcome = String(cString: b27_mtrace_dump(UInt(maximumSize < 0 ? 0 : max(0, min(1e9, minimumSize))),
                                                                  UInt(maximumSize < 0 ? 0 : max(0, min(1e9, maximumSize))),
                                                                  Int32(allocationOnly)))
            return benchPendingOutcome
        }
        context.setObject(mtraceDump, forKeyedSubscript: "mtraceDump" as NSString)

        let ztraceInstalled: @convention(block) () -> Double = {
            Double(b27_ztrace_installed())
        }
        context.setObject(ztraceInstalled, forKeyedSubscript: "ztraceInstalled" as NSString)

        let ztraceStart: @convention(block) () -> Double = {
            Double(b27_ztrace_start())
        }
        context.setObject(ztraceStart, forKeyedSubscript: "ztraceStart" as NSString)

        let ztraceStop: @convention(block) () -> Double = {
            Double(b27_ztrace_stop())
        }
        context.setObject(ztraceStop, forKeyedSubscript: "ztraceStop" as NSString)



        let memScan: @convention(block) (String, String, String) -> String = { markerHex, startHex, sizeHex in
            guard let start = UInt64(startHex, radix: 16), let size = UInt64(sizeHex, radix: 16) else {
                return "bad-range"
            }
            benchCFRefHex = markerHex
            benchReadAddress = start
            benchReadValue = size
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchMemScan(benchCFRefHex, benchReadAddress, benchReadValue)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(memScan, forKeyedSubscript: "memscan" as NSString)

        let cfScan: @convention(block) (String) -> String = { markerHex in
            benchCFRefResult = benchCFScan(markerHex)
            return benchCFRefResult
        }
        context.setObject(cfScan, forKeyedSubscript: "cfscan" as NSString)

        let cfAddress: @convention(block) (Double) -> String = { index in
            String(benchCFAddress(Int(index)), radix: 16)
        }
        context.setObject(cfAddress, forKeyedSubscript: "cfaddr" as NSString)

        let cfLength: @convention(block) (Double) -> Double = { index in
            Double(benchCFLength(Int(index)))
        }
        context.setObject(cfLength, forKeyedSubscript: "cflen" as NSString)

        let cfBase: @convention(block) (Double) -> String = { index in
            String(benchCFBase(Int(index)), radix: 16)
        }
        context.setObject(cfBase, forKeyedSubscript: "cfbase" as NSString)


        let redirectSite: @convention(block) (String) -> String = { hex in
            guard let target = UInt64(hex, radix: 16) else { return "bad-address" }
            b27_guard_redirect_site(target)
            return "armed"
        }
        context.setObject(redirectSite, forKeyedSubscript: "redirectsite" as NSString)


        let cfReadAt: @convention(block) (String) -> String = { hex in
            guard let cell = UInt64(hex, radix: 16) else { return "bad-address" }
            benchCFRefCell = cell
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFReadAt(benchCFRefCell)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfReadAt, forKeyedSubscript: "cfreadat" as NSString)


        // Byte-exact helpers: JS numbers lose precision above 2^53, so pointer copies go through strings.
        let memcpyBench: @convention(block) (String, String, Double) -> Bool = { source, destination, length in
            guard let from = UInt64(source, radix: 16), let to = UInt64(destination, radix: 16), length > 0,
                  let sourcePointer = UnsafeRawPointer(bitPattern: UInt(from)),
                  let destinationPointer = UnsafeMutableRawPointer(bitPattern: UInt(to)) else { return false }
            memcpy(destinationPointer, sourcePointer, Int(length))
            return true
        }
        context.setObject(memcpyBench, forKeyedSubscript: "memcpyb" as NSString)

        let write64Ex: @convention(block) (String, String) -> Bool = { address, value in
            guard let to = UInt64(address, radix: 16), let bits = UInt64(value, radix: 16),
                  let pointer = UnsafeMutableRawPointer(bitPattern: UInt(to)) else { return false }
            pointer.storeBytes(of: bits, as: UInt64.self)
            return true
        }
        context.setObject(write64Ex, forKeyedSubscript: "write64ex" as NSString)

        let read64Ex: @convention(block) (String) -> String = { address in
            guard let from = UInt64(address, radix: 16),
                  let pointer = UnsafeRawPointer(bitPattern: UInt(from)) else { return "bad-address" }
            return String(pointer.load(as: UInt64.self), radix: 16)
        }
        context.setObject(read64Ex, forKeyedSubscript: "read64ex" as NSString)


        let vtProbe: @convention(block) (Double, String, Double) -> String = { offset, fake, sessionIndex in
            benchVTOffset = Int(offset)
            benchVTFake = UInt64(fake, radix: 16) ?? 0
            benchVTSessionIndex = Int(sessionIndex)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTProbe(benchVTOffset, benchVTFake, benchVTSessionIndex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtProbe, forKeyedSubscript: "vtprobe" as NSString)

        let vtGroom: @convention(block) (Double, Double) -> String = { sessions, surfaces in
            benchVTGroom(Int(sessions), Int(surfaces))
        }
        context.setObject(vtGroom, forKeyedSubscript: "vtgroom" as NSString)

        let vtMarkerAddr: @convention(block) () -> String = {
            let function: @convention(c) () -> Void = bench_vt_marker
            let pointer = unsafeBitCast(function, to: UnsafeRawPointer.self)
            return String(UInt(bitPattern: pointer), radix: 16)
        }
        context.setObject(vtMarkerAddr, forKeyedSubscript: "vtmarkeraddr" as NSString)

        let vtMarkerHits: @convention(block) () -> Double = { Double(benchVTMarkerHits) }
        context.setObject(vtMarkerHits, forKeyedSubscript: "vtmarkerhits" as NSString)

        let vtSet: @convention(block) (String, String) -> String = { key, json in
            benchVTSetKey = key
            benchVTSetJSON = json
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTSetRaw()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtSet, forKeyedSubscript: "vtset" as NSString)

        let vtEncode: @convention(block) (String) -> String = { json in
            benchVTEncodeJSON = json
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTEncodeRaw()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtEncode, forKeyedSubscript: "vtencode" as NSString)
        let vtSetIdx: @convention(block) (Double, String, String) -> String = { i, k, j in
            benchVTIdx = Int(i); benchVTIdxKey = k; benchVTIdxJSON = j
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTSetIndex(benchVTIdx, benchVTIdxKey, benchVTIdxJSON)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtSetIdx, forKeyedSubscript: "vtsetidx" as NSString)
        let vtEncodeIdx: @convention(block) (Double, String) -> String = { i, j in
            benchVTEncIdx = Int(i); benchVTEncJSON = j
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTEncodeIndex(benchVTEncIdx, benchVTEncJSON)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtEncodeIdx, forKeyedSubscript: "vtencodeidx" as NSString)
        let vtCount: @convention(block) () -> Double = {
            return Double(benchVTSessions.count)
        }
        context.setObject(vtCount, forKeyedSubscript: "vtcount" as NSString)
        let vtEncodeIdxNC: @convention(block) (Double, String) -> String = { i, j in
            benchVTEncIdx = Int(i); benchVTEncJSON = j
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTEncodeIndexNoCF(benchVTEncIdx, benchVTEncJSON)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtEncodeIdxNC, forKeyedSubscript: "vtencodeidxnc" as NSString)

        let vtNew: @convention(block) (Double, Double, Double, String) -> String = { codec, width, height, spec in
            benchVTNewCodec = UInt32(codec)
            benchVTNewWidth = Int(width)
            benchVTNewHeight = Int(height)
            benchVTNewSpec = spec
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTNewSession()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtNew, forKeyedSubscript: "vtnew" as NSString)

        let vtCBInfo: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTCBInfo()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtCBInfo, forKeyedSubscript: "vtcbinfo" as NSString)

        let vtCBSet: @convention(block) (String, String) -> String = { key, json in
            benchVTCBKey = key
            benchVTCBJSON = json
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTCBSet()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtCBSet, forKeyedSubscript: "vtcbset" as NSString)



        let vtRawSet: @convention(block) (String, String) -> String = { key, json in
            benchVTRawKey = key
            benchVTRawJSON = json
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTRawSetProperty()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtRawSet, forKeyedSubscript: "vtrawset" as NSString)



        let vtClear: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchVTClear()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(vtClear, forKeyedSubscript: "vtclear" as NSString)

        let avplay: @convention(block) (String, Double) -> String = { url, seconds in
            benchAVPlayURL = url
            benchAVPlaySeconds = seconds
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAVPlayRaw()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(avplay, forKeyedSubscript: "avplay" as NSString)

        let avplayclear: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAVPlayClear()
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(avplayclear, forKeyedSubscript: "avplayclear" as NSString)

let avplayfmt: @convention(block) (String, Double, String) -> String = { url, seconds, fourcc in
switch fourcc {
case "x420": benchAVPlayFormat = kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
case "xf20": benchAVPlayFormat = kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
case "420v": benchAVPlayFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
case "BGRA": benchAVPlayFormat = kCVPixelFormatType_32BGRA
default: benchAVPlayFormat = kCVPixelFormatType_32BGRA
}
benchAVPlayURL = url
benchAVPlaySeconds = seconds
benchPendingOutcome = ""
let ran = b27_guard_run({ _ in
benchPendingOutcome = benchAVPlayRaw()
}, nil)
if ran != 0 { return "fault" }
return benchPendingOutcome
}
context.setObject(avplayfmt, forKeyedSubscript: "avplayfmt" as NSString)








        let blockMake: @convention(block) () -> String = { benchBlockMake() }
        context.setObject(blockMake, forKeyedSubscript: "blockmake" as NSString)

        let blockPatch: @convention(block) (String) -> String = { hex in
            guard let target = UInt64(hex, radix: 16) else { return "bad-address" }
            return benchBlockPatch(target)
        }
        context.setObject(blockPatch, forKeyedSubscript: "blockpatch" as NSString)

        let blockCall: @convention(block) () -> String = { benchBlockCall() }
        context.setObject(blockCall, forKeyedSubscript: "blockcall" as NSString)


        let blockHits: @convention(block) () -> Double = {
            Double(benchBlockHits) * 1000 + Double(benchVTMarkerHits)
        }
        context.setObject(blockHits, forKeyedSubscript: "blockhits" as NSString)


        let cfBytes: @convention(block) (Double, Double, Double) -> String = { index, offset, length in
            benchCFIndex = Int(index)
            benchCFOffset = Int(offset)
            benchCFCount = Int(length)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFBytes(benchCFIndex, benchCFOffset, benchCFCount)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfBytes, forKeyedSubscript: "cfbytes" as NSString)

        let objcClass: @convention(block) (String) -> String = { name in
            guard let cls = objc_getClass(name) else { return "not-found" }
            let pointer = Unmanaged.passUnretained(cls as AnyObject).toOpaque()
            return String(UInt(bitPattern: pointer), radix: 16)
        }
        context.setObject(objcClass, forKeyedSubscript: "objcclass" as NSString)


        let cfmutable: @convention(block) (Double, Double) -> String = { count, size in
            "count=" + String(benchCFMutableSpray(Int(count), Int(size)))
        }
        context.setObject(cfmutable, forKeyedSubscript: "cfmutable" as NSString)

        let cfmaddr: @convention(block) (Double) -> String = { index in
            String(benchCFMutableAddress(Int(index)), radix: 16)
        }
        context.setObject(cfmaddr, forKeyedSubscript: "cfmaddr" as NSString)

        let cfmlen: @convention(block) (Double) -> Double = { index in
            Double(benchCFMutableLength(Int(index)))
        }
        context.setObject(cfmlen, forKeyedSubscript: "cfmlen" as NSString)

        let cfappend: @convention(block) (Double, String) -> String = { index, hex in
            var bytes: [UInt8] = []
            var cursor = hex.startIndex
            while cursor < hex.endIndex {
                let nextIndex = hex.index(cursor, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
                let piece = hex[cursor..<nextIndex]
                if let value = UInt8(piece, radix: 16) { bytes.append(value) }
                cursor = nextIndex
            }
            return benchCFAppend(Int(index), bytes)
        }
        context.setObject(cfappend, forKeyedSubscript: "cfappend" as NSString)


        let cfmbytes: @convention(block) (Double, Double, Double) -> String = { index, offset, length in
            benchCFIndex = Int(index)
            benchCFOffset = Int(offset)
            benchCFCount = Int(length)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFMBytes(benchCFIndex, benchCFOffset, benchCFCount)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfmbytes, forKeyedSubscript: "cfmbytes" as NSString)

        let cfreplace: @convention(block) (Double, Double, String) -> String = { index, offset, hex in
            var bytes: [UInt8] = []
            var cursor = hex.startIndex
            while cursor < hex.endIndex {
                let nextIndex = hex.index(cursor, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
                if let value = UInt8(hex[cursor..<nextIndex], radix: 16) { bytes.append(value) }
                cursor = nextIndex
            }
            benchCFIndex = Int(index)
            benchCFOffset = Int(offset)
            benchCFBytesHex = hex
            benchCFBytesBuffer = bytes
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFReplace(benchCFIndex, benchCFOffset, benchCFBytesBuffer)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfreplace, forKeyedSubscript: "cfreplace" as NSString)


        let cfmbase: @convention(block) (Double) -> String = { index in
            String(benchCFMutableBase(Int(index)), radix: 16)
        }
        context.setObject(cfmbase, forKeyedSubscript: "cfmbase" as NSString)


        let blockSpray: @convention(block) (Double) -> String = { count in
            "blocks=" + String(benchBlockSpray(Int(count)))
        }
        context.setObject(blockSpray, forKeyedSubscript: "blockspray" as NSString)

        let blockAddrAt: @convention(block) (Double) -> String = { index in
            String(benchBlockAddressAt(Int(index)), radix: 16)
        }
        context.setObject(blockAddrAt, forKeyedSubscript: "blockaddr" as NSString)

        let blockCallAt: @convention(block) (Double) -> String = { index in
            benchBlockCallAt(Int(index))
        }
        context.setObject(blockCallAt, forKeyedSubscript: "blockcallat" as NSString)


        let audioprobe: @convention(block) (String, Double) -> String = { base64, frames in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchAudioFrames = Int(frames)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAudioProbe(benchAudioData, benchAudioFrames)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(audioprobe, forKeyedSubscript: "audioprobe" as NSString)


        let audiostream: @convention(block) (String, Double) -> String = { base64, chunk in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchAudioChunk = Int(chunk)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAudioStream(benchAudioData, benchAudioChunk)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(audiostream, forKeyedSubscript: "audiostream" as NSString)

        let audconvert: @convention(block) (Double, Double, Double) -> String = { channels, rate, frames in
            benchAudioChannels = Int(channels)
            benchAudioRate = Int(rate)
            benchAudioFrames = Int(frames)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAudioConvert(benchAudioChannels, benchAudioRate, benchAudioFrames)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(audconvert, forKeyedSubscript: "audconvert" as NSString)

        let afgp: @convention(block) (String, String, String, Double) -> String = { propHex, asbdHex, cookieB64, infoOnly in
            guard let prop = UInt32(propHex, radix: 16) else { return "bad-prop" }
            guard let asbd = benchHexData(asbdHex), asbd.count == 40 else { return "bad-asbd" }
            guard let cookie = Data(base64Encoded: cookieB64) else { return "bad-cookie" }
            benchAFGPProp = prop
            benchAFGPASBD = asbd
            benchAFGPCookie = cookie
            benchAFGPInfoOnly = infoOnly != 0
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAudioFormatProperty(benchAFGPInfoOnly)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(afgp, forKeyedSubscript: "afgp" as NSString)


        let avprobe: @convention(block) (String, String) -> String = { base64, ext in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchAudioExt = ext
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAVProbe(benchAudioData, benchAudioExt)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(avprobe, forKeyedSubscript: "avprobe" as NSString)


        let avdebug: @convention(block) (String, String) -> String = { base64, ext in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchAudioExt = ext
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAVDebug(benchAudioData, benchAudioExt)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(avdebug, forKeyedSubscript: "avdebug" as NSString)


        let fontprobe: @convention(block) (String) -> String = { base64 in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchFontProbe(benchAudioData)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(fontprobe, forKeyedSubscript: "fontprobe" as NSString)


        let webprobe: @convention(block) (String, Double, Double) -> String = { base64, isPDF, timeout in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchWebTimeout = timeout
            benchWebIsPDF = isPDF > 0.5
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchWebProbe(benchAudioData, benchWebIsPDF, benchWebTimeout)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(webprobe, forKeyedSubscript: "webprobe" as NSString)


        let brotliprobe: @convention(block) (String) -> String = { base64 in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchBrotliDecode(benchAudioData)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(brotliprobe, forKeyedSubscript: "brotliprobe" as NSString)


        let weburl: @convention(block) (String, Double) -> String = { urlString, timeout in
            benchWebURLString = urlString
            benchWebTimeout = timeout
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchWebLoad(benchWebURLString, benchWebTimeout)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(weburl, forKeyedSubscript: "weburl" as NSString)


        let avdecode: @convention(block) (String, String, Double) -> String = { base64, ext, limit in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchAudioData = data
            benchAudioExt = ext
            benchAVLimit = Int(limit)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchAVDecode(benchAudioData, benchAudioExt, benchAVLimit)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(avdecode, forKeyedSubscript: "avdecode" as NSString)


        let cfrelease: @convention(block) (Double) -> String = { index in
            benchCFRefIndex = Int(index)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFRelease(benchCFRefIndex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfrelease, forKeyedSubscript: "cfrelease" as NSString)

        let cfspraybytes: @convention(block) (Double, Double, String) -> String = { count, size, hex in
            benchCFRefHex = hex
            benchCFRefCount = Int(count)
            benchCFRefSize = Int(size)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                benchCFRefResult = benchCFSprayBytes(benchCFRefCount, benchCFRefSize, bytes)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfspraybytes, forKeyedSubscript: "cfspraybytes" as NSString)

        let cfprobe: @convention(block) (String) -> String = { hex in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            benchCFRefAddress = address
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = benchCFProbe(benchCFRefAddress)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfprobe, forKeyedSubscript: "cfprobe" as NSString)


        let cfcopyhex: @convention(block) (Double, String) -> String = { size, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(size)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                benchCFRefResult = benchCFCopy(benchCFRefSize, bytes)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(cfcopyhex, forKeyedSubscript: "cfcopyhex" as NSString)


        let cfselltest: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = "length=" + String(b27_cf_release_selftest())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(cfselltest, forKeyedSubscript: "cfselltest" as NSString)


        let uafcreate: @convention(block) (Double) -> String = { length in
            benchCFRefSize = Int(length)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = "addr=0x" + String(b27_uaf_create(Int32(benchCFRefSize)), radix: 16)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafcreate, forKeyedSubscript: "uafcreate" as NSString)

        let uafrelease: @convention(block) () -> String = {
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = "release=" + String(b27_uaf_release())
                    + " addr=0x" + String(b27_uaf_address(), radix: 16)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafrelease, forKeyedSubscript: "uafrelease" as NSString)

        let uafreclaim: @convention(block) (Double, String) -> String = { total, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    let address = bytes.withUnsafeBufferPointer { buffer in
                        b27_uaf_reclaim(Int32(benchCFRefSize), buffer.baseAddress, Int32(bytes.count))
                    }
                    benchCFRefResult = "reclaim=0x" + String(address, radix: 16)
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafreclaim, forKeyedSubscript: "uafreclaim" as NSString)

        let uafprobe: @convention(block) (String) -> String = { hex in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            benchCFRefAddress = address
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var length: Int32 = -1
                var base: UInt64 = 0
                var isa: UInt64 = 0
                let status = b27_uaf_probe(benchCFRefAddress, &length, &base, &isa)
                benchCFRefResult = "status=" + String(status) + " isa=0x" + String(isa, radix: 16)
                    + " len=" + String(length) + " base=0x" + String(base, radix: 16)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafprobe, forKeyedSubscript: "uafprobe" as NSString)


        let uafcycle: @convention(block) (Double, String) -> String = { total, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    var freed: UInt64 = 0
                    let address = bytes.withUnsafeBufferPointer { buffer in
                        b27_uaf_cycle(buffer.baseAddress, Int32(bytes.count), Int32(benchCFRefSize), &freed)
                    }
                    benchCFRefResult = "freed=0x" + String(freed, radix: 16)
                        + " reclaim=0x" + String(address, radix: 16)
                        + " same=" + String(address == freed)
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafcycle, forKeyedSubscript: "uafcycle" as NSString)


        let uafspray: @convention(block) (Double, Double, String) -> String = { total, attempts, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefCount = Int(attempts)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    var freed: UInt64 = 0
                    var index: Int32 = -1
                    let match = bytes.withUnsafeBufferPointer { buffer in
                        b27_uaf_cycle_spray(buffer.baseAddress, Int32(bytes.count),
                                            Int32(benchCFRefSize), Int32(benchCFRefCount),
                                            &freed, &index)
                    }
                    benchCFRefResult = "freed=0x" + String(freed, radix: 16)
                        + " match=0x" + String(match, radix: 16)
                        + " index=" + String(index)
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafspray, forKeyedSubscript: "uafspray" as NSString)


        let uafmany: @convention(block) (Double, Double) -> String = { count, length in
            benchCFRefCount = Int(count)
            benchCFRefSize = Int(length)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var addresses = [UInt64](repeating: 0, count: 64)
                let made = addresses.withUnsafeMutableBufferPointer { buffer in
                    b27_uaf_create_many(Int32(benchCFRefCount), Int32(benchCFRefSize), buffer.baseAddress, 64)
                }
                var parts: [String] = ["made=" + String(made)]
                for index in 0..<Int(made) { parts.append(String(addresses[index], radix: 16)) }
                benchCFRefResult = parts.joined(separator: ",")
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafmany, forKeyedSubscript: "uafmany" as NSString)

        let uaffreeall: @convention(block) () -> String = {
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                b27_uaf_free_many()
                benchCFRefResult = "freed"
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uaffreeall, forKeyedSubscript: "uaffreeall" as NSString)

        let uafspraylist: @convention(block) (Double, Double) -> String = { total, attempts in
            benchCFRefSize = Int(total)
            benchCFRefCount = Int(attempts)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var addresses = [UInt64](repeating: 0, count: 512)
                let made = addresses.withUnsafeMutableBufferPointer { buffer in
                    b27_uaf_spray_list(Int32(benchCFRefSize), Int32(benchCFRefCount), buffer.baseAddress, 512)
                }
                var parts: [String] = ["made=" + String(made)]
                for index in 0..<Int(made) { parts.append(String(addresses[index], radix: 16)) }
                benchCFRefResult = parts.joined(separator: ",")
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafspraylist, forKeyedSubscript: "uafspraylist" as NSString)

        let uafsprayrelease: @convention(block) () -> String = {
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                b27_uaf_spray_release()
                benchCFRefResult = "cleared"
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafsprayrelease, forKeyedSubscript: "uafsprayrelease" as NSString)


        let uaffill: @convention(block) (Double, Double, String) -> String = { total, attempts, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefCount = Int(attempts)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    var addresses = [UInt64](repeating: 0, count: 512)
                    let made = bytes.withUnsafeBufferPointer { buffer in
                        addresses.withUnsafeMutableBufferPointer { slot in
                            b27_uaf_spray_fill(Int32(benchCFRefSize), Int32(benchCFRefCount),
                                               buffer.baseAddress, Int32(bytes.count),
                                               slot.baseAddress, 512)
                        }
                    }
                    var parts: [String] = ["made=" + String(made)]
                    for index in 0..<Int(made) { parts.append(String(addresses[index], radix: 16)) }
                    benchCFRefResult = parts.joined(separator: ",")
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uaffill, forKeyedSubscript: "uaffill" as NSString)


        let uaffreefill: @convention(block) (Double, Double, String) -> String = { total, attempts, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefCount = Int(attempts)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    var addresses = [UInt64](repeating: 0, count: 512)
                    let made = bytes.withUnsafeBufferPointer { buffer in
                        addresses.withUnsafeMutableBufferPointer { slot in
                            b27_uaf_free_and_fill(Int32(benchCFRefSize), Int32(benchCFRefCount),
                                                  buffer.baseAddress, Int32(bytes.count),
                                                  slot.baseAddress, 512)
                        }
                    }
                    var parts: [String] = ["made=" + String(made)]
                    for index in 0..<Int(made) { parts.append(String(addresses[index], radix: 16)) }
                    benchCFRefResult = parts.joined(separator: ",")
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uaffreefill, forKeyedSubscript: "uaffreefill" as NSString)


        let uafreplace: @convention(block) (String, Double, String) -> String = { addrHex, offset, hex in
            benchCFRefHex = hex
            benchCFRefAddress = UInt64(addrHex, radix: 16) ?? 0
            benchCFRefSize = Int(offset)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    let status = bytes.withUnsafeBufferPointer { buffer in
                        b27_uaf_replace(benchCFRefAddress, Int32(benchCFRefSize), buffer.baseAddress, Int32(bytes.count))
                    }
                    benchCFRefResult = "status=" + String(status) + " wrote=" + String(bytes.count)
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uafreplace, forKeyedSubscript: "uafreplace" as NSString)


        let retaincount: @convention(block) (String) -> String = { hex in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            benchCFRefAddress = address
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = "rc=" + String(b27_cf_retain_count(benchCFRefAddress))
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(retaincount, forKeyedSubscript: "retaincount" as NSString)

        let zerofield: @convention(block) (String, Double, Double) -> String = { hex, offset, size in
            guard let address = UInt64(hex, radix: 16) else { return "bad-address" }
            benchCFRefAddress = address
            benchCFRefSize = Int(offset)
            benchCFRefCount = Int(size)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                let status = b27_cf_zero_field(benchCFRefAddress, Int32(benchCFRefSize), Int32(benchCFRefCount))
                benchCFRefResult = "status=" + String(status) + " rc=" + String(b27_cf_retain_count(benchCFRefAddress))
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(zerofield, forKeyedSubscript: "zerofield" as NSString)


        let uaffreeone: @convention(block) (Double) -> String = { index in
            benchCFRefIndex = Int(index)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                benchCFRefResult = "freed=0x" + String(b27_uaf_free_one(Int32(benchCFRefIndex)), radix: 16)
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uaffreeone, forKeyedSubscript: "uaffreeone" as NSString)

        let uaffillone: @convention(block) (Double, Double, String) -> String = { total, attempts, hex in
            benchCFRefHex = hex
            benchCFRefSize = Int(total)
            benchCFRefCount = Int(attempts)
            benchCFRefResult = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                if bytes.isEmpty {
                    benchCFRefResult = "bad-hex"
                } else {
                    var addresses = [UInt64](repeating: 0, count: 512)
                    let freed = bytes.withUnsafeBufferPointer { buffer in
                        addresses.withUnsafeMutableBufferPointer { slot in
                            b27_uaf_fill_after_one(Int32(benchCFRefSize), Int32(benchCFRefCount),
                                                   buffer.baseAddress, Int32(bytes.count),
                                                   slot.baseAddress, 512)
                        }
                    }
                    var parts: [String] = ["freed=0x" + String(freed, radix: 16)]
                    var made = 0
                    for index in 0..<512 where addresses[index] != 0 { made += 1 }
                    parts.append("made=" + String(made))
                    for index in 0..<min(made, 16) where addresses[index] != 0 {
                        parts.append(String(addresses[index], radix: 16))
                    }
                    benchCFRefResult = parts.joined(separator: ",")
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchCFRefResult
        }
        context.setObject(uaffillone, forKeyedSubscript: "uaffillone" as NSString)


        let escgroup: @convention(block) (String) -> String = { group in
            benchPendingOutcome = ""
            benchCFRefHex = group
            let ran = b27_guard_run({ _ in
                let available = benchCFRefHex.withCString { escape_group_available($0) }
                benchPendingOutcome = "available=" + String(available)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escgroup, forKeyedSubscript: "escgroup" as NSString)

        let escgrant: @convention(block) (String, String, Double) -> String = { target, group, flags in
            benchPendingOutcome = ""
            benchCFRefHex = target
            benchWebURLString = group
            benchCFRefSize = Int(flags)
            let ran = b27_guard_run({ _ in
                let handle = benchCFRefHex.withCString { targetPtr in
                    benchWebURLString.withCString { groupPtr in
                        escape_grant(targetPtr, groupPtr, UInt64(bitPattern: Int64(benchCFRefSize)))
                    }
                }
                benchPendingOutcome = "handle=" + String(handle)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escgrant, forKeyedSubscript: "escgrant" as NSString)

        let escrevoke: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = "release=" + String(escape_revoke())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escrevoke, forKeyedSubscript: "escrevoke" as NSString)

        let escfind: @convention(block) (String, Double) -> String = { prefix, limit in
            benchPendingOutcome = ""
            benchCFRefHex = prefix
            benchCFRefCount = Int(limit)
            let ran = b27_guard_run({ _ in
                var buffer = [CChar](repeating: 0, count: 1024)
                let object = benchCFRefHex.withCString { prefixPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        escape_find(prefixPtr, slot.baseAddress, 1024, UInt64(benchCFRefCount))
                    }
                }
                let path = buffer.withUnsafeBufferPointer { ptr -> String in
                    guard let base = ptr.baseAddress else { return "" }
                    return String(cString: base)
                }
                benchPendingOutcome = "object=" + String(object) + " path=" + path
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escfind, forKeyedSubscript: "escfind" as NSString)

        let escwrite: @convention(block) (String, String) -> String = { path, base64 in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchPendingImage = data
            benchCFRefHex = path
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { pathPtr in
                    benchPendingImage.withUnsafeBytes { raw in
                        escape_write_file(pathPtr, raw.bindMemory(to: UInt8.self).baseAddress, Int32(benchPendingImage.count))
                    }
                }
                benchPendingOutcome = "status=" + String(status)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escwrite, forKeyedSubscript: "escwrite" as NSString)

        let escread: @convention(block) (String, Double) -> String = { path, maxLength in
            benchCFRefHex = path
            benchCFRefSize = Int(maxLength)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let capacity = max(1, min(benchCFRefSize, 4096))
                var buffer = [UInt8](repeating: 0, count: capacity)
                let got = benchCFRefHex.withCString { pathPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        escape_read_file(pathPtr, slot.baseAddress, Int32(capacity))
                    }
                }
                if got > 0 {
                    benchPendingOutcome = "got=" + String(got) + " data=" + Data(buffer[0..<Int(got)]).base64EncodedString()
                } else {
                    benchPendingOutcome = "got=" + String(got)
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escread, forKeyedSubscript: "escread" as NSString)

        let escstat: @convention(block) (String) -> String = { path in
            benchCFRefHex = path
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let mode = benchCFRefHex.withCString { escape_stat_path($0) }
                benchPendingOutcome = "mode=" + String(mode)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escstat, forKeyedSubscript: "escstat" as NSString)


        let esccontainer: @convention(block) (String, Double) -> String = { identifier, cls in
            benchCFRefHex = identifier
            benchCFRefCount = Int(cls)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var buffer = [CChar](repeating: 0, count: 1024)
                let status = benchCFRefHex.withCString { idPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        escape_container_path(idPtr, UInt64(benchCFRefCount), slot.baseAddress, 1024)
                    }
                }
                let text = buffer.withUnsafeBufferPointer { ptr -> String in
                    guard let base = ptr.baseAddress else { return "" }
                    return String(cString: base)
                }
                benchPendingOutcome = "status=" + String(status) + " path=" + text
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(esccontainer, forKeyedSubscript: "esccontainer" as NSString)


        let escunlink: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { escape_unlink_path($0) }
                benchPendingOutcome = "status=" + String(status)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escunlink, forKeyedSubscript: "escunlink" as NSString)


        let escwalk: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var buffer = [CChar](repeating: 0, count: 4096)
                let count = benchCFRefHex.withCString { pathPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        escape_list_dir(pathPtr, slot.baseAddress, 4096)
                    }
                }
                let text = buffer.withUnsafeBufferPointer { ptr -> String in
                    guard let base = ptr.baseAddress else { return "" }
                    return String(cString: base)
                }
                benchPendingOutcome = "count=" + String(count) + " entries=" + text
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escwalk, forKeyedSubscript: "escwalk" as NSString)


        let figprobe: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let report = benchCFRefHex.withCString { b27_figxpc_fd_probe($0) }
                if let report = report {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "no-report"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figprobe, forKeyedSubscript: "figprobe" as NSString)

        let figlist: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var buffer = [CChar](repeating: 0, count: 4096)
                let count = benchCFRefHex.withCString { pathPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        b27_figxpc_list(pathPtr, slot.baseAddress, 4096)
                    }
                }
                let text = buffer.withUnsafeBufferPointer { ptr -> String in
                    guard let base = ptr.baseAddress else { return "" }
                    return String(cString: base)
                }
                benchPendingOutcome = "count=" + String(count) + " entries=" + text
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figlist, forKeyedSubscript: "figlist" as NSString)


        let figfuzz: @convention(block) (String, Double, Double, Double, Double, String, Double) -> String = { target, options, hs1, hs2, hs3, hex, asData in
            benchCFRefHex = target
            benchWebURLString = hex
            benchCFRefSize = Int(options)
            benchPendingLeak = [hs1, hs2, hs3]
            benchPendingOutcome = ""
            benchPendingFlag = asData != 0
            let ran = b27_guard_run({ _ in
                let values = benchPendingLeak
                var bytes: [UInt8] = []
                var cursor = benchWebURLString.startIndex
                while cursor < benchWebURLString.endIndex {
                    let next = benchWebURLString.index(cursor, offsetBy: 2, limitedBy: benchWebURLString.endIndex) ?? benchWebURLString.endIndex
                    if let value = UInt8(benchWebURLString[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                let report = benchCFRefHex.withCString { pathPtr in
                    bytes.withUnsafeBufferPointer { buffer in
                        b27_figxpc_fuzz(pathPtr, UInt64(bitPattern: Int64(benchCFRefSize)),
                                        values.count > 0 ? UInt64(bitPattern: Int64(values[0])) : 0,
                                        values.count > 1 ? UInt64(bitPattern: Int64(values[1])) : 0,
                                        values.count > 2 ? UInt64(bitPattern: Int64(values[2])) : 0,
                                        buffer.baseAddress, Int32(bytes.count),
                                        benchPendingFlag ? 1 : 0)
                    }
                }
                if let report = report {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "no-report"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figfuzz, forKeyedSubscript: "figfuzz" as NSString)


        let figcampaign: @convention(block) (Double, Double) -> String = { iterations, seed in
            benchCFRefCount = Int(iterations)
            benchCFRefSize = Int(seed)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let report = b27_figxpc_campaign(Int32(benchCFRefCount), UInt64(bitPattern: Int64(benchCFRefSize)))
                if let report = report {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "no-report"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figcampaign, forKeyedSubscript: "figcampaign" as NSString)


        let cfurlwire: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                if let description = benchCFRefHex.withCString({ b27_cfurl_wire($0) }) {
                    benchPendingOutcome = String(cString: description)
                    free(description)
                } else {
                    benchPendingOutcome = "nil"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(cfurlwire, forKeyedSubscript: "cfurlwire" as NSString)

        let figraw: @convention(block) (String, Double) -> String = { target, mode in
            benchCFRefHex = target
            benchCFRefCount = Int(mode)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                if let report = benchCFRefHex.withCString({ b27_figxpc_raw($0, Int32(benchCFRefCount)) }) {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "nil"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figraw, forKeyedSubscript: "figraw" as NSString)


        let figurl: @convention(block) (String, String, Double) -> String = { template, target, depth in
            benchCFRefHex = template
            benchWebURLString = target
            benchCFRefCount = Int(depth)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                if let report = benchCFRefHex.withCString({ templatePtr in
                    benchWebURLString.withCString { targetPtr in
                        b27_figxpc_url_custom(templatePtr, targetPtr, Int32(benchCFRefCount))
                    }
                }) {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "nil"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(figurl, forKeyedSubscript: "figurl" as NSString)


        let machlookup: @convention(block) (String) -> String = { name in
            benchCFRefHex = name
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var port: Int32 = 0
                let status = benchCFRefHex.withCString { b27_mach_lookup($0, &port) }
                benchPendingOutcome = status > 0 ? "ok" : ("kr=" + String(-status))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(machlookup, forKeyedSubscript: "machlookup" as NSString)


        let qlstart: @convention(block) (String) -> String = { path in
            benchQLResult = "pending"
            benchQLHash = "0"
            DispatchQueue.global(qos: .userInitiated).async {
                let url = URL(fileURLWithPath: path)
                let request = QLThumbnailGenerator.Request(fileAt: url,
                                                           size: CGSize(width: 128, height: 128),
                                                           scale: 1,
                                                           representationTypes: .all)
                var done = false
                var text = "no"
                var hash = "none"
                QLThumbnailGenerator.shared.generateBestRepresentation(for: request) { representation, error in
                    if let representation = representation {
                        let img = representation.cgImage
                        text = "thumb " + String(img.width) + "x" + String(img.height)
                        hash = benchHashImage(img)
                    } else if let error = error {
                        text = "error " + String(describing: error)
                    }
                    done = true
                }
                let deadline = Date().addingTimeInterval(20)
                while !done && Date() < deadline {
                    RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.05))
                }
                benchQLHash = done ? hash : "timeout"
                benchQLResult = done ? text : "timeout"
            }
            return "started"
        }
        context.setObject(qlstart, forKeyedSubscript: "qlstart" as NSString)

        let qlstart2: @convention(block) (String, Double) -> String = { path, size in
            benchQLResult = "pending"
            benchQLHash = "0"
            DispatchQueue.global(qos: .userInitiated).async {
                let url = URL(fileURLWithPath: path)
                let request = QLThumbnailGenerator.Request(fileAt: url,
                                                           size: CGSize(width: max(16, min(1024, Int(size))), height: max(16, min(1024, Int(size)))),
                                                           scale: 1,
                                                           representationTypes: .all)
                var done = false
                var text = "no"
                var hash = "none"
                QLThumbnailGenerator.shared.generateBestRepresentation(for: request) { representation, error in
                    if let representation = representation {
                        let img = representation.cgImage
                        text = "thumb " + String(img.width) + "x" + String(img.height)
                        hash = benchHashImage(img)
                    } else if let error = error {
                        text = "error " + String(describing: error)
                    }
                    done = true
                }
                let deadline = Date().addingTimeInterval(20)
                while !done && Date() < deadline {
                    RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.05))
                }
                benchQLHash = done ? hash : "timeout"
                benchQLResult = done ? text : "timeout"
            }
            return "started"
        }
        context.setObject(qlstart2, forKeyedSubscript: "qlstart2" as NSString)

        let qlstart3: @convention(block) (String) -> String = { path in
            benchQLResult = "pending"
            benchQLHash = "0"
            DispatchQueue.global(qos: .userInitiated).async {
                let url = URL(fileURLWithPath: path)
                let request = QLThumbnailGenerator.Request(fileAt: url,
                                                           size: CGSize(width: 128, height: 128),
                                                           scale: 1,
                                                           representationTypes: .icon)
                var done = false
                var text = "no"
                var hash = "none"
                QLThumbnailGenerator.shared.generateBestRepresentation(for: request) { representation, error in
                    if let representation = representation {
                        let img = representation.cgImage
                        text = "thumb " + String(img.width) + "x" + String(img.height)
                        hash = benchHashImage(img)
                    } else if let error = error {
                        text = "error " + String(describing: error)
                    }
                    done = true
                }
                let deadline = Date().addingTimeInterval(20)
                while !done && Date() < deadline {
                    RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.05))
                }
                benchQLHash = done ? hash : "timeout"
                benchQLResult = done ? text : "timeout"
            }
            return "started"
        }
        context.setObject(qlstart3, forKeyedSubscript: "qlstart3" as NSString)

        let qlhash: @convention(block) () -> String = {
            benchQLHash
        }
        context.setObject(qlhash, forKeyedSubscript: "qlhash" as NSString)

        let qlresult: @convention(block) () -> String = {
            benchQLResult
        }
        context.setObject(qlresult, forKeyedSubscript: "qlresult" as NSString)


        let tmpwrite: @convention(block) (String, String) -> String = { name, base64 in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)
            do {
                try data.write(to: url)
                return url.path
            } catch {
                return "error " + String(describing: error)
            }
        }
        context.setObject(tmpwrite, forKeyedSubscript: "tmpwrite" as NSString)


        let filepatch: @convention(block) (String, String, Double) -> String = { name, base64, offset in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)
            guard let handle = FileHandle(forUpdatingAtPath: url.path) else { return "no-file" }
            defer { try? handle.close() }
            do {
                try handle.seek(toOffset: UInt64(offset))
                try handle.write(contentsOf: data)
                return "ok"
            } catch {
                return "error " + String(describing: error)
            }
        }
        context.setObject(filepatch, forKeyedSubscript: "filepatch" as NSString)

        let filerange: @convention(block) (String, Double, Double) -> String = { name, offset, length in
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)
            guard let handle = FileHandle(forReadingAtPath: url.path) else { return "no-file" }
            defer { try? handle.close() }
            do {
                try handle.seek(toOffset: UInt64(offset))
                let data = handle.readData(ofLength: Int(length))
                return data.map { String(format: "%02x", $0) }.joined()
            } catch {
                return "error " + String(describing: error)
            }
        }
        context.setObject(filerange, forKeyedSubscript: "filerange" as NSString)


        let escfindfrom: @convention(block) (String, Double, Double) -> String = { prefix, start, limit in
            benchCFRefHex = prefix
            benchCFRefCount = Int(start)
            benchCFRefSize = Int(limit)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var buffer = [CChar](repeating: 0, count: 1024)
                let object = benchCFRefHex.withCString { prefixPtr in
                    buffer.withUnsafeMutableBufferPointer { slot in
                        escape_find_from(prefixPtr, slot.baseAddress, 1024,
                                         UInt64(benchCFRefCount), UInt64(benchCFRefSize))
                    }
                }
                let text = buffer.withUnsafeBufferPointer { ptr -> String in
                    guard let base = ptr.baseAddress else { return "" }
                    return String(cString: base)
                }
                benchPendingOutcome = "object=" + String(object) + " path=" + text
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(escfindfrom, forKeyedSubscript: "escfindfrom" as NSString)


        let sbscall: @convention(block) (String, String, Double) -> String = { argument, second, variant in
            benchCFRefHex = argument
            benchWebURLString = second
            benchCFRefCount = Int(variant)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let report = benchCFRefHex.withCString { argPtr in
                    benchWebURLString.withCString { secondPtr in
                        b27_sbs_call(argPtr, secondPtr, Int32(benchCFRefCount))
                    }
                }
                benchPendingOutcome = report.map { String(cString: $0) } ?? "nil"
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(sbscall, forKeyedSubscript: "sbscall" as NSString)


        let webtest: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let url = URL(fileURLWithPath: benchCFRefHex)
                benchPendingOutcome = benchWebEvalFile(url, 12)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(webtest, forKeyedSubscript: "webtest" as NSString)

        let wkeval: @convention(block) (String, Double) -> String = { script, timeout in
            benchWebEvalScript = script
            benchWebEvalTimeout = timeout
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchWebEval(benchWebEvalScript, benchWebEvalTimeout)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(wkeval, forKeyedSubscript: "wkeval" as NSString)


        let kaslrtiming: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                _ = b27_kaslr_timing()
                benchPendingOutcome = String(cString: b27_kaslr_timing_text())
            }, nil)
            if ran != 0 { return "fault:" + String(cString: b27_kaslr_timing_text()) }
            return benchPendingOutcome
        }
        context.setObject(kaslrtiming, forKeyedSubscript: "kaslrtiming" as NSString)

        let kaslrlog: @convention(block) () -> String = {
            return String(cString: b27_kaslr_timing_log())
        }
        context.setObject(kaslrlog, forKeyedSubscript: "kaslrlog" as NSString)


        let decmpfsleak: @convention(block) (Double) -> String = { timeout in
            benchPendingOutcome = ""
            let deadline = Date().addingTimeInterval(timeout)
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_decmpfs_leak())
            }, nil)
            if ran != 0 { return "fault:" + String(cString: b27_decmpfs_log()) }
            _ = deadline
            return benchPendingOutcome
        }
        context.setObject(decmpfsleak, forKeyedSubscript: "decmpfsleak" as NSString)

        let decmpfslog: @convention(block) () -> String = {
            return String(cString: b27_decmpfs_log())
        }
        context.setObject(decmpfslog, forKeyedSubscript: "decmpfslog" as NSString)


        let kqueueleak: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_kqueue_leak())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(kqueueleak, forKeyedSubscript: "kqueueleak" as NSString)

        let machleak: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_mach_exception_leak())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(machleak, forKeyedSubscript: "machleak" as NSString)

        let procinfoleak: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_procinfo_leak())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(procinfoleak, forKeyedSubscript: "procinfoleak" as NSString)

        let iosurfacerace: @convention(block) (Double) -> String = { mode in
            benchSurfaceRaceMode = Int32(mode)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_iosurface_race(benchSurfaceRaceMode))
            }, nil)
            _ = ran
            return benchPendingOutcome
        }
        context.setObject(iosurfacerace, forKeyedSubscript: "iosurfacerace" as NSString)


        let iosurfaceuaf: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_iosurface_uaf())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(iosurfaceuaf, forKeyedSubscript: "iosurfaceuaf" as NSString)

        let iosurfacenotify: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_iosurface_notify_uaf())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(iosurfacenotify, forKeyedSubscript: "iosurfacenotify" as NSString)

        let iosurfaceuaflog: @convention(block) () -> String = {
            return String(cString: b27_iosurface_uaf_log())
        }
        context.setObject(iosurfaceuaflog, forKeyedSubscript: "iosurfaceuaflog" as NSString)

        let iosurfacenotifylog: @convention(block) () -> String = {
            return String(cString: b27_iosurface_notify_log())
        }
        context.setObject(iosurfacenotifylog, forKeyedSubscript: "iosurfacenotifylog" as NSString)


        let handlekrw: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_handle_krw())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(handlekrw, forKeyedSubscript: "handlekrw" as NSString)

        let handlekrwlog: @convention(block) () -> String = {
            return String(cString: b27_handle_krw_log())
        }
        context.setObject(handlekrwlog, forKeyedSubscript: "handlekrwlog" as NSString)


        let isurfregistry: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_isurf_registry())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(isurfregistry, forKeyedSubscript: "isurfregistry" as NSString)

        let isurfregistrylog: @convention(block) () -> String = {
            return String(cString: b27_isurf_registry_log())
        }
        context.setObject(isurfregistrylog, forKeyedSubscript: "isurfregistrylog" as NSString)

        let isurffield: @convention(block) (Double, String, Double) -> String = { field, value, size in
            return String(cString: b27_isurf_field(Int32(field), value, Int32(size)))
        }
        context.setObject(isurffield, forKeyedSubscript: "isurffield" as NSString)
        let cgtriggerRun: @convention(block) (String, Double) -> String = { p, m in
            benchCgTriggerPath = p
            benchCgTriggerMode = m
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_cgtrigger_run(benchCgTriggerPath, benchCgTriggerMode))
            }, nil)
            if ran != 0 { return "FAULT (caught) - " + benchPendingOutcome }
            return benchPendingOutcome
        }
        context.setObject(cgtriggerRun, forKeyedSubscript: "cgtriggerRun" as NSString)
        let cgtriggerLast: @convention(block) () -> String = {
            return String(cString: b27_cgtrigger_last())
        }
        context.setObject(cgtriggerLast, forKeyedSubscript: "cgtriggerLast" as NSString)
        let isurfuafRun: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_isurf_uaf_run())
            }, nil)
            if ran != 0 { return "fault (caught) - " + benchPendingOutcome }
            return benchPendingOutcome
        }
        context.setObject(isurfuafRun, forKeyedSubscript: "isurfuafRun" as NSString)
        let isurfuafLog: @convention(block) () -> String = {
            return String(cString: b27_isurf_uaf_log())
        }
        context.setObject(isurfuafLog, forKeyedSubscript: "isurfuafLog" as NSString)
        let srawOpen: @convention(block) (Double) -> String = { t in
            return String(cString: b27_sraw_open(t))
        }
        context.setObject(srawOpen, forKeyedSubscript: "srawOpen" as NSString)
        let srawInit: @convention(block) () -> String = {
            return String(cString: b27_sraw_init(0))
        }
        context.setObject(srawInit, forKeyedSubscript: "srawInit" as NSString)
        let srawInitEx: @convention(block) (Double, Double, Double) -> String = { t, flags, scale in
            return String(cString: b27_sraw_init_ex(t, flags, scale))
        }
        context.setObject(srawInitEx, forKeyedSubscript: "srawInitEx" as NSString)
        let srawFwProbe: @convention(block) (Double) -> String = { m in
            return String(cString: b27_sraw_fw_probe(m))
        }
        context.setObject(srawFwProbe, forKeyedSubscript: "srawFwProbe" as NSString)
        let srawPixels: @convention(block) (Double, Double, Double) -> String = { a, b, c in
            return String(cString: b27_sraw_pixels(a, b, c))
        }
        context.setObject(srawPixels, forKeyedSubscript: "srawPixels" as NSString)
        let srawRun: @convention(block) (Double, Double, Double, Double, Double) -> String = { a, b, c, d, e in
            return String(cString: b27_sraw_run(a, b, c, d, e))
        }
        context.setObject(srawRun, forKeyedSubscript: "srawRun" as NSString)
        let srawPost: @convention(block) (Double, Double, Double, Double, Double) -> String = { a, b, c, d, e in
            return String(cString: b27_sraw_post(a, b, c, d, e))
        }
        context.setObject(srawPost, forKeyedSubscript: "srawPost" as NSString)
        let srawInfo: @convention(block) (Double, Double) -> String = { a, b in
            return String(cString: b27_sraw_info(a, b))
        }
        context.setObject(srawInfo, forKeyedSubscript: "srawInfo" as NSString)
        let srawLifetime: @convention(block) (Double, Double) -> String = { a, b in
            return String(cString: b27_sraw_lifetime(a, b))
        }
        context.setObject(srawLifetime, forKeyedSubscript: "srawLifetime" as NSString)
        let iossurfKeys: @convention(block) () -> String = {
            return String(cString: b27_iossurf_keys())
        }
        context.setObject(iossurfKeys, forKeyedSubscript: "iossurfKeys" as NSString)
        let isurfAddr: @convention(block) (Double) -> String = { m in
            return String(cString: b27_isurf_addr(m))
        }
        context.setObject(isurfAddr, forKeyedSubscript: "isurfAddr" as NSString)
        let isurfScaler: @convention(block) (Double) -> String = { m in
            return String(cString: b27_isurf_scaler(m))
        }
        context.setObject(isurfScaler, forKeyedSubscript: "isurfScaler" as NSString)
        let srawCall: @convention(block) (Double, Double, Double, Double) -> String = { t, s, i, f in
            return String(cString: b27_sraw_call(t, s, i, f))
        }
        context.setObject(srawCall, forKeyedSubscript: "srawCall" as NSString)
        let srawClose: @convention(block) (Double) -> String = { t in
            return String(cString: b27_sraw_close(t))
        }
        context.setObject(srawClose, forKeyedSubscript: "srawClose" as NSString)
        let decmpfsRun: @convention(block) (Double) -> String = { m in
            return String(cString: b27_decmpfs_run(m))
        }
        context.setObject(decmpfsRun, forKeyedSubscript: "decmpfsRun" as NSString)
        let decmpfsLz: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_lz(n))
        }
        context.setObject(decmpfsLz, forKeyedSubscript: "decmpfsLz" as NSString)
        let decmpfsLzHex: @convention(block) (Double, Double) -> String = { o, l in
            return String(cString: b27_decmpfs_lz_hex(o, l))
        }
        context.setObject(decmpfsLzHex, forKeyedSubscript: "decmpfsLzHex" as NSString)
        let decmpfsLzScan: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_lz_scan(n))
        }
        context.setObject(decmpfsLzScan, forKeyedSubscript: "decmpfsLzScan" as NSString)
        let decmpfsDump: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_dump(n))
        }
        context.setObject(decmpfsDump, forKeyedSubscript: "decmpfsDump" as NSString)
        let decmpfsDumpRead: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_dump_read(n))
        }
        context.setObject(decmpfsDumpRead, forKeyedSubscript: "decmpfsDumpRead" as NSString)
        let decmpfsHunt: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_hunt(n))
        }
        context.setObject(decmpfsHunt, forKeyedSubscript: "decmpfsHunt" as NSString)
        let decmpfsHuntFresh: @convention(block) (Double) -> String = { n in
            return String(cString: b27_decmpfs_hunt_fresh(n))
        }
        context.setObject(decmpfsHuntFresh, forKeyedSubscript: "decmpfsHuntFresh" as NSString)
        let decmpfsLast: @convention(block) () -> String = {
            return String(cString: b27_decmpfs_last())
        }
        context.setObject(decmpfsLast, forKeyedSubscript: "decmpfsLast" as NSString)
        let kaslrSysctl: @convention(block) () -> String = {
            return String(cString: b27_kaslr_sysctl())
        }
        context.setObject(kaslrSysctl, forKeyedSubscript: "kaslrSysctl" as NSString)
        let h9Probe: @convention(block) (Double) -> String = { m in
            return String(cString: b27_h9_probe(m))
        }
        context.setObject(h9Probe, forKeyedSubscript: "h9Probe" as NSString)
        let h9Probe2: @convention(block) (Double, Double, Double) -> String = { m, c, f in
            return String(cString: b27_h9_probe2(m, c, f))
        }
        context.setObject(h9Probe2, forKeyedSubscript: "h9Probe2" as NSString)
        let h9Session: @convention(block) (Double, Double) -> String = { n, c in
            return String(cString: b27_h9_session(n, c))
        }
        context.setObject(h9Session, forKeyedSubscript: "h9Session" as NSString)
        let h9Layout: @convention(block) (Double, Double) -> String = { n, e in
            return String(cString: b27_h9_layout(n, e))
        }
        context.setObject(h9Layout, forKeyedSubscript: "h9Layout" as NSString)
        let h9Geom: @convention(block) (Double, Double, Double) -> String = { w, h, b in
            return String(cString: b27_h9_geom(w, h, b))
        }
        context.setObject(h9Geom, forKeyedSubscript: "h9Geom" as NSString)
        let h9FpsPtr: @convention(block) (Double, Double) -> String = { h, l in
            return String(cString: b27_h9_fps_ptr(h, l))
        }
        context.setObject(h9FpsPtr, forKeyedSubscript: "h9FpsPtr" as NSString)
        let h9SelfPtr: @convention(block) (Double) -> String = { o in
            return String(cString: b27_h9_selfptr(o))
        }
        context.setObject(h9SelfPtr, forKeyedSubscript: "h9SelfPtr" as NSString)
        let h9SelfCheck: @convention(block) () -> String = {
            return String(cString: b27_h9_selfcheck())
        }
        context.setObject(h9SelfCheck, forKeyedSubscript: "h9SelfCheck" as NSString)
        let h9FixedVA: @convention(block) (Double, Double, Double, Double, Double) -> String = { h, l, w, hh, m in
            return String(cString: b27_h9_fixedva(h, l, w, hh, m))
        }
        context.setObject(h9FixedVA, forKeyedSubscript: "h9FixedVA" as NSString)
        let h9FixCheck: @convention(block) () -> String = {
            return String(cString: b27_h9_fixcheck())
        }
        context.setObject(h9FixCheck, forKeyedSubscript: "h9FixCheck" as NSString)
        let h9NewSessionPat: @convention(block) (Double, Double, Double, Double, Double) -> String = { pat, qhi, qlo, q2hi, q2lo in
            return String(cString: b27_h9_new_session_pat(pat, qhi, qlo, q2hi, q2lo))
        }
        context.setObject(h9NewSessionPat, forKeyedSubscript: "h9NewSessionPat" as NSString)
        let h9NewSession: @convention(block) () -> String = {
            return String(cString: b27_h9_new_session())
        }
        context.setObject(h9NewSession, forKeyedSubscript: "h9NewSession" as NSString)
        let h9Attack: @convention(block) (Double, Double) -> String = { p, t in
            return String(cString: b27_h9_attack(p, t))
        }
        context.setObject(h9Attack, forKeyedSubscript: "h9Attack" as NSString)
        let h9AtkClose: @convention(block) () -> String = {
            return String(cString: b27_h9_atk_close())
        }
        context.setObject(h9AtkClose, forKeyedSubscript: "h9AtkClose" as NSString)
        let h9AtkFlush: @convention(block) () -> String = {
            return String(cString: b27_h9_atk_flush())
        }
        let h9Attack2: @convention(block) (Double, Double, Double) -> String = { p, t, f0 in
            return String(cString: b27_h9_attack2(p, t, f0))
        }
        context.setObject(h9Attack2, forKeyedSubscript: "h9Attack2" as NSString)
        let h9Attack3: @convention(block) (Double, Double, Double, Double) -> String = { p, t, f0, d0 in
            return String(cString: b27_h9_attack3(p, t, f0, d0))
        }
        context.setObject(h9Attack3, forKeyedSubscript: "h9Attack3" as NSString)
        let h9Attack4: @convention(block) (Double, Double, Double, Double) -> String = { p, t, hi, lo in
            return String(cString: b27_h9_attack4(p, t, hi, lo))
        }
        context.setObject(h9Attack4, forKeyedSubscript: "h9Attack4" as NSString)
        let h9SetMark: @convention(block) (Double, Double, Double) -> String = { v, f, l in
            return String(cString: b27_h9_setmark(v, f, l))
        }
        context.setObject(h9SetMark, forKeyedSubscript: "h9SetMark" as NSString)
        let h9NtlKext: @convention(block) (Double, Double, Double, Double, Double) -> String = { n, hi, lo, qh, ql in
            return String(cString: b27_h9_ntl_kext(n, hi, lo, qh, ql))
        }
        context.setObject(h9NtlKext, forKeyedSubscript: "h9NtlKext" as NSString)
        let h9Ntl: @convention(block) (Double) -> String = { n in
            return String(cString: b27_h9_ntl(n))
        }
        context.setObject(h9Ntl, forKeyedSubscript: "h9Ntl" as NSString)
        context.setObject(h9AtkFlush, forKeyedSubscript: "h9AtkFlush" as NSString)
        let h9PhaseC: @convention(block) (Double, Double) -> String = { p, t in
            return String(cString: b27_h9_phase_c(p, t))
        }
        context.setObject(h9PhaseC, forKeyedSubscript: "h9PhaseC" as NSString)
        let h9Last: @convention(block) () -> String = {
            return String(cString: b27_h9_last())
        }
        context.setObject(h9Last, forKeyedSubscript: "h9Last" as NSString)

        let isurftriple: @convention(block) () -> String = {
            return String(cString: b27_isurf_triple())
        }
        context.setObject(isurftriple, forKeyedSubscript: "isurftriple" as NSString)
        let pgfreeRun: @convention(block) (Double) -> String = { s in
            benchPgfreeSec = s
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_pgfree_run(benchPgfreeSec))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(pgfreeRun, forKeyedSubscript: "pgfreeRun" as NSString)
        let pgfreeStop: @convention(block) () -> String = {
            b27_guard_run({ _ in b27_pgfree_stop() }, nil)
            return String(cString: b27_pgfree_state())
        }
        context.setObject(pgfreeStop, forKeyedSubscript: "pgfreeStop" as NSString)
        let pgfreeLog: @convention(block) () -> String = {
            return String(cString: b27_pgfree_log())
        }
        context.setObject(pgfreeLog, forKeyedSubscript: "pgfreeLog" as NSString)
        let pgfreeState: @convention(block) () -> String = {
            return String(cString: b27_pgfree_state())
        }
        context.setObject(pgfreeState, forKeyedSubscript: "pgfreeState" as NSString)
        let spgfRun: @convention(block) (Double, Double) -> String = { ms, fr in
            benchPgfreeSec = ms
            benchPgfreeFree = fr
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_spgf_run(benchPgfreeSec, benchPgfreeFree))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(spgfRun, forKeyedSubscript: "spgfRun" as NSString)
        let spgfLog: @convention(block) () -> String = {
            return String(cString: b27_spgf_log())
        }
        context.setObject(spgfLog, forKeyedSubscript: "spgfLog" as NSString)
        let spgfState: @convention(block) () -> String = {
            return String(cString: b27_spgf_state())
        }
        context.setObject(spgfState, forKeyedSubscript: "spgfState" as NSString)
        let spgfFti: @convention(block) (Double) -> Void = { v in
            b27_spgf_fti(v)
        }
        context.setObject(spgfFti, forKeyedSubscript: "spgfFti" as NSString)


        let dovirtigger: @convention(block) (String) -> String = { base64 in
            benchCFRefHex = base64
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchDoviSubmit(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dovirtigger, forKeyedSubscript: "dovirtigger" as NSString)

        let dovitriggerx: @convention(block) (String, Double, Double, Double) -> String = { base64, headroom, brightness, range in
            benchCFRefHex = base64
            benchDoviHeadroom = headroom
            benchDoviBrightness = brightness
            let rangeValue = Int(range)
            if rangeValue == 0 {
                benchDoviDynamicRange = .standard
            } else if rangeValue == 1 {
                benchDoviDynamicRange = .constrainedHigh
            } else {
                benchDoviDynamicRange = .high
            }
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchDoviSubmit(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dovitriggerx, forKeyedSubscript: "dovitriggerx" as NSString)


        let dovirtiggerhr: @convention(block) (String, Double) -> String = { base64, headroom in
            benchCFRefHex = base64
            benchDoviHeadroom = headroom
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchDoviSubmit(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dovirtiggerhr, forKeyedSubscript: "dovirtiggerhr" as NSString)


        let dovicleanup: @convention(block) () -> String = {
            benchPendingOutcome = ""
            benchPendingOutcome = benchDoviCleanup()
            return benchPendingOutcome
        }
        context.setObject(dovicleanup, forKeyedSubscript: "dovicleanup" as NSString)


        let dovidisplay: @convention(block) (String, Double) -> String = { target, seconds in
            benchCFRefHex = target
            benchCallValue = seconds
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchDoviDisplay(benchCFRefHex, benchCallValue)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dovidisplay, forKeyedSubscript: "dovidisplay" as NSString)

        let dovidisplaycleanup: @convention(block) () -> String = {
            benchPendingOutcome = benchDoviDisplayCleanup()
            return benchPendingOutcome
        }
        context.setObject(dovidisplaycleanup, forKeyedSubscript: "dovidisplaycleanup" as NSString)

        let probeTrack: @convention(block) (String) -> String = { path in
            benchCFRefHex = path
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeTrack(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(probeTrack, forKeyedSubscript: "probetrack" as NSString)

        let probeDecode: @convention(block) (String, Double, Double) -> String = { path, limit, decode in
            benchCFRefHex = path
            benchReadAddress = UInt64(max(0, limit))
            benchReadValue = UInt64(max(0, decode))
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeDecode(benchCFRefHex,
                                                       Double(benchReadAddress),
                                                       Double(benchReadValue))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(probeDecode, forKeyedSubscript: "probedecode" as NSString)

        let probeHevcFd: @convention(block) (String) -> String = { encoded in
            benchCFRefHex = encoded
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeHevcFormat(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(probeHevcFd, forKeyedSubscript: "probehevcfd" as NSString)

        let probeDmVersion: @convention(block) (String) -> String = { encoded in
            benchCFRefHex = encoded
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeDmVersion(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(probeDmVersion, forKeyedSubscript: "cmdmver" as NSString)

        let imgOf: @convention(block) (String) -> String = { encoded in
            benchCFRefHex = encoded
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchImageOf(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(imgOf, forKeyedSubscript: "imgof" as NSString)

        let symOf: @convention(block) (String) -> String = { encoded in
            benchCFRefHex = encoded
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchSymbolAddress(benchCFRefHex)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(symOf, forKeyedSubscript: "symof" as NSString)

        let dmStack: @convention(block) (String, Double, String) -> String = { encoded, windowSize, needle in
            benchCFRefHex = encoded
            benchReadAddress = UInt64(max(4096, windowSize))
            benchSpotNeedle = needle
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeDmStack(benchCFRefHex, Double(benchReadAddress), benchSpotNeedle)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dmStack, forKeyedSubscript: "dmstack" as NSString)

        let faultHits: @convention(block) () -> Double = {
            Double(b27_guard_hits())
        }
        context.setObject(faultHits, forKeyedSubscript: "faulthits" as NSString)

        let readTmp: @convention(block) (String) -> String = { name in
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)
            return (try? String(contentsOf: url, encoding: .utf8)) ?? "read-failed"
        }
        context.setObject(readTmp, forKeyedSubscript: "readtmp" as NSString)

        let dmDiff: @convention(block) (String, Double) -> String = { encoded, windowSize in
            benchCFRefHex = encoded
            benchReadAddress = UInt64(max(4096, windowSize))
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchProbeDmDiff(benchCFRefHex, Double(benchReadAddress))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(dmDiff, forKeyedSubscript: "dmdiff" as NSString)



        let hidinfo: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_hid_info())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hidinfo, forKeyedSubscript: "hidinfo" as NSString)

        let hidset: @convention(block) (String, Double, Double) -> String = { key, mode, value in
            benchCFRefHex = key
            benchCallValue = value
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let cString = benchCFRefHex
                let applied = cString.withCString { pointer in
                    b27_hid_set(pointer, Int32(benchCallOp), benchCallValue, "bench")
                }
                benchPendingOutcome = "applied=" + String(applied)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hidset, forKeyedSubscript: "hidset" as NSString)


        let hidopen: @convention(block) (Double) -> String = { mode in
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let result = b27_hid_open(Int32(benchCallOp))
                benchPendingOutcome = "open=" + String(result) + " " + String(cString: b27_hid_step())
            }, nil)
            if ran != 0 { return "fault:" + String(cString: b27_hid_step()) }
            return benchPendingOutcome
        }
        context.setObject(hidopen, forKeyedSubscript: "hidopen" as NSString)

        let hidapply: @convention(block) (String, Double, Double) -> String = { key, mode, value in
            benchCFRefHex = key
            benchCallValue = value
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let applied = benchCFRefHex.withCString { pointer in
                    b27_hid_apply(pointer, Int32(benchCallOp), benchCallValue, "bench")
                }
                benchPendingOutcome = "applied=" + String(applied) + " " + String(cString: b27_hid_step())
            }, nil)
            if ran != 0 { return "fault:" + String(cString: b27_hid_step()) }
            return benchPendingOutcome
        }
        context.setObject(hidapply, forKeyedSubscript: "hidapply" as NSString)


        let hidopenraw: @convention(block) (Double) -> String = { mode in
            let result = b27_hid_open(Int32(mode))
            return "open=" + String(result) + " " + String(cString: b27_hid_step())
        }
        context.setObject(hidopenraw, forKeyedSubscript: "hidopenraw" as NSString)


        let hidopenmain: @convention(block) (Double) -> String = { mode in
            var code: Int32 = -99
            var step = "pending"
            DispatchQueue.main.sync {
                code = b27_hid_open(Int32(mode))
                step = String(cString: b27_hid_step())
            }
            return "open=" + String(code) + " " + step
        }
        context.setObject(hidopenmain, forKeyedSubscript: "hidopenmain" as NSString)

        let hidapplymain: @convention(block) (String, Double, Double) -> String = { key, mode, value in
            var applied: Int32 = -99
            var step = "pending"
            DispatchQueue.main.sync {
                let appliedValue = key.withCString { pointer in
                    b27_hid_apply(pointer, Int32(mode), value, "bench")
                }
                applied = Int32(appliedValue)
                step = String(cString: b27_hid_step())
            }
            return "applied=" + String(applied) + " " + step
        }
        context.setObject(hidapplymain, forKeyedSubscript: "hidapplymain" as NSString)


        let hidapplyhex: @convention(block) (String, Double, String) -> String = { key, index, hex in
            let applied = key.withCString { keyPointer in
                hex.withCString { hexPointer in
                    b27_hid_apply_hex(keyPointer, Int32(index), hexPointer)
                }
            }
            return "applied=" + String(applied) + " " + String(cString: b27_hid_step())
        }
        context.setObject(hidapplyhex, forKeyedSubscript: "hidapplyhex" as NSString)

        let hidcopy: @convention(block) (Double, String) -> String = { index, key in
            return key.withCString { keyPointer in
                String(cString: b27_hid_copy_hex(Int32(index), keyPointer))
            }
        }
        context.setObject(hidcopy, forKeyedSubscript: "hidcopy" as NSString)

        let hidapplymulti: @convention(block) (Double, String, String) -> String = { index, key, hex in
            let applied = key.withCString { keyPointer in
                hex.withCString { hexPointer in
                    b27_hid_apply_multi_hex(Int32(index), keyPointer, hexPointer)
                }
            }
            return "multi=" + String(applied) + " " + String(cString: b27_hid_step())
        }
        context.setObject(hidapplymulti, forKeyedSubscript: "hidapplymulti" as NSString)

        let hidsymbols: @convention(block) () -> String = {
            return String(cString: b27_hid_symbols())
        }
        context.setObject(hidsymbols, forKeyedSubscript: "hidsymbols" as NSString)

        let hiddevices: @convention(block) () -> String = {
            return String(cString: b27_hid_devices())
        }
        context.setObject(hiddevices, forKeyedSubscript: "hiddevices" as NSString)

        let hiddevset: @convention(block) (Double, String) -> String = { index, hex in
            return hex.withCString { hexPointer in
                String(cString: b27_hid_device_setdesc(Int32(index), hexPointer))
            }
        }
        context.setObject(hiddevset, forKeyedSubscript: "hiddevset" as NSString)

        let hiduserdevice: @convention(block) (String) -> String = { hex in
            return hex.withCString { hexPointer in
                String(cString: b27_hid_user_device(hexPointer))
            }
        }
        context.setObject(hiduserdevice, forKeyedSubscript: "hiduserdevice" as NSString)

        let hidvsvc: @convention(block) (String) -> String = { hex in
            benchCFRefHex = hex
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchCFRefHex.withCString { pointer in
                    String(cString: b27_hid_virtual_service(pointer))
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hidvsvc, forKeyedSubscript: "hidvsvc" as NSString)

        let hidvsvcm: @convention(block) (Double, String) -> String = { mode, hex in
            benchCFRefHex = hex
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = benchCFRefHex.withCString { pointer in
                    String(cString: b27_hid_virtual_service_mode(Int32(benchCallOp), pointer))
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hidvsvcm, forKeyedSubscript: "hidvsvcm" as NSString)

        let hidreport: @convention(block) (Double, Double, Double) -> String = { index, reportID, length in
            return String(cString: b27_hid_device_report(Int32(index), Int32(reportID), Int32(length)))
        }
        context.setObject(hidreport, forKeyedSubscript: "hidreport" as NSString)

        let hidsystemset: @convention(block) (String, String) -> String = { key, hex in
            let result = key.withCString { keyPointer in
                hex.withCString { hexPointer in
                    String(cString: b27_hid_system_set_hex(keyPointer, hexPointer))
                }
            }
            return result
        }
        context.setObject(hidsystemset, forKeyedSubscript: "hidsystemset" as NSString)


        let hdrinfo: @convention(block) () -> String = {
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingOutcome = String(cString: b27_hdr_info())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hdrinfo, forKeyedSubscript: "hdrinfo" as NSString)

        let hdrparse: @convention(block) (String, Double) -> String = { payload, mode in
            benchCFRefHex = payload
            benchCallOp = mode
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                guard let data = Data(base64Encoded: benchCFRefHex) else {
                    benchPendingOutcome = "bad-base64"
                    return
                }
                let result = data.withUnsafeBytes { pointer -> Int32 in
                    guard let base = pointer.bindMemory(to: UInt8.self).baseAddress else {
                        return -3
                    }
                    return Int32(b27_hdr_parse(base, Int32(data.count), Int32(benchCallOp)))
                }
                benchPendingOutcome = "parse=" + String(result)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(hdrparse, forKeyedSubscript: "hdrparse" as NSString)


        let streamtarget: @convention(block) (String) -> String = { text in
            benchCFRefHex = text
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { pointer in b27_stream_set_target_text(pointer) }
                benchPendingOutcome = String(status)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamtarget, forKeyedSubscript: "streamtarget" as NSString)


        let streamcallbig: @convention(block) (Double, String, String) -> String = { operation, key, text in
            benchCFRefHex = key
            benchCallText = text
            benchCallOp = operation
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { keyPointer in
                    benchCallText.withCString { textPointer in
                        b27_stream_call_big(UInt32(benchCallOp), keyPointer, textPointer)
                    }
                }
                benchPendingOutcome = String(status)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamcallbig, forKeyedSubscript: "streamcallbig" as NSString)

        let wcterminations: @convention(block) () -> Double = {
            return Double(benchWebTerminationCount)
        }
        context.setObject(wcterminations, forKeyedSubscript: "wcterminations" as NSString)






        let sbprobe: @convention(block) (String, String, Double) -> String = { hex, path, mode in
            benchCFRefHex = hex
            benchWebURLString = path
            benchCFRefCount = Int(mode)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var bytes: [UInt8] = []
                var cursor = benchCFRefHex.startIndex
                while cursor < benchCFRefHex.endIndex {
                    let next = benchCFRefHex.index(cursor, offsetBy: 2, limitedBy: benchCFRefHex.endIndex) ?? benchCFRefHex.endIndex
                    if let value = UInt8(benchCFRefHex[cursor..<next], radix: 16) { bytes.append(value) }
                    cursor = next
                }
                let report = bytes.withUnsafeBufferPointer { buffer in
                    benchWebURLString.withCString { pathPtr in
                        b27_sandbox_probe(buffer.baseAddress, Int32(buffer.count), pathPtr, Int32(benchCFRefCount))
                    }
                }
                if let report = report {
                    benchPendingOutcome = String(cString: report)
                    free(report)
                } else {
                    benchPendingOutcome = "nil"
                }
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(sbprobe, forKeyedSubscript: "sbprobe" as NSString)


        let streamstart: @convention(block) () -> String = {
            b27_stream_start()
            return "started"
        }
        context.setObject(streamstart, forKeyedSubscript: "streamstart" as NSString)

        let streamlog: @convention(block) () -> String = {
            guard let log = b27_stream_log() else { return "" }
            return String(cString: log)
        }
        context.setObject(streamlog, forKeyedSubscript: "streamlog" as NSString)


        let streamdetails: @convention(block) (Double, String, Double) -> String = { pidversion, base64, step in
            guard let data = Data(base64Encoded: base64) else { return "bad-base64" }
            benchPendingImage = data
            benchCFRefCount = Int(pidversion)
            benchCFRefSize = Int(step)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                benchPendingImage.withUnsafeBytes { raw in
                    b27_stream_details(UInt32(benchCFRefCount),
                                       raw.bindMemory(to: UInt8.self).baseAddress,
                                       Int32(benchPendingImage.count),
                                       Int32(benchCFRefSize))
                }
                benchPendingOutcome = String(cString: b27_stream_details_text())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamdetails, forKeyedSubscript: "streamdetails" as NSString)

        let streamsend: @convention(block) () -> String = {
            let status = b27_stream_send_details()
            return "send=" + String(status) + "\n" + String(cString: b27_stream_log())
        }
        context.setObject(streamsend, forKeyedSubscript: "streamsend" as NSString)


        let streamdump: @convention(block) () -> String = {
            if let description = b27_stream_dump() {
                let text = String(cString: description)
                free(description)
                return text
            }
            return "nil"
        }
        context.setObject(streamdump, forKeyedSubscript: "streamdump" as NSString)


        let streamurl: @convention(block) (String) -> String = { target in
            benchCFRefHex = target
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { b27_stream_add_url($0) }
                benchPendingOutcome = "addurl=" + String(status)
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamurl, forKeyedSubscript: "streamurl" as NSString)


        let streampath: @convention(block) (String) -> String = {
            b27_stream_set_path($0)
            return "path-set"
        }
        context.setObject(streampath, forKeyedSubscript: "streampath" as NSString)


        let streamrun: @convention(block) () -> Double = {
            return Double(b27_stream_run())
        }
        context.setObject(streamrun, forKeyedSubscript: "streamrun" as NSString)


        let streamlast: @convention(block) () -> String = {
            guard let text = b27_stream_reply_text() else { return "" }
            return String(cString: text)
        }
        context.setObject(streamlast, forKeyedSubscript: "streamlast" as NSString)


        let streamop: @convention(block) (Double) -> String = { operation in
            let status = b27_stream_op(UInt32(operation))
            let reply = String(cString: b27_stream_reply_text())
            return "op=" + String(status) + " " + reply
        }
        context.setObject(streamop, forKeyedSubscript: "streamop" as NSString)

        let streamobjectid: @convention(block) () -> String = {
            return String(cString: b27_stream_object_id())
        }
        context.setObject(streamobjectid, forKeyedSubscript: "streamobjectid" as NSString)


        let streamcall: @convention(block) (Double, String, Double) -> String = { operation, key, value in
            benchCFRefHex = key
            benchCallValue = value
            benchCallOp = operation
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { pointer in
                    b27_stream_call(UInt32(benchCallOp), pointer, Int64(benchCallValue), nil)
                }
                benchPendingOutcome = "op=" + String(status) + " " + String(cString: b27_stream_reply_text())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamcall, forKeyedSubscript: "streamcall" as NSString)

        let streamcallstr: @convention(block) (Double, String, String) -> String = { operation, key, text in
            benchCFRefHex = key
            benchCallText = text
            benchCallOp = operation
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                let status = benchCFRefHex.withCString { keyPointer in
                    benchCallText.withCString { textPointer in
                        b27_stream_call(UInt32(benchCallOp), keyPointer, 0, textPointer)
                    }
                }
                benchPendingOutcome = "op=" + String(status) + " " + String(cString: b27_stream_reply_text())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamcallstr, forKeyedSubscript: "streamcallstr" as NSString)


        let cfstr: @convention(block) (String) -> String = { hex in
            benchCFRefHex = hex
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var value = UInt64(0)
                Scanner(string: benchCFRefHex).scanHexInt64(&value)
                b27_stream_set_cfstr_address(value)
                benchPendingOutcome = String(cString: b27_cfstring_at(value))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(cfstr, forKeyedSubscript: "cfstr" as NSString)


        let cfstrabs: @convention(block) (String) -> String = { hex in
            benchCFRefHex = hex
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var value = UInt64(0)
                Scanner(string: benchCFRefHex).scanHexInt64(&value)
                benchPendingOutcome = String(cString: b27_cfstring_runtime(value))
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(cfstrabs, forKeyedSubscript: "cfstrabs" as NSString)


        let streamcall2: @convention(block) (Double, String, Double, String, Double) -> String = { operation, key1, value1, key2, value2 in
            benchCFRefHex = key1 + "\u{1}" + key2
            benchCallValue = value1
            benchPendingFlag2 = value2
            benchCallOp = operation
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var parts = benchCFRefHex.split(separator: "\u{1}", maxSplits: 2, omittingEmptySubsequences: false)
                if parts.count < 2 { parts = ["", ""] }
                let keyOne = String(parts[0])
                let keyTwo = String(parts[1])
                let status = keyOne.withCString { pointerOne in
                    keyTwo.withCString { pointerTwo in
                        b27_stream_call2(UInt32(benchCallOp), pointerOne, Int64(benchCallValue), pointerTwo, Int64(benchPendingFlag2))
                    }
                }
                benchPendingOutcome = "op=" + String(status) + " " + String(cString: b27_stream_reply_text())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamcall2, forKeyedSubscript: "streamcall2" as NSString)


        let streamcallbool2: @convention(block) (Double, String, Double, String, Double) -> String = { operation, key1, value1, key2, value2 in
            benchCFRefHex = key1 + "\u{1}" + key2
            benchCallValue = value1
            benchPendingFlag2 = value2
            benchCallOp = operation
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                var parts = benchCFRefHex.split(separator: "\u{1}", maxSplits: 2, omittingEmptySubsequences: false)
                if parts.count < 2 { parts = ["", ""] }
                let keyOne = String(parts[0])
                let keyTwo = String(parts[1])
                let status = keyOne.withCString { pointerOne in
                    keyTwo.withCString { pointerTwo in
                        b27_stream_call_bool2(UInt32(benchCallOp), pointerOne, Int64(benchCallValue), pointerTwo, benchPendingFlag2 > 0.5 ? 1 : 0)
                    }
                }
                benchPendingOutcome = "op=" + String(status) + " " + String(cString: b27_stream_reply_text())
            }, nil)
            if ran != 0 { return "fault" }
            return benchPendingOutcome
        }
        context.setObject(streamcallbool2, forKeyedSubscript: "streamcallbool2" as NSString)


        let streamreconnect: @convention(block) () -> Double = {
            return Double(b27_stream_reconnect())
        }
        context.setObject(streamreconnect, forKeyedSubscript: "streamreconnect" as NSString)


        let fuzzmutate: @convention(block) (Double) -> Double = {
            return Double(b27_fuzz_mutate(UInt32($0)))
        }
        context.setObject(fuzzmutate, forKeyedSubscript: "fuzzmutate" as NSString)


        let streamservice: @convention(block) (String) -> String = {
            benchCallText = $0
            b27_stream_set_service(benchCallText)
            return "service-set"
        }
        context.setObject(streamservice, forKeyedSubscript: "streamservice" as NSString)


        let h264mmco: @convention(block) (Double) -> String = { index in
            benchCFRefSize = Int(index)
            benchPendingOutcome = ""
            let ran = b27_guard_run({ _ in
                _ = b27_h264_mmco(Int32(benchCFRefSize))
                benchPendingOutcome = String(cString: b27_h264_mmco_text())
            }, nil)
            if ran != 0 { return "fault:" + String(cString: b27_h264_mmco_text()) }
            return benchPendingOutcome
        }
        context.setObject(h264mmco, forKeyedSubscript: "h264mmco" as NSString)

        let httpFn: @convention(block) (String) -> String = { url in
            JSBench.http(url)
        }
        context.setObject(httpFn, forKeyedSubscript: "http" as NSString)

        let pdfFn: @convention(block) (String, Double, Double) -> String = { base64, width, height in
            JSBench.pdf(base64, width: Int(width), height: Int(height), hashed: false)
        }
        context.setObject(pdfFn, forKeyedSubscript: "pdf" as NSString)

        let pdfPixels: @convention(block) (String, Double, Double) -> String = { base64, width, height in
            JSBench.pdf(base64, width: Int(width), height: Int(height), hashed: true)
        }
        context.setObject(pdfPixels, forKeyedSubscript: "pdfpixels" as NSString)

        let pdfFileGuard: @convention(block) (String, Double, Double) -> String = { path, width, height in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.pdfFile(path, width: Int(width), height: Int(height), hashed: false)
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(pdfFileGuard, forKeyedSubscript: "pdffileguard" as NSString)

        let pdfFilePlain: @convention(block) (String, Double, Double) -> String = { path, width, height in
            JSBench.pdfFile(path, width: Int(width), height: Int(height), hashed: false)
        }
        context.setObject(pdfFilePlain, forKeyedSubscript: "pdffile" as NSString)

        let fontDescriptorGuard: @convention(block) (String, Double) -> String = { base64, size in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.fontDescriptorProbe(base64, size: size)
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(fontDescriptorGuard, forKeyedSubscript: "fontdescriptorguard" as NSString)

        let fontProbeBlock: @convention(block) (String, Double) -> String = { base64, size in
            JSBench.fontProbe(base64, size: size)
        }
        context.setObject(fontProbeBlock, forKeyedSubscript: "fontprobe" as NSString)

        let fontProbeGuard: @convention(block) (String, Double) -> String = { base64, size in
            var outcome = "ok"
            let faulted = CrashGuard.shared.protect {
                outcome = JSBench.fontProbe(base64, size: size)
            }
            return faulted ? "fault" : outcome
        }
        context.setObject(fontProbeGuard, forKeyedSubscript: "fontprobeguard" as NSString)
    }

    /// Drops the context; the next run builds a fresh one. Used after a caught fault.
    func reset() {
        lock.lock()
        context = nil
        output.removeAll()
        lock.unlock()
    }

    /// Runs a script and returns its output lines plus the value of the last expression.
    func run(_ source: String) -> String {
        lock.lock()
        output.removeAll()
        lock.unlock()
        if context == nil { buildContext() }
        guard let context else { return "no js context\n" }

        let value = context.evaluateScript(source)
        var text = ""
        lock.lock()
        text = output.joined(separator: "\n")
        output.removeAll()
        lock.unlock()
        if let value, !value.isUndefined {
            let rendered = value.toString() ?? ""
            if !rendered.isEmpty { text += (text.isEmpty ? "" : "\n") + "=> " + rendered }
        }
        return text.isEmpty ? "ok\n" : text + "\n"
    }

    private func append(_ line: String) {
        lock.lock()
        output.append(line)
        lock.unlock()
    }

    // MARK: - primitives

    private static func http(_ url: String) -> String {
        guard let target = URL(string: url) else { return "bad url" }
        var result = "no answer"
        let semaphore = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: target) { data, response, error in
            if let http = response as? HTTPURLResponse {
                result = "\(http.statusCode) \(data?.count ?? 0) bytes"
                if let data, data.count <= 64 {
                    result += " " + (String(data: data, encoding: .utf8) ?? "")
                }
            } else if let error {
                result = error.localizedDescription
            }
            semaphore.signal()
        }.resume()
        _ = semaphore.wait(timeout: .now() + 30)
        return result
    }

    private static func pdf(_ base64: String, width: Int, height: Int, hashed: Bool) -> String {
        guard let data = Data(base64Encoded: base64) else { return "bad base64" }
        let provider = CGDataProvider(data: data as CFData)
        guard let provider, let document = CGPDFDocument(provider), let page = document.page(at: 1) else {
            return "unreadable"
        }
        let w = max(1, min(width, 2048))
        let h = max(1, min(height, 2048))
        var pixels = [UInt8](repeating: 0, count: w * h * 4)
        let space = CGColorSpaceCreateDeviceRGB()
        let drawn: Bool = pixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: w, height: h,
                                          bitsPerComponent: 8, bytesPerRow: w * 4, space: space,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return false
            }
            context.drawPDFPage(page)
            return true
        }
        guard drawn else { return "no context" }
        var opaque = 0
        var hash: UInt64 = 0xcbf29ce484222325
        for index in stride(from: 0, to: pixels.count, by: 4) {
            if pixels[index + 3] != 0 { opaque += 1 }
            if hashed {
                hash = (hash ^ UInt64(pixels[index])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 1])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 2])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 3])) &* 0x100000001b3
            }
        }
        if hashed {
            return String(format: "%d bytes, hash=%016llx opaque=%d", data.count, hash, opaque)
        }
        return "\(data.count) bytes, opaque \(opaque)"
    }

    /// Two-stage render: page -> DeviceCMYK bitmap -> CGImage -> RGB context.  The final
    /// image draw is the path that creates the ColorSync converter/CMM block in the
    /// QuickLook thumbnail service and is therefore the path the CMM splice needs.
    private static func pdfCMYK(_ base64: String, width: Int, height: Int) -> String {
        guard let data = Data(base64Encoded: base64) else { return "bad base64" }
        let provider = CGDataProvider(data: data as CFData)
        guard let provider, let document = CGPDFDocument(provider), let page = document.page(at: 1) else {
            return "unreadable"
        }
        let w = max(1, min(width, 2048))
        let h = max(1, min(height, 2048))
        let cmyk = CGColorSpaceCreateDeviceCMYK()
        var cmykPixels = [UInt8](repeating: 0, count: w * h * 4)
        let cmykDrawn: Bool = cmykPixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: w, height: h,
                                          bitsPerComponent: 8, bytesPerRow: w * 4, space: cmyk,
                                          bitmapInfo: CGImageAlphaInfo.none.rawValue) else {
                return false
            }
            context.drawPDFPage(page)
            return true
        }
        guard cmykDrawn else { return "no-cmyk-context" }
        let image: CGImage? = cmykPixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: w, height: h,
                                          bitsPerComponent: 8, bytesPerRow: w * 4, space: cmyk,
                                          bitmapInfo: CGImageAlphaInfo.none.rawValue) else {
                return nil
            }
            return context.makeImage()
        }
        guard let image else { return "no-cmyk-image" }
        let rgb = CGColorSpaceCreateDeviceRGB()
        var rgbPixels = [UInt8](repeating: 0, count: w * h * 4)
        let rgbDrawn: Bool = rgbPixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: w, height: h,
                                          bitsPerComponent: 8, bytesPerRow: w * 4, space: rgb,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return false
            }
            context.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        guard rgbDrawn else { return "no-rgb-context" }
        return "ok"
    }

    /// Renders page 1 of a PDF file from disk; used by the on-device fuzzer so mutated
    /// files can be exercised without re-uploading them for every mutation.
    private static func pdfFile(_ path: String, width: Int, height: Int, hashed: Bool) -> String {
        let url = URL(fileURLWithPath: path)
        guard let document = CGPDFDocument(url as CFURL), let page = document.page(at: 1) else {
            return "unreadable"
        }
        let w = max(1, min(width, 2048))
        let h = max(1, min(height, 2048))
        var pixels = [UInt8](repeating: 0, count: w * h * 4)
        let space = CGColorSpaceCreateDeviceRGB()
        let drawn: Bool = pixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: w, height: h,
                                          bitsPerComponent: 8, bytesPerRow: w * 4, space: space,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return false
            }
            context.drawPDFPage(page)
            return true
        }
        guard drawn else { return "no context" }
        var opaque = 0
        var hash: UInt64 = 0xcbf29ce484222325
        for index in stride(from: 0, to: pixels.count, by: 4) {
            if pixels[index + 3] != 0 { opaque += 1 }
            if hashed {
                hash = (hash ^ UInt64(pixels[index])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 1])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 2])) &* 0x100000001b3
                hash = (hash ^ UInt64(pixels[index + 3])) &* 0x100000001b3
            }
        }
        if hashed {
            return String(format: "hash=%016llx opaque=%d", hash, opaque)
        }
        return "opaque \(opaque)"
    }

    /// Parses a font file from raw data and rasterises a few glyphs through CoreText; used by
    /// the on-device font fuzzer so mutated font files can be exercised under the guard.
    private static func fontProbe(_ base64: String, size: Double) -> String {
        guard let data = Data(base64Encoded: base64) else { return "bad base64" }
        guard let provider = CGDataProvider(data: data as CFData) else { return "no provider" }
        guard let font = CGFont(provider) else { return "not a font" }
        let bitmapOnly = b27_font_bitmap_only(Unmanaged.passUnretained(font).toOpaque())
        var info = "glyphs=\(font.numberOfGlyphs) bitmapOnly=\(bitmapOnly)"
        if let tags = font.tableTags {
            info += " tables=\(CFArrayGetCount(tags))"
        }
        let fontSize = CGFloat(max(1.0, min(size, 256.0)))
        let ctfont = CTFontCreateWithGraphicsFont(font, fontSize, nil, nil)
        let side = 64
        var pixels = [UInt8](repeating: 0, count: side * side * 4)
        let space = CGColorSpaceCreateDeviceRGB()
        let drawn: Bool = pixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: side, height: side,
                                          bitsPerComponent: 8, bytesPerRow: side * 4, space: space,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return false
            }
            var characters: [UniChar] = [0x41, 0x42, 0x43]
            var glyphs = [CGGlyph](repeating: 0, count: characters.count)
            let mapped = CTFontGetGlyphsForCharacters(ctfont, &characters, &glyphs, characters.count)
            var position = CGPoint(x: 2, y: 2)
            if mapped {
                CTFontDrawGlyphs(ctfont, &glyphs, &position, glyphs.count, context)
            }
            let attributes: [NSAttributedString.Key: Any] = [.font: ctfont]
            let line = CTLineCreateWithAttributedString(NSAttributedString(string: "AbC", attributes: attributes))
            context.textPosition = CGPoint(x: 2, y: 30)
            CTLineDraw(line, context)
            return true
        }
        guard drawn else { return "no context" }
        var opaque = 0
        for index in stride(from: 0, to: pixels.count, by: 4) {
            if pixels[index + 3] != 0 { opaque += 1 }
        }
        return "\(info) opaque=\(opaque)"
    }

    /// Parses a font file through the FontServices descriptor path and rasterises glyphs;
    /// used for bitmap-only AAT fonts that the plain CGFont path rejects.
    private static func fontDescriptorProbe(_ base64: String, size: Double) -> String {
        guard let data = Data(base64Encoded: base64) else { return "bad base64" }
        let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("probe-font.bin")
        do { try data.write(to: url) } catch { return "write-failed" }
        guard let descriptors = CTFontManagerCreateFontDescriptorsFromURL(url as CFURL) as? [CTFontDescriptor],
              let descriptor = descriptors.first else { return "no descriptor" }
        let fontSize = CGFloat(max(1.0, min(size, 256.0)))
        let ctfont = CTFontCreateWithFontDescriptor(descriptor, fontSize, nil)
        let side = 64
        var pixels = [UInt8](repeating: 0, count: side * side * 4)
        let space = CGColorSpaceCreateDeviceRGB()
        let drawn: Bool = pixels.withUnsafeMutableBytes { raw in
            guard let context = CGContext(data: raw.baseAddress, width: side, height: side,
                                          bitsPerComponent: 8, bytesPerRow: side * 4, space: space,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return false
            }
            var characters: [UniChar] = [0x41, 0x42, 0x43]
            var glyphs = [CGGlyph](repeating: 0, count: characters.count)
            let mapped = CTFontGetGlyphsForCharacters(ctfont, &characters, &glyphs, characters.count)
            var position = CGPoint(x: 2, y: 2)
            if mapped {
                CTFontDrawGlyphs(ctfont, &glyphs, &position, glyphs.count, context)
            }
            let attributes: [NSAttributedString.Key: Any] = [.font: ctfont]
            let line = CTLineCreateWithAttributedString(NSAttributedString(string: "AbC", attributes: attributes))
            context.textPosition = CGPoint(x: 2, y: 30)
            CTLineDraw(line, context)
            return true
        }
        guard drawn else { return "no context" }
        var opaque = 0
        for index in stride(from: 0, to: pixels.count, by: 4) {
            if pixels[index + 3] != 0 { opaque += 1 }
        }
        let glyphCount = CTFontGetGlyphCount(ctfont)
        return "glyphs=\(glyphCount) opaque=\(opaque)"
    }
}
