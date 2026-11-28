import AVFoundation
import CoreMedia
import CoreVideo

private func benchFourCC(_ code: FourCharCode) -> String {
    let bytes: [UInt8] = [
        UInt8((code >> 24) & 0xff),
        UInt8((code >> 16) & 0xff),
        UInt8((code >> 8) & 0xff),
        UInt8(code & 0xff),
    ]
    return String(bytes: bytes, encoding: .ascii) ?? "?"
}

private func benchDescribeExtensions(_ description: CMFormatDescription) -> [String] {
    var lines: [String] = []
    guard let extensions = CMFormatDescriptionGetExtensions(description) as? [String: Any] else {
        return lines
    }
    for key in extensions.keys.sorted() {
        lines.append("    ext \(key)=\(String(describing: extensions[key]))")
    }
    return lines
}

/// Split an Annex-B byte stream into NAL units (start codes removed).
private func benchSplitAnnexB(_ data: Data) -> [Data] {
    let bytes = [UInt8](data)
    var starts: [Int] = []
    var index = 0
    while index + 3 <= bytes.count {
        if bytes[index] == 0, bytes[index + 1] == 0, bytes[index + 2] == 1 {
            starts.append(index + 3)
            index += 3
        } else if index + 4 <= bytes.count,
                  bytes[index] == 0, bytes[index + 1] == 0, bytes[index + 2] == 0, bytes[index + 3] == 1 {
            starts.append(index + 4)
            index += 4
        } else {
            index += 1
        }
    }
    var units: [Data] = []
    for (number, start) in starts.enumerated() {
        var end = number + 1 < starts.count ? starts[number + 1] - 3 : bytes.count
        while end > start, bytes[end - 1] == 0 {
            end -= 1
        }
        if end > start {
            units.append(Data(bytes[start..<end]))
        }
    }
    return units
}

/// Build a CMFormatDescription from HEVC parameter sets (all supplied NAL units are passed as sets).
/// This exercises the CoreMedia HEVC bridge in the calling process.
func benchProbeHevcFormat(_ base64AnnexB: String) -> String {
    guard let raw = Data(base64Encoded: base64AnnexB) else {
        return "bad-base64"
    }
    let units = benchSplitAnnexB(raw)
    guard !units.isEmpty else {
        return "no-nal-units"
    }
    var types: [String] = []
    for unit in units {
        types.append(String((unit[0] >> 1) & 0x3f))
    }
    // Copy every NAL unit into its own malloc'ed buffer: pointers must stay valid for the
    // duration of the CoreMedia call (Data's withUnsafeBytes pointers are not guaranteed).
    var allocations: [UnsafeMutablePointer<UInt8>] = []
    var sizes: [Int] = []
    for unit in units {
        let count = unit.count
        let pointer = UnsafeMutablePointer<UInt8>.allocate(capacity: max(1, count))
        unit.copyBytes(to: pointer, count: count)
        allocations.append(pointer)
        sizes.append(count)
    }
    defer {
        for pointer in allocations {
            pointer.deallocate()
        }
    }
    var description: CMFormatDescription?
    let constantPointers: [UnsafePointer<UInt8>] = allocations.map { UnsafePointer($0) }
    let status = constantPointers.withUnsafeBufferPointer { pointerBuffer -> OSStatus in
        sizes.withUnsafeBufferPointer { sizeBuffer -> OSStatus in
            CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                allocator: kCFAllocatorDefault,
                parameterSetCount: units.count,
                parameterSetPointers: pointerBuffer.baseAddress!,
                parameterSetSizes: sizeBuffer.baseAddress!,
                nalUnitHeaderLength: 4,
                extensions: nil,
                formatDescriptionOut: &description
            )
        }
    }
    var lines: [String] = ["status=\(status) nals=\(units.count) types=\(types.joined(separator: ","))"]
    if let description {
        let dimensions = CMVideoFormatDescriptionGetDimensions(description)
        let subType = CMFormatDescriptionGetMediaSubType(description)
        lines.append("fd codec=\(benchFourCC(subType)) dims=\(dimensions.width)x\(dimensions.height)")
        lines.append(contentsOf: benchDescribeExtensions(description))
    }
    return lines.joined(separator: "\n")
}


private typealias BenchDMVersionLevelFunction = @convention(c) (CFData?) -> Int32

/// Call the exported CoreMedia entry point that parses a Dolby Vision RPU and returns its
/// DM version/level. Internally this reaches `_hevcbridgeParseVdrDmDataPayloadExMetadatatBlocks`.
func benchProbeDmVersion(_ base64RPU: String) -> String {
    guard let data = Data(base64Encoded: base64RPU) else {
        return "bad-base64"
    }
    let handle = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_NOW)
    guard let handle else {
        return "no-coremedia"
    }
    defer { dlclose(handle) }
    guard let symbol = dlsym(handle, "CMGetDMVersionLevelFromRPU") else {
        return "no-symbol"
    }
    let function = unsafeBitCast(symbol, to: BenchDMVersionLevelFunction.self)
    let payload = data as CFData
    b27_guard_set_phase(1)
    let result = function(payload)
    b27_guard_set_phase(2)
    return "dmver=\(result) bytes=\(data.count)"
}


/// Resolve a runtime address to its containing dyld image and offset (for fault PC mapping).
func benchImageOf(_ hexAddress: String) -> String {
    let trimmed = hexAddress.hasPrefix("0x") ? String(hexAddress.dropFirst(2)) : hexAddress
    guard let value = UInt64(trimmed, radix: 16) else {
        return "bad-address"
    }
    guard let pointer = UnsafeRawPointer(bitPattern: UInt(value)) else {
        return "null-address"
    }
    var info = Dl_info()
    guard dladdr(pointer, &info) != 0, let base = info.dli_fbase else {
        return "no-image"
    }
    let baseValue = UInt(bitPattern: base)
    let offset = UInt(value) - baseValue
    let name = info.dli_fname.map { String(cString: $0) } ?? "?"
    return "image=\(name) offset=0x\(String(offset, radix: 16)) base=0x\(String(baseValue, radix: 16))"
}

/// Return the runtime address of a symbol (via dlsym on the main executable / default namespace).
func benchSymbolAddress(_ name: String) -> String {
    guard let handle = dlopen(nil, RTLD_NOW) else {
        return "no-handle"
    }
    defer { dlclose(handle) }
    guard let symbol = dlsym(handle, name) else {
        return "no-symbol"
    }
    return "0x\(String(UInt(bitPattern: symbol), radix: 16))"
}


/// Snapshot the current thread stack around a call into the Dolby Vision parser, search the
/// post-call bytes for labelled needles, and detect CoreMedia code pointers (saved LR candidates).
/// The report is written to a temp file; the caller reads it in a separate invocation.
func benchProbeDmStack(_ base64RPU: String, _ windowDouble: Double, _ spec: String) -> String {
    guard let data = Data(base64Encoded: base64RPU) else {
        return "bad-base64"
    }
    let handle = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_NOW)
    guard let handle else { return "no-coremedia" }
    defer { dlclose(handle) }
    guard let symbol = dlsym(handle, "CMGetDMVersionLevelFromRPU") else { return "no-symbol" }
    let function = unsafeBitCast(symbol, to: BenchDMVersionLevelFunction.self)

    var imageInfo = Dl_info()
    var coremediaBase: UInt = 0
    var coremediaEnd: UInt = 0
    if dladdr(symbol, &imageInfo) != 0, let imageBase = imageInfo.dli_fbase {
        coremediaBase = UInt(bitPattern: imageBase)
        coremediaEnd = coremediaBase + 0x800000
    }

    // spec format: "label:hex,label:hex,..."
    var needles: [(String, [UInt8])] = []
    for item in spec.split(separator: ",") {
        let parts = item.split(separator: ":")
        guard parts.count == 2 else { continue }
        let label = String(parts[0])
        let hexText = String(parts[1])
        guard hexText.count >= 2, hexText.count % 2 == 0 else { continue }
        var bytes: [UInt8] = []
        var index = hexText.startIndex
        while index < hexText.endIndex {
            let next = hexText.index(index, offsetBy: 2)
            if let byte = UInt8(hexText[index..<next], radix: 16) {
                bytes.append(byte)
            }
            index = next
        }
        if !bytes.isEmpty {
            needles.append((label, bytes))
        }
    }

    var report = [UInt8]()
    func append(_ string: String) {
        report.append(contentsOf: Array(string.utf8))
    }

    var marker: UInt8 = 0
    let anchor = UInt(bitPattern: withUnsafePointer(to: &marker) { $0 })
    let window = max(0x1000, min(0x100000, Int(windowDouble)))
    var start = anchor - UInt(window)
    start &= ~UInt(15)
    let after = UnsafeMutableRawPointer.allocate(byteCount: window, alignment: 16)
    defer { after.deallocate() }
    let payload = data as CFData
    b27_guard_set_phase(3)
    let result = function(payload)
    b27_guard_set_phase(4)
    memcpy(after, UnsafeRawPointer(bitPattern: start)!, window)

    let afterBytes = UnsafeRawBufferPointer(start: after, count: window)
    append("dmver=\(result) window=0x\(String(window, radix: 16)) anchor=0x\(String(anchor, radix: 16)) start=0x\(String(start, radix: 16)) cm_base=0x\(String(coremediaBase, radix: 16))\n")

    let bytes = [UInt8](afterBytes)
    for (label, needle) in needles {
        var hits = 0
        var index = 0
        let limit = bytes.count - needle.count
        while index <= limit {
            if bytes[index] == needle[0] {
                var matched = true
                for offset in 0..<needle.count where bytes[index + offset] != needle[offset] {
                    matched = false
                    break
                }
                if matched {
                    hits += 1
                    let slot = start + UInt(index)
                    append("HIT \(label) slot=0x\(String(slot, radix: 16)) frm=0x\(String(anchor - slot, radix: 16))\n")
                    if hits >= 40 { break }
                }
            }
            index += 1
        }
        append("hits \(label)=\(hits)\n")
    }

    if coremediaBase != 0 {
        var index = 0
        var codePointers = 0
        while index + 8 <= window {
            let value = afterBytes.load(fromByteOffset: index, as: UInt64.self)
            if value >= UInt64(coremediaBase), value < UInt64(coremediaEnd) {
                codePointers += 1
                if codePointers <= 60 {
                    let slot = start + UInt(index)
                    append("CMCODE slot=0x\(String(slot, radix: 16)) frm=0x\(String(anchor - slot, radix: 16)) val=0x\(String(value, radix: 16))\n")
                }
            }
            index += 8
        }
        append("cmcode_count=\(codePointers)\n")
    }

    let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("dmstack.txt")
    if let _ = try? Data(report).write(to: url) {
        return "ok bytes=\(report.count) path=\(url.path)"
    }
    return "write-failed"
}


/// Diff the stack around the DM parse: snapshot before, call the parser, snapshot after, and
/// write every changed 8-byte slot (address, frame offset, old and new values) to a temp file.
func benchProbeDmDiff(_ base64RPU: String, _ windowDouble: Double) -> String {
    guard let data = Data(base64Encoded: base64RPU) else {
        return "bad-base64"
    }
    let handle = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_NOW)
    guard let handle else { return "no-coremedia" }
    defer { dlclose(handle) }
    guard let symbol = dlsym(handle, "CMGetDMVersionLevelFromRPU") else { return "no-symbol" }
    let function = unsafeBitCast(symbol, to: BenchDMVersionLevelFunction.self)

    var marker: UInt8 = 0
    let anchor = UInt(bitPattern: withUnsafePointer(to: &marker) { $0 })
    let window = max(0x1000, min(0x400000, Int(windowDouble)))
    var start = anchor - UInt(window)
    start &= ~UInt(15)
    let before = UnsafeMutableRawPointer.allocate(byteCount: window, alignment: 16)
    let after = UnsafeMutableRawPointer.allocate(byteCount: window, alignment: 16)
    defer {
        before.deallocate()
        after.deallocate()
    }
    memcpy(before, UnsafeRawPointer(bitPattern: start)!, window)
    let payload = data as CFData
    b27_guard_set_phase(5)
    let result = function(payload)
    b27_guard_set_phase(6)
    memcpy(after, UnsafeRawPointer(bitPattern: start)!, window)

    let beforeBytes = UnsafeRawBufferPointer(start: before, count: window)
    let afterBytes = UnsafeRawBufferPointer(start: after, count: window)
    var report: [UInt8] = []
    func append(_ string: String) {
        report.append(contentsOf: Array(string.utf8))
    }
    append("dmver=\(result) window=0x\(String(window, radix: 16)) anchor=0x\(String(anchor, radix: 16)) start=0x\(String(start, radix: 16))\n")
    var changed = 0
    var index = 0
    while index + 8 <= window {
        let old = beforeBytes.load(fromByteOffset: index, as: UInt64.self)
        let new = afterBytes.load(fromByteOffset: index, as: UInt64.self)
        if old != new {
            changed += 1
            if changed <= 400 {
                let slot = start + UInt(index)
                append("DIFF slot=0x\(String(slot, radix: 16)) frm=0x\(String(anchor - slot, radix: 16)) old=0x\(String(old, radix: 16)) new=0x\(String(new, radix: 16))\n")
            }
        }
        index += 8
    }
    append("changed_slots=\(changed)\n")
    let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("dmdiff.txt")
    if let _ = try? Data(report).write(to: url) {
        return "ok bytes=\(report.count) path=\(url.path)"
    }
    return "write-failed"
}


/// Dump AVAsset video track format descriptions and their extensions.
func benchProbeTrack(_ path: String) -> String {
    let url = URL(fileURLWithPath: path)
    let asset = AVURLAsset(url: url)
    var lines: [String] = []
    let tracks = asset.tracks(withMediaType: .video)
    lines.append("tracks=\(tracks.count) duration=\(asset.duration.seconds)")
    for track in tracks {
        lines.append("track id=\(track.trackID) size=\(track.naturalSize.width)x\(track.naturalSize.height) fps=\(track.nominalFrameRate)")
        let descriptions = track.formatDescriptions as? [CMFormatDescription] ?? []
        for description in descriptions {
            let subType = CMFormatDescriptionGetMediaSubType(description)
            let dimensions = CMVideoFormatDescriptionGetDimensions(description)
            lines.append("  fd codec=\(benchFourCC(subType)) dims=\(dimensions.width)x\(dimensions.height)")
            lines.append(contentsOf: benchDescribeExtensions(description))
        }
    }
    return lines.joined(separator: "\n")
}

/// Read samples through AVAssetReader; `decode` true asks for decoded 10-bit buffers (VideoToolbox).
func benchProbeDecode(_ path: String, _ limit: Double, _ decode: Double) -> String {
    let url = URL(fileURLWithPath: path)
    let asset = AVURLAsset(url: url)
    var lines: [String] = []
    guard let track = asset.tracks(withMediaType: .video).first else {
        return "no-video-track"
    }
    do {
        let reader = try AVAssetReader(asset: asset)
        let settings: [String: Any]? = decode > 0.5
            ? [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange]
            : nil
        let output = AVAssetReaderTrackOutput(track: track, outputSettings: settings)
        guard reader.canAdd(output) else {
            return "cannot-add-output"
        }
        reader.add(output)
        reader.startReading()
        let maximum = max(1, min(240, Int(limit)))
        var count = 0
        while count < maximum, let sample = output.copyNextSampleBuffer() {
            count += 1
            if count == 1, let description = CMSampleBufferGetFormatDescription(sample) {
                let subType = CMFormatDescriptionGetMediaSubType(description)
                let dimensions = CMVideoFormatDescriptionGetDimensions(description)
                lines.append("first sample codec=\(benchFourCC(subType)) dims=\(dimensions.width)x\(dimensions.height) bytes=\(CMSampleBufferGetTotalSampleSize(sample))")
                lines.append(contentsOf: benchDescribeExtensions(description))
            }
        }
        lines.append("status=\(reader.status.rawValue) error=\(String(describing: reader.error)) read=\(count)")
        reader.cancelReading()
    } catch {
        lines.append("reader-error \(error)")
    }
    return lines.joined(separator: "\n")
}
