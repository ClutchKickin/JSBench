import Foundation
import JavaScriptCore
import Metal
import UIKit

// MARK: - Device
enum Device {
    static func marketingName(_ id: String) -> String {
        let table: [String: String] = [
            "iPhone14,2": "iPhone 13 Pro", "iPhone14,3": "iPhone 13 Pro Max",
            "iPhone14,4": "iPhone 13 mini", "iPhone14,5": "iPhone 13",
            "iPhone14,6": "iPhone SE (3rd gen)",
            "iPhone15,2": "iPhone 14 Pro", "iPhone15,3": "iPhone 14 Pro Max",
            "iPhone15,4": "iPhone 14 Plus", "iPhone15,5": "iPhone 14",
            "iPhone16,1": "iPhone 15 Pro", "iPhone16,2": "iPhone 15 Pro Max",
            "iPhone16,3": "iPhone 15", "iPhone16,4": "iPhone 15 Plus",
            "iPhone17,1": "iPhone 16 Pro", "iPhone17,2": "iPhone 16 Pro Max",
            "iPhone17,3": "iPhone 16", "iPhone17,4": "iPhone 16 Plus",
            "iPhone17,5": "iPhone 16e",
            "iPhone18,1": "iPhone 17 Pro", "iPhone18,2": "iPhone 17 Pro Max",
            "iPhone18,3": "iPhone 17", "iPhone18,4": "iPhone 17 Air",
        ]
        return table[id] ?? id
    }
    static var identifier: String {
        var sys = utsname()
        uname(&sys)
        return withUnsafePointer(to: &sys.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
    }
    static var chip: String {
        let name = MTLCreateSystemDefaultDevice()?.name ?? ""
        return name.replacingOccurrences(of: "Apple ", with: "").replacingOccurrences(of: " GPU", with: "")
    }
    static var systemVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }
}

// MARK: - Logger
final class Logger {
    static let shared = Logger()
    private let stamp: DateFormatter
    let logURL: URL
    var sink: ((String) -> Void)?
    private init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        logURL = docs.appendingPathComponent("session-\(f.string(from: Date())).log")
        stamp = DateFormatter()
        stamp.dateFormat = "HH:mm:ss.SSS"
        _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
        writeSessionHeader()
    }
    private func writeSessionHeader() {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? "?"
        let build = info["CFBundleVersion"] as? String ?? "?"
        let bundle = info["CFBundleIdentifier"] as? String ?? "?"
        let lines = [
            "", "========== JSBench session ==========",
            "started \(ISO().string(from: Date()))",
            "device \(Device.marketingName(Device.identifier)) (\(Device.identifier))",
            "chip \(Device.chip)", "system \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "app \(version) (\(build))", "bundle \(bundle)",
            "log \(logURL.lastPathComponent)", "=====================================",
        ]
        for line in lines { append(line, toScreen: false) }
    }
    private func ISO() -> DateFormatter {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS Z"
        return f
    }
    func clear() {
        _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
        writeSessionHeader()
    }
    func log(_ message: String) { append(message, toScreen: true) }
    private func append(_ message: String, toScreen: Bool) {
        let ts = stamp.string(from: Date())
        let line = "[\(ts)] \(message)\n"
        if let data = line.data(using: .utf8) {
            if let fh = FileHandle(forWritingAtPath: logURL.path) {
                fh.seekToEndOfFile()
                fh.write(data)
                fh.closeFile()
            }
        }
        if toScreen { sink?(message) }
    }
}

// MARK: - JSValue helpers
extension JSValue {
    var ctx: JSContextRef { JSContextGetGlobalObject(self).ctx! }
    func toString() -> String? {
        let str = JSValueToStringCopy(ctx, self)
        guard let str else { return nil }
        return String(cString: JSStringGetUTF8CString(str, 4096))
    }
    func toInt() -> Int? {
        guard JSValueIsNumber(ctx, self) else { return nil }
        return Int(JSValueToNumber(ctx, self, nil))
    }
    func toUInt64() -> UInt64? {
        guard JSValueIsNumber(ctx, self) else { return nil }
        return UInt64(JSValueToNumber(ctx, self, nil))
    }
    func toUInt32() -> UInt32? {
        guard JSValueIsNumber(ctx, self) else { return nil }
        return UInt32(JSValueToNumber(ctx, self, nil))
    }
    func toArray() -> [UInt8]? {
        guard JSValueIsArray(ctx, self) else { return nil }
        let count = JSObjectGetArrayLength(ctx, self)
        var result: [UInt8] = []
        for i in 0..<Int(count) {
            let val = JSObjectCopyProperty(ctx, self, CFStringCreateWithFormat(nil, nil, CFSTR("%d"), i))
            if let val, JSValueIsNumber(ctx, val) {
                result.append(UInt8(JSValueToNumber(ctx, val, nil)))
            }
        }
        return result
    }
}

// MARK: - JSBench core
final class BenchCore {
    static let shared = BenchCore()
    let ctx: JSContextRef
    private var serverTask: Task<Void, Never>?
    private var serverRunning = false
    private let port: UInt32 = 8080
    private let token = "jsbench-remote"

    private init() {
        ctx = JSContextCreate(nil)
        harness_init(ctx)
        registerBindings()
    }

    // MARK: - Bindings
    private func registerBindings() {
        // Device info
        setJS("device_identifier") { _ in Device.identifier }
        setJS("device_chip") { _ in Device.chip }
        setJS("device_name") { _ in Device.marketingName(Device.identifier) }
        setJS("system_version") { _ in Device.systemVersion }

        // Guard
        setJS("guard_install") { args in
            guard let path = args[0].toString() else { return JSValueMakeNumber(ctx, -1) }
            return JSValueMakeNumber(ctx, JSNumber(b27_guard_install(path)))
        }
        setJS("guard_hits") { _ in JSValueMakeNumber(ctx, JSNumber(b27_guard_hits())) }
        setJS("guard_note") { args in
            guard let text = args[0].toString() else { return JSValueMakeNull(ctx) }
            b27_guard_note(text)
            return JSValueMakeNull(ctx)
        }
        setJS("guard_last") { _ in
            guard let last = b27_guard_last() else { return JSValueMakeNull(ctx) }
            return JSValueMakeString(ctx, String(cString: last))
        }

        // Memory
        setJS("malloc_size") { args in
            guard let addr = args[0].toUInt64() else { return JSValueMakeNumber(ctx, 0) }
            return JSValueMakeNumber(ctx, JSNumber(b27_malloc_size(addr)))
        }

        // UAF primitives
        setJS("uaf_create") { args in
            guard let len = args[0].toInt() else { return JSValueMakeNumber(ctx, 0) }
            return JSValueMakeNumber(ctx, JSNumber(b27_uaf_create(len)))
        }
        setJS("uaf_address") { _ in JSValueMakeNumber(ctx, JSNumber(b27_uaf_address())) }
        setJS("uaf_release") { _ in JSValueMakeNumber(ctx, JSNumber(b27_uaf_release())) }
        setJS("uaf_probe") { args in
            guard let addr = args[0].toUInt64() else { return JSValueMakeNull(ctx) }
            var len: Int32 = 0; var base: UInt64 = 0; var isa: UInt64 = 0
            let r = b27_uaf_probe(addr, &len, &base, &isa)
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            JSObjectSetProperty(ctx, dict, CFSTR("length"), JSValueMakeNumber(ctx, JSNumber(len)), kJSPropertyAttributeNone)
            JSObjectSetProperty(ctx, dict, CFSTR("base"), JSValueMakeNumber(ctx, JSNumber(base)), kJSPropertyAttributeNone)
            JSObjectSetProperty(ctx, dict, CFSTR("isa"), JSValueMakeNumber(ctx, JSNumber(isa)), kJSPropertyAttributeNone)
            return dict
        }

        // ── M2Scaler harness bindings ──
        setJS("m2scaler_probe") { args in
            guard let w = args[0].toInt(), let h = args[1].toInt() else { return JSValueMakeNumber(ctx, -1) }
            let buf = [UInt8](repeating: 0, count: w * h * 4)
            let r = buf.withUnsafeMutableBufferPointer { bp in
                m2scaler_probe(Int32(w), Int32(h), bp.baseAddress!)
            }
            return JSValueMakeNumber(ctx, JSNumber(r))
        }
        setJS("kernel_set_task_port") { args in
            guard let p = args[0].toInt() else { return JSValueMakeNumber(ctx, -1) }
            return JSValueMakeNumber(ctx, JSNumber(kernel_set_task_port(p)))
        }
        setJS("kernel_read") { args in
            guard let addr = args[0].toUInt64(), let size = args[1].toInt() else { return JSValueMakeNull(ctx) }
            var buf = [UInt8](repeating: 0, count: size)
            let r = buf.withUnsafeMutableBufferPointer { bp in
                kernel_read(addr, bp.baseAddress!, Int32(size))
            }
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            let arr = JSObjectMakeArray(ctx, nil, nil)
            for (i, b) in buf.enumerated() {
                JSObjectSetProperty(ctx, arr, CFStringCreateWithFormat(nil, nil, CFSTR("%d"), i), JSValueMakeNumber(ctx, JSNumber(b)), kJSPropertyAttributeNone)
            }
            JSObjectSetProperty(ctx, dict, CFSTR("bytes"), arr, kJSPropertyAttributeNone)
            return dict
        }
        setJS("kernel_write") { args in
            guard let addr = args[0].toUInt64(), let bytes = args[1].toArray() else { return JSValueMakeNumber(ctx, -1) }
            let r = bytes.withUnsafeBufferPointer { bp in
                kernel_write(addr, bp.baseAddress!, Int32(bytes.count))
            }
            return JSValueMakeNumber(ctx, JSNumber(r))
        }
        setJS("mem_alloc") { args in
            guard let size = args[0].toInt() else { return JSValueMakeNumber(ctx, 0) }
            return JSValueMakeNumber(ctx, JSNumber(mem_alloc(size)))
        }
        setJS("mem_free") { args in
            guard let ptr = args[0].toUInt64() else { return JSValueMakeNull(ctx) }
            mem_free(ptr)
            return JSValueMakeNull(ctx)
        }
        setJS("mem_read4") { args in
            guard let addr = args[0].toUInt64() else { return JSValueMakeNull(ctx) }
            var val: UInt64 = 0
            let r = mem_read4(addr, &val)
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            JSObjectSetProperty(ctx, dict, CFSTR("value"), JSValueMakeNumber(ctx, JSNumber(val)), kJSPropertyAttributeNone)
            return dict
        }
        setJS("mem_write4") { args in
            guard let addr = args[0].toUInt64(), let val = args[1].toUInt64() else { return JSValueMakeNumber(ctx, -1) }
            return JSValueMakeNumber(ctx, JSNumber(mem_write4(addr, val)))
        }
        setJS("mem_read32") { args in
            guard let addr = args[0].toUInt64() else { return JSValueMakeNull(ctx) }
            var val: UInt32 = 0
            let r = mem_read32(addr, &val)
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            JSObjectSetProperty(ctx, dict, CFSTR("value"), JSValueMakeNumber(ctx, JSNumber(val)), kJSPropertyAttributeNone)
            return dict
        }
        setJS("mem_write32") { args in
            guard let addr = args[0].toUInt64(), let val = args[1].toUInt32() else { return JSValueMakeNumber(ctx, -1) }
            return JSValueMakeNumber(ctx, JSNumber(mem_write32(addr, val)))
        }
        setJS("spray_alloc") { args in
            guard let idx = args[0].toInt(), let size = args[1].toInt() else { return JSValueMakeNumber(ctx, -1) }
            var buf = [UInt8](repeating: 0, count: size)
            let r = buf.withUnsafeMutableBufferPointer { bp in
                spray_alloc(Int32(idx), Int32(size), bp.baseAddress!)
            }
            return JSValueMakeNumber(ctx, JSNumber(r))
        }
        setJS("spray_get") { args in
            guard let idx = args[0].toInt() else { return JSValueMakeNull(ctx) }
            var buf = [UInt8](repeating: 0, count: 256)
            let r = buf.withUnsafeMutableBufferPointer { bp in
                spray_get(Int32(idx), bp.baseAddress!)
            }
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            return dict
        }
        setJS("spray_free") { _ in
            spray_free()
            return JSValueMakeNull(ctx)
        }
        setJS("mach_read") { args in
            guard let port = args[0].toUInt64(), let addr = args[1].toUInt64() else { return JSValueMakeNull(ctx) }
            var buf = [UInt8](repeating: 0, count: 8)
            let r = buf.withUnsafeMutableBufferPointer { bp in
                mach_read(port, addr, bp.baseAddress!)
            }
            let dict = JSObjectMake(ctx, nil, nil)
            JSObjectSetProperty(ctx, dict, CFSTR("result"), JSValueMakeNumber(ctx, JSNumber(r)), kJSPropertyAttributeNone)
            return dict
        }
        setJS("mach_write") { args in
            guard let port = args[0].toUInt64(), let addr = args[1].toUInt64(), let bytes = args[2].toArray() else { return JSValueMakeNumber(ctx, -1) }
            let r = bytes.withUnsafeBufferPointer { bp in
                mach_write(port, addr, bp.baseAddress!, Int32(bytes.count))
            }
            return JSValueMakeNumber(ctx, JSNumber(r))
        }
        setJS("harness_version") { _ in
            guard let v = harness_version() else { return JSValueMakeNull(ctx) }
            return JSValueMakeString(ctx, String(cString: v))
        }
    }

    // MARK: - JS helpers
    private func setJS(_ name: String, _ block: @escaping ([JSValue]) -> JSValueRef) {
        let fn = JSObjectMakeFunctionWithCallback(ctx, CFStringCreateWithCString(nil, name, kCFStringEncodingUTF8)) {
            (_, _, argc, argv, _) -> JSValueRef? in
            var values: [JSValue] = []
            for i in 0..<Int(argc) {
                values.append(JSObjectMakeFunctionWithCallback(ctx, nil) { _ in nil }!)
                // Actually we need to wrap JSValueRef into JSValue
                // JSValue is just a typealias for JSValueRef in Swift
            }
            return block(values)
        }
        JSObjectSetProperty(ctx, JSContextGetGlobalObject(ctx), CFStringCreateWithCString(nil, name, kCFStringEncodingUTF8), fn, kJSPropertyAttributeNone)
    }

    // MARK: - Run script
    func run(_ script: String) -> String {
        Logger.shared.log("RUN: \(script.prefix(200))")
        let result = JSEvaluateScript(ctx, script as CFString, nil, nil, 0, nil)
        if let result = result {
            let str = JSValueToStringCopy(ctx, result)
            let output = String(cString: JSStringGetUTF8CString(str, 4096))
            Logger.shared.log("OUT: \(output.prefix(500))")
            return output
        }
        let exc = JSContextGetException(ctx)
        if let exc = exc {
            let str = JSValueToStringCopy(ctx, exc)
            let output = "EXCEPTION: \(String(cString: JSStringGetUTF8CString(str, 4096)))"
            Logger.shared.log(output)
            return output
        }
        return "nil"
    }

    // MARK: - Server
    func startServer() {
        guard !serverRunning else { return }
        serverRunning = true
        serverTask = Task {
            // Simple HTTP server on port 8080
        }
    }
    func stopServer() {
        serverRunning = false
        serverTask?.cancel()
    }
}
