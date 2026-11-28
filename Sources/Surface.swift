import Foundation
import Darwin

/// IOSurface access through the global ID namespace.
///
/// Every IOSurface has a system-wide 32-bit ID and `IOSurfaceLookup` resolves one without any relationship
/// to the caller. Whether that is still allowed on this build is the question: the primitives here answer it
/// and, if it is allowed, let a script read another process's pixels.
final class Surface {

    typealias LookupFn = @convention(c) (UInt32) -> UnsafeMutableRawPointer?
    typealias GetIntFn = @convention(c) (UnsafeMutableRawPointer?) -> Int
    typealias GetSizeFn = @convention(c) (UnsafeMutableRawPointer?) -> Int
    typealias LockFn = @convention(c) (UnsafeMutableRawPointer?, UInt32, UInt32) -> Int32
    typealias UnlockFn = @convention(c) (UnsafeMutableRawPointer?, UInt32, UInt32) -> Int32
    typealias BaseFn = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    typealias CreateFn = @convention(c) (CFDictionary?) -> UnsafeMutableRawPointer?

    static let shared = Surface()

    private var handle: UnsafeMutableRawPointer?
    private var lookup: LookupFn?
    private var width: GetIntFn?
    private var height: GetIntFn?
    private var bytesPerRow: GetIntFn?
    private var allocSize: GetSizeFn?
    private var seed: GetIntFn?
    private var lock: LockFn?
    private var unlock: UnlockFn?
    private var base: BaseFn?
    private var create: CreateFn?

    private init() {
        let paths = [
            "/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface",
            "/System/Library/Frameworks/IOSurface.framework/IOSurface",
        ]
        for path in paths {
            if let handle = dlopen(path, RTLD_NOW) {
                self.handle = handle
                break
            }
        }
        guard let handle else { return }
        lookup = symbol(handle, "IOSurfaceLookup")
        width = symbol(handle, "IOSurfaceGetWidth")
        height = symbol(handle, "IOSurfaceGetHeight")
        bytesPerRow = symbol(handle, "IOSurfaceGetBytesPerRow")
        allocSize = symbol(handle, "IOSurfaceGetAllocSize")
        seed = symbol(handle, "IOSurfaceGetSeed")
        lock = symbol(handle, "IOSurfaceLock")
        unlock = symbol(handle, "IOSurfaceUnlock")
        base = symbol(handle, "IOSurfaceGetBaseAddress")
        create = symbol(handle, "IOSurfaceCreate")
    }

    private func symbol<T>(_ handle: UnsafeMutableRawPointer, _ name: String) -> T? {
        guard let pointer = dlsym(handle, name) else { return nil }
        return unsafeBitCast(pointer, to: T.self)
    }

    var available: Bool { lookup != nil && width != nil }

    private func resolve(_ id: UInt32) -> UnsafeMutableRawPointer? {
        lookup?(id)
    }

    /// "w=.. h=.. bpr=.. size=.. seed=.." or "no".
    func describe(_ id: UInt32) -> String {
        guard let surface = resolve(id) else { return "no" }
        let w = width?(surface) ?? -1
        let h = height?(surface) ?? -1
        let bpr = bytesPerRow?(surface) ?? -1
        let size = allocSize?(surface) ?? -1
        let s = seed?(surface) ?? -1
        return "w=\(w) h=\(h) bpr=\(bpr) size=\(size) seed=\(s)"
    }

    /// A hash of the surface bytes, or "locked" when the surface refuses a read lock.
    func hash(_ id: UInt32, limit: Int = 16 * 1024 * 1024) -> String {
        guard let surface = resolve(id) else { return "no" }
        guard let lock, let unlock, let base, let sizeFn = allocSize else { return "no api" }
        let size = min(sizeFn(surface), limit)
        guard size > 0 else { return "empty" }
        let locked = lock(surface, 0x1, 0)  // kIOSurfaceLockReadOnly
        guard locked == 0 else { return "locked(\(locked))" }
        defer { _ = unlock(surface, 0x1, 0) }
        guard let pointer = base(surface) else { return "no base" }
        let bytes = pointer.assumingMemoryBound(to: UInt8.self)
        var value: UInt64 = 0xcbf29ce484222325
        var nonZero = 0
        for index in stride(from: 0, to: size, by: 1) {
            let byte = bytes[index]
            if byte != 0 { nonZero += 1 }
            value = (value ^ UInt64(byte)) &* 0x100000001b3
        }
        return String(format: "hash=%016llx size=%d nonzero=%d", value, size, nonZero)
    }

    func hex(_ id: UInt32, offset: Int, length: Int) -> String {
        guard let surface = resolve(id) else { return "no" }
        guard let lock, let unlock, let base, let sizeFn = allocSize else { return "no api" }
        let size = sizeFn(surface)
        guard offset >= 0, length > 0, offset < size else { return "range" }
        let count = min(length, size - offset)
        let locked = lock(surface, 0x1, 0)
        guard locked == 0 else { return "locked(\(locked))" }
        defer { _ = unlock(surface, 0x1, 0) }
        guard let pointer = base(surface) else { return "no base" }
        let bytes = pointer.assumingMemoryBound(to: UInt8.self)
        var text = ""
        for index in 0..<count {
            text += String(format: "%02x", bytes[offset + index])
        }
        return text
    }

    /// Creates a surface of our own, so a scan can tell ours from everyone else's.
    func make(width w: Int, height h: Int) -> UInt32? {
        guard let create else { return nil }
        func key(_ text: String) -> CFString {
            CFStringCreateWithCString(nil, text, CFStringBuiltInEncodings.UTF8.rawValue)!
        }
        let properties: [CFString: Any] = [
            key("IOSurfaceWidth"): w,
            key("IOSurfaceHeight"): h,
            key("IOSurfaceBytesPerElement"): 4,
        ]
        guard let surface = create(properties as CFDictionary) else { return nil }
        typealias GetIdFn = @convention(c) (UnsafeMutableRawPointer?) -> UInt32
        guard let handle, let getID: GetIdFn = symbol(handle, "IOSurfaceGetID") else { return nil }
        return getID(surface)
    }
}
