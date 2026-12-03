// SPDX-License-Identifier: MPL-2.0
import Foundation
import Darwin

/// Drain each child pipe independently. A quiet stderr must never delay stdout events.
func processLines(_ handle: FileHandle) -> AsyncThrowingStream<String, Error> {
    AsyncThrowingStream { stream in
        DispatchQueue.global(qos: .utility).async {
            var pending = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while true {
                let count = buffer.withUnsafeMutableBytes { raw in
                    Darwin.read(handle.fileDescriptor, raw.baseAddress!, raw.count)
                }
                if count < 0 {
                    if errno == EINTR { continue }
                    stream.finish(throwing: NSError(domain: NSPOSIXErrorDomain, code: Int(errno)))
                    return
                }
                if count == 0 {
                    if !pending.isEmpty { stream.yield(String(decoding: pending, as: UTF8.self)) }
                    stream.finish()
                    return
                }
                pending.append(contentsOf: buffer.prefix(count))
                while let newline = pending.firstIndex(of: 10) {
                    let line = pending[..<newline]
                    if !line.isEmpty { stream.yield(String(decoding: line, as: UTF8.self)) }
                    pending.removeSubrange(...newline)
                }
                if pending.count > 65536 {
                    stream.finish(throwing: NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE)))
                    return
                }
            }
        }
    }
}
