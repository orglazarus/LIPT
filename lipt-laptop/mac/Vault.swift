// SPDX-License-Identifier: MPL-2.0
import Foundation
import Security

@main struct Vault {
    static func main() {
        let args=Array(CommandLine.arguments.dropFirst())
        guard args.count==2 else {exit(2)}
        let device=args[1].range(of:"^device-[a-z][a-z0-9-]{0,30}$",options:.regularExpression) != nil
        guard device || ["client","gateway"].contains(args[1]) else {exit(2)}
        let q:[String:Any]=[kSecClass as String:kSecClassGenericPassword,
            kSecAttrService as String:device ? "LIPT.device.v1" : "LIPT.personal.v1",kSecAttrAccount as String:args[1]]
        var status:OSStatus
        if args[0]=="create" {
            let data=FileHandle.standardInput.readDataToEndOfFile()
            guard data.count>0 && data.count<=262144 else { exit(2) }
            var item=q;item[kSecValueData as String]=data
            item[kSecAttrAccessible as String]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status=SecItemAdd(item as CFDictionary,nil)
        } else if args[0]=="read" || args[0]=="exists" {
            var query=q;query[kSecReturnData as String]=(args[0]=="read")
            var result:CFTypeRef?
            status=SecItemCopyMatching(query as CFDictionary,&result)
            if status==errSecSuccess,args[0]=="read",let bytes=result as? Data {
                guard isatty(STDOUT_FILENO)==0 else {exit(2)}
                FileHandle.standardOutput.write(bytes)
            }
        } else {exit(2)}
        if status==errSecItemNotFound { exit(44) }
        if status != errSecSuccess {
            FileHandle.standardError.write(Data("Keychain OSStatus \(status)\n".utf8)); exit(1)
        }
    }
}
