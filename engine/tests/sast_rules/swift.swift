// Fixture for engine/ratflea_engine/rules/sast/swift.yaml (opengrep --test). Not compiled.
import Foundation
import CommonCrypto

func demo(data: Data, id: String, session: URLSession, challenge: URLAuthenticationChallenge, completionHandler: Handler) {
    // ruleid: ratflea.swift.weak-crypto
    let d = Insecure.MD5.hash(data: data)
    // ok: ratflea.swift.weak-crypto
    let s = SHA256.hash(data: data)
    // ruleid: ratflea.swift.tls-trust-all
    completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    // ruleid: ratflea.swift.keychain-always-accessible
    let q = [kSecAttrAccessible: kSecAttrAccessibleAlways]
    // ruleid: ratflea.swift.secret-in-userdefaults
    UserDefaults.standard.set(token, forKey: "authToken")
    // ok: ratflea.swift.secret-in-userdefaults
    UserDefaults.standard.set(true, forKey: "onboarded")
    // ruleid: ratflea.swift.sql-injection
    sqlite3_exec(db, "SELECT * FROM users WHERE id = \(id)", nil, nil, nil)
    // ruleid: ratflea.swift.cleartext-http
    let u = URL(string: "http://api.example.com/v1")
    // ok: ratflea.swift.cleartext-http
    let v = URL(string: "https://api.example.com/v1")
    // ruleid: ratflea.swift.uiwebview
    let w = UIWebView()
}
