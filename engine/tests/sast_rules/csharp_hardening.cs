// Fixture for engine/ratflea_engine/rules/sast/csharp_hardening.yaml (opengrep --test). Not compiled.
class Startup {
  void Configure(IServiceCollection s) {
    var p = new TokenValidationParameters {
      // ruleid: ratflea.csharp.jwt-validation-disabled
      ValidateLifetime = false,
      // ruleid: ratflea.csharp.jwt-issuer-audience-not-validated
      ValidateIssuer = false
    };
    // ruleid: ratflea.csharp.cors-any-origin-with-credentials
    policy.SetIsOriginAllowed(o => true).AllowCredentials();
    var c = new CookieOptions {
      // ruleid: ratflea.csharp.insecure-cookie
      Secure = false
    };
    var x = new XmlReaderSettings {
      // ruleid: ratflea.csharp.xxe
      DtdProcessing = DtdProcessing.Parse
    };
    // ruleid: ratflea.csharp.insecure-tls-version
    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;
  }
  // ruleid: ratflea.csharp.antiforgery-disabled
  [IgnoreAntiforgeryToken]
  public IActionResult Post() { return Ok(); }
  string MakeResetToken() {
    // ruleid: ratflea.csharp.weak-random-token
    var r = new Random();
    return r.Next().ToString();
  }
}
