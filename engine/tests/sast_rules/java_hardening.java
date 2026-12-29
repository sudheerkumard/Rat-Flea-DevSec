// Fixture for engine/ratflea_engine/rules/sast/java_hardening.yaml (opengrep --test). Not compiled.
class Sec {
  void config(HttpSecurity http) throws Exception {
    // ruleid: ratflea.java.spring-csrf-disabled
    http.csrf().disable();
    // ruleid: ratflea.java.spring-csrf-disabled
    http.csrf(AbstractHttpConfigurer::disable);
  }
  // ruleid: ratflea.java.cors-any-origin-with-credentials
  @CrossOrigin(origins = "*", allowCredentials = "true")
  void api() {}
  void token(String t) {
    // ruleid: ratflea.java.jwt-signature-not-verified
    Jwts.parser().parse(t);
    // ok: ratflea.java.jwt-signature-not-verified
    Jwts.parser().verifyWith(key).build().parseSignedClaims(t);
  }
  void unzip(ZipEntry e, File dir) {
    // ruleid: ratflea.java.zip-slip
    File f = new File(dir, e.getName());
  }
  void tls() throws Exception {
    // ruleid: ratflea.java.insecure-tls-version
    SSLContext c = SSLContext.getInstance("TLSv1");
    // ok: ratflea.java.insecure-tls-version
    SSLContext d = SSLContext.getInstance("TLSv1.3");
  }
  // ruleid: ratflea.java.spring-actuator-exposed
  String p = "management.endpoints.web.exposure.include=*";
}
