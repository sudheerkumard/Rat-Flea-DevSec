// Fixture for engine/ratflea_engine/rules/sast/scala.yaml (opengrep --test). Not compiled.
object Demo {
  def q(st: java.sql.Statement, id: String, request: Request[AnyContent]) = {
    // ruleid: ratflea.scala.sql-injection
    st.executeQuery("SELECT * FROM users WHERE id = " + id)
    // ruleid: ratflea.scala.sql-injection
    spark.sql(s"SELECT * FROM t WHERE id = $id")
    // ok: ratflea.scala.sql-injection
    st.executeQuery("SELECT count(*) FROM users")
    // ruleid: ratflea.scala.command-injection
    s"ls $id".!
    // ruleid: ratflea.scala.weak-crypto
    val md = MessageDigest.getInstance("SHA-1")
    // ok: ratflea.scala.weak-crypto
    val ok = MessageDigest.getInstance("SHA-256")
    // ruleid: ratflea.scala.open-redirect
    Redirect(request.getQueryString("next").get)
  }
}

class TrustAll extends X509TrustManager {
  // ruleid: ratflea.scala.tls-trust-all
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
}
