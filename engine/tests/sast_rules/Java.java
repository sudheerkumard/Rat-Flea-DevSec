// Fixture for engine/ratflea_engine/rules/sast/java.yaml (opengrep --test). Not compiled.
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

public class Fixture extends HttpServlet {

  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String id = request.getParameter("id");
    Connection conn = DriverManager.getConnection("jdbc:h2:mem:");
    Statement st = conn.createStatement();
    // ruleid: ratflea.java.sql-injection
    st.executeQuery("SELECT * FROM users WHERE id = " + id);
    // ok: ratflea.java.sql-injection
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
    // ok: ratflea.java.sql-injection
    st.executeQuery("SELECT * FROM users WHERE id = " + Integer.parseInt(id));

    String host = request.getParameter("host");
    // ruleid: ratflea.java.command-injection
    Runtime.getRuntime().exec("ping -c 1 " + host);

    String name = request.getParameter("name");
    // ruleid: ratflea.java.path-traversal
    FileInputStream in = new FileInputStream("/srv/files/" + name);

    String next = request.getParameter("next");
    // ruleid: ratflea.java.open-redirect
    response.sendRedirect(next);

    // ruleid: ratflea.java.xss
    response.getWriter().println("<h1>Hello " + name + "</h1>");

    // ruleid: ratflea.java.trust-boundary-violation
    request.getSession().setAttribute("role", request.getParameter("role"));
    // ok: ratflea.java.trust-boundary-violation
    request.getSession().setAttribute("count", Integer.parseInt(request.getParameter("n")));

    Cookie c = new Cookie("sid", "abc");
    // ruleid: ratflea.java.cookie-without-secure
    c.setSecure(false);
    Cookie safe = new Cookie("sid2", "abc");
    safe.setSecure(true);
    // ok: ratflea.java.cookie-without-secure
    response.addCookie(safe);

    String token = Double.toString(Math.random());
    // ruleid: ratflea.java.weak-random-security-value
    Cookie remember = new Cookie("rememberMe", token);
    String good = new java.math.BigInteger(130, new java.security.SecureRandom()).toString(32);
    // ok: ratflea.java.weak-random-security-value
    Cookie fine = new Cookie("rememberMe", good);

    javax.naming.directory.DirContext ctx = null;
    String uid = request.getHeader("uid");
    // ruleid: ratflea.java.ldap-injection
    ctx.search("ou=users", "(uid=" + uid + ")", null);

    javax.xml.xpath.XPath xp = null;
    // ruleid: ratflea.java.xpath-injection
    xp.evaluate("/users/user[@id='" + uid + "']", new org.xml.sax.InputSource());

    // ok: ratflea.java.xss
    response.getWriter().println(org.owasp.encoder.Encode.forHtml(name));

    String url = request.getParameter("url");
    // ruleid: ratflea.java.ssrf
    java.net.URL u = new java.net.URL(url);
  }
}

@RestController
class Api {
  @GetMapping("/users")
  public Object users(@RequestParam("q") String q, Connection conn) throws Exception {
    Statement st = conn.createStatement();
    // ruleid: ratflea.java.sql-injection
    return st.executeQuery("SELECT * FROM users WHERE name = '" + q + "'");
  }

  void crypto() throws Exception {
    // ruleid: ratflea.java.weak-crypto
    Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
    // ruleid: ratflea.java.weak-hash
    MessageDigest md = MessageDigest.getInstance("MD5");
    // ok: ratflea.java.weak-hash
    MessageDigest ok = MessageDigest.getInstance("SHA-256");
    // ruleid: ratflea.java.weak-crypto-default-mode
    Cipher d = Cipher.getInstance("AES");
    // ok: ratflea.java.weak-crypto
    Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
  }

  Object load(InputStream body) throws Exception {
    ObjectInputStream ois = new ObjectInputStream(body);
    // ruleid: ratflea.java.unsafe-deserialisation
    return ois.readObject();
  }
}
