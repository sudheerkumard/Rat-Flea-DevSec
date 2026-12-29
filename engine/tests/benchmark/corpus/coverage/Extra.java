public class Extra {
  void a(HttpServletRequest request, String id, Document doc) throws Exception {
    File f = new File(request.getParameter("p"));
    URL u = new URL(request.getParameter("url"));
    response.sendRedirect(request.getParameter("next"));
    Object nodes = xp.evaluate("//u[@id='" + id + "']", doc);
    var iv = new IvParameterSpec("1234567890123456".getBytes());
    conn.setHostnameVerifier((h, s) -> true);
    e.printStackTrace();
  }
}
