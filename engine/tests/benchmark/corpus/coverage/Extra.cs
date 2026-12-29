public class Extra {
  void A() {
    var h = MD5.Create();
    var req = WebRequest.Create(Request["url"]);
    Response.Redirect(Request["next"]);
  }
}
