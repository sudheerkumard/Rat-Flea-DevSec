function h(req, res, v, obj) {
  res.cookie("sid", v, { secure: false });
  res.cookie("sid2", v, { httpOnly: false });
  db.users.find({ $where: "this.n=='" + req.query.n + "'" });
  axios.get(req.query.url);
  obj["__proto__"]["admin"] = true;
}
