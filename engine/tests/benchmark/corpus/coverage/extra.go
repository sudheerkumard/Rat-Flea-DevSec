package main
func h(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get(r.FormValue("url"))
	os.Chmod("/data", 0o777)
	_ = resp
}
