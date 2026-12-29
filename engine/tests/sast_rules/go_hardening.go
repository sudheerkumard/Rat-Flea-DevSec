// Fixture for engine/ratflea_engine/rules/sast/go_hardening.yaml (opengrep --test). Not compiled.
package main

func demo(tok string, f *zip.File, dest string) {
	// ruleid: ratflea.go.jwt-unverified
	t, _, _ := jwt.NewParser().ParseUnverified(tok, claims)
	// ruleid: ratflea.go.insecure-tls-version
	c := &tls.Config{MinVersion: tls.VersionTLS10}
	// ok: ratflea.go.insecure-tls-version
	d := &tls.Config{MinVersion: tls.VersionTLS12}
	// ruleid: ratflea.go.zip-slip
	p := filepath.Join(dest, f.Name)
	// ruleid: ratflea.go.insecure-cookie
	ck := http.Cookie{Name: "s", Value: v, Secure: false}
	// ruleid: ratflea.go.server-without-timeouts
	http.ListenAndServe(":8080", nil)
}
