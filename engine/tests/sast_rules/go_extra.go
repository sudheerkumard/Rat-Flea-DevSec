package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
)

func upload(c *gin.Context, f *multipart.FileHeader, dir string) {
	// ruleid: ratflea.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, f.Filename)
	// ruleid: ratflea.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, filepath.Join(dir, f.Filename))
	// ok: ratflea.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, filepath.Join(dir, newID()))
}

func modes(p string, d []byte) {
	// ruleid: ratflea.go.world-writable-file-mode
	os.Chmod(p, 0777)
	// ruleid: ratflea.go.world-writable-file-mode
	os.WriteFile(p, d, 0666)
	// ok: ratflea.go.world-writable-file-mode
	os.WriteFile(p, d, 0600)
}

func clients(u string) {
	// ruleid: ratflea.go.http-client-without-timeout
	http.Get(u)
	// ruleid: ratflea.go.http-client-without-timeout
	c := &http.Client{}
	// ok: ratflea.go.http-client-without-timeout
	d := &http.Client{Timeout: 10 * time.Second}
	_, _ = c, d
}

func logs(user, password string) {
	// ruleid: ratflea.go.secret-written-to-log
	log.Printf("login %s", password)
	// ok: ratflea.go.secret-written-to-log
	log.Printf("login %s", user)
}

func find(db *gorm.DB, c *gin.Context) {
	var inv Invoice
	// ruleid: ratflea.go.object-reference-from-request
	db.First(&inv, c.Param("id"))
	// ok: ratflea.go.object-reference-from-request
	db.Where("owner = ?", userID).First(&inv, 5)
}
