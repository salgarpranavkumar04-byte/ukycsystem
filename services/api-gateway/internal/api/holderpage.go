package api

import (
	"embed"
	"io/fs"
	"log/slog"
	"net/http"

	"ukyc/services/api-gateway/internal/httpapi"
)

//go:embed holderpage
var holderPageFS embed.FS

// HolderPageRoute is where the development holder page is served. It is a
// page, not an API operation, so it is in no contract; it still needs a rule
// in Routes, because a route without one is refused.
const HolderPageRoute = "GET /holder/"

// HolderPage serves the development holder page from the platform's own
// origin (§23.4): the consent text a holder reads is rendered by the platform,
// shown by the platform, and confirmed against the platform's cookie, so a
// relier cannot show one thing and record another. It carries the holder
// channel's headers (§24.6) and serves nothing outside dev — a deployment
// brings its own front end, and this one has no design, no translation and no
// accessibility review.
func HolderPage(env string, logger *slog.Logger) http.Handler {
	files, err := fs.Sub(holderPageFS, "holderpage")
	if err != nil {
		panic("api: the holder page is not embedded: " + err.Error())
	}
	page := http.StripPrefix("/holder/", http.FileServerFS(files))
	notFound := httpapi.NotFound(logger)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		holderHeaders(w)
		if env != "dev" {
			notFound.ServeHTTP(w, r)
			return
		}
		page.ServeHTTP(w, r)
	})
}
