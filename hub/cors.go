package hub

import (
	"net/http"
	"strings"
)

const defaultAllowedHeaders = "Authorization, Content-Type, X-Requested-With, " +
	"OCPI-From-Country-Code, OCPI-From-Party-Id, " +
	"OCPI-To-Country-Code, OCPI-To-Party-Id"

// corsMiddleware allows cross-origin browser access to every route. It is
// registered before authentication so preflight OPTIONS requests are answered
// without a token, and every response (including errors) carries the headers.
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", allowedHeaders(r))
		w.Header().Set("Access-Control-Expose-Headers", "Location, OCPI-From-Country-Code, OCPI-From-Party-Id, OCPI-To-Country-Code, OCPI-To-Party-Id")
		w.Header().Set("Access-Control-Max-Age", "86400")

		// Browsers send preflight requests without credentials; answer them
		// here instead of letting token auth reject them.
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func allowedHeaders(r *http.Request) string {
	requested := r.Header.Get("Access-Control-Request-Headers")
	if requested == "" {
		return defaultAllowedHeaders
	}
	// The wildcard does not cover Authorization, so make sure it is always
	// present even when the browser asks for a different set of headers.
	if strings.Contains(strings.ToLower(requested), "authorization") {
		return requested
	}
	return requested + ", Authorization"
}
