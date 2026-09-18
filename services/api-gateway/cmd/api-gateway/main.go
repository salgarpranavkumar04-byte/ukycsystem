// Command api-gateway serves the uKYC API.
//
// It never includes stand-in providers: they compile only under the dev build
// tag, and the development binary is cmd/api-gateway-dev.
package main

import (
	"os"

	"ukyc/services/api-gateway/internal/gateway"
)

func main() {
	os.Exit(gateway.Main(nil))
}
