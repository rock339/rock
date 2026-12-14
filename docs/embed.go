// Package docs embeds the OpenAPI contract shipped inside the binary.
package docs

import _ "embed"

// OpenAPI is served at GET /api/openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
