package agent

import (
	"strings"
	"testing"
)

const openAPIOAS3Sample = `
openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /orders:
    get:
      operationId: listOrders
      parameters:
        - name: status
          in: query
          schema:
            type: string
      responses:
        "200":
          description: ok
    post:
      operationId: createOrder
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                userId:
                  type: string
                amount:
                  type: number
      responses:
        "201":
          description: created
  /orders/{id}:
    get:
      operationId: getOrder
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
            format: uuid
      responses:
        "200":
          description: ok
  /files:
    post:
      operationId: uploadFile
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
      responses:
        "201":
          description: created
  /users:
    post:
      operationId: createUser
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/User"
      responses:
        "201":
          description: created
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    User:
      type: object
      properties:
        id:
          type: string
        email:
          type: string
`

func findOpenAPIOperation(t *testing.T, surface *openAPISurface, method, path string) openAPIOperation {
	t.Helper()
	for _, op := range surface.Operations {
		if op.Method == method && op.Path == path {
			return op
		}
	}
	t.Fatalf("operation %s %s not found in %+v", method, path, surface.Operations)
	return openAPIOperation{}
}

func hasRisk(op openAPIOperation, risk string) bool {
	for _, r := range op.RiskCandidates {
		if r == risk {
			return true
		}
	}
	return false
}

func TestParseOpenAPISurfaceOAS3(t *testing.T) {
	surface, err := parseOpenAPISurface([]byte(openAPIOAS3Sample), "fixture.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if surface.Format != "openapi-3" || surface.Title != "Orders API" || surface.Version != "1.0.0" {
		t.Fatalf("meta = %+v", surface)
	}
	if len(surface.Servers) != 1 || surface.Servers[0] != "https://api.example.com/v1" {
		t.Fatalf("servers = %v", surface.Servers)
	}
	if surface.SecuritySchemes["bearerAuth"]["type"] != "http" || surface.SecuritySchemes["bearerAuth"]["scheme"] != "bearer" {
		t.Fatalf("security schemes = %+v", surface.SecuritySchemes)
	}
	if len(surface.Operations) != 5 {
		t.Fatalf("operations = %d, want 5", len(surface.Operations))
	}
	list := findOpenAPIOperation(t, surface, "GET", "/orders")
	if !list.AuthRequired {
		t.Fatalf("GET /orders should inherit global security: %+v", list)
	}
	if len(list.Parameters) != 1 || list.Parameters[0].Name != "status" || list.Parameters[0].In != "query" {
		t.Fatalf("parameters = %+v", list.Parameters)
	}
	create := findOpenAPIOperation(t, surface, "POST", "/orders")
	if create.RequestBody == nil || create.RequestBody.Properties["userId"] != "string" || create.RequestBody.Properties["amount"] != "number" {
		t.Fatalf("request body = %+v", create.RequestBody)
	}
	if !hasRisk(create, "idor_bola") || !hasRisk(create, "business_logic") || !hasRisk(create, "injection") {
		t.Fatalf("create risks = %v", create.RiskCandidates)
	}
	getOrder := findOpenAPIOperation(t, surface, "GET", "/orders/{id}")
	if !hasRisk(getOrder, "idor_bola") {
		t.Fatalf("getOrder risks = %v", getOrder.RiskCandidates)
	}
	upload := findOpenAPIOperation(t, surface, "POST", "/files")
	if upload.RequestBody == nil || upload.RequestBody.ContentTypes[0] != "multipart/form-data" || !hasRisk(upload, "file_upload") {
		t.Fatalf("upload = %+v", upload)
	}
	createUser := findOpenAPIOperation(t, surface, "POST", "/users")
	if createUser.RequestBody == nil || createUser.RequestBody.Properties["id"] != "string" || createUser.RequestBody.Properties["email"] != "string" {
		t.Fatalf("resolved ref body = %+v", createUser.RequestBody)
	}
}

func TestParseOpenAPISurfaceSwagger2(t *testing.T) {
	doc := `{"swagger":"2.0","info":{"title":"Legacy","version":"1"},"host":"legacy.example.com","basePath":"/api","schemes":["https"],"securityDefinitions":{"api_key":{"type":"apiKey","in":"header","name":"X-API-Key"}},"paths":{"/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"type":"integer"}]}},"/login":{"post":{"parameters":[{"name":"username","in":"formData","type":"string"},{"name":"password","in":"formData","type":"string"}]}}}}`
	surface, err := parseOpenAPISurface([]byte(doc), "fixture.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if surface.Format != "swagger-2" || len(surface.Servers) != 1 || surface.Servers[0] != "https://legacy.example.com/api" {
		t.Fatalf("format/servers = %s %v", surface.Format, surface.Servers)
	}
	if surface.SecuritySchemes["api_key"]["in"] != "header" || surface.SecuritySchemes["api_key"]["name"] != "X-API-Key" {
		t.Fatalf("security = %+v", surface.SecuritySchemes)
	}
	login := findOpenAPIOperation(t, surface, "POST", "/login")
	if login.RequestBody == nil || len(login.RequestBody.ContentTypes) != 1 || login.RequestBody.ContentTypes[0] != "application/x-www-form-urlencoded" {
		t.Fatalf("login body = %+v", login.RequestBody)
	}
	if login.RequestBody.Properties["username"] != "string" || !hasRisk(login, "injection") {
		t.Fatalf("login = %+v", login)
	}
}

func TestParseOpenAPISurfaceRejectsNonAPIDocument(t *testing.T) {
	_, err := parseOpenAPISurface([]byte("<html><body>hello</body></html>"), "page.html")
	if err == nil || !(strings.Contains(err.Error(), "paths") || strings.Contains(err.Error(), "not an object")) {
		t.Fatalf("err = %v, want a not-an-OpenAPI error", err)
	}
}

func TestOpenAPIIngestRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["openapi_ingest"] {
		t.Fatal("WorkerTools missing openapi_ingest")
	}
	seeded := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "openapi_ingest" {
			seeded = true
			break
		}
	}
	if !seeded {
		t.Fatal("BuiltinToolSeeds missing openapi_ingest")
	}
}
