// Fixture for engine/myelin_engine/rules/sast/go_mcp.yaml (opengrep --test). Not compiled.
package main

func registerMCP(r *gin.RouterGroup) {
	r.GET("/mcp", middleware.IPWhiteList(), middleware.AuthRequired(), mcpSSE)
	// ruleid: nervve.go.mcp-route-missing-middleware
	r.POST("/mcp_message", mcpMessage)
	// ok: nervve.go.mcp-route-missing-middleware
	r.POST("/mcp/tools", middleware.AuthRequired(), mcpTools)
	// ok: nervve.go.mcp-route-missing-middleware
	r.GET("/healthz", health)
}

func registerProtectedGroup(r *gin.Engine) {
	g := r.Group("/api", middleware.AuthRequired())
	// ok: nervve.go.mcp-route-missing-middleware
	g.GET("/mcp", mcpSSE)
	// ok: nervve.go.mcp-route-missing-middleware
	g.POST("/mcp_message", mcpMessage)
}

func registerMux(mux *http.ServeMux) {
	// ok: nervve.go.mcp-route-missing-middleware
	mux.HandleFunc("/mcp", handleMCP)
	// ok: nervve.go.mcp-route-missing-middleware
	mux.HandleFunc("/mcp/messages", handleMessages)
}
