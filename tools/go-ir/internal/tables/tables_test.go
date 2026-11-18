package tables

import "testing"

func TestReadRepoTables(t *testing.T) {
	tb, err := Read("../../../../languages/go/data/go_tables.json")
	if err != nil {
		t.Fatal(err)
	}
	gin, ok := tb.Frameworks["gin"]
	if !ok {
		t.Fatal("no gin framework")
	}
	if v := gin.Verbs["GET"]; len(v.Methods) != 1 || v.Methods[0] != "GET" || v.MethodArg != nil {
		t.Fatalf("gin GET verb = %+v", v)
	}
	if v := gin.Verbs["NoRoute"]; v.PathArg != nil {
		t.Fatalf("gin NoRoute path_arg = %v, want null", *v.PathArg)
	}
	if v := gin.Verbs["Handle"]; v.PathArg == nil || *v.PathArg != 1 || v.MethodArg == nil || *v.MethodArg != 0 {
		t.Fatalf("gin Handle verb = %+v", v)
	}
	if h := tb.Frameworks["net_http"].HandlerPosition; h != "last" {
		t.Fatalf("net_http handler_position = %q", h)
	}
	if !tb.Frameworks["net_http"].PatternEmbedsMethod {
		t.Fatal("net_http pattern_embeds_method not read")
	}
	if len(tb.MiddlewareCatalog) == 0 || len(tb.AuthNameVocabulary.Names) == 0 || len(tb.BenignMiddleware) == 0 {
		t.Fatal("catalog sections empty")
	}
	for name, fw := range tb.Frameworks {
		if len(fw.ImportPaths) == 0 {
			t.Errorf("%s has no import paths", name)
		}
	}
}
