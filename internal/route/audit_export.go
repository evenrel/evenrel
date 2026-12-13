package route

import "github.com/danielgtaylor/huma/v2"

type AuditExportOutput struct {
	ContentType        string `header:"Content-Type"`
	ContentDisposition string `header:"Content-Disposition"`
	CacheControl       string `header:"Cache-Control"`
	NextCursor         string `header:"X-Next-Cursor" doc:"Pass this value as cursor with the same filters to download the next page. Absent on the last page."`
	Body               []byte
}

func NewAuditExportOutput(format, nextCursor string, content []byte) *AuditExportOutput {
	out := &AuditExportOutput{
		ContentType: "application/x-ndjson; charset=utf-8", ContentDisposition: `attachment; filename="audit.jsonl"`,
		CacheControl: "no-store", NextCursor: nextCursor, Body: content,
	}
	if format == "csv" {
		out.ContentType, out.ContentDisposition = "text/csv; charset=utf-8", `attachment; filename="audit.csv"`
	}
	return out
}

// Huma writes raw byte bodies as supplied but infers JSON in the OpenAPI document.
func DescribeAuditExport(api huma.API, path string) {
	api.OpenAPI().Paths[path].Get.Responses["200"].Content = map[string]*huma.MediaType{
		"text/csv":             {Schema: &huma.Schema{Type: huma.TypeString}},
		"application/x-ndjson": {Schema: &huma.Schema{Type: huma.TypeString}},
	}
}
