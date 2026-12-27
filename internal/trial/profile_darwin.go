package trial

import (
	_ "embed"
	"fmt"
	"log/slog"
	"strings"
	"text/template"
)

//go:embed profile.sb.tmpl
var profileText string

var profileTemplate = template.Must(template.New("profile").Parse(profileText))

type profileValues struct {
	Label    string
	Folder   string
	Port     string
	DenyRead []string
	DenyRun  []string
}

// profile returns the sandbox rules. macOS adds the label to each report about
// a denied action. The label separates this trial from other sandboxes.
func profile(
	label string,
	folder string,
	port string,
	request Request,
) (string, error) {
	var text strings.Builder

	address := ""
	if port != "" {
		address = quote("localhost:" + port)
	}

	err := profileTemplate.Execute(
		&text,
		profileValues{
			Label:    quote(label),
			Folder:   quote(folder),
			Port:     address,
			DenyRead: quoteAll(request.DenyRead),
			DenyRun:  quoteAll(request.DenyRun),
		},
	)
	if err != nil {
		slog.Error("write sandbox profile failed", "err", err)

		return "", fmt.Errorf("write sandbox profile: %w", err)
	}

	return text.String(), nil
}

// quoteAll also resolves symbolic links, because the sandbox compares resolved
// paths.
func quoteAll(paths []string) []string {
	quoted := make([]string, 0, len(paths))
	for _, path := range paths {
		quoted = append(quoted, quote(resolved(path)))
	}

	return quoted
}

func quote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}
