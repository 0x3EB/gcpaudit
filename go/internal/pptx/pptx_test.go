package pptx

import (
	"strings"
	"testing"
)

// Modèle neutre intégré : dispositions reconnues par leur type ; rôles sans disposition : nil.
func TestBuiltinRoles(t *testing.T) {
	tpl, err := NewTemplate("")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cover": "Title Slide", "divider": "Section Header", "content": "Title Only",
		"agenda": "", "context": "", "contacts": "", "end": ""}
	for role, name := range want {
		l, err := tpl.Role(role, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if l != nil {
			got = l.Name
		}
		if got != name {
			t.Errorf("rôle %s : %q, attendu %q", role, got, name)
		}
	}
	if _, err := tpl.Role("content", map[string]string{"content": "Absente"}, nil); err == nil ||
		!strings.Contains(err.Error(), "Title Only") {
		t.Errorf("disposition imposée absente : %v", err)
	}
	if tpl.CX != SlideW || tpl.CY != SlideH {
		t.Errorf("taille %dx%d", tpl.CX, tpl.CY)
	}
}

func TestText(t *testing.T) {
	if got := Clr("bg2:20:80"); got != `<a:schemeClr val="bg2"><a:lumMod val="20000"/><a:lumOff val="80000"/></a:schemeClr>` {
		t.Error(got)
	}
	if got := Clr("C0C0C0"); got != `<a:srgbClr val="C0C0C0"/>` {
		t.Error(got)
	}
	if got := Rich("a **b** c", RunOpt{BoldColor: "bg2"}); strings.Count(got, `b="1"`) != 1 ||
		!strings.Contains(got, `<a:schemeClr val="bg2"/>`) {
		t.Error(got)
	}
	if got := Para("", ParaOpt{Bullet: "bg2"}); !strings.Contains(got, `<a:buChar char="•"/>`) ||
		!strings.Contains(got, `marL="228600" indent="-228600"`) {
		t.Error(got)
	}
	if got := Lines("un deux trois", 6*1200*Char, 1200); got != 3 { // comme gcpaudit.pptx.lines
		t.Errorf("Lines : %d", got)
	}
}
