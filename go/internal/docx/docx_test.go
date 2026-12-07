package docx

import (
	"reflect"
	"strings"
	"testing"
)

// Même cas que test_props_cleanup (tests/test_report.py) : étiquette de sensibilité conservée, identifiant
// SharePoint retiré, textes des marquages relevés pour l'avertissement de `report`.
func TestLabelProps(t *testing.T) {
	c := `<Properties><property fmtid="x" pid="2" name="ContentTypeId"><vt:lpwstr>1</vt:lpwstr></property>` +
		`<property fmtid="x" pid="3" name="MSIP_Label_abc_Enabled"><vt:lpwstr>true</vt:lpwstr></property>` +
		`<property fmtid="x" pid="4" name="ClassificationContentMarkingFooterText"><vt:lpwstr>A</vt:lpwstr>` +
		`</property></Properties>`
	d := strings.Replace(c, "</Properties>", `<property fmtid="x" pid="5" name="_dlc_DocIdItemGuid"><vt:lpwstr>g`+
		`</vt:lpwstr></property></Properties>`, 1)
	if got := StripDocIDProps(d); got != c {
		t.Errorf("StripDocIDProps :\n obtenu  %q\n attendu %q", got, c)
	}
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{c, []string{"A"}},
		{strings.Replace(c, "FooterText", "FooterFontProps", 1), []string{""}},
		{strings.NewReplacer("MSIP_Label_abc_Enabled", "X", "FooterText", "Y").Replace(d), nil},
	} {
		if got := LabelTexts(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("LabelTexts(%q) = %q, attendu %q", tc.in, got, tc.want)
		}
	}
}
