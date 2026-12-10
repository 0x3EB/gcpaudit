// Package themes : regroupement des contrôles par cause racine pour le rapport Word (portage de
// gcpaudit/themes.py ; données générées dans themes_gen.go).
//
// Un thème touché (au moins un contrôle non conforme) devient une vulnérabilité (VLN) du rapport. Son texte ne
// doit rien affirmer qui n'ait été relevé : Title est vrai pour tout sous-ensemble de contrôles en écart, Strong
// donne un titre plus précis dès que l'un des contrôles listés est en écart, et l'observation liste exactement les
// écarts relevés (libellés de Gaps).
package themes

// Gap : contrôle et libellé de l'écart, dans l'ordre d'affichage.
type Gap struct{ ID, Label string }

// Strong : titre retenu dès que l'un des contrôles IDs est en écart.
type Strong struct {
	IDs   []string
	Title string
}

type Theme struct {
	ID, Title, Where, Risk, Rec, RecText string
	Effort                               []int // complexité, charge, coût (1 à 3)
	Gaps                                 []Gap
	Strong                               []Strong
	Data, Exposure                       bool
	Amplify                              []string // « exposure », « chain »
}

// Normal : fonctionnement attendu d'un thème : texte de base, puis une phrase par groupe de contrôles (Strong.Title),
// ajoutée quand l'un d'eux est en écart.
// ProseText : point de contrôle rédigé en phrases (écart, situation attendue, mesure ; themes.PROSE).
type ProseText struct{ Gap, Expected, Action string }

type Normal struct {
	Base string
	By   []Strong
}

// Strength : point fort cité si chacun des contrôles est conforme (ou sans objet) et évalué partout.
type Strength struct {
	IDs    []string
	Phrase string
}

var (
	ByID = map[string]*Theme{}
	Of   = map[string]string{} // contrôle -> thème
	GAP  = map[string]string{} // contrôle -> libellé de l'écart
)

func init() {
	for _, t := range Themes {
		ByID[t.ID] = t
		for _, g := range t.Gaps {
			Of[g.ID] = t.ID
			GAP[g.ID] = g.Label
		}
	}
}

// Checks : contrôles du thème (ordre d'affichage).
func (t *Theme) Checks() []string {
	out := make([]string, len(t.Gaps))
	for i, g := range t.Gaps {
		out[i] = g.ID
	}
	return out
}

// HasCheck : le contrôle appartient-il au thème ?
func (t *Theme) HasCheck(id string) bool { return Of[id] == t.ID }

// Amplifies : le facteur de contexte (exposure, chain) aggrave-t-il ce thème ?
func (t *Theme) Amplifies(f string) bool {
	for _, a := range t.Amplify {
		if a == f {
			return true
		}
	}
	return false
}

func toSet(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// TitleFor : titre adapté aux contrôles en écart.
func (t *Theme) TitleFor(failed []string) string {
	f := toSet(failed)
	for _, s := range t.Strong {
		for _, id := range s.IDs {
			if f[id] {
				return s.Title
			}
		}
	}
	return t.Title
}

// GapLabels : libellés des écarts relevés, dans l'ordre du thème.
func (t *Theme) GapLabels(failed []string) []string {
	f := toSet(failed)
	var out []string
	for _, g := range t.Gaps {
		if f[g.ID] {
			out = append(out, g.Label)
		}
	}
	return out
}

// Lead : « Les écarts suivants ont été relevés <where> » (au singulier pour un seul écart).
func (t *Theme) Lead(n int) string {
	base := "Les écarts suivants ont été relevés"
	if n == 1 {
		base = "L'écart suivant a été relevé"
	}
	if t.Where != "" {
		return base + " " + t.Where
	}
	return base
}
