# Édition Go de gcpaudit : guide du portage

L'édition Go est un exécutable unique, écrit avec la **bibliothèque standard uniquement** (aucune dépendance,
pas de `go get`), qui produit **exactement** les mêmes résultats que l'édition Python de référence
(`../gcpaudit/`) : mêmes verdicts, mêmes textes au caractère près, mêmes fichiers de sortie octet pour octet.

- Module `gcpaudit`, racine `go/` ; Go ≥ 1.23 (`go.mod` déclare `go 1.23` : les valeurs GODEBUG par défaut
  sont celles de Go 1.23, par exemple pas d'échange de clés post-quantique ML-KEM en TLS).
- Toute évolution d'un contrôle se fait **d'abord en Python** ; on régénère ensuite les tables et les données de
  parité, puis on porte le changement (voir [Régénération](#régénération)).

## Architecture

| Paquet | Rôle |
|---|---|
| `internal/j` | JSON à ordre de clés conservé (`*j.OMap`), `j.V` (accès « à la Python »), `j.Set`, `j.Py` / `j.Repr` (`str` / `repr` Python), découpage en caractères, `PyInt` / `AtoiStrict` (`int()` Python), `PyLower` / `PyUpper` (`str.lower()` / `str.upper()` de CPython), `PyJoin` / `PyType` |
| `internal/model` | `Ctx` (portage du `Ctx` Python), verdicts, registre des contrôles, moteur `Run`, `ParseTS` / `AgeDays`, `ProofFor` ; métadonnées générées (`meta_gen.go`) ; `sareach.go` : accès aux comptes de service et privilège effectif (portage de `sareach.py`, dans `model` car `Ctx.SAPrivilege` en dépend) ; `profiles.go` : fonction des comptes de service, droits attendus et accès prévus (portage de `profiles.py`, dans `model` car `Ctx.Profiles` et les contrôles IAM / PE / CB en dépendent) |
| `internal/checks/*` | contrôles, un paquet par module Python (`iam`, `compute`, `data`, `platform`, `extra`, `morea` / `moreb` pour `more.py`) ; `common` : aides partagées ; `all` : enregistrement + parité globale |
| `internal/fweff` | pare-feu effectif d'une interface depuis Internet (politiques hiérarchiques, règles VPC, politiques réseau ; IPv4 / IPv6) |
| `internal/secrets` | détection hors ligne de secrets (motifs Python réécrits pour RE2, frontières de mot Unicode, `re.I` de Python) |
| `internal/privesc`, `internal/lateral` | techniques d'élévation de privilèges, mouvements latéraux entre projets |
| `internal/cvss` | CVSS 3.1 et 4.0 (`Score31`, `Score40`, `Assess`) ; tables FIRST, libellés et vecteurs par contrôle générés (`cvss_gen.go`) |
| `internal/lifecycle` | calendriers de fin de support (`lifecycle_gen.go`) |
| `internal/kev` | catalogue KEV de la CISA embarqué, CVE exploitées activement (`kev_gen.go`, CE-020 / AR-004) |
| `internal/collect`, `internal/preflight` | collecte en lecture seule, préflight (une requête par capacité) |
| `internal/httpc`, `internal/netx`, `internal/auth` | client REST (relances, pagination, classement des erreurs), transport (proxy PAC / WPAD sous Windows, TLS, délais), modes d'authentification |
| `internal/report` | `report.html`, `findings.json`, `index.html`, `consolidated.json` (sérialisation JSON identique à Python) |
| `internal/themes`, `internal/vln` | rapport Word : thèmes (causes racines, libellés d'écart, points forts ; données générées dans `themes_gen.go`) et sélection contextuelle des vulnérabilités |
| `internal/i18n` | langue du rapport Word (`--lang`) : traducteur indexé par le texte français (rapport, thèmes, contrôles, constats par modèles, colonnes et valeurs) ; catalogue anglais généré dans `en_gen.go` |
| `internal/docx`, `internal/wordreport` | rapport Word : OOXML traité comme du texte (modèle, page de garde, champs, notes ; modèle neutre généré dans `builtin_gen.go`) et contenu du rapport (`report`), export des vulnérabilités (`--csv`, `--xlsx`) et classeurs annexes des tableaux de preuves tronqués et des listes détaillées (`export.go`) ; parties du `.docx` et des classeurs identiques à Python, vérifiées par empreinte (`testdata/cases.json`) |
| `internal/cli`, `internal/console` | ligne de commande compatible argparse, mode guidé, console Windows, Ctrl+C |
| `internal/demo` | collectes de démonstration embarquées (générées depuis `gcpaudit/demo.py`) |
| `internal/parity` | banc de comparaison avec le moteur Python (`testdata/parity*.json`) |

## Porter un contrôle

- `init()` enregistre chaque contrôle : `m.Register("NET-001", netDefault)`, signature
  `func(c *m.Ctx) *m.Verdict` (`nil` = pas de résultat, comme `return None`). Les métadonnées (titre, sévérité,
  références, justification, remédiation, commande de preuve) sont générées : on ne porte que le corps.
- **Fidélité stricte** : mêmes chaînes au caractère près (accents, espaces insécables, guillemets « », points de
  suspension…), même ordre et mêmes noms de colonnes dans les preuves, mêmes notes, même tri, mêmes branches — y
  compris celles qu'aucun cas de test n'exerce (porter en lisant le code, pas seulement pour faire passer les tests).
- Un résultat peut porter une liste détaillée hors du tableau de preuves (`PASS` / `FAIL` / `INFO(..., details=...)`
  Python ; clé `details` du résultat, absente si vide) : `m.Fail(...).WithDetails(rows)`. Les générateurs de cas de
  parité la comparent comme les preuves (`outcome()` : `details` seulement si présente).
- Sur une donnée malformée, le code Go échoue là où Python lève une exception (`panic` avec le même message) : le
  moteur en fait le même « non évalué ».
- Dans le moteur, ne jamais utiliser `strings.ToLower` / `strings.ToUpper` / `strconv.Atoi` à la place d'un
  `.lower()` / `.upper()` / `int()` Python : `j.PyLower`, `j.PyUpper`, `j.PyInt` / `j.AtoiStrict`.

### Correspondances Python → Go

| Python | Go |
|---|---|
| `d.get("k")` | `d.G("k")` (V nil si absent) |
| `d.get("k", défaut)` | `d.GD("k", défaut)` (défaut seulement si la clé est absente) |
| `d["k"]` | `d.Req("k")` (panique KeyError comme Python) |
| `(d.get("a") or {}).get("b")` | `d.P("a", "b")` ou `d.G("a").G("b")` (tolérant) |
| `x or y` | `x.Or(y)` |
| `if x:` / `not x` | `x.Truthy()` / `!x.Truthy()` |
| `x is True` / `x is None` | `x.IsTrue()` / `x.Nil()` |
| `for i in x or []:` | `for _, i := range x.L()` |
| `"k" in d` | `d.Has("k")` ; `v in liste` → `liste.In(v)` ou `j.Contains(strs, v)` |
| chaîne : `x.get("name", "")` | `.Str()` (chaîne ; "" si None) |
| `str(x)`, `f"{x}"` (valeur quelconque) | `.Py()` / `j.Py(x)` (None → "None", True → "True", listes → repr) |
| `len(chaîne)`, `s[:n]`, `s[a:b]` | `j.RuneLen`, `j.Head(s, n)`, `j.Cut(s, a, b)` (en caractères, pas en octets) |
| `int(x)` | `.Int()` sur un nombre JSON ; `j.PyInt` / `j.AtoiStrict` sur une chaîne |
| `s.lower()`, `s.upper()`, `sep.join(l)` | `j.PyLower`, `j.PyUpper`, `j.PyJoin` |
| `set`, `sorted(set)`, `a & b`, `a - b`, `a \| b` | `j.Set`, `.Sorted()`, `.Inter`, `.Minus`, `.Union` |
| `sorted(l, key=...)` | `sort.SliceStable` (le tri Python est stable) |
| `raise Missing(k, st, err)` | `m.Raise(k, st, err)` ; `raise c.missing_from(keys)` → `panic(c.MissingFrom(keys))` |
| `c.get(k)` | `c.Get(k)` (panique Missing) ; `c.opt(k)` → `c.Opt(k)` / `c.OptOK(k)` |
| `c.orgpol(x)` (True/False/None) | `v, ok := c.Orgpol(x)` (ok=false ↔ None) |
| `c.age_days(ts)` (None possible) | `d, ok := c.AgeDays(ts)` |
| `PASS(obs, ev, notes)` | `m.Pass(obs, ev, notes)` (nil pour une liste vide) |
| ligne `{"a": 1, "b": x}` | `m.R("a", 1, "b", x)` (valeurs : string, int, bool, nil, []string, []any, j.V, *j.OMap) |
| `collections.Counter`, `dict` ordonné | `*j.OMap` ou map + slice d'ordre ; `most_common()` = tri stable par compte décroissant |
| f-string d'un flottant `{x:.1f}` | `fmt.Sprintf("%.1f", x)` ; `{x}` flottant → `j.PyFloat(x)` |

Les nombres JSON sont des `json.Number` : comparer avec `.Float()` / `.Int()`, afficher avec `.Py()` (« 1000 »
reste « 1000 », « 1.5 » reste « 1.5 »). Une valeur JSON mise telle quelle dans une ligne de preuve : passer le `j.V`
ou `.X` (pas une conversion avec perte).

## Fichiers générés

Produits depuis le Python par `tools/gen_from_python.py` (ne pas modifier à la main) :

| Fichier | Source Python |
|---|---|
| `internal/model/meta_gen.go`, `internal/proofs/`, `internal/prowler/`, `internal/privesc/` (tables) | `@check(...)`, `proofs.py`, `prowler_map.py`, `privesc.py` |
| `internal/cvss/cvss_gen.go` | `cvss.py` (tables FIRST), `cvss_map.py` (vecteurs et ajustements) |
| `internal/lifecycle/lifecycle_gen.go` | `lifecycle.py` |
| `internal/kev/kev_gen.go` | `kev.py` (mis à jour par `packaging/update_kev.py`) |
| `internal/j/pycase_gen.go` | casse de CPython (déduite de son comportement), avec empreinte de contrôle |
| `internal/themes/themes_gen.go`, `internal/docx/builtin_gen.go` | `themes.py`, `docx.py` (`builtin_parts`) |
| `internal/i18n/en_gen.go` | `i18n_en.py` |
| `internal/plain/plain_gen.go` | `plain.py` (lecture client des tableaux de constats) |
| `internal/demo/raw_*.json`, `testdata/*.json` | `demo.py`, collectes de référence et cas de parité |

## Régénération

Après toute modification du Python (Python ≥ 3.10 avec `requests` et `google-auth`), depuis la racine du dépôt :

```bash
export PYTHONDONTWRITEBYTECODE=1
python3 go/tools/gen_from_python.py && python3 go/tools/gen_extra_fixtures.py
for g in go/internal/*/testdata/gen_*.py go/internal/checks/*/testdata/gen_*.py; do python3 "$g"; done
python3 go/tools/neutralize_tokens.py   # faux jetons des fournisseurs encodés (dépôt public, cf. neutral_test.go)
cd go && go test ./...
```

Les corpus de test contiennent des faux secrets au format réel des fournisseurs (clés d'API Google, Stripe, GitLab,
Slack, GitHub, AWS) : `neutralize_tokens.py` encode leur premier caractère (échappement JSON, ou marqueur
`@TOKEN:x@` dans les rapports attendus comparés octet pour octet), et `neutral_test.go` échoue si un jeton est
resté en clair.

Le calcul CVSS est vérifié par empreinte : `internal/cvss/cvss_test.go` compare le SHA-256 des scores de **tous** les
vecteurs de base (2 592 en 3.1, 104 976 en 4.0) à celui du Python. Recalcul de l'empreinte après une évolution de
`gcpaudit/cvss.py` :

```bash
python3 -c "import sys,hashlib,itertools; sys.path.insert(0,'.'); from gcpaudit import cvss; h=hashlib.sha256()
for v,o,f in (('3.1',cvss.ORDER31,cvss.score31),('4.0',cvss.ORDER40,cvss.score40)):
    vals=cvss.VALUES31 if v=='3.1' else cvss.VALUES40
    for c in itertools.product(*[vals[k] for k in o]):
        m=dict(zip(o,c)); h.update(f'{cvss.fmt(m,v)}={f(m)!r}\n'.encode())
print(h.hexdigest())"
```

Les scores environnementaux (3.1, 3.0 et 4.0 CVSS-BE) sont vérifiés de la même façon par `TestEnvironmentalMatchesPython`
(échantillons `env31Sample` / `env40Sample`, à reproduire à l'identique côté Python) :

```bash
python3 -c "import sys,hashlib,itertools; sys.path.insert(0,'.'); from gcpaudit import cvss
E31=('CR:X','CR:L/IR:L/AR:L','CR:M/IR:M/AR:M','CR:H/IR:H/AR:H','CR:H/IR:L','MAV:A','MAV:L','MPR:H','MPR:N','MAC:H','MS:C',
     'MS:U','MC:L/MI:N','MA:H/CR:L')
E40=('','CR:L/IR:L/AR:L','CR:M/IR:H/AR:L','MAV:A','MPR:H/CR:L','MVC:L/MSI:S/E:P','MAT:N/MSA:S/E:U','MSC:H/MVI:N/AR:M')
h=hashlib.sha256()
for c in itertools.product(*[cvss.VALUES31[k] for k in cvss.ORDER31]):
    b=cvss.fmt(dict(zip(cvss.ORDER31,c)),'3.1')
    for e in E31:
        m=cvss.parse(b+'/'+e); h.update(f'{b}/{e}={cvss.score31_env(m)!r}/{cvss.score30_env(m)!r}\n'.encode())
for i,c in enumerate(itertools.product(*[cvss.VALUES40[k] for k in cvss.ORDER40])):
    if i%5: continue
    b=cvss.fmt(dict(zip(cvss.ORDER40,c)),'4.0')
    for e in E40:
        v=b+('/'+e if e else ''); h.update(f'{v}={cvss.score40(cvss.parse(v))!r}\n'.encode())
print(h.hexdigest())"
```

## Tests

```bash
cd go
go vet ./... && GOOS=windows go vet ./...
go test ./...                                                     # parité avec le Python incluse
go test ./internal/checks/<paquet>/                                # parité d'un paquet de contrôles
PARITY_CASE=prod PARITY_MAX=5 go test ./internal/checks/<paquet>/ -run Parity   # déboguer un cas
go test ./internal/checks/<paquet>/ -coverprofile=c.out && go tool cover -func=c.out   # branches non exercées
```

Pour une branche qu'aucun cas n'exerce : construire un petit `raw.json` à la main, le passer aux deux moteurs
(`python -m gcpaudit analyze` et `go run . analyze`) et comparer, puis l'ajouter aux cas ciblés du paquet
(`testdata/gen_*.py`).
