package j

import "testing"

func TestPyFloat(t *testing.T) {
	cases := map[float64]string{1: "1.0", 1.5: "1.5", 0.0001: "0.0001", 0.00001: "1e-05", 1e16: "1e+16",
		123456789012345.0: "123456789012345.0", 2.5e-7: "2.5e-07", -3.25: "-3.25", 1e15: "1000000000000000.0", 0.1: "0.1"}
	for f, want := range cases {
		if got := PyFloat(f); got != want {
			t.Errorf("PyFloat(%v) = %q, want %q", f, got, want)
		}
	}
}

func TestOrderAndRepr(t *testing.T) {
	v, err := DecodeBytes([]byte(`{"b": 1, "a": [1, "x", null, true, {"k": "it's"}], "c": 1.50}`))
	if err != nil {
		t.Fatal(err)
	}
	o := Of(v)
	if got := o.Keys(); got[0] != "b" || got[1] != "a" || got[2] != "c" {
		t.Fatal(got)
	}
	if got := o.G("a").Py(); got != `[1, 'x', None, True, {'k': "it's"}]` {
		t.Fatal(got)
	}
	if got := o.G("c").Py(); got != "1.5" {
		t.Fatal(got)
	}
	b, _ := Marshal(v, 0)
	if string(b) != `{"b":1,"a":[1,"x",null,true,{"k":"it's"}],"c":1.50}` {
		t.Fatal(string(b))
	}
	if Cut("éàü", 0, 2) != "éà" || RuneLen("éàü") != 3 || Last("a/b/c/") != "c" {
		t.Fatal("cut")
	}
}
