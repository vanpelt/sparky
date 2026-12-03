package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// teamRotationMessage is what a team rotation MAC covers; teams.go never
// checks it (the server can't: it has no hand-off secret), members' tabs do.
// It must match teamRotationStatement in web/crypto.js.
func teamRotationMessage(team string, kid int64, oldSuite byte, oldPub []byte, newSuite byte, newPub []byte, at int64) []byte {
	return append([]byte(fmt.Sprintf("prfect/v1/team-rotation\x00%s\x00%d\x00", team, kid)), rotationMessage(oldSuite, oldPub, newSuite, newPub, at)...)
}

// envelope is a stand-in for what a tab seals: a box to pub, big enough to hold a key.
func envelope(t *testing.T, pub []byte) string {
	t.Helper()
	b, err := seal(boxSuites[2], pub, SealMeta{Name: "prfect-team-key"}, bytes.Repeat([]byte("k"), 200))
	must(t, err)
	return b64u(b)
}

type teamRig struct {
	*testServer
	ids  map[string]int64
	pubs map[string][]byte
}

func newTeamRig(t *testing.T, names ...string) *teamRig {
	r := &teamRig{newTestServer(t), map[string]int64{}, map[string][]byte{}}
	for _, n := range names {
		u, priv := setupUser(t, r.store, n)
		must(t, r.store.AddSession(n, u.ID))
		r.ids[n], r.pubs[n] = u.ID, priv.PublicKey().Bytes()
	}
	return r
}

// upload posts a box to path as who and returns the item id.
func (r *teamRig) upload(who, path string, pub []byte) int64 {
	box, _ := seal(boxSuites[2], pub, SealMeta{Name: "x"}, []byte("hello"))
	var out struct{ ID int64 }
	if code := r.do("POST", path, who, box, &out); code != 200 {
		r.t.Fatalf("%s upload to %s: %d", who, path, code)
	}
	return out.ID
}

// put replaces an item as who, with If-Match.
func (r *teamRig) put(who, path string, body []byte, ifMatch string) int {
	req, _ := http.NewRequest("PUT", r.ts.URL+path, bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: who})
	req.Header.Set("If-Match", ifMatch)
	return httpCode(r.t, req)
}

func macWith(key, msg []byte) []byte { m := hmac.New(sha256.New, key); m.Write(msg); return m.Sum(nil) }

func TestTeamsAPI(t *testing.T) {
	r := newTeamRig(t, "alice", "bob", "carol")
	_, teamPub := p256()

	// Alice makes a team: kid 1, her envelope, her as admin.
	var made struct{ ID int64 }
	if code := r.do("POST", "/api/teams", "alice", map[string]any{"uid": "AAAAAAAAAAAAAAAAAAAAAA", "name": " ", "suite": 2, "pub": b64u(teamPub), "envelope": envelope(t, r.pubs["alice"])}, nil); code != 400 {
		t.Fatalf("a team with no name: %d", code)
	}
	if code := r.do("POST", "/api/teams", "alice", map[string]any{"uid": "AAAAAAAAAAAAAAAAAAAAAA", "name": "infra", "suite": 2, "pub": b64u(teamPub), "envelope": "AAAA"}, nil); code != 400 {
		t.Fatalf("a team with a junk envelope: %d", code)
	}
	if code := r.do("POST", "/api/teams", "alice", map[string]any{"uid": "short", "name": "infra", "suite": 2, "pub": b64u(teamPub), "envelope": envelope(t, r.pubs["alice"])}, nil); code != 400 {
		t.Fatalf("a team with a short uid: %d", code)
	}
	if code := r.do("POST", "/api/teams", "alice", map[string]any{"uid": "AAAAAAAAAAAAAAAAAAAAAA", "name": "infra", "suite": 2, "pub": b64u(teamPub), "envelope": envelope(t, r.pubs["alice"])}, &made); code != 200 {
		t.Fatalf("create team: %d", code)
	}
	tp := fmt.Sprintf("/api/teams/%d", made.ID)
	var teams []Team
	r.do("GET", "/api/teams", "alice", nil, &teams)
	if len(teams) != 1 || teams[0].UID != "AAAAAAAAAAAAAAAAAAAAAA" || teams[0].Role != RoleAdmin || len(teams[0].Keys) != 1 || teams[0].Keys[0].Envelope == nil || len(teams[0].Members) != 1 {
		t.Fatalf("alice's teams: %+v", teams)
	}

	// Not a member yet: Bob sees nothing.
	if code := r.do("GET", tp+"/blobs", "bob", nil, nil); code != 404 {
		t.Fatalf("non-member listed a team: %d", code)
	}
	r.do("GET", "/api/teams", "bob", nil, &teams)
	if len(teams) != 0 {
		t.Fatalf("bob sees a team he isn't in: %+v", teams)
	}

	// Adding needs an envelope for every team key, and an admin.
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "bob", "envelopes": map[string]string{}}, nil); code != 409 {
		t.Fatalf("added a member without envelopes: %d", code)
	}
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "nobody", "envelopes": map[string]string{"1": envelope(t, r.pubs["bob"])}}, nil); code != 404 {
		t.Fatalf("added an unknown user: %d", code)
	}
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "bob", "envelopes": map[string]string{"1": envelope(t, r.pubs["bob"])}}, nil); code != 200 {
		t.Fatalf("add bob: %d", code)
	}
	if code := r.do("POST", tp+"/members", "bob", map[string]any{"user": "carol", "envelopes": map[string]string{"1": envelope(t, r.pubs["carol"])}}, nil); code != 403 {
		t.Fatalf("a member added someone: %d", code)
	}
	r.do("GET", "/api/teams", "bob", nil, &teams)
	if len(teams) != 1 || teams[0].Role != RoleMember || teams[0].Keys[0].Envelope == nil || len(teams[0].Members) != 2 || teams[0].Members[0].PublicKey == nil {
		t.Fatalf("bob's view of the team: %+v", teams)
	}

	// Team items: in the team's list, nobody's personal list; members read and
	// write them, outsiders get 404.
	item := r.upload("bob", tp+"/blobs", teamPub)
	var list []TeamBlob
	r.do("GET", tp+"/blobs", "alice", nil, &list)
	if len(list) != 1 || list[0].ID != item || list[0].By != "bob" {
		t.Fatalf("team list: %+v", list)
	}
	var mine []BlobRow
	r.do("GET", "/api/blobs", "bob", nil, &mine)
	if len(mine) != 0 {
		t.Fatalf("a team item in bob's own list: %+v", mine)
	}
	ip := fmt.Sprintf("/api/blobs/%d", item)
	if code := r.do("GET", ip, "alice", nil, nil); code != 200 {
		t.Fatalf("member read: %d", code)
	}
	if code := r.do("GET", ip, "carol", nil, nil); code != 404 {
		t.Fatalf("outsider read: %d", code)
	}
	box2, _ := seal(boxSuites[2], teamPub, SealMeta{Name: "x"}, []byte("v2"))
	if code := r.do("PUT", ip, "carol", box2, nil); code != 404 {
		t.Fatalf("outsider replaced: %d", code)
	}
	if code := r.put("alice", ip, box2, "1"); code != 200 {
		t.Fatalf("member replaced: %d", code)
	}

	// Deleting: whoever added it, or an admin. Carol joins as a plain member to try.
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "carol", "envelopes": map[string]string{"1": envelope(t, r.pubs["carol"])}}, nil); code != 200 {
		t.Fatalf("add carol: %d", code)
	}
	if code := r.do("DELETE", ip, "carol", nil, nil); code != 403 {
		t.Fatalf("a member deleted someone else's item: %d", code)
	}
	if code := r.do("DELETE", ip, "alice", nil, nil); code != 200 {
		t.Fatalf("admin delete: %d", code)
	}
	item = r.upload("carol", tp+"/blobs", teamPub)
	ip = fmt.Sprintf("/api/blobs/%d", item)

	// Removing Carol rotates the key: envelopes for exactly the members who stay.
	_, newPub := p256()
	rot := func(remove []int64, envs map[string]string, oldPub []byte, kid ...int) int {
		k := 2
		if len(kid) > 0 {
			k = kid[0]
		}
		return r.do("POST", tp+"/rotate", "alice", map[string]any{"kid": k, "suite": 2, "pub": b64u(newPub), "at": 1700000000,
			"mac": b64u(bytes.Repeat([]byte{7}, 32)), "envelopes": envs, "remove": remove, "oldPub": b64u(oldPub)}, nil)
	}
	stay := map[string]string{fmt.Sprint(r.ids["alice"]): envelope(t, r.pubs["alice"]), fmt.Sprint(r.ids["bob"]): envelope(t, r.pubs["bob"])}
	withCarol := map[string]string{fmt.Sprint(r.ids["carol"]): envelope(t, r.pubs["carol"])}
	for k, v := range stay {
		withCarol[k] = v
	}
	if code := rot([]int64{r.ids["carol"]}, withCarol, teamPub); code != 409 {
		t.Fatalf("rotation gave the removed member the new key: %d", code)
	}
	if code := rot([]int64{r.ids["carol"]}, stay, newPub); code != 409 {
		t.Fatalf("rotation from a key that isn't the active one: %d", code)
	}
	if code := r.do("POST", tp+"/rotate", "bob", map[string]any{"kid": 2, "suite": 2, "pub": b64u(newPub), "at": 1, "mac": b64u(bytes.Repeat([]byte{7}, 32)), "envelopes": stay, "oldPub": b64u(teamPub)}, nil); code != 403 {
		t.Fatalf("a member rotated: %d", code)
	}
	if code := rot([]int64{r.ids["carol"]}, stay, teamPub, 3); code != 409 {
		t.Fatalf("rotation naming the wrong kid: %d", code)
	}
	if code := rot([]int64{r.ids["carol"]}, stay, teamPub); code != 200 {
		t.Fatalf("rotate: %d", code)
	}
	if code := r.do("GET", ip, "carol", nil, nil); code != 404 {
		t.Fatalf("removed member still reads team items: %d", code)
	}
	r.do("GET", "/api/teams", "bob", nil, &teams)
	ks := teams[0].Keys
	if len(ks) != 2 || ks[0].KID != 2 || ks[0].Retired != nil || ks[0].Rotation == nil || ks[1].Retired == nil || ks[0].Envelope == nil || ks[1].Envelope == nil {
		t.Fatalf("keyring after rotation: %+v", ks)
	}
	if teams[0].NeedsRotation {
		t.Fatal("needs rotation right after one")
	}

	// Leaving: needs an envelope for both keys to rejoin, marks the team for rotation.
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "carol", "envelopes": map[string]string{"2": envelope(t, r.pubs["carol"])}}, nil); code != 409 {
		t.Fatalf("rejoined with one envelope of two: %d", code)
	}
	if code := r.do("DELETE", tp+"/members/me", "bob", nil, nil); code != 200 {
		t.Fatalf("leave: %d", code)
	}
	r.do("GET", "/api/teams", "alice", nil, &teams)
	if !teams[0].NeedsRotation || len(teams[0].Members) != 1 {
		t.Fatalf("after bob left: %+v", teams[0])
	}
	if code := r.do("DELETE", tp+"/members/me", "alice", nil, nil); code != 409 {
		t.Fatalf("the last member left instead of deleting the team: %d", code)
	}
	if code := r.do("PATCH", fmt.Sprintf("%s/members/%d", tp, r.ids["alice"]), "alice", map[string]any{"role": "member"}, nil); code != 409 {
		t.Fatalf("the only admin stepped down: %d", code)
	}

	// Deleting the team deletes its items.
	if code := r.do("DELETE", tp, "alice", nil, nil); code != 200 {
		t.Fatalf("delete team: %d", code)
	}
	if code := r.do("GET", ip, "alice", nil, nil); code != 404 {
		t.Fatalf("a deleted team's item: %d", code)
	}
}

func TestSharesAPI(t *testing.T) {
	r := newTeamRig(t, "alice", "bob", "carol")
	item := r.upload("alice", "/api/blobs", r.pubs["alice"])
	ip := fmt.Sprintf("/api/blobs/%d", item)
	share := func(who string, to int64) int {
		return r.do("PUT", fmt.Sprintf("%s/shares/%d", ip, to), who, map[string]any{"sealed": envelope(t, r.pubs["bob"])}, nil)
	}

	if code := r.do("GET", ip, "bob", nil, nil); code != 404 {
		t.Fatalf("read before sharing: %d", code)
	}
	if code := share("alice", r.ids["alice"]); code != 400 {
		t.Fatalf("shared with herself: %d", code)
	}
	if code := share("alice", r.ids["bob"]); code != 200 {
		t.Fatalf("share: %d", code)
	}
	if code := share("bob", r.ids["carol"]); code != 403 {
		t.Fatalf("a recipient re-shared: %d", code)
	}

	// Bob reads, and only reads.
	var shares []Share
	r.do("GET", "/api/shares", "bob", nil, &shares)
	if len(shares) != 1 || shares[0].ID != item || shares[0].Owner != "alice" || shares[0].Sealed == nil || shares[0].Stale {
		t.Fatalf("bob's shares: %+v", shares)
	}
	if code := r.do("GET", ip, "bob", nil, nil); code != 200 {
		t.Fatalf("recipient read: %d", code)
	}
	box2, _ := seal(boxSuites[2], r.pubs["alice"], SealMeta{Name: "x"}, []byte("v2"))
	if code := r.put("bob", ip, box2, "*"); code != 403 {
		t.Fatalf("recipient replaced: %d", code)
	}
	if code := r.do("PATCH", ip, "bob", map[string]any{"label": b64u(box2)}, nil); code != 403 {
		t.Fatalf("recipient relabeled: %d", code)
	}
	if code := r.do("DELETE", ip, "bob", nil, nil); code != 403 {
		t.Fatalf("recipient deleted: %d", code)
	}
	if code := r.do("GET", ip, "carol", nil, nil); code != 404 {
		t.Fatalf("a third account read: %d", code)
	}
	if code := r.do("GET", ip+"/shares", "bob", nil, nil); code != 403 {
		t.Fatalf("recipient listed the item's shares: %d", code)
	}

	// A new version makes the envelope stale until the owner seals a fresh one.
	if code := r.put("alice", ip, box2, "1"); code != 200 {
		t.Fatalf("owner replaced: %d", code)
	}
	var mine []BlobRow
	r.do("GET", "/api/blobs", "alice", nil, &mine)
	if len(mine) != 1 || mine[0].Shares != 1 || mine[0].StaleShares != 1 {
		t.Fatalf("owner's list after a save: %+v", mine)
	}
	var rows []ShareRow
	r.do("GET", ip+"/shares", "alice", nil, &rows)
	if len(rows) != 1 || rows[0].Name != "bob" || !rows[0].Stale || !bytes.Equal(rows[0].PublicKey, r.pubs["bob"]) {
		t.Fatalf("item shares: %+v", rows)
	}
	share("alice", r.ids["bob"])
	r.do("GET", "/api/shares", "bob", nil, &shares)
	if shares[0].Stale {
		t.Fatal("still stale after a fresh envelope")
	}

	// Bob drops it from his list; then it's gone for him.
	if code := r.do("DELETE", fmt.Sprintf("%s/shares/%d", ip, r.ids["bob"]), "bob", nil, nil); code != 200 {
		t.Fatalf("recipient removed the share: %d", code)
	}
	if code := r.do("GET", ip, "bob", nil, nil); code != 404 {
		t.Fatalf("read after the share was removed: %d", code)
	}
}

// The browser side: crypto.js unmodified, under Node. Alice shares an item
// with Bob through an envelope, a team key reaches Bob in an envelope, and
// the rotation statement matches Go's. The box and secret go back to Go,
// which opens the box with hpkeKeyNonce, the CLI's key schedule.
const sharingJS = `
import * as C from "./web/crypto.js";
const e = C.b64u.encode, te = new TextEncoder(), td = new TextDecoder();
const alice = await C.newAccount(), bob = await C.newAccount();
const aRing = [{ kid: 1, suite: 2, pub: alice.pub, priv: alice.privateKey, retired: null }];
const bpq = await C.newAccountKey(bob.amk, 3);
const bRing = [{ kid: 1, suite: 2, pub: bob.pub, priv: bob.privateKey, retired: null }, { kid: 2, suite: 3, pub: bpq.pub, priv: bpq.privateKey, retired: null }];
const throws = async (f) => { try { await f(); return false; } catch { return true; } };

// A share: the item's and label's secrets, sealed to Bob.
const box = await C.seal(alice.pub, { name: "plan.txt" }, te.encode("the plan"));
const label = await C.sealLabel(alice.pub, { title: "The plan" });
const is = await C.boxSecret(alice.privateKey, alice.pub, box);
const ls = await C.boxSecret(alice.privateKey, alice.pub, label);
// To Bob's post-quantum key: the server's SealKey for him (teams.go).
const env = await C.sealEnvelope(bpq.pub, 3, C.SHARE, C.shareBody(42, "alice", is, ls));
const envSuite = env[0];
const got = await C.openEnvelope(bRing, env, C.SHARE);
const opened = await C.openWithSecret(C.b64u.decode(got.item.secret), box);
const title = JSON.parse(td.decode((await C.openWithSecret(C.b64u.decode(got.label.secret), label)).content)).title;
const aliceCant = await throws(() => C.openEnvelope(aRing, env, C.SHARE));
const otherBox = await C.seal(alice.pub, { name: "other" }, te.encode("x"));
const secretOpensOther = !(await throws(() => C.openWithSecret(is.secret, otherBox)));

// Post-quantum boxes open from their secret too.
const pq = await C.newAccountKey(alice.amk, 3);
const pqBox = await C.seal(pq.pub, { name: "pq.txt" }, te.encode("quantum"), 3);
const pqs = await C.boxSecret(pq.privateKey, pq.pub, pqBox);
const pqText = td.decode((await C.openWithSecret(pqs.secret, pqBox)).content);

// A team key (X-Wing, as new teams get), sealed to Bob, opened and checked
// against what the server lists; and an older P-256 one.
const tk = await C.newTeamKey();
const tenv = await C.sealEnvelope(bpq.pub, 3, C.TEAM_KEY, C.teamKeyBody("t7", 1, tk));
const entry = await C.openTeamKey(bRing, tenv, { team: "t7", kid: 1, pub: tk.pub });
C.wipe(entry.pkcs8); // as loadTeams does: the opened key must not depend on those bytes
const teamBox = await C.seal(tk.pub, { name: "team.txt" }, te.encode("for the team"), tk.suite);
const teamText = td.decode((await C.openAny([entry], teamBox)).content) + (tk.suite === 3 && teamBox[0] === 3 ? "" : " (not post-quantum)");
const tk2 = await C.newTeamKey(2);
const t2entry = await C.openTeamKey(bRing, await C.sealEnvelope(bob.pub, 2, C.TEAM_KEY, C.teamKeyBody("t7", 1, tk2)), { team: "t7", kid: 1, pub: tk2.pub });
const classicTeamText = td.decode((await C.openAny([t2entry], await C.seal(tk2.pub, { name: "t" }, te.encode("p-256 team"), 2))).content);
const wrongKid = await throws(() => C.openTeamKey(bRing, tenv, { team: "t7", kid: 2, pub: tk.pub }));
const wrongTeam = await throws(() => C.openTeamKey(bRing, tenv, { team: "t8", kid: 1, pub: tk.pub }));
const other = await C.newTeamKey();
const swapped = await throws(() => C.openTeamKey(bRing, tenv, { team: "t7", kid: 1, pub: other.pub }));
const mixed = await C.sealEnvelope(bob.pub, 2, C.TEAM_KEY, { ...C.teamKeyBody("t7", 1, tk), pub: e(other.pub) });
const mismatched = await throws(() => C.openTeamKey(bRing, mixed, { team: "t7", kid: 1, pub: other.pub }));
const shareAsTeam = await throws(() => C.openTeamKey(bRing, env, { team: "t7", kid: 1, pub: tk.pub }));

// The move to post-quantum: P-256 key 1 vouches for X-Wing key 2.
const st = C.teamRotationStatement("t7", 2, 2, tk2.pub, 3, other.pub, 1700000000);
const mac = await C.rotationMac(t2entry.handoff, st);
console.log(JSON.stringify({
  text: td.decode(opened.content), name: opened.meta.name, title, owner: got.owner, blob: got.blob, aliceCant, secretOpensOther,
  pqText, teamText, classicTeamText, envSuite, wrongKid, wrongTeam, swapped, mismatched, shareAsTeam,
  box: e(box), secret: e(is.secret), pqBox: e(pqBox), pqSecret: e(pqs.secret),
  oldPub: e(tk2.pub), newPub: e(other.pub), statement: Buffer.from(st).toString("hex"), handoff: e(t2entry.handoff), mac: e(mac),
}));
`

func TestBrowserSharing(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	out, err := exec.Command("node", "--input-type=module", "-e", sharingJS).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		Text, Name, Title, Owner                              string
		Blob                                                  int64
		AliceCant, SecretOpensOther                           bool
		PqText, TeamText, ClassicTeamText                     string
		EnvSuite                                              int
		WrongKid, WrongTeam, Swapped, Mismatched, ShareAsTeam bool
		Box, Secret, PqBox, PqSecret                          string
		OldPub, NewPub, Statement, Handoff, MAC               string
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if r.Text != "the plan" || r.Name != "plan.txt" || r.Title != "The plan" || r.Owner != "alice" || r.Blob != 42 {
		t.Fatalf("share didn't open: %+v", r)
	}
	if !r.AliceCant || r.SecretOpensOther {
		t.Fatalf("share envelope reach: aliceCant=%v secretOpensOther=%v", r.AliceCant, r.SecretOpensOther)
	}
	if r.PqText != "quantum" || r.TeamText != "for the team" || r.ClassicTeamText != "p-256 team" || r.EnvSuite != 3 {
		t.Fatalf("pq/team: %q %q %q, envelope suite %d", r.PqText, r.TeamText, r.ClassicTeamText, r.EnvSuite)
	}
	if !r.WrongKid || !r.WrongTeam || !r.Swapped || !r.Mismatched || !r.ShareAsTeam {
		t.Fatalf("a team envelope check didn't refuse: %+v", r)
	}
	dec := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }

	// Go opens the browser's boxes with the browser's secrets: the same key schedule.
	for _, c := range []struct{ box, secret, want string }{{r.Box, r.Secret, "the plan"}, {r.PqBox, r.PqSecret, "quantum"}} {
		_, content, err := openWithSecret(dec(c.box), dec(c.secret))
		if err != nil || string(content) != c.want {
			t.Fatalf("Go opening a browser box by its secret: %v %q", err, content)
		}
	}

	st := teamRotationMessage("t7", 2, 2, dec(r.OldPub), 3, dec(r.NewPub), 1700000000)
	if hex.EncodeToString(st) != r.Statement {
		t.Fatalf("team rotation statement differs:\n go %x\n js %s", st, r.Statement)
	}
	if !bytes.Equal(macWith(dec(r.Handoff), st), dec(r.MAC)) {
		t.Fatal("team rotation MAC differs")
	}
}

func TestUsernames(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "u.db"))
	must(t, err)
	blobs, err := NewFileStore(t.TempDir())
	must(t, err)
	srv, err := NewServer(st, blobs, "localhost", []string{"http://localhost"})
	must(t, err)
	hs := httptest.NewServer(srv.Routes())
	defer hs.Close()
	setupUser(t, st, "bob")

	begin := func(name string) int {
		r, err := http.Post(hs.URL+"/api/register/begin", "application/json", strings.NewReader(`{"username":`+strconv.Quote(name)+`}`))
		must(t, err)
		r.Body.Close()
		return r.StatusCode
	}
	for name, want := range map[string]int{
		"Bob": 409, "BOB": 409, " bob ": 409, // the same name in another case
		"bоb": 400, "bob smith": 400, "-bob": 400, "b": 400, "<b>": 400, // lookalikes, spaces, odd starts, too short
		"alice": 200, "alice.w@example.com": 200, "a_b-c+d": 200,
	} {
		if got := begin(name); got != want {
			t.Errorf("register %q: %d, want %d", name, got, want)
		}
	}
	// Finding someone to share with ignores case too.
	if u, err := st.UserByName("BoB"); err != nil || u.Name != "bob" {
		t.Fatalf("UserByName(BoB) = %v, %v", u, err)
	}
	// The database refuses a second "Bob" even past the handler.
	if err := st.CreateUser(&User{Handle: []byte("h2"), Name: "Bob"}); err == nil {
		t.Fatal("a name differing only in case was stored")
	}
}

// Teams go post-quantum: a P-256 team key rotates to an X-Wing one (never
// back), older team items may then be re-sealed to it (the one change of
// suite the server allows, and only for team items), and other accounts seal
// envelopes to a user's X-Wing key once they have one.
func TestTeamsGoPostQuantum(t *testing.T) {
	r := newTeamRig(t, "alice", "bob")
	_, teamPub := p256()
	var made struct{ ID int64 }
	if code := r.do("POST", "/api/teams", "alice", map[string]any{"uid": "BBBBBBBBBBBBBBBBBBBBBB", "name": "infra", "suite": 2, "pub": b64u(teamPub), "envelope": envelope(t, r.pubs["alice"])}, &made); code != 200 {
		t.Fatalf("create team: %d", code)
	}
	tp := fmt.Sprintf("/api/teams/%d", made.ID)
	item := r.upload("alice", tp+"/blobs", teamPub)
	ip := fmt.Sprintf("/api/blobs/%d", item)
	mine := r.upload("alice", "/api/blobs", r.pubs["alice"])

	xk, _ := boxSuites[pqSuite].KEM.GenerateKey()
	q := xk.PublicKey().Bytes()
	pq, _ := seal(boxSuites[pqSuite], q, SealMeta{Name: "x"}, []byte("v2"))
	if code := r.put("alice", ip, pq, "1"); code != 400 {
		t.Fatalf("a team item moved to a suite its team has no key for: %d", code)
	}
	envs := map[string]string{fmt.Sprint(r.ids["alice"]): envelope(t, r.pubs["alice"])}
	rot := func(suite, oldSuite byte, pub, oldPub []byte, kid int) int {
		return r.do("POST", tp+"/rotate", "alice", map[string]any{"kid": kid, "suite": suite, "oldSuite": oldSuite, "pub": b64u(pub), "at": 1700000000,
			"mac": b64u(bytes.Repeat([]byte{7}, 32)), "envelopes": envs, "oldPub": b64u(oldPub)}, nil)
	}
	if code := rot(pqSuite, defaultSuite, q, teamPub, 2); code != 200 {
		t.Fatalf("move the team to post-quantum: %d", code)
	}
	var teams []Team
	r.do("GET", "/api/teams", "alice", nil, &teams)
	if ks := teams[0].Keys; len(ks) != 2 || ks[0].Suite != pqSuite || ks[0].Retired != nil || ks[1].Retired == nil {
		t.Fatalf("keyring after the move: %+v", ks)
	}
	_, back := p256()
	if code := rot(defaultSuite, pqSuite, back, q, 3); code != 409 {
		t.Fatalf("a team key moved back to P-256: %d", code)
	}

	// The P-256 item now re-seals to the X-Wing key; a personal item keeps its suite.
	p2, _ := seal(boxSuites[2], teamPub, SealMeta{Name: "x"}, []byte("v2"))
	if code := r.put("alice", ip, p2, "1"); code != 400 {
		t.Fatalf("a team item saved to the retired P-256 key: %d", code)
	}
	if code := r.put("alice", ip, pq, "1"); code != 200 {
		t.Fatalf("a team item moved to the team's post-quantum key: %d", code)
	}
	if code := r.put("alice", fmt.Sprintf("/api/blobs/%d", mine), pq, "1"); code != 400 {
		t.Fatalf("a personal item changed suite: %d", code)
	}

	// Bob's SealKey: his default until he has an X-Wing key, then that.
	var u struct {
		Suite     byte
		PublicKey string
	}
	r.do("GET", "/api/users/bob", "alice", nil, &u)
	if u.Suite != 2 || u.PublicKey != b64u(r.pubs["bob"]) {
		t.Fatalf("bob without a post-quantum key: %+v", u)
	}
	bk, _ := boxSuites[pqSuite].KEM.GenerateKey()
	_, err := r.store.AddAccountKey(r.ids["bob"], pqSuite, bk.PublicKey().Bytes(), wrapped(), false)
	must(t, err)
	r.do("GET", "/api/users/bob", "alice", nil, &u)
	if u.Suite != pqSuite || u.PublicKey != b64u(bk.PublicKey().Bytes()) {
		t.Fatalf("bob's seal key once he has an X-Wing key: %+v", u)
	}
	if code := r.do("POST", tp+"/members", "alice", map[string]any{"user": "bob", "envelopes": map[string]string{"1": envelope(t, r.pubs["bob"]), "2": envelope(t, r.pubs["bob"])}}, nil); code != 200 {
		t.Fatalf("add bob: %d", code)
	}
	r.do("GET", "/api/teams", "alice", nil, &teams)
	for _, m := range teams[0].Members {
		if m.Name == "bob" && (m.Suite != pqSuite || !bytes.Equal(m.PublicKey, bk.PublicKey().Bytes())) {
			t.Fatalf("team member row gives bob's P-256 key, not his post-quantum one: %+v", m)
		}
	}
}
