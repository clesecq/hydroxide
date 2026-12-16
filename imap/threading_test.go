package imap

import (
	"reflect"
	"strings"
	"testing"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-message/mail"

	"github.com/emersion/hydroxide/imap/database"
	"github.com/emersion/hydroxide/protonmail"
)

func TestDraftThreading(t *testing.T) {
	raw := "From: owner@example.com\r\n" +
		"In-Reply-To: <parent@example.com>\r\n" +
		"References: <root@example.com>\r\n <parent@example.com>\r\n" +
		"Content-Type: text/plain\r\n\r\nHello\r\n"
	mr, err := mail.CreateReader(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	got := draftThreading(mr.Header)
	want := &database.Threading{
		InReplyTo:  []string{"parent@example.com"},
		References: []string{"root@example.com", "parent@example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("draftThreading() = %+v, want %+v", got, want)
	}

	if got := draftThreading(mail.Header{}); got != nil {
		t.Errorf("draftThreading() of a new message = %+v, want nil", got)
	}
}

func testMessage() *protonmail.Message {
	return &protonmail.Message{
		ID:      "draft",
		Subject: "Facture été",
		Sender:  &protonmail.MessageAddress{Name: "Élodie Martin", Address: "elodie@example.com"},
		ToList:  []*protonmail.MessageAddress{{Address: "owner@example.com"}},
	}
}

// A draft is served with the In-Reply-To and References it was saved with,
// and a message without them gets none.
func TestMessageHeaderServesThreading(t *testing.T) {
	threading := &database.Threading{
		InReplyTo:  []string{"parent@example.com"},
		References: []string{"root@example.com", "parent@example.com"},
	}
	h := mail.Header{Header: messageHeader(testMessage(), threading)}

	inReplyTo, err := h.MsgIDList("In-Reply-To")
	if err != nil || !reflect.DeepEqual(inReplyTo, threading.InReplyTo) {
		t.Errorf("In-Reply-To = %q, %v; want %q", inReplyTo, err, threading.InReplyTo)
	}
	refs, err := h.MsgIDList("References")
	if err != nil || !reflect.DeepEqual(refs, threading.References) {
		t.Errorf("References = %q, %v; want %q", refs, err, threading.References)
	}
	if env := fetchEnvelope(testMessage(), threading); env.InReplyTo != "<parent@example.com>" {
		t.Errorf("envelope In-Reply-To = %q, want <parent@example.com>", env.InReplyTo)
	}

	plain := mail.Header{Header: messageHeader(testMessage(), nil)}
	if plain.Has("In-Reply-To") || plain.Has("References") {
		t.Errorf("a message without threading headers got some: %q, %q", plain.Get("In-Reply-To"), plain.Get("References"))
	}
	if env := fetchEnvelope(testMessage(), nil); env.InReplyTo != "" {
		t.Errorf("envelope In-Reply-To = %q, want none", env.InReplyTo)
	}
}

// A header search compares decoded values: a name or subject outside ASCII is
// encoded in the header served, and must still match. A draft's threading
// headers can be searched too.
func TestSearchMatchesDecodedHeaders(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	db, err := database.Open("test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dbMbox, err := db.Mailbox(protonmail.LabelDraft)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetThreading("draft", &database.Threading{InReplyTo: []string{"parent@example.com"}}); err != nil {
		t.Fatal(err)
	}
	mbox := &mailbox{
		label: protonmail.LabelDraft,
		u:     &user{db: db, flags: map[string]string{}},
		db:    dbMbox,
	}

	// The header holds the encoded words, which a raw comparison misses.
	served := mail.Header{Header: messageHeader(testMessage(), nil)}
	if v := served.Get("Subject"); matchString(v, "été") {
		t.Fatalf("the served Subject %q isn't encoded: the test proves nothing", v)
	}

	cases := []struct {
		key, value string
		want       bool
	}{
		{"From", "élodie", true},
		{"From", "ÉLODIE MARTIN", true},
		{"From", "elodie@example.com", true},
		{"Subject", "facture été", true},
		{"Subject", "hiver", false},
		{"To", "owner@", true},
		{"In-Reply-To", "parent@example.com", true},
		{"References", "parent@example.com", false},
	}
	for _, c := range cases {
		criteria := imap.NewSearchCriteria()
		criteria.Header.Add(c.key, c.value)
		if got := mbox.matchMessage(1, 1, testMessage(), criteria); got != c.want {
			t.Errorf("SEARCH HEADER %s %q = %v, want %v", c.key, c.value, got, c.want)
		}
	}
}
