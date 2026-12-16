package database

import (
	"path/filepath"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/emersion/hydroxide/protonmail"
)

// A draft's threading headers can be recorded before Proton's event brings
// the message, outlive a resync that rewrites its record, and leave with it.
func TestThreadingKeptApartFromTheMessage(t *testing.T) {
	u := openTestUser(t, filepath.Join(t.TempDir(), "user.db"))
	defer u.Close()

	if got, err := u.Threading("draft"); err != nil || got != nil {
		t.Fatalf("Threading() of an unknown message = %v, %v; want nil", got, err)
	}

	want := &Threading{
		InReplyTo:  []string{"parent@example.com"},
		References: []string{"root@example.com", "parent@example.com"},
	}
	if err := u.SetThreading("draft", want); err != nil {
		t.Fatal(err)
	}

	msg := &protonmail.Message{ID: "draft", LabelIDs: []string{protonmail.LabelDraft}}
	if _, err := u.CreateMessage(msg); err != nil {
		t.Fatal(err)
	}
	if err := u.db.Update(func(tx *bolt.Tx) error {
		return userSync(tx, []*protonmail.Message{msg})
	}); err != nil {
		t.Fatal(err)
	}

	got, err := u.Threading("draft")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Threading() = %+v, want %+v", got, want)
	}

	if _, err := u.DeleteMessage("draft"); err != nil {
		t.Fatal(err)
	}
	if got, err := u.Threading("draft"); err != nil || got != nil {
		t.Errorf("Threading() after the message was deleted = %v, %v; want nil", got, err)
	}
}

// A message deleted before its event came still drops its threading headers.
func TestThreadingDeletedWithoutItsMessage(t *testing.T) {
	u := openTestUser(t, filepath.Join(t.TempDir(), "user.db"))
	defer u.Close()

	if err := u.SetThreading("draft", &Threading{InReplyTo: []string{"p@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.DeleteMessage("draft"); err != nil {
		t.Fatal(err)
	}
	if got, err := u.Threading("draft"); err != nil || got != nil {
		t.Errorf("Threading() = %v, %v; want nil", got, err)
	}
}
