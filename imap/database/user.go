package database

import (
	"encoding/json"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/emersion/hydroxide/config"
	"github.com/emersion/hydroxide/protonmail"
)

var ErrNotFound = errors.New("message not found in local database")

var (
	mailboxesBucket   = []byte("mailboxes")
	messagesBucket    = []byte("messages")
	uidValidityBucket = []byte("uidvalidity")
	deletedBucket     = []byte("deleted")
	threadingBucket   = []byte("threading")
)

// Threading holds the Message-IDs in the In-Reply-To and References a client
// gave a draft it appended. Proton keeps a draft's parent but doesn't give
// these back, so they are kept here to serve the draft as it was saved.
type Threading struct {
	InReplyTo  []string `json:",omitempty"`
	References []string `json:",omitempty"`
}

// SetThreading records a message's threading headers. They live apart from
// the message's own record, which Proton's events and resyncs rewrite, and
// may come before it.
func (u *User) SetThreading(apiID string, t *Threading) error {
	v, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return u.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(threadingBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte(apiID), v)
	})
}

// Threading returns a message's threading headers, or nil when none were
// recorded.
func (u *User) Threading(apiID string) (*Threading, error) {
	var t *Threading
	err := u.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(threadingBucket)
		if b == nil {
			return nil
		}
		v := b.Get([]byte(apiID))
		if v == nil {
			return nil
		}
		t = &Threading{}
		return json.Unmarshal(v, t)
	})
	return t, err
}

func userMessage(b *bolt.Bucket, apiID string) (*protonmail.Message, error) {
	k := []byte(apiID)
	v := b.Get(k)
	if v == nil {
		return nil, ErrNotFound
	}

	msg := &protonmail.Message{}
	err := json.Unmarshal(v, msg)
	return msg, err
}

func userCreateMessage(b *bolt.Bucket, msg *protonmail.Message) error {
	k := []byte(msg.ID)
	v, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return b.Put(k, v)
}

func userSync(tx *bolt.Tx, messages []*protonmail.Message) error {
	b, err := tx.CreateBucketIfNotExists(messagesBucket)
	if err != nil {
		return err
	}

	for _, msg := range messages {
		if err := userCreateMessage(b, msg); err != nil {
			return err
		}
	}

	return nil
}

type User struct {
	db *bolt.DB
}

func (u *User) Mailbox(labelID string) (*Mailbox, error) {
	err := u.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(mailboxesBucket)
		if err != nil {
			return err
		}
		if _, err := b.CreateBucketIfNotExists([]byte(labelID)); err != nil {
			return err
		}

		// A mailbox without a UIDVALIDITY is new, or comes from a database
		// written before UIDs were kept stable: either way, clients must drop
		// whatever UIDs they cached for it.
		v, err := tx.CreateBucketIfNotExists(uidValidityBucket)
		if err != nil {
			return err
		}
		if v.Get([]byte(labelID)) == nil {
			uidValidity := uint32(time.Now().Unix())
			if err := v.Put([]byte(labelID), serializeUID(uidValidity)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &Mailbox{labelID, u}, nil
}

func (u *User) Message(apiID string) (*protonmail.Message, error) {
	var msg *protonmail.Message
	err := u.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(messagesBucket)
		if b == nil {
			return ErrNotFound
		}

		var err error
		msg, err = userMessage(b, apiID)
		return err
	})
	return msg, err
}

// SetReplyTos records the Reply-To addresses of a message in the local
// database; an empty list records that it has none.
func (u *User) SetReplyTos(apiID string, replyTos []*protonmail.MessageAddress) error {
	return u.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(messagesBucket)
		if b == nil {
			return ErrNotFound
		}
		msg, err := userMessage(b, apiID)
		if err != nil {
			return err
		}
		msg.ReplyTos = replyTos
		return userCreateMessage(b, msg)
	})
}

func (u *User) ResetMessages() error {
	return u.db.Update(func(tx *bolt.Tx) error {
		return tx.DeleteBucket(messagesBucket)
	})
}

func (u *User) CreateMessage(msg *protonmail.Message) (seqNums map[string]uint32, err error) {
	seqNums = make(map[string]uint32)
	err = u.db.Update(func(tx *bolt.Tx) error {
		messages, err := tx.CreateBucketIfNotExists(messagesBucket)
		if err != nil {
			return err
		}

		if err := userCreateMessage(messages, msg); err != nil {
			return err
		}

		mailboxes, err := tx.CreateBucketIfNotExists(mailboxesBucket)
		if err != nil {
			return err
		}
		for _, labelID := range msg.LabelIDs {
			mbox, err := mailboxes.CreateBucketIfNotExists([]byte(labelID))
			if err != nil {
				return err
			}

			seqNum, err := mailboxCreateMessage(mbox, msg.ID)
			if err != nil {
				return err
			}
			seqNums[labelID] = seqNum
		}

		return nil
	})
	return
}

func (u *User) UpdateMessage(apiID string, update *protonmail.EventMessageUpdate) (createdSeqNums map[string]uint32, deletedSeqNums map[string]uint32, err error) {
	createdSeqNums = make(map[string]uint32)
	deletedSeqNums = make(map[string]uint32)
	err = u.db.Update(func(tx *bolt.Tx) error {
		messages := tx.Bucket(messagesBucket)
		if messages == nil {
			return errors.New("cannot update message in local DB: messages bucket doesn't exist")
		}

		msg, err := userMessage(messages, apiID)
		if err != nil {
			return err
		}

		addedLabels, removedLabels := update.DiffLabelIDs(msg.LabelIDs)

		mailboxes, err := tx.CreateBucketIfNotExists(mailboxesBucket)
		if err != nil {
			return err
		}
		for _, labelID := range addedLabels {
			mbox, err := mailboxes.CreateBucketIfNotExists([]byte(labelID))
			if err != nil {
				return err
			}

			seqNum, err := mailboxCreateMessage(mbox, apiID)
			if err != nil {
				return err
			}
			createdSeqNums[labelID] = seqNum
		}
		for _, labelID := range removedLabels {
			mbox := mailboxes.Bucket([]byte(labelID))
			if mbox == nil {
				continue
			}

			seqNum, err := mailboxDeleteMessage(mbox, apiID)
			if err != nil {
				return err
			}
			if err := mailboxUnmarkDeleted(tx, labelID, apiID); err != nil {
				return err
			}
			deletedSeqNums[labelID] = seqNum
		}

		update.Patch(msg)
		return userCreateMessage(messages, msg)
	})
	return
}

func (u *User) DeleteMessage(apiID string) (seqNums map[string]uint32, err error) {
	seqNums = make(map[string]uint32)
	err = u.db.Update(func(tx *bolt.Tx) error {
		if threading := tx.Bucket(threadingBucket); threading != nil {
			if err := threading.Delete([]byte(apiID)); err != nil {
				return err
			}
		}

		messages := tx.Bucket(messagesBucket)
		if messages == nil {
			return nil
		}

		msg, err := userMessage(messages, apiID)
		if err == ErrNotFound {
			return nil
		} else if err != nil {
			return err
		}

		if err := messages.Delete([]byte(apiID)); err != nil {
			return err
		}

		mailboxes := tx.Bucket(mailboxesBucket)
		if mailboxes == nil {
			return nil
		}
		for _, labelID := range msg.LabelIDs {
			mbox := mailboxes.Bucket([]byte(labelID))
			if mbox == nil {
				continue
			}

			seqNum, err := mailboxDeleteMessage(mbox, msg.ID)
			if err != nil {
				return err
			}
			if err := mailboxUnmarkDeleted(tx, labelID, msg.ID); err != nil {
				return err
			}
			seqNums[labelID] = seqNum
		}

		return nil
	})
	return
}

func (u *User) Close() error {
	return u.db.Close()
}

func Open(filename string) (*User, error) {
	p, err := config.Path(filename)
	if err != nil {
		return nil, err
	}

	db, err := bolt.Open(p, 0700, nil)
	if err != nil {
		return nil, err
	}

	return &User{db}, nil
}
