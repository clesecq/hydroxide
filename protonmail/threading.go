package protonmail

import (
	"log"
	"strings"

	"github.com/emersion/go-message/mail"
)

// maxParentLookups caps how many of a reply's Message-IDs are looked up.
const maxParentLookups = 10

// ReplyToIDs returns the Message-IDs a message replies to, most likely parent
// first: In-Reply-To, then References from the newest.
func ReplyToIDs(h mail.Header) []string {
	var ids []string
	seen := make(map[string]bool)
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	inReplyTo, err := h.MsgIDList("In-Reply-To")
	if err != nil {
		log.Printf("cannot parse In-Reply-To: %v", err)
	}
	for _, id := range inReplyTo {
		add(id)
	}

	refs, err := h.MsgIDList("References")
	if err != nil {
		log.Printf("cannot parse References: %v", err)
	}
	for i := len(refs) - 1; i >= 0; i-- {
		add(refs[i])
	}

	if len(ids) > maxParentLookups {
		ids = ids[:maxParentLookups]
	}
	return ids
}

// isAPIID reports whether s looks like a Proton API ID (URL-safe base64), so
// that a Message-ID taken from a received header can't choose the path of a
// request.
func isAPIID(s string) bool {
	if len(s) < 16 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '=') {
			return false
		}
	}
	return true
}

// FindParent returns the API ID of the message a reply answers, or "" for a
// message that isn't a reply or whose parent Proton doesn't have. Proton
// builds a sent message's In-Reply-To and References from its draft's parent:
// it doesn't keep the ones in the client's copy, so without a parent the reply
// leaves without them. what names the message in the log ("sending",
// "draft").
func (c *Client) FindParent(h mail.Header, what string) string {
	ids := ReplyToIDs(h)
	if len(ids) == 0 {
		return ""
	}

	for _, id := range ids {
		msgs, err := c.FindMessagesByExternalID(id)
		if err != nil {
			log.Printf("cannot look up message <%s>: %v", id, err)
			continue
		}
		if len(msgs) > 0 {
			log.Printf("%s: a reply to <%s> (message %s)", what, id, msgs[0].ID)
			return msgs[0].ID
		}
		// A message without a Message-ID of its own is served as
		// <apiID@protonmail.com> (imap's messageID), so a reply to it names
		// that, which no ExternalID matches.
		if apiID, ok := strings.CutSuffix(id, "@protonmail.com"); ok && isAPIID(apiID) {
			if msg, err := c.GetMessage(apiID); err == nil && msg != nil && msg.ID == apiID {
				log.Printf("%s: a reply to <%s> (message %s)", what, id, apiID)
				return apiID
			}
		}
	}

	log.Printf("%s: cannot find the message this one replies to (%s), so Proton won't give it In-Reply-To and References", what, strings.Join(ids, ", "))
	return ""
}
