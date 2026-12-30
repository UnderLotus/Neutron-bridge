package bridge

import (
	"context"
	"errors"
	"time"

	"github.com/emersion/go-imap/v2"
)

const (
	DefaultMaxMessageCap = 25 << 20

	LabelInbox     = "0"
	LabelAllDrafts = "1"
	LabelAllSent   = "2"
	LabelTrash     = "3"
	LabelSpam      = "4"
	LabelAllMail   = "5"
	LabelArchive   = "6"
	LabelSent      = "7"
	LabelDrafts    = "8"
	LabelStarred   = "10"
)

var (
	ErrNotImplemented    = errors.New("not implemented")
	ErrUnauthorized      = errors.New("invalid username or password")
	ErrAccountClosed     = errors.New("account closed")
	ErrInvalidMessage     = errors.New("invalid outgoing message")
	ErrDeliveryUncertain  = errors.New("delivery status uncertain; check Sent before retrying")
	ErrMessageTooLarge    = errors.New("message or attachment exceeds max size cap")
	ErrAccountAlreadyOpen = errors.New("proton account already open under another login name")
	ErrEventsIncomplete   = errors.New("event stream did not drain completely")
)

type Address struct {
	ID          string
	Email       string
	DisplayName string
	CanSend     bool
	CanReceive  bool
	Active      bool
}

type Folder struct {
	Name      string
	LabelID   string
	Attrs     []imap.MailboxAttr
	Exclusive bool // true for folders (moving into it removes other folder labels), false for labels
}

func SystemFolders() []Folder {
	return []Folder{
		{Name: "INBOX", LabelID: LabelInbox, Exclusive: true},
		{Name: "Drafts", LabelID: LabelDrafts, Attrs: []imap.MailboxAttr{imap.MailboxAttrDrafts}, Exclusive: true},
		{Name: "Sent", LabelID: LabelSent, Attrs: []imap.MailboxAttr{imap.MailboxAttrSent}, Exclusive: true},
		{Name: "Starred", LabelID: LabelStarred, Attrs: []imap.MailboxAttr{imap.MailboxAttrFlagged}, Exclusive: false},
		{Name: "Archive", LabelID: LabelArchive, Attrs: []imap.MailboxAttr{imap.MailboxAttrArchive}, Exclusive: true},
		{Name: "Spam", LabelID: LabelSpam, Attrs: []imap.MailboxAttr{imap.MailboxAttrJunk}, Exclusive: true},
		{Name: "Trash", LabelID: LabelTrash, Attrs: []imap.MailboxAttr{imap.MailboxAttrTrash}, Exclusive: true},
		{Name: "All Mail", LabelID: LabelAllMail, Attrs: []imap.MailboxAttr{imap.MailboxAttrAll}, Exclusive: false},
	}
}

func IsPermanentDeleteLabel(labelID string) bool {
	return labelID == LabelTrash || labelID == LabelDrafts
}

func IsVirtualAllMailLabel(labelID string) bool {
	return labelID == LabelAllMail || labelID == LabelAllDrafts || labelID == LabelAllSent
}

type MessageAddress struct {
	Name    string
	Address string
}

type MessageMeta struct {
	ID             string
	AddressID      string
	ExternalID     string
	Subject        string
	Sender         *MessageAddress
	ToList         []MessageAddress
	CCList         []MessageAddress
	BCCList        []MessageAddress
	ReplyTos       []MessageAddress
	Time           time.Time
	Size           int64
	Unread         bool
	Answered       bool
	Draft          bool
	Starred        bool
	LabelIDs       []string
	NumAttachments int
}

func (m MessageMeta) HasLabel(labelID string) bool {
	for _, id := range m.LabelIDs {
		if id == labelID {
			return true
		}
	}
	return false
}

func (m MessageMeta) Flags(deleted bool) []imap.Flag {
	flags := make([]imap.Flag, 0, 5)
	if !m.Unread {
		flags = append(flags, imap.FlagSeen)
	}
	if m.Answered {
		flags = append(flags, imap.FlagAnswered)
	}
	if m.Starred || m.HasLabel(LabelStarred) {
		flags = append(flags, imap.FlagFlagged)
	}
	if m.Draft || m.HasLabel(LabelDrafts) {
		flags = append(flags, imap.FlagDraft)
	}
	if deleted {
		flags = append(flags, imap.FlagDeleted)
	}
	return flags
}

type EventAction int

const (
	EventDelete EventAction = iota
	EventCreate
	EventUpdate
)

type MessageEvent struct {
	ID             string
	Action         EventAction
	Meta           *MessageMeta // nil for EventDelete; may be nil if partial update requires refetch
	ContentChanged bool         // true for Proton EventUpdate (body/headers/attachments changed), false for EventUpdateFlags
}

type EventBatch struct {
	NextEventID string
	More        bool
	RefreshMail bool
	Messages    []MessageEvent
}

type SendRequest struct {
	MailFrom string
	RcptTo   []string
	RawMIME  []byte
}

type SendResult struct {
	SentMessageID     string
	MessageIDHeader   string
	Recipients        []string
	AttachmentDigests []string
	ContentHash       string
}

type Backend interface {
	ListUsernames() ([]string, error)
	OpenAccount(ctx context.Context, username, password string) (Account, error)
}

type AttachmentInfo struct {
	ID          string
	Name        string
	Size        int64
	MIMEType    string
	Disposition string
	Inline      bool
	HeaderBytes []byte
	KeyPackets  string
}

// MessageContent is immutable after construction. FullRFC822 is populated for
// self-contained messages (0 attachments or PGP/MIME); otherwise the structured
// fields describe the multipart/mixed tree so attachments load on demand.
type MessageContent struct {
	ID        string
	AddressID string

	FullRFC822 []byte

	HeaderBytes     []byte
	MixedBoundary   string
	RelatedBoundary string
	TextHeaderBytes []byte
	TextEncodedBody []byte
	InlineAtts      []AttachmentInfo
	RegularAtts     []AttachmentInfo
}

func (m *MessageContent) ByteSize() int64 {
	if m == nil {
		return 0
	}
	n := int64(len(m.FullRFC822) + len(m.HeaderBytes) + len(m.TextHeaderBytes) + len(m.TextEncodedBody))
	for _, a := range m.InlineAtts {
		n += int64(len(a.HeaderBytes) + len(a.KeyPackets) + len(a.Name) + len(a.ID))
	}
	for _, a := range m.RegularAtts {
		n += int64(len(a.HeaderBytes) + len(a.KeyPackets) + len(a.Name) + len(a.ID))
	}
	if n < 64 {
		return 64
	}
	return n
}

type Account interface {
	Username() string
	AccountID() string
	VerifyPassword(password string) bool
	Addresses(ctx context.Context) ([]Address, error)
	Folders(ctx context.Context) ([]Folder, error)
	ListMetadataPage(ctx context.Context, labelID string, page, pageSize int) (total int, msgs []MessageMeta, err error)
	GetMessagesMetadata(ctx context.Context, msgIDs []string) ([]MessageMeta, error)
	FetchMessage(ctx context.Context, msgID string) (*MessageContent, error)
	FetchAttachment(ctx context.Context, msgID, addrID string, att AttachmentInfo) ([]byte, error)

	SetRead(ctx context.Context, msgIDs []string, read bool) error
	LabelMessages(ctx context.Context, labelID string, msgIDs []string) error
	UnlabelMessages(ctx context.Context, labelID string, msgIDs []string) error
	DeleteMessages(ctx context.Context, msgIDs []string) error
	ImportMessage(ctx context.Context, addrID, labelID string, unread bool, raw []byte) (string, error)

	LatestEventID(ctx context.Context) (string, error)
	EventsSince(ctx context.Context, eventID string) (EventBatch, error)

	SendMessage(ctx context.Context, req SendRequest) (SendResult, error)
	DegradedErr() error
	Close() error
}
