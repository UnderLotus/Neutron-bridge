package imap

import (
	"crypto/tls"
	"io"
	"log"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

const (
	DefaultMaxBodySearch = 200
	DefaultMaxAppendSize = 25 << 20
)

type Options struct {
	ReadOnly      bool
	NoSyncSeen    bool
	MaxBodySearch int
	MaxAppendSize int64
	TLSConfig     *tls.Config
	InsecureAuth  bool
	Logger        imapserver.Logger
	DebugLog      io.Writer
}

type Server = imapserver.Server

func NewServer(hub *bridge.AccountHub, opts Options) *Server {
	if opts.MaxBodySearch <= 0 {
		opts.MaxBodySearch = DefaultMaxBodySearch
	}
	if opts.MaxAppendSize <= 0 {
		opts.MaxAppendSize = DefaultMaxAppendSize
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}

	caps := imap.CapSet{
		imap.CapIMAP4rev1:    {},
		imap.CapIdle:         {},
		imap.CapUIDPlus:      {},
		imap.CapMove:         {},
		imap.CapUnselect:     {},
		imap.CapNamespace:    {},
		imap.CapSpecialUse:   {},
		imap.CapListExtended: {},
		imap.CapListStatus:   {},
	}

	return imapserver.New(&imapserver.Options{
		NewSession: func(_ *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return &session{
				hub:  hub,
				opts: opts,
			}, &imapserver.GreetingData{}, nil
		},
		Caps:         caps,
		Logger:       logger,
		TLSConfig:    opts.TLSConfig,
		InsecureAuth: opts.InsecureAuth,
		// DebugWriter intentionally omitted so credentials/bodies never enter raw wire dumps.
	})
}
